//! What the caller of a reservation saw of the address ([`tenko_ipam::reserve::ReserveExpect`]) is
//! compared in the same atomic write as the reservation: a change that another writer commits after
//! the request was read, or between the plan and its commit, refuses it, and nothing is written.

mod common;

use std::sync::{Arc, Mutex};

use common::person;
use serde_json::{Value, json};
use tenko_core::{
    AddressId, HostId, InterfaceId, PrefixId, Revision, Timestamp,
    dhcp::{
        DdnsPolicy, Lease, Lease6,
        tables::{LEASES, LEASES6, SCOPES},
    },
    ipam::{Interface, Prefix, Stamp},
};
use tenko_ipam::{
    Applied, IpamCommand, IpamError, IpamService, PlanOptions, query,
    reserve::{self, ReserveInput, ReserveTarget},
    tables::{ADDRESSES, HOST_NAMES},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
    ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};

/// A store in which another writer commits right before the next commit.
struct Meanwhile {
    inner: MemStore,
    change: Mutex<Option<WriteBatch>>,
}

#[async_trait::async_trait]
impl Store for Meanwhile {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let change = self.change.lock().expect("the change").take();
        if let Some(change) = change {
            self.inner.propose(change).await?;
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

/// The address `.20` (`::20` for IPv6) on the first of two interfaces and on lease to the client
/// `…98`, and `.30`, which IPAM does not hold and nobody leases, in a network with a scope. The hosts
/// are `dynamic`: a leased address may move between them.
struct World {
    six: bool,
    store: Arc<Meanwhile>,
    service: Arc<IpamService>,
    prefix: Prefix,
    hosts: [HostId; 2],
    ports: [InterfaceId; 2],
    address: AddressId,
}

/// When the other writer commits: before the request is read, before its plan, or between its plan
/// and its commit.
#[derive(Debug, Clone, Copy, PartialEq)]
enum When {
    Read,
    Plan,
    Commit,
}

const MOMENTS: [When; 3] = [When::Read, When::Plan, When::Commit];

fn ip(six: bool, last: u8) -> String {
    format!("{}{last}", if six { "2001:db8:1::" } else { "192.0.2." })
}

fn commands(value: Value) -> Vec<IpamCommand> {
    serde_json::from_value(value).expect("commands")
}

impl World {
    async fn new(six: bool) -> Self {
        let store = Arc::new(Meanwhile {
            inner: MemStore::default(),
            change: Mutex::new(None),
        });
        let service = IpamService::with_direct_jobs(Arc::clone(&store) as Arc<dyn Store>);
        let service = service.expect("service");
        let (prefix, address) = (PrefixId::generate(), AddressId::generate());
        let hosts = [(); 2].map(|()| HostId::generate());
        let ports = [(); 2].map(|()| InterfaceId::generate());
        let ([nas01, nas02], [one, two]) = (hosts, ports);
        let net = if six {
            "2001:db8:1::/64"
        } else {
            "192.0.2.0/24"
        };
        let setup = commands(json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": net } },
            { "op": "create_host", "args": { "id": nas01, "name": "nas01", "mode": "dynamic", "interfaces": [{ "id": one, "name": "eth0" }] } },
            { "op": "create_host", "args": { "id": nas02, "name": "nas02", "mode": "dynamic", "interfaces": [{ "id": two, "name": "eth0" }] } },
            { "op": "create_address", "args": { "id": address, "ip": ip(six, 20), "interface": one } }
        ]));
        common::run(&service, setup).await;
        let view = service.view(None).await.expect("view");
        let prefix = query::get::<Prefix>(view.as_ref(), prefix).expect("the network");
        let stamp = Stamp::new(Timestamp::now(), person().principal);
        let scope = json!({
            "prefix": prefix.id, "ddns": DdnsPolicy::default(), "created": stamp, "updated": stamp
        });
        let scope = serde_json::from_value(scope).expect("a scope");
        let mut batch = WriteBatch::for_request(&person());
        batch.put_typed(&SCOPES, &prefix.id, &scope).expect("a row");
        store.inner.propose(batch).await.expect("the scope");
        let world = Self {
            six,
            store,
            service,
            prefix,
            hosts,
            ports,
            address,
        };
        let lease = world.lease(20, Some("00005e005398"));
        world.store.inner.propose(lease).await.expect("the lease");
        world
    }

    /// The same with `.20` as the reservation of its host, for the client that has it on lease.
    async fn reserved(six: bool) -> Self {
        let world = Self::new(six).await;
        let theirs = world.write(world.becomes_reserved(0)).await;
        world.store.inner.propose(theirs).await.expect("reserved");
        world
    }

    /// The commands that make a host a reserved one: `nas01` for the client `…98`, `nas02` for `…99`.
    fn becomes_reserved(&self, host: usize) -> Value {
        let mac = json!({ "mac": format!("00:00:5e:00:53:{}", 98 + host) });
        json!([
            { "op": "update_interface", "args": { "id": self.ports[host], "patch": mac } },
            { "op": "set_mode", "args": { "host": self.hosts[host], "mode": "reserved" } }
        ])
    }

    /// What the caller saw of the address `last`: who has it reserved, alone or beside the rest.
    fn saw(&self, last: u8, reserved_for: Option<HostId>, alone: bool) -> Value {
        let held = last == 20;
        let mut saw = json!({
            "address": held.then(|| ip(self.six, last)),
            "interface": held.then_some(self.ports[0]),
            "leased_to": held.then(|| self.client("00005e005398"))
        });
        if alone {
            saw = json!({});
        }
        saw["reserved_for"] = json!(reserved_for);
        saw
    }

    /// The lease of the address by the client, renewed now; none: its row is gone.
    fn lease(&self, last: u8, client: Option<&str>) -> WriteBatch {
        let now = Timestamp::now();
        let ends = now.checked_add(std::time::Duration::from_secs(3_600));
        let mac = client.unwrap_or("00005e0053ff");
        let mut row = json!({
            "addr": ip(self.six, last), "vrf": self.prefix.vrf, "scope": self.prefix.id,
            "state": "active", "cltt": now, "ends": ends, "node": 1
        });
        let mut batch = WriteBatch::for_request(&person());
        if self.six {
            row["duid"] = json!(self.client(mac));
            row["preferred_ends"] = json!(ends);
            for (name, value) in [("prefix_len", 128), ("iaid", 1)] {
                row[name] = json!(value);
            }
            row["kind"] = json!("na");
            let row: Lease6 = serde_json::from_value(row).expect("a lease");
            let key = (row.vrf, row.addr6());
            batch.put_typed(&LEASES6, &key, &row).expect("a row");
            if client.is_none() {
                batch.mutations.clear();
                batch.delete_typed(&LEASES6, &key);
            }
        } else {
            row["client"] = json!({ "htype": 1, "chaddr": mac });
            let row: Lease = serde_json::from_value(row).expect("a lease");
            let key = (row.vrf, row.addr);
            batch.put_typed(&LEASES, &key, &row).expect("a row");
            if client.is_none() {
                batch.mutations.clear();
                batch.delete_typed(&LEASES, &key);
            }
        }
        batch
    }

    /// The client with this MAC address as a request names it: for DHCPv6 by its DUID.
    fn client(&self, mac: &str) -> String {
        format!("{}{mac}", if self.six { "00030001" } else { "" })
    }

    /// The write of the commands as another request plans it now.
    async fn write(&self, value: Value) -> WriteBatch {
        let (commands, cx, options) = (commands(value), person(), PlanOptions::default());
        let plan = self.service.preview(&commands, &cx, &options, None).await;
        plan.expect("a plan").to_batch()
    }

    /// Reserves the address for the new host `dev`, by its value or by the identifier `id`; `change`
    /// is committed after the request was read, or with `late` between its plan and its commit.
    async fn reserve(
        &self,
        (last, id): (u8, Option<AddressId>),
        expect: Option<Value>,
        change: WriteBatch,
        late: bool,
    ) -> Result<Applied, IpamError> {
        let dev = json!({ "new_host": "dev", "mac": "00:00:5e:00:53:01" });
        let when = if late { When::Commit } else { When::Plan };
        self.reserve_for(dev, (last, id), expect, change, when)
            .await
    }

    /// The same for the host and the client of `input`.
    async fn reserve_for(
        &self,
        mut input: Value,
        (last, id): (u8, Option<AddressId>),
        expect: Option<Value>,
        change: WriteBatch,
        when: When,
    ) -> Result<Applied, IpamError> {
        input["expect"] = json!(expect);
        if id.is_none() {
            input["ip"] = json!(ip(self.six, last));
        }
        let input: ReserveInput = serde_json::from_value(input).expect("a request");
        let target = id.map_or(ReserveTarget::ByValue, ReserveTarget::Address);
        let mut change = Some(change);
        if when == When::Read {
            let change = change.take().expect("a change");
            self.store.inner.propose(change).await.expect("the change");
        }
        let view = self.service.view(None).await.expect("view");
        let made = reserve::commands(view.as_ref(), target, &input)?;
        if when == When::Commit {
            *self.store.change.lock().expect("the change") = change;
        } else if let Some(change) = change {
            self.store.inner.propose(change).await.expect("the change");
        }
        let options = PlanOptions {
            reservation: vec![made.check],
            expect: made.expect,
            ..PlanOptions::default()
        };
        self.service
            .execute(&made.commands, &person(), &options)
            .await
    }

    /// Whether a host `dev` was written.
    async fn written(&self) -> bool {
        let view = self.service.view(None).await.expect("view");
        let names = view.scan_typed(&HOST_NAMES, KeyRange::all(), usize::MAX, false);
        (names.expect("names").iter()).any(|((_, name), ..)| name.as_str() == "dev")
    }
}

/// What another writer does to an address meanwhile.
#[derive(Debug, Clone, Copy)]
enum Meddle {
    Move,
    Unbind,
    Renumber,
    Create,
    Lease(Option<&'static str>),
    Describe,
    Delete,
    /// The host that has the address is `dynamic` again.
    Free,
    /// The host that has the address becomes a reserved one.
    Keep,
    /// The address goes to the other host, which becomes a reserved one; it is made when IPAM does
    /// not hold it.
    Give,
}

impl Meddle {
    async fn batch(self, world: &World, last: u8) -> WriteBatch {
        let id = world.address;
        let patch = |patch: Value| json!([{ "op": "update_address", "args": { "id": id, "patch": patch } }]);
        match self {
            Self::Move => {
                world
                    .write(patch(json!({ "interface": world.ports[1] })))
                    .await
            }
            Self::Unbind => world.write(patch(json!({ "interface": null }))).await,
            Self::Renumber => world.write(patch(json!({ "ip": ip(world.six, 50) }))).await,
            Self::Describe => world.write(patch(json!({ "description": "kept" }))).await,
            Self::Create => {
                let row =
                    json!([{ "op": "create_address", "args": { "ip": ip(world.six, last) } }]);
                world.write(row).await
            }
            Self::Lease(client) => world.lease(last, client),
            Self::Delete => {
                let row = json!({ "kind": "address", "id": id });
                let row = json!([{ "op": "delete", "args": { "object": row } }]);
                world.write(row).await
            }
            Self::Free => {
                let mode = json!({ "host": world.hosts[0], "mode": "dynamic" });
                let mode = json!([{ "op": "set_mode", "args": mode }]);
                world.write(mode).await
            }
            Self::Keep => world.write(world.becomes_reserved(0)).await,
            Self::Give => {
                let (mut theirs, port) = (world.becomes_reserved(1), world.ports[1]);
                let bound = if last == 20 {
                    patch(json!({ "interface": port }))
                } else {
                    let row = json!({ "ip": ip(world.six, last), "interface": port });
                    json!([{ "op": "create_address", "args": row }])
                };
                let all = theirs.as_array_mut().expect("commands");
                all.extend(bound.as_array().expect("a command").iter().cloned());
                world.write(theirs).await
            }
        }
    }
}

#[tokio::test]
async fn a_change_before_the_commit_refuses_the_reservation_and_nothing_is_written() {
    for (last, meddle) in [
        (20, Meddle::Move),
        (20, Meddle::Unbind),
        (20, Meddle::Renumber),
        (20, Meddle::Lease(Some("00005e005399"))),
        (20, Meddle::Lease(None)),
        (30, Meddle::Create),
        (30, Meddle::Lease(Some("00005e005399"))),
    ] {
        for n in 0..8 {
            let [six, late, by_id] = [1, 2, 4].map(|bit| n & bit != 0);
            if by_id && last == 30 {
                continue;
            }
            let world = World::new(six).await;
            let expect = if last == 30 {
                json!({ "address": null, "leased_to": null })
            } else {
                json!({
                    "address": ip(six, last), "interface": world.ports[0],
                    "leased_to": world.client("00005e005398")
                })
            };
            let change = meddle.batch(&world, last).await;
            let case = format!("{} {meddle:?} late {late} by id {by_id}", ip(six, last));
            let target = (last, by_id.then_some(world.address));
            let refused = world.reserve(target, Some(expect), change, late).await;
            let refused = refused.expect_err(&case);
            assert_eq!(refused.code_str(), "ipam.plan.stale", "{case}: {refused:?}");
            assert!(
                world.store.change.lock().expect("the change").is_none(),
                "{case}"
            );
            assert!(!world.written().await, "{case}");
        }
    }
}

/// Another writer makes the address the reservation of the host that it is on: the address and its
/// lease are as they were seen, and the reservation stays all the same (IPAM-23).
#[tokio::test]
async fn an_address_that_became_a_reservation_before_the_commit_stays_one() {
    for (expects, late) in [(true, false), (true, true), (false, false), (false, true)] {
        let world = World::new(false).await;
        let port = world.ports[0];
        let view = world.service.view(None).await.expect("view");
        let on = query::get::<Interface>(view.as_ref(), port).expect("the interface");
        let mac = json!({ "mac": "00:00:5e:00:53:98" });
        let theirs = json!([
            { "op": "update_interface", "args": { "id": port, "patch": mac } },
            { "op": "set_mode", "args": { "host": on.host, "mode": "reserved" } }
        ]);
        let theirs = world.write(theirs).await;
        let expect = json!({
            "address": ip(false, 20), "interface": port, "leased_to": "00005e005398"
        });
        let expect = expects.then_some(expect);
        let refused = world.reserve((20, None), expect, theirs, late).await;
        let refused = refused.expect_err("another host's reservation");
        assert_eq!(refused.code_str(), "ipam.plan.stale", "{late}: {refused:?}");
        assert!(!world.written().await);
    }
}

/// The refusal of a yes that no longer holds: it names no host, and nothing is written.
async fn assert_stale(world: &World, refused: Result<Applied, IpamError>, case: &str) {
    let refused = refused.expect_err(case);
    assert_eq!(refused.code_str(), "ipam.plan.stale", "{case}: {refused:?}");
    let said = format!("{:?}", refused.coded());
    let [nas01, nas02] = world.hosts.map(|host| host.to_string());
    for name in ["nas0", nas01.as_str(), nas02.as_str()] {
        assert!(!said.contains(name), "{case}: {said}");
    }
    let change = world.store.change.lock().expect("the change").is_none();
    assert!(change, "{case}: refused before the other writer");
    assert!(!world.written().await, "{case}");
}

/// A yes to take the address from the reserved host `nas01` holds as long as that host has it
/// reserved. At each moment, by the value and by the identifier, for the member alone and beside
/// the others: the address moves, or another host gets the reservation, as from a second
/// administrator.
#[tokio::test]
async fn a_yes_to_take_a_reservation_is_for_that_host_and_while_it_has_it() {
    for meddle in [
        Meddle::Move,
        Meddle::Unbind,
        Meddle::Renumber,
        Meddle::Delete,
        Meddle::Free,
        Meddle::Give,
    ] {
        for when in MOMENTS {
            for n in 0..8 {
                let [six, alone, by_id] = [1, 2, 4].map(|bit| n & bit != 0);
                // The row by its identifier is still the reservation of the host, and a request that
                // leaves the address out does not say that it was another one.
                if matches!(meddle, Meddle::Renumber) && when == When::Read && alone && by_id {
                    continue;
                }
                let world = World::reserved(six).await;
                let expect = world.saw(20, Some(world.hosts[0]), alone);
                let change = meddle.batch(&world, 20).await;
                let case = format!("{meddle:?} {when:?} v6 {six} alone {alone} by id {by_id}");
                let dev = json!({ "new_host": "dev", "mac": "00:00:5e:00:53:01" });
                let target = (20, by_id.then_some(world.address));
                let refused = (world.reserve_for(dev, target, Some(expect), change, when)).await;
                if matches!(meddle, Meddle::Delete) && when == When::Read && by_id {
                    let refused = refused.expect_err(&case);
                    assert_eq!(refused.code_str(), "ipam.object_deleted", "{case}");
                    assert!(!world.written().await, "{case}");
                    continue;
                }
                assert_stale(&world, refused, &case).await;
            }
        }
    }
}

/// A yes that saw no reservation takes none that came since, at each moment: the host of the address
/// became a reserved one, the address went to one, or IPAM got it on one. The host that became
/// reserved can be the one that the request itself names.
#[tokio::test]
async fn a_yes_that_saw_no_reservation_takes_none_that_came_since() {
    for (last, meddle, heir) in [
        (20, Meddle::Keep, 0),
        (20, Meddle::Give, 1),
        (30, Meddle::Give, 1),
    ] {
        for when in MOMENTS {
            for n in 0..16 {
                let [six, alone, by_id, own] = [1, 2, 4, 8].map(|bit| n & bit != 0);
                if by_id && last == 30 {
                    continue;
                }
                let world = World::new(six).await;
                let expect = world.saw(last, None, alone);
                let change = meddle.batch(&world, last).await;
                let case = format!(
                    "{last} {meddle:?} {when:?} v6 {six} alone {alone} by id {by_id} own {own}"
                );
                let mut input = json!({ "mac": "00:00:5e:00:53:01" });
                if own {
                    input["host"] = json!(world.hosts[heir]);
                } else {
                    input["new_host"] = json!("dev");
                }
                let target = (last, by_id.then_some(world.address));
                let refused = (world.reserve_for(input, target, Some(expect), change, when)).await;
                assert_stale(&world, refused, &case).await;
            }
        }
    }
}

/// The yes still holds when the client renews between the plan and the commit: Tenko plans again and
/// the address goes to the new host. So it does when no reserved host had the address.
#[tokio::test]
async fn a_yes_that_still_holds_gives_the_address_over_after_a_renewal() {
    for n in 0..8 {
        let [six, alone, reserved] = [1, 2, 4].map(|bit| n & bit != 0);
        let world = if reserved {
            World::reserved(six).await
        } else {
            World::new(six).await
        };
        let case = format!("v6 {six} alone {alone} reserved {reserved}");
        let expect = world.saw(20, reserved.then_some(world.hosts[0]), alone);
        let renewed = world.lease(20, Some("00005e005398"));
        let applied = world.reserve((20, None), Some(expect), renewed, true).await;
        let applied = applied.expect(&case);
        assert_eq!(applied.retries, 1, "{case}");
        let codes: Vec<_> = applied.warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(
            codes.contains(&"dhcp.reservation.other_host"),
            "{case}: {codes:?}"
        );
        assert!(world.written().await, "{case}");
    }
}

/// The same client's renewal between the plan and the commit is no change: Tenko plans again.
#[tokio::test]
async fn a_renewal_before_the_commit_only_plans_again() {
    for six in [false, true] {
        let world = World::new(six).await;
        let client = world.client("00005e005398");
        let expect = json!({ "interface": world.ports[0], "leased_to": client });
        let renewed = world.lease(20, Some("00005e005398"));
        let applied = world.reserve((20, None), Some(expect), renewed, true).await;
        assert_eq!(applied.expect("reserved").retries, 1);
        assert!(world.written().await);
    }
}

/// Without the field nothing is compared and no lease is waited for: another client's lease does
/// not even make the plan stale, and a change of the address answers as every pinned write.
#[tokio::test]
async fn a_request_that_expects_nothing_is_written_as_before() {
    let world = World::new(false).await;
    let lease = world.lease(20, Some("00005e005399"));
    let applied = world.reserve((20, None), None, lease, true).await;
    let applied = applied.expect("reserved");
    assert_eq!(applied.retries, 0);
    let codes: Vec<_> = applied.warnings.iter().map(|w| w.code.as_str()).collect();
    assert!(codes.contains(&"dhcp.reservation.leased"), "{codes:?}");

    let world = World::new(false).await;
    let text = Meddle::Describe.batch(&world, 20).await;
    let refused = world.reserve((20, None), None, text, true).await;
    let refused = refused.expect_err("the revision moved");
    assert_eq!(refused.code_str(), "ipam.revision_mismatch");
    let view = world.service.view(None).await.expect("view");
    let row = view.get_typed(&ADDRESSES, &world.address).expect("read");
    let (row, _) = row.expect("the address");
    assert_eq!(row.interface, Some(world.ports[0]));
}
