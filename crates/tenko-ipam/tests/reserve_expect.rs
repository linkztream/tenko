//! What the caller of a reservation saw of the address ([`tenko_ipam::reserve::ReserveExpect`]) is
//! compared in the same atomic write as the reservation: a change that another writer commits after
//! the request was read, or between the plan and its commit, refuses it, and nothing is written.

mod common;

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

use common::person;
use serde_json::{Value, json};
use tenko_core::{
    AddressId, InterfaceId, PrefixId, Revision, Timestamp,
    dhcp::{DdnsPolicy, tables::LEASES, tables::SCOPES},
    ipam::{Prefix, Stamp},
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

/// A boxed future, as `async_trait` desugars the async methods of [`Store`].
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl Store for Meanwhile {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let change = self.change.lock().expect("the change").take();
        Box::pin(async move {
            if let Some(change) = change {
                self.inner.propose(change).await?;
            }
            self.inner.propose(batch).await
        })
    }

    fn read<'life0, 'async_trait>(
        &'life0 self,
        consistency: ReadConsistency,
    ) -> Boxed<'async_trait, Result<Arc<dyn ReadView>, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.read(consistency)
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

/// The address `192.0.2.20` on the first of two interfaces and on lease to the client `…98`, and
/// `192.0.2.30`, which IPAM does not hold and nobody leases, in a network with a scope. The hosts
/// are `dynamic`: a leased address may move between them.
struct World {
    store: Arc<Meanwhile>,
    service: Arc<IpamService>,
    prefix: Prefix,
    ports: [InterfaceId; 2],
    address: AddressId,
}

fn commands(value: Value) -> Vec<IpamCommand> {
    serde_json::from_value(value).expect("commands")
}

impl World {
    async fn new() -> Self {
        let store = Arc::new(Meanwhile {
            inner: MemStore::default(),
            change: Mutex::new(None),
        });
        let service = IpamService::with_direct_jobs(Arc::clone(&store) as Arc<dyn Store>);
        let service = service.expect("service");
        let (prefix, address) = (PrefixId::generate(), AddressId::generate());
        let ports = [(); 2].map(|()| InterfaceId::generate());
        let [one, two] = ports;
        let setup = commands(json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": "192.0.2.0/24" } },
            { "op": "create_host", "args": { "name": "nas01", "mode": "dynamic", "interfaces": [{ "id": one, "name": "eth0" }] } },
            { "op": "create_host", "args": { "name": "nas02", "mode": "dynamic", "interfaces": [{ "id": two, "name": "eth0" }] } },
            { "op": "create_address", "args": { "id": address, "ip": "192.0.2.20", "interface": one } }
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
            store,
            service,
            prefix,
            ports,
            address,
        };
        let lease = world.lease("192.0.2.20", Some("00005e005398"));
        world.store.inner.propose(lease).await.expect("the lease");
        world
    }

    /// The lease of `ip` by the client, renewed now; none: its row is gone.
    fn lease(&self, ip: &str, client: Option<&str>) -> WriteBatch {
        let now = Timestamp::now();
        let ends = now.checked_add(std::time::Duration::from_secs(3_600));
        let row = json!({
            "addr": ip, "vrf": self.prefix.vrf, "scope": self.prefix.id, "state": "active",
            "client": { "htype": 1, "chaddr": client.unwrap_or_default() },
            "cltt": now, "ends": ends, "node": 1
        });
        let row: tenko_core::dhcp::Lease = serde_json::from_value(row).expect("a lease");
        let (mut batch, key) = (WriteBatch::for_request(&person()), (row.vrf, row.addr));
        if client.is_some() {
            batch.put_typed(&LEASES, &key, &row).expect("a row");
        } else {
            batch.delete_typed(&LEASES, &key);
        }
        batch
    }

    /// The write of the commands as another request plans it now.
    async fn write(&self, value: Value) -> WriteBatch {
        let (commands, cx, options) = (commands(value), person(), PlanOptions::default());
        let plan = self.service.preview(&commands, &cx, &options, None).await;
        plan.expect("a plan").to_batch()
    }

    /// Reserves `ip` for the new host `dev`, by the value of the address; `change` is committed
    /// after the request was read, or with `late` between its plan and its commit.
    async fn reserve(
        &self,
        ip: &str,
        expect: Option<Value>,
        change: WriteBatch,
        late: bool,
    ) -> Result<Applied, IpamError> {
        let input =
            json!({ "ip": ip, "new_host": "dev", "mac": "00:00:5e:00:53:01", "expect": expect });
        let input: ReserveInput = serde_json::from_value(input).expect("a request");
        let view = self.service.view(None).await.expect("view");
        let made = reserve::commands(view.as_ref(), ReserveTarget::ByValue, &input)?;
        if late {
            *self.store.change.lock().expect("the change") = Some(change);
        } else {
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
    Create,
    Lease(Option<&'static str>),
    Describe,
}

impl Meddle {
    async fn batch(self, world: &World, ip: &str) -> WriteBatch {
        let id = world.address;
        let patch = |patch: Value| json!([{ "op": "update_address", "args": { "id": id, "patch": patch } }]);
        match self {
            Self::Move => {
                world
                    .write(patch(json!({ "interface": world.ports[1] })))
                    .await
            }
            Self::Unbind => world.write(patch(json!({ "interface": null }))).await,
            Self::Describe => world.write(patch(json!({ "description": "kept" }))).await,
            Self::Create => {
                let row = json!([{ "op": "create_address", "args": { "ip": ip } }]);
                world.write(row).await
            }
            Self::Lease(client) => world.lease(ip, client),
        }
    }
}

#[tokio::test]
async fn a_change_before_the_commit_refuses_the_reservation_and_nothing_is_written() {
    for (ip, meddle) in [
        ("192.0.2.20", Meddle::Move),
        ("192.0.2.20", Meddle::Unbind),
        ("192.0.2.20", Meddle::Lease(Some("00005e005399"))),
        ("192.0.2.20", Meddle::Lease(None)),
        ("192.0.2.30", Meddle::Create),
        ("192.0.2.30", Meddle::Lease(Some("00005e005399"))),
    ] {
        for late in [false, true] {
            let world = World::new().await;
            let expect = if ip == "192.0.2.30" {
                json!({ "address": null, "leased_to": null })
            } else {
                json!({ "interface": world.ports[0], "leased_to": "00005e005398" })
            };
            let change = meddle.batch(&world, ip).await;
            let case = format!("{ip} {meddle:?} late {late}");
            let refused = world.reserve(ip, Some(expect), change, late).await;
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

/// The same client's renewal between the plan and the commit is no change: Tenko plans again.
#[tokio::test]
async fn a_renewal_before_the_commit_only_plans_again() {
    let world = World::new().await;
    let expect = json!({ "interface": world.ports[0], "leased_to": "00005e005398" });
    let renewed = world.lease("192.0.2.20", Some("00005e005398"));
    let applied = world
        .reserve("192.0.2.20", Some(expect), renewed, true)
        .await;
    assert_eq!(applied.expect("reserved").retries, 1);
    assert!(world.written().await);
}

/// Without the field nothing is compared and no lease is waited for: another client's lease does
/// not even make the plan stale, and a change of the address answers as every pinned write.
#[tokio::test]
async fn a_request_that_expects_nothing_is_written_as_before() {
    let world = World::new().await;
    let lease = world.lease("192.0.2.20", Some("00005e005399"));
    let applied = world.reserve("192.0.2.20", None, lease, true).await;
    let applied = applied.expect("reserved");
    assert_eq!(applied.retries, 0);
    let codes: Vec<_> = applied.warnings.iter().map(|w| w.code.as_str()).collect();
    assert!(codes.contains(&"dhcp.reservation.leased"), "{codes:?}");

    let world = World::new().await;
    let text = Meddle::Describe.batch(&world, "192.0.2.20").await;
    let refused = world.reserve("192.0.2.20", None, text, true).await;
    let refused = refused.expect_err("the revision moved");
    assert_eq!(refused.code_str(), "ipam.revision_mismatch");
    let view = world.service.view(None).await.expect("view");
    let row = view.get_typed(&ADDRESSES, &world.address).expect("read");
    let (row, _) = row.expect("the address");
    assert_eq!(row.interface, Some(world.ports[0]));
}
