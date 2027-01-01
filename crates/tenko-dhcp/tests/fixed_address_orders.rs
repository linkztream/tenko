//! A DHCPv4 grant and a fixed address meet at one address, in every order of their first reads
//! and their commits: the DHCP role over UDP, `IpamService` and the Raft store on disk. The
//! role's commits wait behind a gate and the plan is applied by hand, so the order is the test's
//! and not the machine's. No order may leave the address with two devices.
//!
//! In an order's name `D` is DHCP and `I` is IPAM; the first letter of each is its decision (the
//! engine's answer to the REQUEST, the plan), the second its commit. Documentation addresses
//! (RFC 5737) and MACs (RFC 7042).

mod engine_world;
mod one_lease_support;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddrV4},
    ops::RangeInclusive,
    sync::Arc,
};

use engine_world::{Ask, ip};
use one_lease_support::GatedStore;
use serde_json::{Value, json};
use tenko_core::{
    AddressId, InterfaceId, NodeId, PrefixId, Principal, RangeId, RequestCtx, Revision,
    SystemComponent,
    dhcp::{
        BindingState, DdnsPolicy,
        tables::{LEASES, SCOPES},
    },
    ipam::{Address, Prefix, Stamp},
    testing::{TempDir, WAIT_LIMIT, wait_until_async},
};
use tenko_dhcp::{
    guard::{DhcpProfile, Guard},
    lease::CommitSettings,
    role::{DhcpNode as _, Role, RoleSettings},
    server::{Listen, ServerConfig, SocketLayout},
    v4::{Message, MessageType, engine::ListenMode},
};
use tenko_ipam::{
    IpamCommand, IpamError, IpamService, PlanOptions, query, reserve::WINDOWS_KEY_FORMAT,
    tables::ADDRESS_IPS,
};
use tenko_store::{
    ReadViewExt as _, Store, WriteBatch,
    format::{StoredFormat, stage_stored},
    raft::{RaftStore, RaftStoreConfig},
};
use tokio::net::UdpSocket;

/// The address both sides want, inside the pool .100 to .199.
const TAKEN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 150);
/// The reserved address of the second client of [`Case::Swap`].
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 151);
/// The client a reservation of [`Case::NewClient`] goes to.
const NEW: u8 = 0x20;

fn cx() -> RequestCtx {
    RequestCtx::new(Principal::system(SystemComponent::Api))
}

fn commands(list: Value) -> Vec<IpamCommand> {
    serde_json::from_value(list).expect("commands")
}

/// 192.0.2.0/24 with a pool and a scope, a host of mode `static`, and the role that serves it.
struct Lab {
    raft: Arc<RaftStore>,
    ipam: Arc<IpamService>,
    /// Holds the role's commits.
    gate: Arc<GatedStore>,
    role: Role,
    relay: UdpSocket,
    server: SocketAddrV4,
    prefix: PrefixId,
    pool: RangeId,
    interface: InterfaceId,
    dir: TempDir,
}

impl Lab {
    /// With `offers` an offer holds its address for its client, as it does; without, it is over at
    /// once.
    async fn start(offers: bool) -> Self {
        let dir = TempDir::new("fixed-address-orders");
        let mut config = RaftStoreConfig::new(dir.path());
        config.fsync_probe_samples = 0;
        let raft = Arc::new(RaftStore::open(config).await.expect("the store"));
        let store: Arc<dyn Store> = Arc::clone(&raft) as Arc<dyn Store>;
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        let (prefix, pool) = (PrefixId::generate(), RangeId::generate());
        let interface = InterfaceId::generate();
        let setup = commands(json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": "192.0.2.0/24" } },
            { "op": "create_range", "args": { "id": pool, "prefix": prefix, "role": "dhcp_pool",
                "first": "192.0.2.100", "last": "192.0.2.199" } },
            { "op": "create_host", "args": { "name": "nas01", "mode": "static",
                "interfaces": [{ "id": interface, "name": "eth0", "mac": "00:00:5e:00:53:f0" }] } },
        ]));
        (ipam.execute(&setup, &cx(), &PlanOptions::default()).await).expect("the network");
        let stamp = Stamp::new(cx().now, cx().principal);
        let scope = json!({ "prefix": prefix, "ddns": DdnsPolicy::default(), "authoritative": true, "created": stamp, "updated": stamp });
        let scope = serde_json::from_value(scope).expect("a scope");
        let mut batch = WriteBatch::for_request(&cx());
        batch.put_typed(&SCOPES, &prefix, &scope).expect("a row");
        // Windows' key is stored from its data format on.
        let format = StoredFormat {
            version: WINDOWS_KEY_FORMAT,
            written_by: String::new(),
        };
        stage_stored(&mut batch, None, &format).expect("the format");
        store.propose(batch).await.expect("the scope");

        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("the relay");
        let mut server = ServerConfig {
            listen: vec![Listen {
                address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                mode: ListenMode::Relay,
                interface: None,
            }],
            workers: 2,
            layout: SocketLayout::Shared,
            guard: Arc::new(Guard::new(DhcpProfile::Lab)),
            ..ServerConfig::default()
        };
        server.engine.relay_port = relay.local_addr().expect("the relay's address").port();
        if !offers {
            server.engine.offer_secs = 0;
        }
        let settings = RoleSettings {
            server,
            // The server waits as long as the test holds a commit back.
            commit: CommitSettings {
                commit_wait: 4 * WAIT_LIMIT,
                ..CommitSettings::default()
            },
            probe: false,
            probe_expected: false,
            server6: tenko_dhcp::v6::server::Server6Config::default(),
        };
        let gate = GatedStore::new(store);
        let role = Role::start(Arc::clone(&gate) as Arc<dyn Store>, NodeId(1), settings);
        let role = role.await.expect("the role");
        let server = role.node().status().listeners[0].address;
        Self {
            raft,
            ipam,
            gate,
            role,
            relay,
            server,
            prefix,
            pool,
            interface,
            dir,
        }
    }

    /// Sends a DISCOVER that asks for `addr`, or a REQUEST that selects it.
    async fn send(&self, kind: MessageType, client: u8, addr: Option<Ipv4Addr>) {
        let ask = Ask {
            giaddr: Some(Ipv4Addr::LOCALHOST),
            subnet: Some(ip("192.0.2.0")),
            requested: addr,
            server_id: (kind == MessageType::Request).then_some(*self.server.ip()),
            ..Ask::new(kind, client)
        };
        (self.relay.send_to(&ask.bytes(), self.server).await).expect("sent");
    }

    /// The next answer: the client it is for, its type and its address.
    async fn receive(&self) -> (u8, MessageType, Ipv4Addr) {
        let mut buf = [0u8; 1500];
        let len = tokio::time::timeout(WAIT_LIMIT, self.relay.recv(&mut buf));
        let len = len.await.expect("an answer in time").expect("an answer");
        let answer = Message::parse(&buf[..len]).expect("a message");
        let kind = answer.message_type().expect("53").expect("53");
        (answer.chaddr().expect("chaddr")[5], kind, answer.yiaddr())
    }

    /// DISCOVER; the address offered. An answer to an earlier message fails the test.
    async fn offer(&self, client: u8, asked: Option<Ipv4Addr>) -> Ipv4Addr {
        self.send(MessageType::Discover, client, asked).await;
        let (to, kind, addr) = self.receive().await;
        assert_eq!((to, kind), (client, MessageType::Offer), "{addr}");
        addr
    }

    /// DISCOVER and REQUEST; the address the client is given.
    async fn ask(&self, client: u8) -> Ipv4Addr {
        let offered = self.offer(client, None).await;
        self.send(MessageType::Request, client, Some(offered)).await;
        assert_eq!(self.receive().await, (client, MessageType::Ack, offered));
        offered
    }

    /// The address each client of `held` has after all asked anew twice, and whether two had one
    /// meanwhile; without heirs nobody asks.
    async fn settle(
        &self,
        mut held: BTreeMap<u8, Ipv4Addr>,
        case: Case,
    ) -> (BTreeMap<u8, Ipv4Addr>, bool) {
        let clients: Vec<u8> = held.keys().copied().collect();
        let mut double = false;
        for client in clients.repeat(2 * usize::from(!case.heirs().is_empty())) {
            double |= give(&mut held, client, self.ask(client).await);
        }
        (held, double)
    }

    /// Waits until the role serves an image that holds the store's `revision`.
    async fn serves(&self, revision: Revision) {
        let node = self.role.node();
        wait_until_async("the image", async || node.status().revision >= revision).await;
    }

    /// The plan of `case`, with what stands before it written and served; `client` is the first one.
    async fn plan(&self, case: Case, client: u8) -> Vec<IpamCommand> {
        let shrink = json!({ "op": "update_range", "args": { "id": self.pool, "patch": { "last": "192.0.2.149" } } });
        let take =
            json!({ "op": "create_address", "args": { "ip": TAKEN, "interface": self.interface } });
        let bind = |address: AddressId, interface: InterfaceId| json!({ "op": "update_address", "args": { "id": address, "patch": { "interface": interface } } });
        // A reserved host per client, its address outside the pool.
        let ids = [(); 2].map(|()| (AddressId::generate(), InterfaceId::generate()));
        let reserve = |key: Key, clients: u8| {
            let mut setup = vec![shrink.clone()];
            for ((ip, client), (address, own)) in [TAKEN, SECOND]
                .into_iter()
                .zip(client..)
                .zip(ids)
                .take(clients.into())
            {
                let mut interface = key.of(client);
                interface["id"] = json!(own);
                interface["name"] = json!("eth0");
                let name = format!("printer{client:02x}");
                setup.push(json!({ "op": "create_host", "args": { "name": name, "mode": "reserved", "interfaces": [interface] } }));
                setup.push(json!({ "op": "create_address", "args": { "id": address, "ip": ip, "interface": own } }));
            }
            setup
        };
        let [(address, own), (second, other)] = ids;
        let (setup, plan) = match case {
            Case::Pool => (Vec::new(), json!([take])),
            Case::Shrink => (Vec::new(), json!([shrink, take])),
            Case::Reservation(key) => (reserve(key, 1), json!([bind(address, self.interface)])),
            Case::NewClient(key) => {
                let old = if key == Key::ClientId { Key::Mac } else { key };
                let patch = json!({ "op": "update_interface", "args": { "id": own, "patch": key.of(NEW) } });
                (reserve(old, 1), json!([patch]))
            }
            Case::Swap => (
                reserve(Key::Mac, 2),
                json!([bind(address, other), bind(second, own)]),
            ),
            Case::GiveOver => {
                let mut interface = Key::Mac.of(NEW);
                interface["id"] = json!(other);
                interface["name"] = json!("eth0");
                let heir = json!({ "op": "create_host", "args": { "name": "printer20", "mode": "reserved", "interfaces": [interface] } });
                // All but the end of the pool: the address stays in it.
                let setup = reserve(Key::Mac, 1).split_off(1);
                (setup, json!([heir, bind(address, other)]))
            }
        };
        if !setup.is_empty() {
            let (setup, options) = (commands(json!(setup)), PlanOptions::default());
            let reserved = self.ipam.execute(&setup, &cx(), &options).await;
            self.serves(reserved.expect("the reservations").revision)
                .await;
        }
        commands(plan)
    }

    async fn stop(self) {
        self.role.stop().await;
        drop((self.ipam, self.gate));
        self.raft.shutdown().await.expect("the store stops");
        drop((self.raft, self.dir));
    }
}

/// What names the client of a reserved host.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Mac,
    ClientId,
    /// Windows' key of an imported reservation: the client identifier without its type octet.
    Windows,
}

impl Key {
    /// The field of the host's interface that names `client`.
    fn of(self, client: u8) -> Value {
        match self {
            Self::Mac => json!({ "mac": format!("00:00:5e:00:53:{client:02x}") }),
            Self::ClientId => json!({ "client_id": format!("0100005e0053{client:02x}") }),
            Self::Windows => json!({ "windows_key": format!("00005e0053{client:02x}") }),
        }
    }
}

/// What stands at [`TAKEN`] first, and what the plan of an order does.
#[derive(Clone, Copy)]
enum Case {
    /// The address lies in the pool; the plan fixes it on the static host.
    Pool,
    /// The same, and the plan ends the pool below the address first.
    Shrink,
    /// The address lies outside every pool and is reserved for the first client, which never had
    /// it; the plan moves it to the static host.
    Reservation(Key),
    /// The same, and the plan gives the reserved host the identity of the client [`NEW`].
    NewClient(Key),
    /// [`TAKEN`] and [`SECOND`] are reserved for the first two clients, which never had them; the
    /// plan lets them change places.
    Swap,
    /// The address lies in the pool and is reserved for the first client; the plan moves it to a
    /// new reserved host, whose client is [`NEW`]. The old host stays reserved, without an address.
    GiveOver,
}

impl Case {
    /// The clients the plan gives a reserved address, and that address.
    fn heirs(self) -> &'static [(u8, Ipv4Addr)] {
        match self {
            Self::Pool | Self::Shrink | Self::Reservation(_) => &[],
            Self::NewClient(_) | Self::GiveOver => &[(NEW, TAKEN)],
            Self::Swap => &[(0x10, SECOND), (0x11, TAKEN)],
        }
    }
}

/// Notes that `client` was given `addr`; whether another client has it too.
fn give(held: &mut BTreeMap<u8, Ipv4Addr>, client: u8, addr: Ipv4Addr) -> bool {
    held.insert(client, addr);
    held.values().filter(|at| **at == addr).count() > 1
}

/// How an order ended.
struct Outcome {
    /// The code IPAM refused the address with; none: it is written.
    refused: Option<String>,
    /// Whether two devices had one address at any time: two clients, or a client while the static
    /// host has it in the store.
    double: bool,
    /// The address each client has, after one more try of every client without an ACK.
    clients: BTreeMap<u8, Ipv4Addr>,
    /// The same after every client asked anew twice; only with heirs.
    settled: BTreeMap<u8, Ipv4Addr>,
}

/// Plays `order`: `clients` ask for an address, the first of them for [`TAKEN`], while the plan of
/// `case` fixes [`TAKEN`] on the static host or gives it to another client. That one asks as soon as
/// the plan is served, also while an older grant is held back; its offer is over by then, so the
/// lease rows alone stand between the two.
async fn play(order: &str, clients: RangeInclusive<u8>, case: Case) -> Outcome {
    let lab = Lab::start(case.heirs().is_empty()).await;
    let node = lab.role.node();
    let options = PlanOptions::default();
    let plan = &lab.plan(case, *clients.start()).await;
    let mut offers = BTreeMap::new();
    for client in clients.clone() {
        let asked = (client == *clients.start()).then_some(TAKEN);
        offers.insert(client, lab.offer(client, asked).await);
    }
    assert_eq!(offers[clients.start()], TAKEN, "setup: the address wanted");
    lab.gate.close();

    let submitted = || usize::try_from(node.lease_store().stats().submitted).expect("few");
    let (mut held, mut double, mut open) = (BTreeMap::new(), false, false);
    let (mut decided, mut planned) = (false, None);
    let mut written: Result<Revision, IpamError> = Ok(Revision::ZERO);
    for step in order.chars() {
        if step == 'D' && !decided {
            decided = true;
            let mut all = submitted() + offers.len();
            for (client, addr) in &offers {
                lab.send(MessageType::Request, *client, Some(*addr)).await;
            }
            while submitted() < all {
                tokio::select! {
                    () = wait_until_async("the grants", async || submitted() == all) => {}
                    (_, kind, _) = lab.receive() => {
                        assert_eq!(kind, MessageType::Nak, "{order}");
                        all -= 1;
                    }
                }
            }
        } else if step == 'D' {
            open = true;
            lab.gate.open();
            wait_until_async("the commits", async || {
                let commits = node.lease_store().stats();
                commits.committed + commits.refused + commits.held_by_other == commits.submitted
            })
            .await;
            for _ in 0..node.lease_store().stats().committed {
                let (client, kind, addr) = lab.receive().await;
                assert_eq!(kind, MessageType::Ack);
                double |= give(&mut held, client, addr);
            }
        } else if let Some(first) = planned.take() {
            // A stale plan is planned again, as `execute` does.
            written = match first {
                Ok(first) => match lab.ipam.apply(&first, &cx()).await {
                    Err(error) if error.is("ipam.plan.stale") => {
                        lab.ipam.execute(plan, &cx(), &options).await
                    }
                    applied => applied,
                }
                .map(|applied| applied.revision),
                Err(error) => Err(error),
            };
            if let Ok(revision) = &written {
                lab.serves(*revision).await;
                for (heir, own) in case.heirs() {
                    if open {
                        double |= give(&mut held, *heir, lab.ask(*heir).await);
                        continue;
                    }
                    let all = submitted() + 1;
                    assert_eq!(lab.offer(*heir, None).await, *own, "{order}: the race");
                    lab.send(MessageType::Request, *heir, Some(*own)).await;
                    wait_until_async("the heir's grant", async || submitted() == all).await;
                    // One: of two that wait for each other's clients, the committer decides the
                    // second only when one more change comes.
                    break;
                }
            }
        } else {
            planned = Some(lab.ipam.preview(plan, &cx(), &options, None).await);
        }
    }

    for client in clients.chain(case.heirs().iter().map(|heir| heir.0)) {
        if !held.contains_key(&client) {
            double |= give(&mut held, client, lab.ask(client).await);
        }
    }
    let (settled, shared) = lab.settle(held.clone(), case).await;
    double |= shared;

    let view = lab.ipam.view(None).await.expect("a view");
    let prefix = query::get::<Prefix>(view.as_ref(), lab.prefix).expect("the prefix");
    let lease = view.get_typed(&LEASES, &(prefix.vrf, TAKEN)).expect("read");
    let fixed = view.get_typed(&ADDRESS_IPS, &(prefix.vrf, TAKEN.into()));
    let fixed = fixed.expect("read").is_some_and(|(id, _)| {
        let address = query::get::<Address>(view.as_ref(), id).expect("the address");
        address.interface == Some(lab.interface)
    });
    double |= lease.is_some_and(|(row, _)| row.state == BindingState::Active) && fixed;
    drop((view, node));
    lab.stop().await;
    Outcome {
        refused: written.err().map(|error| error.code_str().to_owned()),
        double,
        clients: held,
        settled,
    }
}

/// Plays the six orders of `case`: none may end with two devices at the address.
async fn no_order_is_double(case: Case) {
    let (mut double, mut ends) = (Vec::new(), Vec::new());
    for order in ["DDII", "DIDI", "IDDI", "DIID", "IDID", "IIDD"] {
        let end = play(order, 0x10..=0x10, case).await;
        if end.double {
            double.push(order);
        }
        ends.push((order, end.refused, end.clients[&0x10] == TAKEN));
    }
    assert_eq!(double, Vec::<&str>::new(), "two devices; all: {ends:?}");
    // The lease that is there first stays and IPAM is told; else the client gets another one.
    let saved = ["DIID", "IDID", "IIDD"].map(|order| (order, None, false));
    let leased =
        ["DDII", "DIDI", "IDDI"].map(|order| (order, Some("ipam.address.leased".to_owned()), true));
    assert_eq!(ends, [leased, saved].concat());
}

/// T14. Before the rule, only the order in which IPAM is done first is safe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t14_no_order_gives_the_address_to_two_devices() {
    no_order_is_double(Case::Pool).await;
}

/// The first grant of a reservation outside every pool: the plan takes the address where there is
/// neither a pool nor a lease row, so the end of the reservation alone refuses the older grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_gives_a_reserved_address_outside_the_pools_to_two_devices() {
    no_order_is_double(Case::Reservation(Key::Mac)).await;
}

/// The same for a host known by Windows' key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_gives_an_address_reserved_by_windows_key_to_two_devices() {
    no_order_is_double(Case::Reservation(Key::Windows)).await;
}

/// Plays the six orders of `case`, whose plan gives a reservation another client and so leaves the
/// scope's row alone. It is saved in each, one client at a time has an address, and every client
/// comes to its own, or to one of the pool when it has none. `has` names the client that has
/// [`TAKEN`] after each order.
async fn no_order_shares_a_reservation(case: Case, has: [u8; 6]) {
    let orders = ["DDII", "DIDI", "IDDI", "DIID", "IDID", "IIDD"];
    let (mut double, mut ends) = (Vec::new(), Vec::new());
    for order in orders {
        let end = play(order, 0x10..=0x11, case).await;
        if end.double {
            double.push(order);
        }
        let holders = end.clients.iter().filter(|(_, addr)| **addr == TAKEN);
        let holders: Vec<u8> = holders.map(|(client, _)| *client).collect();
        ends.push((order, end.refused, holders));
        for (heir, own) in case.heirs() {
            assert_eq!(end.settled[heir], *own, "{order}: {:?}", end.settled);
        }
        let heirs: Vec<u8> = case.heirs().iter().map(|heir| heir.0).collect();
        for (client, addr) in end.settled.iter().filter(|(it, _)| !heirs.contains(it)) {
            let pooled = (100..=199).contains(&addr.octets()[3]) && *addr != TAKEN;
            assert!(pooled, "{order}: {client:#x} in {:?}", end.settled);
        }
    }
    assert_eq!(double, Vec::<&str>::new(), "two devices; all: {ends:?}");
    let saved = orders.into_iter().zip(has);
    let saved: Vec<_> = saved.map(|(order, has)| (order, None, vec![has])).collect();
    assert_eq!(ends, saved);
}

/// The grant decided on the old identity commits after the plan and stays: the new client asks
/// meanwhile and is refused at its commit. Only where IPAM is done first is it there first.
const OLD_FIRST: [u8; 6] = [0x10, 0x10, 0x10, 0x10, 0x10, NEW];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_shares_a_reservation_that_gets_another_mac_address() {
    no_order_shares_a_reservation(Case::NewClient(Key::Mac), OLD_FIRST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_shares_a_reservation_that_gets_another_client_identifier() {
    no_order_shares_a_reservation(Case::NewClient(Key::ClientId), OLD_FIRST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_shares_a_reservation_that_gets_another_windows_key() {
    no_order_shares_a_reservation(Case::NewClient(Key::Windows), OLD_FIRST).await;
}

/// Two clients change places. Where both leases are there before the plan, the first one leaves
/// at its next request and the second takes its address; where they commit after it, each keeps the
/// old address until it asks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_shares_the_addresses_of_two_reservations_that_change_places() {
    no_order_shares_a_reservation(Case::Swap, [0x11, 0x11, 0x11, 0x10, 0x10, 0x11]).await;
}

/// A reserved address of the pool is given to another host while its old client is granted it. The
/// old client keeps its lease until it asks again, and then gets another address of the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_order_shares_a_reserved_address_that_is_given_to_another_host() {
    no_order_shares_a_reservation(Case::GiveOver, OLD_FIRST).await;
}

/// T15. After the plan the address lies outside every pool and has no lease row: the shrunk
/// pool alone must refuse the grant decided before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t15_a_plan_that_shrinks_the_pool_and_fixes_the_address_refuses_the_older_grant() {
    let end = play("DIID", 0x10..=0x10, Case::Shrink).await;
    assert_eq!(end.refused, None);
    assert!(!end.double, "two devices have {TAKEN}");
    assert_ne!(end.clients[&0x10], TAKEN);
}

/// T16. Sixty grants under way when the address is taken: every client has an address after
/// its next try, and none has the taken one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t16_a_burst_of_grants_around_a_taken_address_costs_one_more_try() {
    let end = play("DIID", 0x10..=0x4b, Case::Pool).await;
    assert_eq!((end.refused, end.clients.len()), (None, 60));
    assert!(!end.double, "two devices have {TAKEN}");
    let addresses: BTreeSet<_> = end.clients.values().collect();
    assert_eq!(addresses.len(), 60, "one address each");
    assert!(!addresses.contains(&TAKEN));
}
