//! The role in the process (WP7.5) over the in-memory store and a relay-mode listener on
//! loopback: the tables built from the store before the listener answers, a DORA exchange
//! committed to `dhcp.leases`, the node commands (list, release, history, stats) and the
//! status report, a scope written after the start reaching the image through the feed, and
//! a snapshot install (the store builds the role's index aside and installs it, as the Raft
//! state machine does after it installed a snapshot) swapping image and table together
//! while the role keeps serving.

mod engine_world;

use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use engine_world::{Ask, ip};
use tenko_core::testing::wait_until_async;
use tenko_core::{
    NodeId, PrefixId, Principal, RangeId, RequestCtx, Revision, SystemComponent, VrfId,
    codec::to_cbor,
    dhcp::{BindingState, ClientKey, DdnsState, Lease, LeaseEventKind, tables::LEASES},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Range, RangeRole, Stamp, Status},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    config::{ConfigService, scopes::NewScope},
    lease::CommitSettings,
    role::{DhcpNode, Outcome, Output, Role, RoleSettings, commands},
    server::{Listen, ServerConfig, SocketLayout},
    v4::{Message, MessageType, engine::ListenMode},
};
use tenko_ipam::tables::{PREFIX_RANGES, PREFIXES, RANGES};
use tenko_store::{
    ChangeSet, ChangeStream, Committed, DerivedIndex, IndexImage, Leadership, MemStore,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter,
    WriteBatch,
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// A derived index whose change sets can be held back, as on a follower that misses the
/// entries a snapshot later covers.
struct Gate {
    index: Arc<dyn DerivedIndex>,
    open: Arc<AtomicBool>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

impl std::fmt::Debug for Installing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Installing")
    }
}

impl DerivedIndex for Gate {
    fn name(&self) -> &'static str {
        tenko_dhcp::store_feed::INDEX
    }

    fn filter(&self) -> WatchFilter {
        self.index.filter()
    }

    fn build(&self, view: &dyn ReadView) -> Result<Box<dyn IndexImage>, StoreError> {
        self.index.build(view)
    }

    fn install(&self, image: Box<dyn IndexImage>) {
        self.index.install(image);
    }

    fn apply(&self, changes: &ChangeSet, view: &dyn ReadView) {
        if self.open.load(Ordering::Relaxed) {
            self.index.apply(changes, view);
        }
    }
}

/// The in-memory store, keeping the derived indexes registered with it so that the test
/// can hold their change sets back and then rebuild and install them as a snapshot install
/// does.
struct Installing {
    inner: Arc<dyn Store>,
    indexes: Mutex<Vec<Arc<dyn DerivedIndex>>>,
    open: Arc<AtomicBool>,
}

impl Installing {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemStore::default()),
            indexes: Mutex::new(Vec::new()),
            open: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Holds the change sets back from the indexes, as a lagging follower misses entries.
    fn lag(&self) {
        self.open.store(false, Ordering::Relaxed);
    }

    /// What the state machine does after a snapshot install: every index builds a new
    /// image from the store's state and installs it; change sets reach them again.
    async fn install_snapshot(&self) {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        let indexes = self
            .indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for index in indexes {
            let image = index.build(view.as_ref()).expect("build");
            index.install(image);
        }
        self.open.store(true, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl Store for Installing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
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
        self.indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&index));
        self.inner.register_index(Arc::new(Gate {
            index,
            open: Arc::clone(&self.open),
        }))
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

fn cx() -> RequestCtx {
    RequestCtx::new(Principal::system(SystemComponent::Api))
}

fn meta() -> Meta {
    Meta::new(Stamp::new(
        "2026-10-22T12:00:00Z".parse().expect("time"),
        Principal::system(SystemComponent::Api),
    ))
}

/// An IPAM network with a DHCP pool, written straight into the store, and its scope.
async fn network(
    store: &Arc<dyn Store>,
    config: &ConfigService,
    vrf: VrfId,
    cidr: &str,
    pool: (&str, &str),
) -> PrefixId {
    let prefix = Prefix {
        id: PrefixId::generate(),
        vrf,
        cidr: cidr.parse().expect("cidr"),
        role: PrefixRole::Network,
        status: Status::Active,
        vlan: None,
        site: None,
        alarm: None,
        alloc: AllocPolicy::Lowest,
        dns_reverse: None,
        meta: meta(),
    };
    let range = Range {
        id: RangeId::generate(),
        prefix: prefix.id,
        first: pool.0.parse().expect("first"),
        last: pool.1.parse().expect("last"),
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: meta(),
    };
    let mut batch = WriteBatch::new(
        Principal::system(SystemComponent::Api),
        tenko_core::Timestamp::now(),
    );
    batch
        .put_typed(&PREFIXES, &prefix.id, &prefix)
        .expect("prefix");
    batch.put_typed(&RANGES, &range.id, &range).expect("range");
    batch
        .put_typed(&PREFIX_RANGES, &(prefix.id, range.id), &())
        .expect("index");
    store.propose(batch).await.expect("IPAM rows");
    config
        .create_scope(
            &cx(),
            NewScope {
                v6: None,
                prefix: prefix.id,
                enabled: None,
                lease: None,
                authoritative: None,
                server_id: None,
                ddns: None,
                shared_network: None,
                restricted: false,
                classes: Vec::new(),
                description: None,
            },
            true,
        )
        .await
        .expect("scope");
    prefix.id
}

/// An active lease written by another node.
fn foreign_lease(vrf: VrfId, scope: PrefixId, addr: Ipv4Addr) -> Lease {
    let now = tenko_core::Timestamp::now();
    Lease {
        addr,
        vrf,
        scope,
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x99]),
            client_id: None,
        },
        state: BindingState::Active,
        cltt: now,
        ends: now
            .checked_add(Duration::from_secs(3_600))
            .expect("an hour on"),
        tstp: None,
        tsfp: None,
        atsfp: None,
        node: NodeId(2),
        share: None,
        hostname: Some("other".to_owned()),
        fqdn: None,
        fqdn_flags: None,
        ddns_policy: None,
        ddns: DdnsState::default(),
        fingerprint: None,
        relay: None,
        observed_at: None,
        granted: None,
        adopted: None,
    }
}

fn relayed(kind: MessageType, client: u8, subnet: &str) -> Ask {
    let mut ask = Ask::new(kind, client);
    ask.giaddr = Some(LOOPBACK);
    ask.subnet = Some(ip(subnet));
    ask
}

/// Sends `ask` until an answer arrives (the image may still be on its way), at most 5 s.
async fn exchange(relay: &Arc<UdpSocket>, server: SocketAddrV4, ask: &Ask) -> Option<Vec<u8>> {
    let relay = Arc::clone(relay);
    let bytes = ask.bytes();
    tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let mut buf = [0u8; 1500];
        while start.elapsed() < Duration::from_secs(5) {
            relay.send_to(&bytes, server).expect("send");
            if let Ok((len, _)) = relay.recv_from(&mut buf) {
                return Some(buf[..len].to_vec());
            }
        }
        None
    })
    .await
    .expect("join")
}

/// A full DORA for `client`; the address of the ACK.
async fn dora(relay: &Arc<UdpSocket>, server: SocketAddrV4, client: u8, subnet: &str) -> Ipv4Addr {
    let offer = exchange(
        relay,
        server,
        &relayed(MessageType::Discover, client, subnet),
    )
    .await
    .expect("offer");
    let offer = Message::parse(&offer).expect("parse");
    assert_eq!(offer.message_type().expect("53"), Some(MessageType::Offer));
    let mut request = relayed(MessageType::Request, client, subnet);
    request.requested = Some(offer.yiaddr());
    request.server_id = offer.server_identifier().expect("54");
    let ack = exchange(relay, server, &request).await.expect("ack");
    let ack = Message::parse(&ack).expect("parse");
    assert_eq!(ack.message_type().expect("53"), Some(MessageType::Ack));
    ack.yiaddr()
}

fn active(node: &dyn DhcpNode) -> usize {
    node.status()
        .leases
        .iter()
        .find(|(state, _)| *state == BindingState::Active)
        .map_or(0, |(_, count)| *count)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one role through its whole life")]
async fn the_role_serves_from_the_store_follows_it_and_survives_a_snapshot_install() {
    let installing = Installing::new();
    let store: Arc<dyn Store> = Arc::clone(&installing) as Arc<dyn Store>;
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let first = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;

    let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
    relay
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("timeout");
    let relay_port = relay.local_addr().expect("address").port();
    let relay = Arc::new(relay);
    let mut server = ServerConfig {
        listen: vec![Listen {
            address: SocketAddrV4::new(LOOPBACK, 0),
            mode: ListenMode::Relay,
            interface: None,
        }],
        workers: 2,
        layout: SocketLayout::Shared,
        // Lab: the relay on loopback is trusted as every sender was before the relay list.
        guard: Arc::new(tenko_dhcp::guard::Guard::new(
            tenko_dhcp::guard::DhcpProfile::Lab,
        )),
        ..ServerConfig::default()
    };
    server.engine.relay_port = relay_port;
    let role = Role::start(
        Arc::clone(&store),
        NodeId(1),
        RoleSettings {
            server,
            commit: CommitSettings::default(),
            probe: false,
            probe_expected: true,
            server6: tenko_dhcp::v6::server::Server6Config::default(),
        },
    )
    .await
    .expect("start");
    let node = role.node();
    let status = node.status();
    assert!(status.serving);
    assert_eq!(
        status.scopes, 1,
        "the image is built before the listener answers"
    );
    assert_eq!(status.listeners.len(), 1);
    assert!(status.accepting);
    assert!(status.probe_expected && !status.probe);
    let address = status.listeners[0].address;

    // A DORA exchange: the ACK leaves after the row is in the store.
    let addr = dora(&relay, address, 0x41, "192.0.2.0").await;
    assert!(addr.octets()[..3] == [192, 0, 2] && addr.octets()[3] >= 100);
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (row, _) = view
        .get_typed(&LEASES, &(vrf, addr))
        .expect("read")
        .expect("the lease is a row before the ACK");
    assert_eq!(row.state, BindingState::Active);
    assert_eq!(row.scope, first);
    assert_eq!(active(node.as_ref()), 1);
    assert!(node.status().last_commit.is_some());

    // dhcp.leases.list.
    let listed = node
        .execute(
            commands::LEASES_LIST,
            &to_cbor(&commands::LeaseListArgs {
                scope: Some(first),
                ..commands::LeaseListArgs::default()
            })
            .expect("args"),
        )
        .await;
    let Output::Leases(page) = listed.output else {
        panic!("a page: {listed:?}");
    };
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].lease.addr, addr);
    assert!(page.items[0].revision > Revision::ZERO);
    assert!(!page.items[0].reserved);
    assert_eq!(page.next, None);

    // A second client, then a page of one with its cursor.
    let second = dora(&relay, address, 0x42, "192.0.2.0").await;
    assert_ne!(second, addr);
    let one = node
        .execute(
            commands::LEASES_LIST,
            &to_cbor(&commands::LeaseListArgs {
                limit: 1,
                ..commands::LeaseListArgs::default()
            })
            .expect("args"),
        )
        .await;
    let Output::Leases(page) = one.output else {
        panic!("a page");
    };
    assert_eq!(page.items.len(), 1);
    let after = page.next.expect("a next page");
    let rest = node
        .execute(
            commands::LEASES_LIST,
            &to_cbor(&commands::LeaseListArgs {
                after: Some(after),
                ..commands::LeaseListArgs::default()
            })
            .expect("args"),
        )
        .await;
    let Output::Leases(rest) = rest.output else {
        panic!("a page");
    };
    assert_eq!(rest.items.len(), 1);
    assert_ne!(rest.items[0].lease.addr, page.items[0].lease.addr);

    // dhcp.lease.release, twice: the second finds no binding.
    let args = to_cbor(&commands::ReleaseArgs {
        vrf: None,
        addr,
        reason: Some("test".to_owned()),
    })
    .expect("args");
    let released = node.execute(commands::LEASE_RELEASE, &args).await;
    assert_eq!(released.outcome, Outcome::Done, "{}", released.detail);
    let Output::Lease(row) = released.output else {
        panic!("the released lease");
    };
    assert_eq!(row.lease.state, BindingState::Released);
    let again = node.execute(commands::LEASE_RELEASE, &args).await;
    assert_eq!(again.outcome, Outcome::Rejected);
    assert_eq!(again.code, Some(tenko_core::dhcp::codes::LEASE_STATE));
    let missing = node
        .execute(
            commands::LEASE_RELEASE,
            &to_cbor(&commands::ReleaseArgs {
                vrf: Some(vrf),
                addr: ip("192.0.2.250"),
                reason: None,
            })
            .expect("args"),
        )
        .await;
    assert_eq!(missing.code, Some(tenko_core::dhcp::codes::LEASE_NOT_FOUND));
    assert_eq!(active(node.as_ref()), 1);

    // The grant's history row comes from the writer; flush it so that the read finds it.
    node.lease_store().derived().flush().await;
    // dhcp.history.read: newest first.
    let history = node
        .execute(
            commands::HISTORY_READ,
            &to_cbor(&commands::HistoryArgs {
                addr: Some(addr),
                ..commands::HistoryArgs::default()
            })
            .expect("args"),
        )
        .await;
    let Output::History(page) = history.output else {
        panic!("a page: {}", history.detail);
    };
    let kinds: Vec<LeaseEventKind> = page.items.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [LeaseEventKind::Reclaimed, LeaseEventKind::Granted]);

    // dhcp.stats.
    let counted = node.execute(commands::STATS, &[]).await;
    let Output::Stats(figures) = counted.output else {
        panic!("stats");
    };
    assert_eq!(figures.engine.packets("discover", "answered"), 2);
    assert_eq!(figures.commits.committed, 2);
    assert_eq!(figures.leases, 2);
    let unknown = node.execute("dhcp.nothing", &[]).await;
    assert_eq!(unknown.outcome, Outcome::Rejected);

    // A scope written after the start reaches the image through the feed.
    let other = network(
        &store,
        &config,
        vrf,
        "198.51.100.0/24",
        ("198.51.100.10", "198.51.100.20"),
    )
    .await;
    wait_until_async("the second scope is served", async || {
        node.status().scopes == 2
    })
    .await;
    let third = dora(&relay, address, 0x43, "198.51.100.0").await;
    assert_eq!(third.octets()[..3], [198, 51, 100]);
    assert_eq!(active(node.as_ref()), 2);

    // A snapshot install: while the node lags, a scope and the lease of another node are
    // written and its feed does not see them; then the store installs a snapshot, the image
    // and the table are rebuilt from it and swapped together, every lease committed before
    // is still there, the missed rows are in, and the role keeps serving.
    let before = node.leases().read().sorted_rows();
    let heard = node.status().heard;
    assert!(heard.len() == 2 && heard.iter().all(|row| row.last.is_some()));
    assert_eq!(node.status().installs, 0);
    installing.lag();
    let late = network(
        &store,
        &config,
        vrf,
        "203.0.113.0/24",
        ("203.0.113.10", "203.0.113.20"),
    )
    .await;
    let foreign = foreign_lease(vrf, first, ip("192.0.2.150"));
    let mut batch = WriteBatch::new(
        Principal::system(SystemComponent::Dhcp),
        tenko_core::Timestamp::now(),
    );
    batch
        .put_typed(&LEASES, &(vrf, foreign.addr), &foreign)
        .expect("lease");
    store.propose(batch).await.expect("the other node's lease");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        node.status().scopes,
        2,
        "the lagging feed has not seen the scope"
    );
    installing.install_snapshot().await;
    wait_until_async("the new image is installed", async || {
        node.status().installs == 1
    })
    .await;
    assert_eq!(node.status().scopes, 3);
    let after = node.leases().read().sorted_rows();
    for (key, lease) in &before {
        assert_eq!(after.get(key), Some(lease), "{key:?} kept");
    }
    assert_eq!(after.get(&(vrf, foreign.addr)), Some(&foreign));
    let installed = node.status().heard;
    assert!(
        heard.iter().all(|row| installed.contains(row)),
        "{installed:?}"
    );
    let fifth = dora(&relay, address, 0x46, "203.0.113.0").await;
    assert_eq!(fifth.octets()[..3], [203, 0, 113]);
    let _ = late;
    let fourth = dora(&relay, address, 0x44, "198.51.100.0").await;
    assert_ne!(fourth, third);
    let renewal = {
        let mut ask = relayed(MessageType::Request, 0x43, "198.51.100.0");
        ask.ciaddr = Some(third);
        exchange(&relay, address, &ask).await.expect("renewal")
    };
    assert_eq!(
        Message::parse(&renewal)
            .expect("parse")
            .message_type()
            .expect("53"),
        Some(MessageType::Ack),
        "a client of the old table renews after the install"
    );
    let _ = other;

    role.stop().await;
    // The listener is closed: nothing answers any more.
    let gone = {
        let relay = Arc::clone(&relay);
        let bytes = relayed(MessageType::Discover, 0x45, "192.0.2.0").bytes();
        tokio::task::spawn_blocking(move || {
            relay.send_to(&bytes, address).expect("send");
            let mut buf = [0u8; 1500];
            relay.recv_from(&mut buf).is_ok()
        })
        .await
        .expect("join")
    };
    assert!(!gone, "the role stopped answering");
}

// E32 (M34): the role's fixed tables follow the image.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e32_ops_15_the_roles_tables_start_at_the_floor_and_grow_with_the_scopes() {
    let installing = Installing::new();
    let store: Arc<dyn Store> = Arc::clone(&installing) as Arc<dyn Store>;
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let role = Role::start(
        Arc::clone(&store),
        NodeId(1),
        RoleSettings {
            server: ServerConfig {
                listen: vec![Listen {
                    address: SocketAddrV4::new(LOOPBACK, 0),
                    mode: ListenMode::Relay,
                    interface: None,
                }],
                workers: 1,
                layout: SocketLayout::Shared,
                ..ServerConfig::default()
            },
            commit: CommitSettings::default(),
            probe: false,
            probe_expected: false,
            server6: tenko_dhcp::v6::server::Server6Config::default(),
        },
    )
    .await
    .expect("start");
    let node = role.node();
    let floor = tenko_dhcp::sizing::FLOOR;
    let room = node.room().expect("a server");
    assert_eq!(
        (room.pending, room.offers),
        (floor, floor),
        "100 addresses get the floor"
    );
    assert_eq!(node.lease_store().capacity(), floor);
    assert_eq!(node.lease_store6().capacity(), floor, "no DHCPv6 scope");

    // Two more scopes with their whole host range: 100 + 254 + 254 addresses.
    network(
        &store,
        &config,
        vrf,
        "198.51.100.0/24",
        ("198.51.100.1", "198.51.100.254"),
    )
    .await;
    network(
        &store,
        &config,
        vrf,
        "203.0.113.0/24",
        ("203.0.113.1", "203.0.113.254"),
    )
    .await;
    wait_until_async("the image holds three scopes", async || {
        node.status().scopes == 3
    })
    .await;
    let room = node.room().expect("a server");
    assert_eq!((room.pending, room.offers), (608, 608));
    assert_eq!(node.lease_store().capacity(), 608);
    assert_eq!(
        node.lease_store6().capacity(),
        floor,
        "the DHCPv6 queue follows the DHCPv6 scopes"
    );
    role.stop().await;
}

/// Sends `ask` once and waits `wait` for an answer.
async fn once(
    relay: &Arc<UdpSocket>,
    server: SocketAddrV4,
    ask: &Ask,
    wait: Duration,
) -> Option<Vec<u8>> {
    let relay = Arc::clone(relay);
    let bytes = ask.bytes();
    tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let mut buf = [0u8; 1500];
        relay.send_to(&bytes, server).expect("send");
        while start.elapsed() < wait {
            if let Ok((len, _)) = relay.recv_from(&mut buf) {
                return Some(buf[..len].to_vec());
            }
        }
        None
    })
    .await
    .expect("join")
}

/// The upgrade of an installation that relied on relays before the relay list existed:
/// the node names the networks its lease rows say came through a relay before any client
/// is refused, then the relay it refuses (marked as one the rows know), and serves it once
/// the operator lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgraded_node_names_its_relays_before_it_refuses_and_serves_them_once_listed() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let scope = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    // A lease row written by the version before: the client came through the relay at
    // 127.0.0.1 (the loopback relay of this test).
    let mut lease = foreign_lease(vrf, scope, Ipv4Addr::new(192, 0, 2, 150));
    lease.relay = Some(tenko_core::dhcp::RelayInfo {
        giaddr: LOOPBACK,
        circuit_id: None,
        remote_id: None,
        link_selection: None,
        server_id_override: None,
        raw: HexBytes(Vec::new()),
    });
    let mut batch = WriteBatch::new(
        Principal::system(SystemComponent::Api),
        tenko_core::Timestamp::now(),
    );
    batch
        .put_typed(&LEASES, &(vrf, lease.addr), &lease)
        .expect("lease");
    store.propose(batch).await.expect("the old row");

    let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
    relay
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    let relay_port = relay.local_addr().expect("address").port();
    let relay = Arc::new(relay);
    // The default guard: Home, the profile of an installation before setup.
    let mut server = ServerConfig {
        listen: vec![Listen {
            address: SocketAddrV4::new(LOOPBACK, 0),
            mode: ListenMode::Relay,
            interface: None,
        }],
        workers: 1,
        layout: SocketLayout::Shared,
        ..ServerConfig::default()
    };
    server.engine.relay_port = relay_port;
    let role = Role::start(
        Arc::clone(&store),
        NodeId(1),
        RoleSettings {
            server,
            commit: CommitSettings::default(),
            probe: false,
            probe_expected: false,
            server6: tenko_dhcp::v6::server::Server6Config::default(),
        },
    )
    .await
    .expect("start");
    let node = role.node();
    let address = node.status().listeners[0].address;

    // At the first start, before any refusal: the relayed network and its relay.
    let report = node.status().relays;
    assert!(!report.listed && !report.trust_any && report.untrusted());
    assert_eq!(report.refused, Vec::new());
    assert_eq!(report.relayed.len(), 1);
    assert_eq!(report.relayed[0].scope, scope);
    assert_eq!(report.relayed[0].network.to_string(), "192.0.2.0/24");
    assert_eq!(report.relayed[0].relays, [std::net::IpAddr::V4(LOOPBACK)]);

    // The relay is refused, and the node says it is the relay the rows know.
    let ask = relayed(MessageType::Discover, 0x61, "192.0.2.0");
    assert_eq!(
        once(&relay, address, &ask, Duration::from_millis(500)).await,
        None
    );
    let report = node.status().relays;
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].source, std::net::IpAddr::V4(LOOPBACK));
    assert!(report.seen_before(&report.refused[0]));

    // The operator trusts it: served, and the relayed networks are no longer shown.
    config
        .update_settings(
            &cx(),
            tenko_dhcp::config::settings::SettingsChange {
                trusted_relays: Some(vec![tenko_core::dhcp::TrustedRelay {
                    relay: "127.0.0.1/32".parse().expect("prefix"),
                    links: vec!["192.0.2.0/24".parse().expect("prefix")],
                }]),
                ..tenko_dhcp::config::settings::SettingsChange::default()
            },
            None,
        )
        .await
        .expect("the list");
    let offer = exchange(&relay, address, &ask).await.expect("an offer");
    let offer = Message::parse(&offer).expect("parse");
    assert_eq!(offer.message_type().expect("53"), Some(MessageType::Offer));
    let report = node.status().relays;
    assert!(report.listed && report.relayed.is_empty());
    assert!(
        !report.untrusted(),
        "the row went with the trust: {report:?}"
    );
    role.stop().await;
}

/// What the node heard of each scope outlives the switch of the scope, and begins anew for a
/// new scope, for a scope whose network changed and at a restart (`docs/dhcp.md` section 9.9,
/// row 14 of its design).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_heard_outlives_a_switch_and_begins_anew_with_the_scope_the_network_and_the_role()
{
    use tenko_dhcp::{
        config::{scopes::ScopeChange, settings::SettingsChange},
        heard::HeardScope,
        role::LocalNode,
    };

    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let pool = ("192.0.2.100", "192.0.2.199");
    let moved = network(&store, &config, vrf, "192.0.2.0/24", pool).await;
    let switch = async |on: bool| {
        let change = ScopeChange {
            enabled: Some(on),
            ..ScopeChange::default()
        };
        let done = config.update_scope(&cx(), moved, change, None, true).await;
        done.expect("the switch");
    };
    switch(false).await;
    let relays = SettingsChange {
        trusted_relays: Some(vec!["127.0.0.1/32=192.0.2.0/24".parse().expect("a relay")]),
        ..SettingsChange::default()
    };
    let listed = config.update_settings(&cx(), relays, None).await;
    listed.expect("the list");
    let start = async || {
        let settings = RoleSettings {
            server: ServerConfig {
                listen: vec![Listen {
                    address: SocketAddrV4::new(LOOPBACK, 0),
                    mode: ListenMode::Relay,
                    interface: None,
                }],
                workers: 1,
                layout: SocketLayout::Shared,
                ..ServerConfig::default()
            },
            commit: CommitSettings::default(),
            probe: false,
            probe_expected: false,
            server6: tenko_dhcp::v6::server::Server6Config::default(),
        };
        let role = Role::start(Arc::clone(&store), NodeId(1), settings).await;
        role.expect("start")
    };
    let row = |node: &LocalNode, scope| -> Option<HeardScope> {
        let mut rows = node.status().heard;
        rows.retain(|row| row.scope == scope);
        rows.pop()
    };
    // The row of a scope once `holds` is true of it.
    let until = async |node: &LocalNode, scope, holds: &dyn Fn(&HeardScope) -> bool| {
        wait_until_async("the row of the scope", async || {
            let row = row(node, scope);
            row.clone().filter(holds).ok_or(row)
        })
        .await
    };

    let before = tenko_core::Timestamp::now();
    let role = start().await;
    let node = role.node();
    let quiet = row(&node, moved).expect("a row for a scope that is off");
    assert!(!quiet.served && quiet.since >= before, "{quiet:?}");
    assert_eq!(quiet.last, None);

    // A request of its network through the listed relay: no answer, and the row says it came.
    let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
    let ask = relayed(MessageType::Discover, 0x61, "192.0.2.0").bytes();
    let address = node.status().listeners[0].address;
    let heard = until(&node, moved, &|row| {
        relay.send_to(&ask, address).expect("send");
        row.last.is_some()
    })
    .await;
    let last = heard.last.expect("heard");
    assert_eq!(last.relay, Some(std::net::IpAddr::V4(LOOPBACK)));
    assert!(last.at >= heard.since && heard.since == quiet.since);

    switch(true).await;
    let on = until(&node, moved, &|row| row.served).await;
    let kept = on.last.expect("the time stays");
    assert!(on.since == heard.since && kept.at >= last.at, "{on:?}");

    // A scope made while the role runs is heard since then.
    let pool = ("203.0.113.100", "203.0.113.199");
    let new = network(&store, &config, vrf, "203.0.113.0/24", pool).await;
    let new = until(&node, new, &|_| true).await;
    assert!(new.since > last.at && new.last.is_none(), "{new:?}");

    // The scope's prefix gets another network: nothing was heard from that one.
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (mut prefix, _) = (view.get_typed(&PREFIXES, &moved).expect("read")).expect("the prefix");
    drop(view);
    prefix.cidr = "198.51.100.0/24".parse().expect("cidr");
    let mut batch = WriteBatch::new(
        Principal::system(SystemComponent::Api),
        tenko_core::Timestamp::now(),
    );
    batch.put_typed(&PREFIXES, &moved, &prefix).expect("prefix");
    store.propose(batch).await.expect("the other network");
    let other = until(&node, moved, &|row| row.network == prefix.cidr).await;
    assert!(other.since > last.at && other.last.is_none(), "{other:?}");

    role.stop().await;
    let role = start().await;
    let again = row(&role.node(), moved).expect("a row");
    assert!(again.since > other.since && again.last.is_none());
    role.stop().await;
}
