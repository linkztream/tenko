//! One bound lease per client and scope through the whole server: a relay-mode listener on
//! loopback, the engine, the production lease store and its committer over a store whose
//! commits the test can hold. A client whose renewal of Y is refused after a reservation or
//! a pool change moved it, and that is granted X, holds X alone, Y ended in X's stored
//! change; the server then answers X for it, acknowledges a renewal of X and keeps one
//! bound lease whatever it does with a request for Y. A grant whose commit outlasts the
//! server's wait gets no ACK, and once it lands it is ended by the grant that followed.

mod engine_world;
mod lease_support;
mod one_lease_support;

use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::Arc,
    time::Duration,
};

use engine_world::{Ask, World, ip, mac};
use lease_support::{mem_store, rows, scope_rows};
use one_lease_support::{GatedStore, bound, history};
use tenko_core::{
    HostId, InterfaceId, NodeId, PrefixId, Revision,
    dhcp::{Lease, LeaseEventKind},
    testing::wait_until,
};
use tenko_dhcp::{
    image::ReservationImage,
    lease::{CommitSettings, LeaseIndex, LeaseTable, SharedLeases, StoreLeases},
    server::{DhcpServer, Listen, ServerConfig, SocketLayout},
    store::LeaseStore,
    v4::{Message, MessageType, engine::ListenMode},
};
use tenko_store::Store;
use tokio_util::sync::CancellationToken;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The client: it sends option 61 of type 1 with its MAC address.
const CLIENT: u8 = 0x21;
/// The address a new reservation moves the client to (scope A, outside its pool).
const RESERVED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 30);

/// The server over the production lease store.
struct Served {
    rt: tokio::runtime::Runtime,
    world: World,
    gate: Arc<GatedStore>,
    store: Arc<dyn Store>,
    leases: StoreLeases,
    table: SharedLeases,
    server: Option<DhcpServer<SharedLeases>>,
    relay: UdpSocket,
    address: SocketAddrV4,
    stop: CancellationToken,
}

impl Served {
    fn start(settings: CommitSettings) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let mut world = World::new();
        let gate = GatedStore::new(mem_store());
        // The lease fence: the image is decided on the stored rows of its scopes.
        let scopes: Vec<PrefixId> = world
            .image
            .scopes()
            .iter()
            .map(|scope| scope.prefix)
            .collect();
        let fence = rt.block_on(scope_rows(&*gate, &scopes));
        world.reserve(|scope| scope.revision = fence, Vec::new());
        let store: Arc<dyn Store> = gate.clone();
        let table = SharedLeases::new(LeaseIndex::new());
        let stop = CancellationToken::new();
        let (leases, committer) = {
            let _entered = rt.enter();
            StoreLeases::new(Arc::clone(&store), table.clone(), NodeId(1), settings)
        };
        rt.spawn(committer.run(stop.clone()));
        let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
        relay
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        let mut config = ServerConfig {
            listen: vec![Listen {
                address: SocketAddrV4::new(LOOPBACK, 0),
                mode: ListenMode::Relay,
                interface: None,
            }],
            workers: 2,
            layout: SocketLayout::Shared,
            node: NodeId(1),
            guard: Arc::new(tenko_dhcp::guard::Guard::new(
                tenko_dhcp::guard::DhcpProfile::Lab,
            )),
            ..ServerConfig::default()
        };
        config.engine.relay_port = relay.local_addr().expect("addr").port();
        let server = DhcpServer::start_with(
            &config,
            world.image.clone(),
            table.clone(),
            Arc::new(leases.clone()) as Arc<dyn LeaseStore>,
            None,
        )
        .expect("start");
        // The role's wiring: a completion wakes the server's committer.
        let wake = server.waker();
        let completed = leases.clone();
        let stopped = stop.clone();
        rt.spawn(async move {
            loop {
                tokio::select! {
                    () = stopped.cancelled() => return,
                    () = completed.completed() => wake(),
                }
            }
        });
        let address = server.local_addrs()[0];
        Self {
            rt,
            world,
            gate,
            store,
            leases,
            table,
            server: Some(server),
            relay,
            address,
            stop,
        }
    }

    fn server(&self) -> &DhcpServer<SharedLeases> {
        self.server.as_ref().expect("running")
    }

    fn scope(&self) -> PrefixId {
        self.world.scope_of(RESERVED).prefix
    }

    fn send(&self, ask: &Ask) {
        self.relay
            .send_to(&ask.bytes(), self.address)
            .expect("send");
    }

    fn receive(&self) -> Option<(MessageType, Ipv4Addr)> {
        let mut buf = [0u8; 1500];
        let (len, _) = self.relay.recv_from(&mut buf).ok()?;
        let reply = Message::parse(&buf[..len]).expect("a reply");
        Some((
            reply.message_type().expect("53").expect("a type"),
            reply.yiaddr(),
        ))
    }

    fn exchange(&self, ask: &Ask) -> Option<(MessageType, Ipv4Addr)> {
        self.send(ask);
        self.receive()
    }

    /// DISCOVER, then REQUEST of the offer; the offered address and the answer.
    fn dora(&self) -> (Ipv4Addr, Option<(MessageType, Ipv4Addr)>) {
        let (kind, offered) = self
            .exchange(&relayed(MessageType::Discover))
            .expect("an offer");
        assert_eq!(kind, MessageType::Offer);
        let mut request = relayed(MessageType::Request);
        request.requested = Some(offered);
        request.server_id = Some(LOOPBACK);
        (offered, self.exchange(&request))
    }

    /// The image with `edit` applied to every scope and `extra` reservations, served.
    fn change_image(
        &mut self,
        edit: impl FnMut(&mut tenko_dhcp::image::ScopeImage),
        extra: Vec<ReservationImage>,
    ) {
        self.world.reserve(edit, extra);
        self.server().set_image(self.world.image.clone());
    }

    /// A reservation of [`RESERVED`] for the client by its option 61.
    fn reserve_elsewhere(&mut self) {
        let reservation = ReservationImage {
            scope: self.scope(),
            addr: RESERVED,
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity: identity(),
            options: Vec::new(),
        };
        self.change_image(|_| {}, vec![reservation]);
    }

    fn stored(&self, at: Ipv4Addr) -> (Lease, Revision) {
        let found = self.rt.block_on(rows(self.store.as_ref()));
        let key = (self.world.vrf, at);
        (
            found.leases.get(&key).cloned().expect("a stored row"),
            found.revisions[&key],
        )
    }

    fn finish(mut self) {
        self.gate.open();
        if let Some(server) = self.server.take() {
            server.stop();
        }
        self.stop.cancel();
    }
}

/// The client's identity: option 61 of type 1 with its MAC address.
fn identity() -> Vec<u8> {
    let mut identity = vec![1, 1];
    identity.extend(mac(CLIENT));
    identity
}

fn relayed(kind: MessageType) -> Ask {
    let mut ask = Ask::new(kind, CLIENT);
    ask.giaddr = Some(LOOPBACK);
    ask.subnet = Some(ip("192.0.2.0"));
    ask
}

/// The client's renewal of `at` through the relay.
fn renewal(at: Ipv4Addr) -> Ask {
    let mut ask = relayed(MessageType::Request);
    ask.ciaddr = Some(at);
    ask
}

/// The server with the client moved by a new reservation: it held Y, its renewal of Y
/// was answered (a NAK, it is the premise), and it was granted [`RESERVED`]. Y returned.
fn moved_by_reservation() -> (Served, Ipv4Addr) {
    let mut served = Served::start(CommitSettings::default());
    let (y, answer) = served.dora();
    assert_eq!(answer, Some((MessageType::Ack, y)), "the client holds Y");
    served.reserve_elsewhere();
    assert_eq!(
        served.exchange(&renewal(y)).map(|(kind, _)| kind),
        Some(MessageType::Nak),
        "the premise: the renewal of Y is refused once the reservation moves the client"
    );
    let (x, answer) = served.dora();
    assert_eq!(x, RESERVED, "the premise: the reservation is offered");
    assert_eq!(answer, Some((MessageType::Ack, x)), "the grant of X");
    (served, y)
}

/// Y is no longer bound once X is granted, and ended in X's stored change.
fn assert_ended_with(served: &Served, y: Ipv4Addr, x: Ipv4Addr) {
    let (x_row, x_revision) = served.stored(x);
    let (y_row, y_revision) = served.stored(y);
    assert!(bound(&x_row, x_row.cltt), "X is bound: {x_row:?}");
    assert!(
        !bound(&y_row, x_row.cltt),
        "Y is still bound beside X: {y_row:?}"
    );
    assert_eq!(y_revision, x_revision, "Y ends in X's stored change");
}

// P1 through the server.

#[test]
fn a_client_moved_by_a_new_reservation_holds_only_its_new_lease_once_granted() {
    let (served, y) = moved_by_reservation();
    assert_ended_with(&served, y, RESERVED);
    served.finish();
}

#[test]
fn a_client_moved_by_a_pool_change_holds_only_its_new_lease_once_granted() {
    let mut served = Served::start(CommitSettings::default());
    let (y, answer) = served.dora();
    assert_eq!(answer, Some((MessageType::Ack, y)), "the client holds Y");
    // The pool of scope A shrinks to a range without Y.
    let (first, last) = if y.octets()[3] >= 150 {
        (110, 140)
    } else {
        (160, 190)
    };
    served.change_image(
        |scope| {
            if scope.network.contains(&y) {
                scope.pools[0].first = Ipv4Addr::new(192, 0, 2, first);
                scope.pools[0].last = Ipv4Addr::new(192, 0, 2, last);
            }
        },
        Vec::new(),
    );
    assert_eq!(
        served.exchange(&renewal(y)).map(|(kind, _)| kind),
        Some(MessageType::Nak),
        "the premise: the renewal of Y is refused once Y left the pool"
    );
    let (x, answer) = served.dora();
    assert_ne!(x, y, "the premise: another address is offered");
    assert_eq!(answer, Some((MessageType::Ack, x)), "the grant of X");
    assert_ended_with(&served, y, x);
    served.finish();
}

#[test]
fn a_client_moved_by_a_new_reservation_has_the_end_of_its_former_lease_in_the_history() {
    let (served, y) = moved_by_reservation();
    served.rt.block_on(served.leases.derived().flush());
    let events = served
        .rt
        .block_on(history(served.store.as_ref(), served.world.vrf, y));
    assert_eq!(events.len(), 2, "Y's grant and its end: {events:#?}");
    assert_eq!(events[0].kind, LeaseEventKind::Granted);
    assert_ne!(events[1].kind, LeaseEventKind::Granted, "{:?}", events[1]);
    assert_ne!(events[1].kind, LeaseEventKind::Renewed, "{:?}", events[1]);
    served.finish();
}

// P2 through the server.

#[test]
fn after_a_move_the_server_answers_the_new_address_and_one_bound_lease_for_the_client() {
    let (served, _) = moved_by_reservation();
    let scope = served.scope();
    let table = served.table.read();
    assert_eq!(
        table.by_client(scope, &identity()).map(|view| view.addr),
        Some(RESERVED)
    );
    assert_eq!(table.mac_bindings(scope, mac(CLIENT)), 1);
    drop(table);
    served.finish();
}

#[test]
fn after_a_move_a_renewal_of_the_new_address_is_acknowledged() {
    let (served, _) = moved_by_reservation();
    assert_eq!(
        served.exchange(&renewal(RESERVED)),
        Some((MessageType::Ack, RESERVED))
    );
    served.finish();
}

#[test]
fn after_a_move_a_request_for_the_former_address_leaves_the_client_one_bound_lease() {
    let (served, y) = moved_by_reservation();
    // Whatever the answer: an ACK comes only after its change is stored, a refusal stores
    // nothing, so the client's bound leases can be counted at once.
    let answer = served.exchange(&renewal(y));
    let found = served.rt.block_on(rows(served.store.as_ref()));
    let now = tenko_core::Timestamp::now();
    let scope = served.scope();
    let held: Vec<Ipv4Addr> = found
        .leases
        .values()
        .filter(|lease| lease.scope == scope && lease.client.identity() == identity())
        .filter(|lease| bound(lease, now))
        .map(|lease| lease.addr)
        .collect();
    assert_eq!(held.len(), 1, "the answer {answer:?} left {held:?} bound");
    assert_eq!(
        served
            .table
            .read()
            .by_client(scope, &identity())
            .map(|view| view.addr),
        Some(held[0]),
        "the server's lease of the client is the bound one"
    );
    served.finish();
}

// P4 through the server.

/// Commit settings whose wait a held commit outlasts.
fn held_settings() -> CommitSettings {
    CommitSettings {
        // test-lint: allow deadline the product's commit bound under test; the closed gate holds the commit past it whatever the speed
        commit_wait: Duration::from_secs(1),
        ..CommitSettings::default()
    }
}

/// Waits until the server answered or dropped everything handed to the store.
fn settled(served: &Served, timed_out: u64) {
    wait_until("the held commit is reported failed", || {
        served.leases.stats().timed_out >= timed_out && served.server().in_flight() == 0
    });
}

/// Whether a datagram waits on the relay socket.
fn nothing_received(served: &Served) -> bool {
    served.relay.set_nonblocking(true).expect("nonblocking");
    let mut buf = [0u8; 1500];
    let waiting = served.relay.recv_from(&mut buf);
    served.relay.set_nonblocking(false).expect("blocking");
    matches!(waiting, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
}

#[test]
fn a_grant_whose_commit_outlasts_the_servers_wait_gets_no_ack() {
    let served = Served::start(held_settings());
    let (kind, offered) = served
        .exchange(&relayed(MessageType::Discover))
        .expect("an offer");
    assert_eq!(kind, MessageType::Offer);
    served.gate.close();
    let mut request = relayed(MessageType::Request);
    request.requested = Some(offered);
    request.server_id = Some(LOOPBACK);
    served.send(&request);
    settled(&served, 1);
    assert!(nothing_received(&served), "a reply to a grant not stored");
    served.finish();
}

#[test]
fn a_grant_requested_while_an_unacknowledged_grant_still_commits_ends_it_once_both_land() {
    let mut served = Served::start(held_settings());
    let (kind, y) = served
        .exchange(&relayed(MessageType::Discover))
        .expect("an offer");
    assert_eq!(kind, MessageType::Offer);
    served.gate.close();
    let mut request = relayed(MessageType::Request);
    request.requested = Some(y);
    request.server_id = Some(LOOPBACK);
    served.send(&request);
    settled(&served, 1);
    assert!(nothing_received(&served), "no ACK for Y");
    // The client starts again; a reservation now gives it X while Y is still held.
    served.reserve_elsewhere();
    let (kind, x) = served
        .exchange(&relayed(MessageType::Discover))
        .expect("an offer");
    assert_eq!(
        (kind, x),
        (MessageType::Offer, RESERVED),
        "the premise: the reservation"
    );
    let mut request = relayed(MessageType::Request);
    request.requested = Some(x);
    request.server_id = Some(LOOPBACK);
    served.send(&request);
    wait_until("the grant of X is handed off", || {
        served.leases.stats().submitted >= 2
    });
    served.gate.open();
    let vrf = served.world.vrf;
    wait_until("both grants reach the table", || {
        let table = served.table.read();
        table.get(vrf, x).is_some() && table.get(vrf, y).is_some()
    });
    assert_ended_with(&served, y, x);
    assert_eq!(
        served
            .table
            .read()
            .by_client(served.scope(), &identity())
            .map(|view| view.addr),
        Some(x)
    );
    served.finish();
}
