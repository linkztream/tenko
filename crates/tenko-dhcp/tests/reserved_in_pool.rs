//! A reservation inside a pool (IPAM-23) through the real components: the rows written by
//! `IpamService` and `ConfigService` on an in-memory store, the image built from them by
//! `config::image::build`, the requests answered by the DHCPv4 engine and each lease change
//! built by `lease::batch::build`, the step that refuses an address another client holds.
//! The reserved address never goes to another client: not while its client is offline, not
//! when another client asks for it, not over another client's lease made before the
//! reservation (that client's renewal is refused with a NAK in an authoritative scope, and
//! the reserved client is served from the pool until the old lease's end and then moves to
//! its address), and not after the reservation is deleted while its own client holds a lease
//! (that client renews, the others wait for the end).
//! Explicit times, no sleep, no port. Documentation addresses (RFC 5737) and MACs (RFC 7042).

mod engine_world;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use engine_world::{Ask, SERVER, at, ip, source_of};
use tenko_core::{
    AddressId, HostId, InterfaceId, NodeId, PrefixId, Principal, RequestCtx, SessionId, Timestamp,
    UserId, VrfId,
    dhcp::LeaseTimes,
    ipam::{AssignmentMode, RangeRole},
};
use tenko_dhcp::{
    allocator::SingleNode,
    config::{ConfigService, image, load, scopes::NewScope},
    guard::{DhcpProfile, Guard},
    image::ConfigImage,
    lease::{
        LeaseTable, MemLeaseTable, PendingChange,
        batch::{self, BuildError},
    },
    v4::{
        Message, MessageType,
        engine::{
            self, Action, Answer, Context, EngineSettings, HashedAllocator, ListenMode, OfferTable,
            Received, Scratch,
        },
    },
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{AddressInput, HostInput, InterfaceInput, PrefixInput, RangeInput},
};
use tenko_store::{MemStore, Store};

/// A person: only a person's write may put a reservation inside a pool.
fn person() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: None,
    })
}

/// The MAC address of client `k`, as IPAM writes it.
fn mac_text(k: u8) -> tenko_core::MacAddr {
    tenko_core::MacAddr::new(engine_world::mac(k))
}

/// The rows: `192.0.2.0/24` with the four-address pool .100 to .103, an authoritative scope
/// with one-hour leases, and the address of client :20 reserved at .101, inside the pool.
struct Rows {
    store: Arc<dyn Store>,
    ipam: Arc<IpamService>,
}

impl Rows {
    async fn new() -> (Self, AddressId) {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        let prefix = PrefixId::generate();
        let network = PrefixInput {
            id: Some(prefix),
            vrf: None,
            cidr: "192.0.2.0/24".parse().expect("cidr"),
            role: None,
            status: None,
            vlan: None,
            site: None,
            alarm: None,
            alloc: None,
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        };
        let pool = RangeInput {
            id: None,
            prefix,
            first: "192.0.2.100".parse().expect("ip"),
            last: "192.0.2.103".parse().expect("ip"),
            role: RangeRole::DhcpPool,
            status: None,
            lease_secs: None,
            delegated_len: None,
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        };
        let rows = Self { store, ipam };
        rows.write(vec![
            IpamCommand::CreatePrefix(network),
            IpamCommand::CreateRange(pool),
        ])
        .await;
        let config = ConfigService::with_direct_jobs(Arc::clone(&rows.store));
        config
            .create_scope(
                &person(),
                NewScope {
                    prefix,
                    enabled: Some(true),
                    lease: Some(LeaseTimes::fixed(3_600)),
                    authoritative: Some(true),
                    server_id: None,
                    ddns: None,
                    shared_network: None,
                    restricted: false,
                    classes: Vec::new(),
                    description: None,
                    v6: None,
                },
            )
            .await
            .expect("scope");
        let reserved = rows.reserve("printer", 0x20, "192.0.2.101").await;
        (rows, reserved)
    }

    async fn write(&self, commands: Vec<IpamCommand>) {
        self.ipam
            .execute(&commands, &person(), &PlanOptions::default())
            .await
            .expect("a person's write");
    }

    /// A reserved host with client `k`'s MAC address and the address `addr`.
    async fn reserve(&self, name: &str, k: u8, addr: &str) -> AddressId {
        let interface = InterfaceId::generate();
        let address = AddressId::generate();
        self.write(vec![
            IpamCommand::CreateHost(HostInput {
                id: Some(HostId::generate()),
                tenant: None,
                name: name.parse().expect("name"),
                mode: Some(AssignmentMode::Reserved),
                lock: None,
                site: None,
                interfaces: vec![InterfaceInput {
                    id: Some(interface),
                    host: None,
                    name: "eth0".to_owned(),
                    mac: Some(mac_text(k)),
                    duid: None,
                    client_id: None,
                    tags: BTreeSet::new(),
                    custom: BTreeMap::new(),
                    description: None,
                }],
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            IpamCommand::CreateAddress(AddressInput {
                id: Some(address),
                vrf: None,
                ip: addr.parse().expect("ip"),
                status: None,
                interface: Some(interface),
                dns_name: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
        ])
        .await;
        address
    }

    /// The image the `dhcp` role builds from the rows now.
    async fn image(&self) -> ConfigImage {
        let view = self
            .store
            .read(tenko_store::ReadConsistency::Local)
            .await
            .expect("view");
        image::build(&load::data(view.as_ref(), false).expect("data")).image
    }
}

/// One server: an image, its lease table and its offers.
struct Server {
    image: ConfigImage,
    leases: MemLeaseTable,
    offers: OfferTable,
    settings: EngineSettings,
    guard: Guard,
}

impl Server {
    fn new(image: ConfigImage) -> Self {
        Self {
            image,
            leases: MemLeaseTable::default(),
            offers: OfferTable::with_capacity(64),
            settings: EngineSettings::default(),
            guard: Guard::new(DhcpProfile::Lab),
        }
    }

    fn vrf(&self) -> VrfId {
        self.image.select(ip("192.0.2.1")).expect("the scope").vrf
    }

    fn run(&self, ask: &Ask, now: Timestamp, scratch: &mut Scratch) -> Answer {
        let bytes = ask.bytes();
        let ctx = Context {
            image: &self.image,
            leases: &self.leases,
            offers: &self.offers,
            ownership: &SingleNode,
            allocator: &HashedAllocator,
            settings: &self.settings,
            guard: &self.guard,
            accepting: true,
            now,
        };
        engine::handle(
            &ctx,
            &Received {
                bytes: &bytes,
                source: source_of(&bytes),
                local: SERVER,
                mode: ListenMode::Relay,
            },
            scratch,
        )
    }

    /// The lease path's commit: the batch is built against the table's row, and applied.
    fn commit(&mut self, change: &PendingChange, now: Timestamp) -> Result<(), BuildError> {
        let previous = self.leases.lease(change.vrf, change.addr);
        let built = batch::build(change, NodeId(1), previous.as_ref(), |_| Vec::new(), now)?;
        self.leases.apply(built.lease);
        Ok(())
    }

    /// The end of the lease at `addr`.
    fn ends(&self, addr: Ipv4Addr) -> Timestamp {
        self.leases.lease(self.vrf(), addr).expect("a lease").ends
    }
}

/// The reply's type and `yiaddr`, if the engine answers.
fn reply(answer: &Answer, scratch: &Scratch) -> Option<(MessageType, Ipv4Addr)> {
    let (Action::Reply { len, .. } | Action::CommitThenReply { len, .. }) = answer.action else {
        return None;
    };
    let message = Message::parse(&scratch.reply[..len]).expect("the reply parses");
    Some((message.message_type().expect("53")?, message.yiaddr()))
}

fn discover(k: u8, requested: Option<&str>) -> Ask {
    Ask {
        requested: requested.map(ip),
        ..Ask::new(MessageType::Discover, k)
    }
}

fn select(k: u8, addr: Ipv4Addr) -> Ask {
    Ask {
        requested: Some(addr),
        server_id: Some(SERVER),
        ..Ask::new(MessageType::Request, k)
    }
}

fn renew(k: u8, addr: Ipv4Addr) -> Ask {
    Ask {
        giaddr: None,
        ciaddr: Some(addr),
        ..Ask::new(MessageType::Request, k)
    }
}

/// DISCOVER and REQUEST of client `k` at `now`: the address committed, if any.
fn dora(
    server: &mut Server,
    k: u8,
    requested: Option<&str>,
    now: Timestamp,
    scratch: &mut Scratch,
) -> Option<Ipv4Addr> {
    let answer = server.run(&discover(k, requested), now, scratch);
    let (MessageType::Offer, offered) = reply(&answer, scratch)? else {
        return None;
    };
    let answer = server.run(&select(k, offered), now, scratch);
    assert_eq!(reply(&answer, scratch), Some((MessageType::Ack, offered)));
    let change = scratch.change.clone();
    server.commit(&change, now).expect("the commit");
    Some(offered)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // The four cases, one after the other on one set of rows.
async fn a_reserved_address_inside_a_pool_goes_to_its_client_only() {
    let (rows, reserved) = Rows::new().await;
    let mut scratch = Scratch::new();
    let reserved_ip = ip("192.0.2.101");

    // (a) The reserved client is offline: eight clients walk the pool of four and get the
    // three others; the fourth address stays free for its client, who gets it.
    let mut server = Server::new(rows.image().await);
    let granted: BTreeSet<Ipv4Addr> = (0x30..0x38)
        .filter_map(|k| dora(&mut server, k, None, at(0), &mut scratch))
        .collect();
    assert_eq!(
        granted,
        BTreeSet::from([ip("192.0.2.100"), ip("192.0.2.102"), ip("192.0.2.103")])
    );
    assert_eq!(
        dora(&mut server, 0x20, None, at(1), &mut scratch),
        Some(reserved_ip)
    );

    // (b) Another client asks for it: offered another address; its SELECTING REQUEST for it,
    // without any lease, is NAKed.
    let server = Server::new(rows.image().await);
    let answer = server.run(&discover(0x40, Some("192.0.2.101")), at(0), &mut scratch);
    let (kind, offered) = reply(&answer, &scratch).expect("an offer");
    assert_eq!(kind, MessageType::Offer);
    assert_ne!(offered, reserved_ip);
    let answer = server.run(&select(0x43, reserved_ip), at(10), &mut scratch);
    assert_eq!(
        reply(&answer, &scratch).map(|r| r.0),
        Some(MessageType::Nak)
    );

    // (c) A person reserves .102 for client :21 while client :50 holds it. Until :50's lease
    // ends, :21 is served from the pool like a dynamic client: it renews the address it holds,
    // and as a new device (a second server, where it has no lease) it gets a pool address.
    // :50's renewal is NAKed (the scope is authoritative; a scope that is not ignores it), so
    // its lease is not extended, and its DISCOVER is not offered .102. Once that lease has
    // ended, :21's next renewal is NAKed and its DISCOVER gets .102.
    let held = ip("192.0.2.102");
    let mut server = Server::new(rows.image().await);
    let mut fresh = Server::new(rows.image().await);
    for each in [&mut server, &mut fresh] {
        assert_eq!(
            dora(each, 0x50, Some("192.0.2.102"), at(0), &mut scratch),
            Some(held)
        );
    }
    let current = dora(&mut server, 0x21, None, at(0), &mut scratch).expect("a dynamic lease");
    let old_end = server.ends(held);
    rows.reserve("scanner", 0x21, "192.0.2.102").await;
    server.image = rows.image().await;
    fresh.image = rows.image().await;
    let answer = server.run(&renew(0x21, current), at(1_800), &mut scratch);
    assert_eq!(reply(&answer, &scratch), Some((MessageType::Ack, current)));
    if matches!(answer.action, Action::CommitThenReply { .. }) {
        let change = scratch.change.clone();
        server.commit(&change, at(1_800)).expect("the renewal");
    }
    let interim = dora(&mut fresh, 0x21, None, at(1_800), &mut scratch).expect("a pool address");
    assert_ne!(interim, held);
    let answer = server.run(&renew(0x50, held), at(1_800), &mut scratch);
    assert_eq!(
        reply(&answer, &scratch).map(|r| r.0),
        Some(MessageType::Nak)
    );
    assert_eq!(server.ends(held), old_end, "the old lease is not extended");
    let answer = server.run(
        &discover(0x50, Some("192.0.2.102")),
        at(1_800),
        &mut scratch,
    );
    assert_ne!(reply(&answer, &scratch).map(|r| r.1), Some(held));
    let after = at(3_601);
    assert!(old_end < after);
    let answer = server.run(&renew(0x21, current), after, &mut scratch);
    assert_eq!(
        reply(&answer, &scratch).map(|r| r.0),
        Some(MessageType::Nak)
    );
    assert_eq!(
        dora(&mut server, 0x21, None, after, &mut scratch),
        Some(held)
    );
    assert_eq!(
        dora(&mut fresh, 0x21, None, after, &mut scratch),
        Some(held)
    );

    // (d) The reservation of .101 is deleted while its client :20 holds a lease: :20 renews
    // it, another client is not offered it until that lease ends, and then is.
    let mut server = Server::new(rows.image().await);
    assert_eq!(
        dora(&mut server, 0x20, None, at(0), &mut scratch),
        Some(reserved_ip)
    );
    rows.write(vec![IpamCommand::Delete {
        object: reserved.into(),
        expected: None,
        cascade: false,
    }])
    .await;
    server.image = rows.image().await;
    let answer = server.run(&renew(0x20, reserved_ip), at(1_800), &mut scratch);
    assert_eq!(
        reply(&answer, &scratch),
        Some((MessageType::Ack, reserved_ip))
    );
    if matches!(answer.action, Action::CommitThenReply { .. }) {
        let change = scratch.change.clone();
        server.commit(&change, at(1_800)).expect("the renewal");
    }
    let end = server.ends(reserved_ip);
    let answer = server.run(
        &discover(0x41, Some("192.0.2.101")),
        at(1_801),
        &mut scratch,
    );
    assert_ne!(reply(&answer, &scratch).map(|r| r.1), Some(reserved_ip));
    let past = end
        .checked_add(std::time::Duration::from_secs(1))
        .expect("a time");
    let answer = server.run(&discover(0x42, Some("192.0.2.101")), past, &mut scratch);
    assert_eq!(
        reply(&answer, &scratch),
        Some((MessageType::Offer, reserved_ip))
    );
}
