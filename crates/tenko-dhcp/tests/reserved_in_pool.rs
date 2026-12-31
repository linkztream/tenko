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

mod engine6_world;
mod engine_world;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use engine_world::{Ask, SERVER, at, ip, mac, source_of};
use serde_json::{Value, json};
use tenko_core::{
    AddressId, HostId, InterfaceId, NodeId, PrefixId, Principal, RequestCtx, SessionId, Timestamp,
    UserId, VrfId,
    dhcp::{
        BindingState, LeaseEvent, LeaseEventKind, LeaseTimes, lease::MAX_IDENTITY, write_identity,
    },
    ipam::{AssignmentMode, RangeRole},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    allocator::SingleNode,
    config::{
        ConfigService, image, load,
        scopes::{NewScope, ScopeChange},
    },
    guard::{DhcpProfile, Guard},
    image::ConfigImage,
    lease::{
        LeaseTable, MemLeaseTable, PendingChange,
        batch::{self, BuildError},
    },
    v4::{
        Message, MessageType,
        engine::{
            self, Action, Answer, Context, EngineSettings, HashedAllocator, IgnoreReason,
            ListenMode, OfferTable, Received, Scratch,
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

/// An authoritative scope with one-hour leases, switched on.
fn new_scope(prefix: PrefixId) -> NewScope {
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
    }
}

/// The rows: `192.0.2.0/24` with the four-address pool .100 to .103, an authoritative scope
/// with one-hour leases, and the address of client :20 reserved by its MAC address at .101,
/// inside the pool. With `shared`, a second link `203.0.113.0/24` (pool .100 to .103) shares
/// one network with it.
struct Rows {
    store: Arc<dyn Store>,
    ipam: Arc<IpamService>,
}

impl Rows {
    async fn new(shared: bool) -> (Self, AddressId) {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        let rows = Self { store, ipam };
        let config = ConfigService::with_direct_jobs(Arc::clone(&rows.store));
        let network = if shared {
            let (network, _) = config
                .create_shared_network(&person(), "site".to_owned(), None, None)
                .await
                .expect("a shared network");
            Some(network.id)
        } else {
            None
        };
        let links = [("192.0.2.0/24", "192.0.2"), ("203.0.113.0/24", "203.0.113")];
        for (cidr, net) in &links[..=usize::from(shared)] {
            let prefix = PrefixId::generate();
            rows.write(vec![
                IpamCommand::CreatePrefix(PrefixInput {
                    id: Some(prefix),
                    vrf: None,
                    cidr: cidr.parse().expect("cidr"),
                    role: None,
                    status: None,
                    vlan: None,
                    site: None,
                    alarm: None,
                    alloc: None,
                    dns_reverse: None,
                    tags: BTreeSet::new(),
                    custom: BTreeMap::new(),
                    description: None,
                }),
                IpamCommand::CreateRange(RangeInput {
                    id: None,
                    prefix,
                    first: format!("{net}.100").parse().expect("ip"),
                    last: format!("{net}.103").parse().expect("ip"),
                    role: RangeRole::DhcpPool,
                    status: None,
                    lease_secs: None,
                    delegated_len: None,
                    tags: BTreeSet::new(),
                    custom: BTreeMap::new(),
                    description: None,
                }),
            ])
            .await;
            config
                .create_scope(
                    &person(),
                    NewScope {
                        shared_network: network,
                        ..new_scope(prefix)
                    },
                    true,
                )
                .await
                .expect("scope");
        }
        let reserved = rows.reserve("printer", 0x20, "192.0.2.101", None).await;
        (rows, reserved)
    }

    async fn write(&self, commands: Vec<IpamCommand>) {
        self.ipam
            .execute(&commands, &person(), &PlanOptions::default())
            .await
            .expect("a person's write");
    }

    /// A reserved host with client `k`'s MAC address, `client_id` and the address `addr`.
    async fn reserve(
        &self,
        name: &str,
        k: u8,
        addr: &str,
        client_id: Option<Vec<u8>>,
    ) -> AddressId {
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
                    client_id: client_id.map(HexBytes),
                    windows_key: None,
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
    /// The history events of the rows the commits ended.
    ended: Vec<LeaseEvent>,
    offers: OfferTable,
    settings: EngineSettings,
    guard: Guard,
}

impl Server {
    fn new(image: ConfigImage) -> Self {
        Self {
            image,
            leases: MemLeaseTable::default(),
            ended: Vec::new(),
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

    /// The lease path's commit: the batch is built against the table's row and, as the
    /// committer does, ends the client's other active rows in the scope; all are applied.
    fn commit(&mut self, change: &PendingChange, now: Timestamp) -> Result<(), BuildError> {
        let previous = self.leases.lease(change.vrf, change.addr);
        let ended = batch::end_other(change, self.leases.rows().values(), NodeId(1));
        let built = batch::build(change, NodeId(1), previous.as_ref(), |_| Vec::new(), now)?;
        for (row, event) in ended {
            self.leases.apply(row);
            self.ended.push(event);
        }
        self.leases.apply(built.lease);
        Ok(())
    }

    /// The identity of the row at `addr`.
    fn holder(&self, addr: Ipv4Addr) -> Vec<u8> {
        let row = self.leases.lease(self.vrf(), addr).expect("a row");
        row.client.identity()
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
    let requested = requested.map(ip);
    let shape = |ask: Ask| Ask {
        requested: ask.requested.or(requested),
        ..ask
    };
    dora_with(server, k, &shape, now, scratch)
}

/// DISCOVER and REQUEST of client `k` at `now`, each shaped by `shape`: the address
/// committed, if any.
fn dora_with(
    server: &mut Server,
    k: u8,
    shape: &dyn Fn(Ask) -> Ask,
    now: Timestamp,
    scratch: &mut Scratch,
) -> Option<Ipv4Addr> {
    let answer = server.run(&shape(Ask::new(MessageType::Discover, k)), now, scratch);
    let (MessageType::Offer, offered) = reply(&answer, scratch)? else {
        return None;
    };
    let answer = server.run(&shape(select(k, offered)), now, scratch);
    assert_eq!(reply(&answer, scratch), Some((MessageType::Ack, offered)));
    let change = scratch.change.clone();
    server.commit(&change, now).expect("the commit");
    Some(offered)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // The four cases, one after the other on one set of rows.
async fn a_reserved_address_inside_a_pool_goes_to_its_client_only() {
    let (rows, reserved) = Rows::new(false).await;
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
    rows.reserve("scanner", 0x21, "192.0.2.102", None).await;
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
    // The NAK wrote nothing; the grant of .102 ends the pool lease in the same commit, so
    // :21 holds one bound row, its MAC address counts one binding, and the pool address has
    // an expired history row at the grant's time.
    let vrf = server.vrf();
    let pool = server.leases.lease(vrf, current).expect("the pool row");
    assert_eq!(
        (pool.state, pool.ends, pool.cltt),
        (BindingState::Expired, after, at(1_800))
    );
    let identity = server.holder(held);
    let scope = pool.scope;
    let bound: Vec<Ipv4Addr> = server
        .leases
        .rows()
        .values()
        .filter(|lease| lease.client.identity() == identity && lease.is_bound(after))
        .map(|lease| lease.addr)
        .collect();
    assert_eq!(bound, vec![held]);
    assert_eq!(server.leases.mac_bindings(scope, mac(0x21)), 1);
    let ended: Vec<_> = server
        .ended
        .iter()
        .map(|event| (event.kind, event.addr, event.at))
        .collect();
    assert_eq!(ended, vec![(LeaseEventKind::Expired, current, after)]);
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

/// The identity forms of one machine: a network boot without option 61, the operating system
/// with option 61 of type 1 and its MAC address, and one with a DUID-style option 61 (RFC 4361
/// section 6.1: type 255, an IAID and a DUID-LL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Boot,
    Os,
    Duid,
}

const FORMS: [Form; 3] = [Form::Boot, Form::Os, Form::Duid];

impl Form {
    /// Option 61 of client `k` in this form.
    fn id(self, k: u8) -> Option<Vec<u8>> {
        match self {
            Self::Boot => None,
            Self::Os => Some([&[1][..], &mac(k)].concat()),
            Self::Duid => Some([&[0xff, 0, 0, 0, 1, 0, 3, 0, 1][..], &mac(k)].concat()),
        }
    }

    /// `ask` in this form.
    fn shape(self, ask: Ask) -> Ask {
        Ask {
            with_id: false,
            id: self.id(ask.client),
            ..ask
        }
    }

    /// The identity of client `k` in this form.
    fn identity(self, k: u8) -> Vec<u8> {
        let mut out = [0u8; MAX_IDENTITY];
        let len = write_identity(1, &mac(k), self.id(k).as_deref(), &mut out);
        out[..len].to_vec()
    }
}

/// A machine reserved by its MAC address keeps its address when it changes its identity
/// form, in every order (a network boot, then the operating system; the reverse; a DUID-style
/// identifier), relayed, inside the offer the first form holds and after it: the new form's
/// commit replaces the row, and the old form's index entry goes with it.
#[tokio::test]
async fn a_reservation_by_mac_follows_its_machine_across_identity_forms() {
    let (rows, _) = Rows::new(false).await;
    let image = rows.image().await;
    let mut scratch = Scratch::new();
    let reserved = ip("192.0.2.101");
    for old in FORMS {
        for new in FORMS.into_iter().filter(|new| *new != old) {
            for later in [1, 30] {
                let mut server = Server::new(image.clone());
                let first = dora_with(
                    &mut server,
                    0x20,
                    &|ask| old.shape(ask),
                    at(0),
                    &mut scratch,
                );
                assert_eq!(first, Some(reserved));
                let next = dora_with(
                    &mut server,
                    0x20,
                    &|ask| new.shape(ask),
                    at(later),
                    &mut scratch,
                );
                assert_eq!(next, Some(reserved), "{old:?}, then {new:?} at {later}");
                assert_eq!(server.holder(reserved), new.identity(0x20));
                let scope = server
                    .image
                    .select(ip("192.0.2.1"))
                    .expect("the scope")
                    .prefix;
                assert!(
                    server
                        .leases
                        .by_client(scope, &old.identity(0x20))
                        .is_none()
                );
            }
        }
    }
}

/// After a takeover the old form's REBIND takes the row back, and the new form's INIT-REBOOT
/// takes it again: both are acknowledged, as in a dual boot. The old form's unicast RENEW
/// routed from another network, without a row of its own, waits for that REBIND.
#[tokio::test]
async fn the_other_form_takes_the_reserved_address_back() {
    let (rows, _) = Rows::new(false).await;
    let mut server = Server::new(rows.image().await);
    let mut scratch = Scratch::new();
    let reserved = ip("192.0.2.101");
    for (form, secs) in [(Form::Boot, 0), (Form::Os, 30)] {
        let got = dora_with(
            &mut server,
            0x20,
            &|ask| form.shape(ask),
            at(secs),
            &mut scratch,
        );
        assert_eq!(got, Some(reserved));
    }
    let answer = server.run(
        &Form::Boot.shape(renew(0x20, reserved)),
        at(60),
        &mut scratch,
    );
    assert_eq!(answer.action, Action::Ignore(IgnoreReason::NoRecord));
    let rebind = Ask {
        ciaddr: Some(reserved),
        ..Ask::new(MessageType::Request, 0x20)
    };
    let reboot = Ask {
        requested: Some(reserved),
        ..Ask::new(MessageType::Request, 0x20)
    };
    for (form, ask, now) in [(Form::Boot, rebind, at(60)), (Form::Os, reboot, at(90))] {
        let answer = server.run(&form.shape(ask), now, &mut scratch);
        assert_eq!(
            reply(&answer, &scratch),
            Some((MessageType::Ack, reserved)),
            "{form:?}"
        );
        let change = scratch.change.clone();
        server.commit(&change, now).expect("the takeover back");
        assert_eq!(server.holder(reserved), form.identity(0x20));
    }
}

/// The rule holds at the reserved address only, and for the reserved MAC address only: pool
/// leases are never merged by MAC; option 61 alone (another MAC sending the reserved one in
/// it) gets nothing; a row of another MAC keeps the reserved address from every form; and a
/// reservation by client identifier is not touched by the rule.
#[tokio::test]
async fn the_rule_holds_only_at_the_reserved_address_and_for_its_mac() {
    let (rows, _) = Rows::new(false).await;
    let mut scratch = Scratch::new();
    let reserved = ip("192.0.2.101");
    let mut server = Server::new(rows.image().await);
    let boot = |ask| Form::Boot.shape(ask);
    let pool = dora_with(&mut server, 0x30, &boot, at(0), &mut scratch).expect("a pool address");
    let asked = Form::Os.shape(discover(0x30, Some(&pool.to_string())));
    let answer = server.run(&asked, at(1), &mut scratch);
    let (_, offered) = reply(&answer, &scratch).expect("an offer");
    assert_ne!(offered, pool, "pool leases");
    let spoof = Ask {
        id: Form::Os.id(0x20),
        ..discover(0x50, Some("192.0.2.101"))
    };
    let answer = server.run(&spoof, at(2), &mut scratch);
    let (_, offered) = reply(&answer, &scratch).expect("an offer");
    assert_ne!(offered, reserved);

    // :50 holds .102 and :22's boot form holds .103 before .102 is reserved for :21's MAC and
    // .103 for :22's client identifier: no form of :21, and not :22's operating system, gets
    // them while those rows last.
    let mut server = Server::new(rows.image().await);
    assert_eq!(
        dora(&mut server, 0x50, Some("192.0.2.102"), at(0), &mut scratch),
        Some(ip("192.0.2.102"))
    );
    let asked = |ask: Ask| {
        Form::Boot.shape(Ask {
            requested: ask.requested.or(Some(ip("192.0.2.103"))),
            ..ask
        })
    };
    assert_eq!(
        dora_with(&mut server, 0x22, &asked, at(0), &mut scratch),
        Some(ip("192.0.2.103"))
    );
    rows.reserve("scanner", 0x21, "192.0.2.102", None).await;
    rows.reserve("camera", 0x22, "192.0.2.103", Form::Os.id(0x22))
        .await;
    server.image = rows.image().await;
    let asks = FORMS
        .map(|form| form.shape(discover(0x21, None)))
        .into_iter()
        .chain([Form::Os.shape(discover(0x22, None))]);
    for ask in asks {
        let answer = server.run(&ask, at(20), &mut scratch);
        let offered = reply(&answer, &scratch).map(|r| r.1);
        assert!(
            ![ip("192.0.2.102"), ip("192.0.2.103")]
                .map(Some)
                .contains(&offered),
            "{:?} {:?}",
            ask.client,
            ask.id
        );
    }
}

/// A DECLINE row at the reserved address belongs to no MAC and keeps it from every form until
/// its hold ends; a conflict mark that carries the reserved MAC is that machine's, and its
/// commit replaces it.
#[tokio::test]
async fn a_declined_address_blocks_every_form_and_a_conflict_mark_of_the_mac_does_not() {
    let (rows, _) = Rows::new(false).await;
    let mut scratch = Scratch::new();
    let reserved = ip("192.0.2.101");
    let mut server = Server::new(rows.image().await);
    let boot = |ask| Form::Boot.shape(ask);
    let got = dora_with(&mut server, 0x20, &boot, at(0), &mut scratch);
    assert_eq!(got, Some(reserved));
    let decline = Ask {
        requested: Some(reserved),
        server_id: Some(SERVER),
        ..Ask::new(MessageType::Decline, 0x20)
    };
    let answer = server.run(&Form::Boot.shape(decline), at(1), &mut scratch);
    assert_eq!(answer.action, Action::Commit);
    let change = scratch.change.clone();
    server.commit(&change, at(1)).expect("the decline");
    for form in FORMS {
        let answer = server.run(&form.shape(discover(0x20, None)), at(20), &mut scratch);
        let (_, offered) = reply(&answer, &scratch).expect("an offer");
        assert_ne!(offered, reserved, "{form:?}");
    }

    let mut server = Server::new(rows.image().await);
    let scope = server
        .image
        .select(ip("192.0.2.1"))
        .expect("the scope")
        .prefix;
    let mark = PendingChange::new(
        LeaseEventKind::Conflict,
        server.vrf(),
        scope,
        reserved,
        1,
        &mac(0x20),
        None,
        BindingState::Abandoned,
        at(0),
        at(86_400),
    );
    server.leases.apply(mark.to_lease(NodeId(1), None));
    let os = |ask| Form::Os.shape(ask);
    let got = dora_with(&mut server, 0x20, &os, at(1), &mut scratch);
    assert_eq!(got, Some(reserved));
}

/// In a shared network the takeover reads the row in the reservation's own scope: the
/// operating system relayed from the other link takes the boot form's row there.
#[tokio::test]
async fn a_takeover_works_from_another_link_of_the_shared_network() {
    let (rows, _) = Rows::new(true).await;
    let mut server = Server::new(rows.image().await);
    let mut scratch = Scratch::new();
    let reserved = ip("192.0.2.101");
    let boot = |ask| Form::Boot.shape(ask);
    let got = dora_with(&mut server, 0x20, &boot, at(0), &mut scratch);
    assert_eq!(got, Some(reserved));
    let other_link = |ask| Ask {
        giaddr: Some(ip("203.0.113.1")),
        ..Form::Os.shape(ask)
    };
    let got = dora_with(&mut server, 0x20, &other_link, at(30), &mut scratch);
    assert_eq!(got, Some(reserved));
    assert_eq!(server.holder(reserved), Form::Os.identity(0x20));
}

/// T17, a scope that is not authoritative, after case (c) of an authoritative one: the server
/// refuses nobody aloud. :50's renewal of the address reserved for :21 gets no answer; once :50
/// asks anew its old row ends at once. :21 keeps its own address until its own lease ends, and
/// then gets the reserved one.
#[tokio::test]
async fn t17_in_a_scope_that_is_not_authoritative_the_new_device_waits_for_its_own_lease() {
    let (rows, _) = Rows::new(false).await;
    let mut scratch = Scratch::new();
    let held = ip("192.0.2.102");
    let quiet = ScopeChange {
        authoritative: Some(false),
        ..ScopeChange::default()
    };
    let scope = rows.image().await.select(held).expect("the scope").prefix;
    (ConfigService::with_direct_jobs(Arc::clone(&rows.store)))
        .update_scope(&person(), scope, quiet, None, true)
        .await
        .expect("the scope");
    let mut server = Server::new(rows.image().await);
    let old = dora(&mut server, 0x50, Some("192.0.2.102"), at(0), &mut scratch);
    assert_eq!(old, Some(held));
    let own = dora(&mut server, 0x21, None, at(900), &mut scratch).expect("a pool address");
    rows.reserve("scanner", 0x21, "192.0.2.102", None).await;
    server.image = rows.image().await;

    let answer = server.run(&renew(0x50, held), at(1_800), &mut scratch);
    assert_eq!(reply(&answer, &scratch), None, "no NAK");
    let anew = dora(&mut server, 0x50, None, at(1_900), &mut scratch).expect("another address");
    assert_ne!(anew, held);
    let row = server
        .leases
        .lease(server.vrf(), held)
        .expect("the old row");
    assert_eq!((row.state, row.ends), (BindingState::Expired, at(1_900)));

    let answer = server.run(&renew(0x21, own), at(2_700), &mut scratch);
    assert_eq!(reply(&answer, &scratch), None, "neither an ACK nor a NAK");
    assert_eq!(server.ends(own), at(900 + 3_600), "its own lease runs out");
    let next = dora(&mut server, 0x21, None, at(4_501), &mut scratch);
    assert_eq!(next, Some(held));
}

/// Issue 236: a device has two addresses reserved in one network. DHCP gives it the one that the
/// warning of IPAM names, whichever was saved first, and the other one once that one is removed.
#[tokio::test]
async fn the_device_gets_the_address_that_the_warning_of_a_second_one_names() {
    let mut scratch = Scratch::new();
    for (six, newer_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let (rows, _) = Rows::new(false).await;
        let config = ConfigService::with_direct_jobs(Arc::clone(&rows.store));
        let commands =
            |list: Value| -> Vec<IpamCommand> { serde_json::from_value(list).expect("commands") };
        let mut ips = ["192.0.2.102", "192.0.2.103"];
        if six {
            ips = ["2001:db8:1::102", "2001:db8:1::103"];
            let prefix = PrefixId::generate();
            let network = json!([{ "op": "create_prefix", "args": { "id": prefix, "cidr": "2001:db8:1::/64" } }]);
            rows.write(commands(network)).await;
            let (cx, scope) = (person(), new_scope(prefix));
            let made = config.create_scope(&cx, scope, true).await;
            made.expect("the scope");
        }
        let interface = InterfaceId::generate();
        let mut ids = [(); 2].map(|()| AddressId::generate());
        ids.sort_unstable();
        if newer_first {
            ids.reverse();
        }
        let address = |n: usize| {
            json!({ "op": "create_address",
                "args": { "id": ids[n], "ip": ips[n], "interface": interface } })
        };
        let first = json!([
            { "op": "create_host", "args": { "name": "camera", "mode": "reserved",
                "interfaces": [{ "id": interface, "name": "eth0", "mac": mac_text(0x21) }] } },
            address(0),
        ]);
        rows.write(commands(first)).await;
        let second = commands(json!([address(1)]));
        let options = PlanOptions::default();
        let saved = rows.ipam.execute(&second, &person(), &options).await;
        let told = saved.expect("saved").warnings;
        let told = told.iter().find(|w| w.code == "dhcp.reservation.duplicate");
        let told = &told.expect("the warning").params;

        let mut server = Server::new(rows.image().await);
        let given = |server: &mut Server, now, scratch: &mut Scratch| {
            if six {
                let mut kept = server.image.v6().reservations().iter();
                return kept.next().map(|kept| kept.addr.to_string());
            }
            dora(server, 0x21, None, at(now), scratch).map(|addr| addr.to_string())
        };
        let first = given(&mut server, 0, &mut scratch);
        assert_eq!(first.as_ref(), Some(&told["gets"]));
        let n = usize::from(told["gets"] == ips[1]);
        let remove = json!([{ "op": "delete",
            "args": { "object": { "kind": "address", "id": ids[n] }, "cascade": false } }]);
        rows.write(commands(remove)).await;
        server.image = rows.image().await;
        if !six {
            let renewal = server.run(&renew(0x21, ip(&told["gets"])), at(1_800), &mut scratch);
            let refused = reply(&renewal, &scratch).map(|reply| reply.0);
            assert_eq!(refused, Some(MessageType::Nak));
        }
        let then = given(&mut server, 1_800, &mut scratch);
        assert_eq!(then.as_ref(), Some(&told["ip"]));
    }
}

/// T17, DHCPv6: the old device leaves at its renewal, with another address and lifetime 0 on
/// this one; the new device gets it at its first renewal after the old lease's end.
#[test]
fn t17_in_dhcpv6_the_new_device_gets_the_address_after_the_old_lease_ends() {
    use engine6_world::{SERVER_DUID, World6, addresses, client_options, ia_na, message, relay1};
    use tenko_dhcp::v6::{MessageType as Type, code, image::Reservation6Key};
    let ask = |world: &mut World6, kind: Type, duid: &[u8], addr| {
        let bytes = message(kind, 7, |b| {
            client_options(b, duid);
            if kind != Type::Solicit {
                b.option(code::SERVERID, &SERVER_DUID).expect("server id");
            }
            ia_na(b, 1, addr);
        });
        let (_, reply) = world.exchange(&relay1(&bytes));
        // The addresses with their valid lifetimes, 4,000 s for a granted one.
        let got = addresses(&reply.expect("a reply")).into_iter();
        got.map(|(_, addr, _, valid)| (addr, valid))
            .collect::<BTreeMap<_, _>>()
    };
    let mut world = World6::new();
    let start = world.now;
    let after = |secs| {
        start
            .checked_add(std::time::Duration::from_secs(secs))
            .expect("a time")
    };
    let [old, new] = [0x50, 0x21].map(|k| engine6_world::duid_ll(mac(k)));
    let [held, own] = [&old, &new].map(|duid| {
        let offered = ask(&mut world, Type::Solicit, duid, None)
            .into_keys()
            .next();
        let granted = ask(&mut world, Type::Request, duid, offered);
        assert_eq!(
            granted.into_iter().next(),
            offered.map(|addr| (addr, 4_000))
        );
        offered.expect("an address")
    });
    let (one, two) = (world.prefix1, world.prefix2);
    let key = Reservation6Key::Duid(new.clone());
    world.image = engine6_world::image(one, two, |_, _, reservations| {
        reservations.push(engine6_world::reservation(one, &held.to_string(), key));
    });

    world.now = after(2_000);
    let got = ask(&mut world, Type::Renew, &old, Some(held));
    assert_eq!(got.get(&held), Some(&0), "{got:?}");
    assert_eq!(
        got.values().filter(|valid| **valid == 4_000).count(),
        1,
        "{got:?}"
    );
    let got = ask(&mut world, Type::Renew, &new, Some(own));
    assert_eq!(
        got,
        BTreeMap::from([(own, 4_000)]),
        "the old lease still runs"
    );
    world.now = after(4_001);
    let got = ask(&mut world, Type::Renew, &new, Some(own));
    assert_eq!(got, BTreeMap::from([(own, 0), (held, 4_000)]));
}
