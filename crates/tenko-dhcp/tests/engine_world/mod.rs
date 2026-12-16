//! The world of the engine tests (WP7.3): one configuration image, a lease table, the offers
//! held and a request builder, shared by `tests/engine.rs` and `tests/engine_corpus.rs`.
//!
//! The image: scope A `192.0.2.0/24` (relayed through 192.0.2.1, authoritative, pool .100
//! to .199 with .100 to .104 excluded, a reservation of 192.0.2.20 for MAC :20 with host
//! options, 32 classless routes so that option 121 is split), scope B `198.51.100.0/24`
//! (the listener's link, 198.51.100.10), scope C `203.0.113.0/24` (not authoritative, for
//! link selection and option 118), and a deny filter for MAC :66. The table: client :10
//! holds 192.0.2.110 for another hour. Documentation addresses (RFC 5737) and MACs (RFC
//! 7042) only.

#![allow(dead_code, reason = "each test binary uses a part of the world")]

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use ipnet::Ipv4Net;
use tenko_core::{
    HostId, InterfaceId, NodeId, PrefixId, RangeId, Revision, Timestamp, VrfId,
    dhcp::{
        BindingState, DdnsPolicy, Filter, FilterId, FilterKind, LeaseEventKind, LeaseTimes,
        MacPattern, OptionValue,
    },
    ipam::Stamp,
    principal::{Principal, SystemComponent},
};
use tenko_dhcp::{
    allocator::SingleNode,
    guard::{DhcpProfile, Guard},
    image::{ConfigImage, ImageBuilder, PoolImage, ReservationImage, ScopeImage},
    lease::{LeaseTable, MemLeaseTable, PendingChange},
    v4::{
        BOOTREQUEST, MessageBuilder, MessageType, Route, code, encode_classless_routes,
        engine::{
            self, Answer, Context, EngineSettings, HashedAllocator, ListenMode, OfferTable,
            Received, Scratch,
        },
    },
};

/// The listener's address and the server identifier.
pub const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
/// The relay agent.
pub const RELAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// The time of the tests.
pub fn t0() -> Timestamp {
    "2026-10-22T12:00:00Z".parse().expect("time")
}

/// `t0` plus `secs`.
pub fn at(secs: u64) -> Timestamp {
    t0().checked_add(Duration::from_secs(secs)).expect("time")
}

/// The MAC of client `k`.
pub fn mac(k: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, k]
}

/// The identity of client `k` when it sends option 61 of type 1 with its MAC.
pub fn identity_with_id(k: u8) -> Vec<u8> {
    let mut out = vec![1, 1];
    out.extend(mac(k));
    out
}

/// An address of a network.
pub fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("an address")
}

fn net(text: &str) -> Ipv4Net {
    text.parse().expect("a network")
}

fn stamp() -> Stamp {
    Stamp::new(t0(), Principal::system(SystemComponent::Dhcp))
}

/// The world.
pub struct World {
    /// The image.
    pub image: ConfigImage,
    /// The leases.
    pub leases: MemLeaseTable,
    /// The offers.
    pub offers: OfferTable,
    /// The settings.
    pub settings: EngineSettings,
    /// Whether the store accepts writes.
    pub accepting: bool,
    /// The VRF of every scope.
    pub vrf: VrfId,
    /// The node's protections: Lab by default, so that every sender is a trusted relay as
    /// before the relay list existed; the relay tests change the profile or the image.
    pub guard: Guard,
}

fn scope(
    prefix: PrefixId,
    vrf: VrfId,
    network: &str,
    pool: (u8, u8),
    authoritative: bool,
    options: Vec<OptionValue>,
) -> ScopeImage {
    let network = net(network);
    let [a, b, c, _] = network.network().octets();
    ScopeImage {
        prefix,
        revision: Revision::ZERO,
        vrf,
        network,
        authoritative,
        restricted: false,
        server_id: None,
        lease: LeaseTimes::default(),
        shared_network: None,
        pools: vec![PoolImage {
            range: RangeId::generate(),
            first: Ipv4Addr::new(a, b, c, pool.0),
            last: Ipv4Addr::new(a, b, c, pool.1),
            lease: LeaseTimes::default(),
            classes: Vec::new(),
            options: Vec::new(),
        }],
        excluded: Vec::new(),
        options,
        classes: Vec::new(),
        ddns: DdnsPolicy::default(),
    }
}

/// The routes of scope A: 32 host routes, 288 octets, split into two instances.
pub fn routes() -> Vec<u8> {
    let routes: Vec<Route> = (0..32u8)
        .map(|host| Route {
            destination: Ipv4Addr::new(203, 0, 113, host),
            prefix_len: 32,
            router: RELAY,
        })
        .collect();
    let mut out = [0u8; 512];
    let len =
        encode_classless_routes(code::CLASSLESS_STATIC_ROUTES, &routes, &mut out).expect("routes");
    out[..len].to_vec()
}

/// A text option.
fn text(code: u8, value: &str) -> OptionValue {
    OptionValue::v4(code, value.as_bytes().to_vec())
}

impl World {
    /// The world of the module comment.
    pub fn new() -> Self {
        Self::moving(|_, _| Vec::new())
    }

    /// The same world with the clients of move jobs in its image (ADR 0027): `moving` gets
    /// the VRF of every scope and the prefix of scope B.
    pub fn moving(
        moving: impl FnOnce(VrfId, PrefixId) -> Vec<tenko_core::dhcp::MovingClient>,
    ) -> Self {
        Self::build(moving, None, None, false)
    }

    /// The world of the module comment with `dhcp.settings.trusted_relays` set to `relays`
    /// (none: unset; each entry as [`trusted_relay`] reads it) and the node under `profile`.
    pub fn trusting(profile: DhcpProfile, relays: Option<&[&str]>) -> Self {
        let relays: Option<Vec<tenko_core::dhcp::TrustedRelay>> =
            relays.map(|list| list.iter().map(|text| trusted_relay(text)).collect());
        let world = Self::build(|_, _| Vec::new(), relays.as_deref(), None, false);
        world.guard.set_profile(profile);
        world
    }

    /// The world of the module comment with the trusted relays of a stored setting.
    pub fn with_relays(
        profile: DhcpProfile,
        relays: Option<&[tenko_core::dhcp::TrustedRelay]>,
    ) -> Self {
        let world = Self::build(|_, _| Vec::new(), relays, None, false);
        world.guard.set_profile(profile);
        world
    }

    /// The world under `profile` with the relay trusted and `limits` stored.
    pub fn limited(profile: DhcpProfile, limits: tenko_core::dhcp::DhcpLimits) -> Self {
        let relays = vec![trusted_relay("192.0.2.1/32")];
        let world = Self::build(|_, _| Vec::new(), Some(&relays), Some(limits), false);
        world.guard.set_profile(profile);
        world
    }

    /// The world of the module comment with scope D `198.51.100.192/26` inside scope B, a
    /// network of its own behind a relay (pool .200 to .250).
    pub fn nested() -> Self {
        Self::build(|_, _| Vec::new(), None, None, true)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the world of the module comment, scope by scope"
    )]
    fn build(
        moving: impl FnOnce(VrfId, PrefixId) -> Vec<tenko_core::dhcp::MovingClient>,
        relays: Option<&[tenko_core::dhcp::TrustedRelay]>,
        limits: Option<tenko_core::dhcp::DhcpLimits>,
        nested: bool,
    ) -> Self {
        let vrf = VrfId::generate();
        let (a, b, c) = (
            PrefixId::generate(),
            PrefixId::generate(),
            PrefixId::generate(),
        );
        let mut builder = ImageBuilder::new(Revision(1));
        let mut scope_a = scope(
            a,
            vrf,
            "192.0.2.0/24",
            (100, 199),
            true,
            vec![
                OptionValue::v4(code::ROUTERS, RELAY.octets().to_vec()),
                OptionValue::v4(
                    code::DOMAIN_NAME_SERVERS,
                    vec![192, 0, 2, 53, 198, 51, 100, 53],
                ),
                text(code::DOMAIN_NAME, "example.test"),
                OptionValue::v4(code::NTP_SERVERS, vec![192, 0, 2, 123]),
                OptionValue::v4(code::INTERFACE_MTU, vec![0x05, 0xdc]),
                OptionValue::v4(code::CLASSLESS_STATIC_ROUTES, routes()),
                OptionValue::v4(
                    code::DOMAIN_SEARCH,
                    vec![
                        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0,
                    ],
                ),
            ],
        );
        scope_a.excluded = vec![(ip("192.0.2.100"), ip("192.0.2.104"))];
        builder.scope(scope_a);
        builder.scope(scope(
            b,
            vrf,
            "198.51.100.0/24",
            (100, 199),
            true,
            vec![
                OptionValue::v4(code::ROUTERS, vec![198, 51, 100, 1]),
                OptionValue::v4(code::DOMAIN_NAME_SERVERS, vec![198, 51, 100, 53]),
                text(code::DOMAIN_NAME, "example.test"),
            ],
        ));
        if nested {
            builder.scope(scope(
                PrefixId::generate(),
                vrf,
                "198.51.100.192/26",
                (200, 250),
                true,
                Vec::new(),
            ));
        }
        builder.scope(scope(
            c,
            vrf,
            "203.0.113.0/24",
            (100, 150),
            false,
            vec![OptionValue::v4(code::ROUTERS, vec![203, 0, 113, 1])],
        ));
        let reserved = builder.reservation(ReservationImage {
            scope: a,
            addr: ip("192.0.2.20"),
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity: {
                let mut out = vec![0, 1];
                out.extend(mac(0x20));
                out
            },
            options: vec![
                text(code::DOMAIN_NAME, "lab.example.test"),
                text(code::TFTP_SERVER_NAME, "tftp.example.test"),
                text(code::BOOTFILE_NAME, "boot/x64/bootfile.efi"),
            ],
        });
        assert!(reserved.is_none());
        builder.filters(vec![Filter {
            id: FilterId::generate(),
            mac: MacPattern::new("00:00:5e:00:53:66").expect("a pattern"),
            kind: FilterKind::Deny,
            note: None,
            created: stamp(),
            updated: stamp(),
        }]);
        let moving = moving(vrf, b);
        builder.moving(&moving);
        // No renewal cache: these tests commit every renewal; tests/limits.rs covers the cache.
        builder.limits(limits.unwrap_or(tenko_core::dhcp::DhcpLimits {
            renew_cache_percent: Some(0),
            ..tenko_core::dhcp::DhcpLimits::default()
        }));
        builder.relays(tenko_dhcp::relay::RelayTrust::new(relays));
        let image = builder.build();
        let mut world = Self {
            image,
            leases: MemLeaseTable::default(),
            offers: OfferTable::with_capacity(1_024),
            settings: EngineSettings::default(),
            accepting: true,
            vrf,
            guard: Guard::new(DhcpProfile::Lab),
        };
        world.lease(0x10, true, ip("192.0.2.110"), BindingState::Active, 3_600);
        world.lease(0x50, true, ip("203.0.113.120"), BindingState::Active, 3_600);
        world
    }

    // WP14.2: reservations by Windows' key, and a scope that is not authoritative.
    /// Rebuilds the image with `extra` reservations after the world's own, every scope
    /// passed through `edit` first; the classes, policies, limits and relays stay, the deny
    /// filter and the moving clients go.
    pub fn reserve(
        &mut self,
        mut edit: impl FnMut(&mut ScopeImage),
        extra: impl IntoIterator<Item = ReservationImage>,
    ) {
        let mut builder = ImageBuilder::new(self.image.revision());
        for scope in self.image.scopes() {
            let mut scope = scope.clone();
            edit(&mut scope);
            builder.scope(scope);
        }
        for reservation in self.image.reservations().iter().cloned().chain(extra) {
            assert!(
                builder.reservation(reservation).is_none(),
                "a reservation kept"
            );
        }
        builder
            .classes(self.image.classes().to_vec())
            .policies(self.image.policies().to_vec())
            .limits(self.image.limits().clone())
            .relays(self.image.relay_trust().clone());
        self.image = builder.build();
    }

    /// The scope whose network holds `addr`.
    pub fn scope_of(&self, addr: Ipv4Addr) -> &ScopeImage {
        self.image.select(addr).expect("a scope")
    }

    /// Gives client `k` (with option 61 when `with_id`) a lease of `addr` in `state`
    /// that ends `secs` after `t0`.
    pub fn lease(&mut self, k: u8, with_id: bool, addr: Ipv4Addr, state: BindingState, secs: u64) {
        let scope = self.scope_of(addr).prefix;
        let id = with_id.then(|| {
            let mut out = vec![1];
            out.extend(mac(k));
            out
        });
        let change = PendingChange::new(
            LeaseEventKind::Granted,
            self.vrf,
            scope,
            addr,
            1,
            &mac(k),
            id.as_deref(),
            state,
            t0(),
            at(secs),
        );
        self.leases.apply(change.to_lease(NodeId(1), None));
    }

    /// Runs the engine on `bytes` at `now`, arriving from `source` at the listener.
    pub fn run_from(
        &self,
        bytes: &[u8],
        source: SocketAddrV4,
        now: Timestamp,
        scratch: &mut Scratch,
    ) -> Answer {
        self.run_over(&self.leases, bytes, source, now, scratch)
    }

    /// Runs the engine on `bytes` at `now`, arriving from `source`, over the lease table
    /// `leases` in place of the world's.
    pub fn run_over(
        &self,
        leases: &dyn LeaseTable,
        bytes: &[u8],
        source: SocketAddrV4,
        now: Timestamp,
        scratch: &mut Scratch,
    ) -> Answer {
        let ctx = Context {
            image: &self.image,
            leases,
            offers: &self.offers,
            ownership: &SingleNode,
            allocator: &HashedAllocator,
            settings: &self.settings,
            guard: &self.guard,
            accepting: self.accepting,
            now,
        };
        engine::handle(
            &ctx,
            &Received {
                bytes,
                source,
                local: SERVER,
                mode: ListenMode::Relay,
            },
            scratch,
        )
    }

    /// Runs the engine on `bytes` at `now`, from the relay.
    pub fn run(&self, bytes: &[u8], now: Timestamp, scratch: &mut Scratch) -> Answer {
        self.run_from(bytes, source_of(bytes), now, scratch)
    }

    /// Applies a committed change to the table, as the server does after the commit.
    pub fn commit(&mut self, change: &PendingChange) {
        let previous = self.leases.lease(change.vrf, change.addr);
        self.leases
            .apply(change.to_lease(NodeId(1), previous.as_ref()));
    }
}

/// Where a request comes from as a client or relay sends it: a relayed one from the relay,
/// a client with an address from that address, else from `0.0.0.0`.
pub fn source_of(bytes: &[u8]) -> SocketAddrV4 {
    let Ok(message) = tenko_dhcp::v4::Message::parse(bytes) else {
        return SocketAddrV4::new(RELAY, 67);
    };
    if message.giaddr().is_unspecified() {
        SocketAddrV4::new(message.ciaddr(), 68)
    } else {
        SocketAddrV4::new(RELAY, 67)
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// A request as a table row describes it.
#[derive(Debug, Clone)]
pub struct Ask {
    /// Option 53.
    pub kind: MessageType,
    /// The client.
    pub client: u8,
    /// Option 61 of type 1 with the MAC.
    pub with_id: bool,
    /// `giaddr`.
    pub giaddr: Option<Ipv4Addr>,
    /// `ciaddr`.
    pub ciaddr: Option<Ipv4Addr>,
    /// The broadcast flag.
    pub broadcast: bool,
    /// Option 50.
    pub requested: Option<Ipv4Addr>,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
    /// Option 51.
    pub lease_secs: Option<u32>,
    /// Option 55.
    pub prl: Vec<u8>,
    /// Option 82.
    pub relay: Option<Vec<u8>>,
    /// Option 118.
    pub subnet: Option<Ipv4Addr>,
    /// Option 61 as given, in place of the one of type 1 with the MAC.
    pub id: Option<Vec<u8>>,
    /// The `chaddr`, in place of the client's MAC.
    pub chaddr: Option<[u8; 6]>,
    /// The `htype`, in place of 1 (Ethernet).
    pub htype: Option<u8>,
}

impl Ask {
    /// A relayed request of client `k` with option 61.
    pub fn new(kind: MessageType, client: u8) -> Self {
        Self {
            kind,
            client,
            with_id: true,
            giaddr: Some(RELAY),
            ciaddr: None,
            broadcast: false,
            requested: None,
            server_id: None,
            lease_secs: None,
            prl: vec![code::SUBNET_MASK, code::ROUTERS, code::DOMAIN_NAME_SERVERS],
            relay: None,
            subnet: None,
            id: None,
            chaddr: None,
            htype: None,
        }
    }

    /// The octets.
    pub fn bytes(&self) -> Vec<u8> {
        let mut buf = [0u8; 1024];
        let mut builder = MessageBuilder::new(&mut buf, 1024).expect("a builder");
        builder
            .op(BOOTREQUEST)
            .htype(self.htype.unwrap_or(1))
            .hlen(6)
            .hops(u8::from(self.giaddr.is_some()))
            .xid(0x5e00_5300 | u32::from(self.client))
            .broadcast(self.broadcast)
            .ciaddr(self.ciaddr.unwrap_or(Ipv4Addr::UNSPECIFIED))
            .giaddr(self.giaddr.unwrap_or(Ipv4Addr::UNSPECIFIED));
        builder
            .chaddr(&self.chaddr.unwrap_or(mac(self.client)))
            .expect("chaddr");
        builder.message_type(self.kind).expect("53");
        if let Some(id) = &self.id {
            builder.option(code::CLIENT_IDENTIFIER, id).expect("61");
        } else if self.with_id {
            let mut id = vec![1];
            id.extend(mac(self.client));
            builder.option(code::CLIENT_IDENTIFIER, &id).expect("61");
        }
        if let Some(addr) = self.requested {
            builder
                .option(code::REQUESTED_ADDRESS, &addr.octets())
                .expect("50");
        }
        if let Some(addr) = self.server_id {
            builder.server_identifier(addr).expect("54");
        }
        if let Some(secs) = self.lease_secs {
            builder.lease_time(secs).expect("51");
        }
        if let Some(addr) = self.subnet {
            builder
                .option(code::SUBNET_SELECTION, &addr.octets())
                .expect("118");
        }
        if !self.prl.is_empty() {
            builder
                .option(code::PARAMETER_REQUEST_LIST, &self.prl)
                .expect("55");
        }
        if let Some(relay) = &self.relay {
            builder.relay_agent_info(relay).expect("82");
        }
        let len = builder.finish().expect("finish");
        buf[..len].to_vec()
    }
}

/// An entry of the trusted relays from `relay` (every link of its family, as an entry stored
/// before entries had links) or `relay=link+link`.
pub fn trusted_relay(text: &str) -> tenko_core::dhcp::TrustedRelay {
    if text.contains('=') {
        text.parse().expect("a trusted relay")
    } else {
        tenko_core::dhcp::TrustedRelay::any_link(text.parse().expect("a relay prefix"))
    }
}

/// `bytes` with the first instance of option `code` in the options field sent in two
/// portions, the first of `at` octets (RFC 3396 section 6).
pub fn split_option(bytes: &[u8], code: u8, at: usize) -> Vec<u8> {
    let mut pos = 240;
    while bytes[pos] != 255 {
        if bytes[pos] == 0 {
            pos += 1;
            continue;
        }
        let len = usize::from(bytes[pos + 1]);
        if bytes[pos] == code {
            let data = &bytes[pos + 2..pos + 2 + len];
            let mut out = bytes[..pos].to_vec();
            out.extend([code, u8::try_from(at).expect("short")]);
            out.extend(&data[..at]);
            out.extend([code, u8::try_from(len - at).expect("short")]);
            out.extend(&data[at..]);
            out.extend(&bytes[pos + 2 + len..]);
            return out;
        }
        pos += 2 + len;
    }
    panic!("no option {code}");
}
