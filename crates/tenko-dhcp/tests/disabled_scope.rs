//! A client of a disabled scope reaches the server on the link of an enabled scope of the
//! same shared network (RFC 2131 section 4.3.2: "If the DHCP server has no record of this
//! client, then it MUST remain silent"). A disabled scope is no record: an INIT-REBOOT, a
//! relayed REBINDING and a relayed INFORM for one of its addresses get no answer; every other
//! message, and an address of a deleted scope or of a disabled scope of another shared
//! network, is answered as before.
//!
//! The image: scope S `198.51.100.0/25` (enabled, the listener's link, relayed through
//! 198.51.100.1, pool .100 to .126, shared network X), scope D `203.0.113.0/24` (disabled,
//! shared network X), scope E `192.0.2.0/25` (disabled, no shared network) and nothing at
//! `192.0.2.128/25` (a deleted scope). Each test runs the request through the engine's
//! public entry once with the selector in S and once with the selector in D.

mod engine_world;

use std::net::{Ipv4Addr, SocketAddrV4};

use engine_world::{Ask, SERVER, World, ip, split_option, t0};
use ipnet::Ipv4Net;
use tenko_core::{
    PrefixId, RangeId, Revision,
    dhcp::{BindingState, DdnsPolicy, LeaseTimes, OptionValue, SharedNetworkId},
};
use tenko_dhcp::{
    image::{ConfigImage, DisabledScope, ImageBuilder, PoolImage, ScopeImage},
    v4::{
        Message, MessageType, code,
        engine::{Action, Answer, DropReason, IgnoreReason, Scratch},
    },
};

/// A relay agent in S.
const RELAY_S: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// A relay agent in D.
const RELAY_D: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
/// The client's address, in D.
const A: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 50);
/// An address of E (disabled, not in S's shared network).
const IN_E: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 50);
/// An address of the deleted scope.
const DELETED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 200);
/// The client.
const CLIENT: u8 = 0x70;

/// The disabled scope of `network` in `shared`.
fn disabled_scope(network: &str, shared: Option<SharedNetworkId>) -> DisabledScope {
    DisabledScope {
        ddns: DdnsPolicy::default(),
        domain: None,
        network: net(network).into(),
        shared_network: shared,
        interface_id: None,
    }
}

/// Whether `reason` is the package's `disabled_scope`.
fn is_disabled_scope(reason: IgnoreReason) -> bool {
    matches!(reason, IgnoreReason::DisabledScope)
}

/// What a request got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Got {
    /// A reply of this type, before or after a commit.
    Reply(MessageType),
    /// A commit without a reply.
    Commit,
    /// Dropped.
    Drop(DropReason),
    /// Ignored for a disabled scope of the request's shared network.
    DisabledScope,
    /// Ignored for another reason.
    Ignore(IgnoreReason),
}

fn got(answer: &Answer) -> Got {
    match answer.action {
        Action::Reply { kind, .. } | Action::CommitThenReply { kind, .. } => Got::Reply(kind),
        Action::Commit => Got::Commit,
        Action::Drop(reason) => Got::Drop(reason),
        Action::Ignore(reason) if is_disabled_scope(reason) => Got::DisabledScope,
        Action::Ignore(reason) => Got::Ignore(reason),
    }
}

fn net(text: &str) -> Ipv4Net {
    text.parse().expect("a network")
}

fn scope(
    prefix: PrefixId,
    network: &str,
    pool: (u8, u8),
    authoritative: bool,
    shared: Option<SharedNetworkId>,
) -> ScopeImage {
    let network = net(network);
    let [a, b, c, _] = network.network().octets();
    ScopeImage {
        prefix,
        vrf: tenko_core::VrfId::generate(),
        network,
        revision: Revision::ZERO,
        authoritative,
        restricted: false,
        server_id: None,
        lease: LeaseTimes::default(),
        shared_network: shared,
        pools: vec![PoolImage {
            range: RangeId::generate(),
            first: Ipv4Addr::new(a, b, c, pool.0),
            last: Ipv4Addr::new(a, b, c, pool.1),
            lease: LeaseTimes::default(),
            classes: Vec::new(),
            options: Vec::new(),
        }],
        excluded: Vec::new(),
        options: vec![
            OptionValue::v4(code::ROUTERS, RELAY_S.octets().to_vec()),
            OptionValue::v4(code::DOMAIN_NAME, b"example.test".to_vec()),
        ],
        classes: Vec::new(),
        ddns: DdnsPolicy::default(),
    }
}

/// The image of the module comment, S authoritative or not.
struct Layout {
    authoritative: bool,
    /// Extra disabled scopes: network and whether it is in S's shared network; one that is
    /// not is in a shared network of its own.
    disabled: Vec<(&'static str, bool)>,
    /// Whether S belongs to the shared network.
    s_shared: bool,
    /// Whether D is in scopes (enabled again) rather than disabled.
    d_enabled: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            authoritative: true,
            disabled: Vec::new(),
            s_shared: true,
            d_enabled: false,
        }
    }
}

impl Layout {
    fn image(&self, vrf: tenko_core::VrfId) -> ConfigImage {
        let x = Some(SharedNetworkId::generate());
        let mut builder = ImageBuilder::new(Revision(1));
        let mut s = scope(
            PrefixId::generate(),
            "198.51.100.0/25",
            (100, 126),
            self.authoritative,
            if self.s_shared { x } else { None },
        );
        s.vrf = vrf;
        builder.scope(s);
        if self.d_enabled {
            let mut d = scope(PrefixId::generate(), "203.0.113.0/24", (10, 99), true, x);
            d.vrf = vrf;
            builder.scope(d);
        } else {
            builder.disabled(PrefixId::generate(), disabled_scope("203.0.113.0/24", x));
        }
        builder.disabled(PrefixId::generate(), disabled_scope("192.0.2.0/25", None));
        for (network, in_x) in &self.disabled {
            let shared = if *in_x {
                x
            } else {
                Some(SharedNetworkId::generate())
            };
            builder.disabled(PrefixId::generate(), disabled_scope(network, shared));
        }
        builder.build()
    }

    fn world(&self) -> World {
        let mut world = World::new();
        world.image = self.image(world.vrf);
        world
    }
}

/// Runs `ask` from the address a client or relay sends it from.
fn run(world: &World, ask: &Ask) -> Answer {
    let source = match (ask.giaddr, ask.ciaddr) {
        (Some(relay), _) => SocketAddrV4::new(relay, 67),
        (None, Some(client)) => SocketAddrV4::new(client, 68),
        (None, None) => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
    };
    world.run_from(&ask.bytes(), source, t0(), &mut Scratch::new())
}

/// The request of `kind` from the client, relayed through `relay` (none: direct), with
/// `edit` applied.
fn ask(kind: MessageType, relay: Option<Ipv4Addr>, edit: impl FnOnce(&mut Ask)) -> Ask {
    let mut ask = Ask::new(kind, CLIENT);
    ask.giaddr = relay;
    edit(&mut ask);
    ask
}

fn init_reboot(relay: Option<Ipv4Addr>, addr: Ipv4Addr) -> Ask {
    ask(MessageType::Request, relay, |a| a.requested = Some(addr))
}

/// Both columns of a row: the selector in S, the selector in D.
fn check(world: &World, row: &str, in_s: (&Ask, Got), in_d: (&Ask, Got)) {
    assert_eq!(got(&run(world, in_s.0)), in_s.1, "{row}, selector in S");
    assert_eq!(got(&run(world, in_d.0)), in_d.1, "{row}, selector in D");
}

const NO_SCOPE: Got = Got::Drop(DropReason::NoScope);

#[test]
fn n1_discover_asking_for_a_disabled_address_gets_an_offer_from_s() {
    let world = Layout::default().world();
    let in_s = ask(MessageType::Discover, Some(RELAY_S), |a| {
        a.requested = Some(A);
    });
    let answer = run(&world, &in_s);
    assert_eq!(
        got(&answer),
        Got::Reply(MessageType::Offer),
        "selector in S"
    );
    let mut scratch = Scratch::new();
    let answer = world.run_from(
        &in_s.bytes(),
        SocketAddrV4::new(RELAY_S, 67),
        t0(),
        &mut scratch,
    );
    let Action::Reply { len, .. } = answer.action else {
        panic!("an offer: {answer:?}");
    };
    let offered = Message::parse(&scratch.reply[..len])
        .expect("a reply")
        .yiaddr();
    assert!(
        net("198.51.100.0/25").contains(&offered),
        "the offer is from S's pool: {offered}"
    );
    let in_d = ask(MessageType::Discover, Some(RELAY_D), |a| {
        a.requested = Some(A);
    });
    assert_eq!(got(&run(&world, &in_d)), NO_SCOPE, "selector in D");
}

#[test]
fn n2_selecting_this_server_for_a_disabled_address_is_naked() {
    let world = Layout::default().world();
    let selecting = |relay| {
        ask(MessageType::Request, Some(relay), |a| {
            a.requested = Some(A);
            a.server_id = Some(SERVER);
        })
    };
    check(
        &world,
        "N2",
        (&selecting(RELAY_S), Got::Reply(MessageType::Nak)),
        (&selecting(RELAY_D), NO_SCOPE),
    );
}

#[test]
fn n3_selecting_another_server_is_ignored_as_before() {
    let world = Layout::default().world();
    let selecting = |relay| {
        ask(MessageType::Request, Some(relay), |a| {
            a.requested = Some(A);
            a.server_id = Some(ip("198.51.100.99"));
        })
    };
    check(
        &world,
        "N3",
        (&selecting(RELAY_S), Got::Ignore(IgnoreReason::OtherServer)),
        (&selecting(RELAY_D), NO_SCOPE),
    );
}

#[test]
fn n4_init_reboot_of_a_disabled_address_gets_no_answer() {
    let world = Layout::default().world();
    let in_d = init_reboot(Some(RELAY_D), A);
    check(
        &world,
        "N4 relayed",
        (&init_reboot(Some(RELAY_S), A), Got::DisabledScope),
        (&in_d, NO_SCOPE),
    );
    check(
        &world,
        "N4 direct on S's link",
        (&init_reboot(None, A), Got::DisabledScope),
        (&in_d, NO_SCOPE),
    );
}

/// Option 50 in two portions (RFC 3396) is one value: the row does not change.
#[test]
fn n4_the_address_in_portions_gets_no_answer_either() {
    let world = Layout::default().world();
    let bytes = split_option(
        &init_reboot(Some(RELAY_S), A).bytes(),
        code::REQUESTED_ADDRESS,
        2,
    );
    let source = SocketAddrV4::new(RELAY_S, 67);
    let answer = world.run_from(&bytes, source, t0(), &mut Scratch::new());
    assert_eq!(got(&answer), Got::DisabledScope);
}

#[test]
fn n5_a_direct_renewal_of_a_disabled_address_is_dropped_as_before() {
    let world = Layout::default().world();
    let renewing = ask(MessageType::Request, None, |a| a.ciaddr = Some(A));
    let rebinding = ask(MessageType::Request, None, |a| {
        a.ciaddr = Some(A);
        a.broadcast = true;
    });
    let in_d = ask(MessageType::Request, Some(RELAY_D), |a| a.ciaddr = Some(A));
    check(
        &world,
        "N5 renewing",
        (&renewing, NO_SCOPE),
        (&in_d, NO_SCOPE),
    );
    check(
        &world,
        "N5 rebinding",
        (&rebinding, NO_SCOPE),
        (&in_d, NO_SCOPE),
    );
}

#[test]
fn n6_relayed_rebinding_of_a_disabled_address_gets_no_answer() {
    let world = Layout::default().world();
    let rebinding = |relay| ask(MessageType::Request, Some(relay), |a| a.ciaddr = Some(A));
    check(
        &world,
        "N6",
        (&rebinding(RELAY_S), Got::DisabledScope),
        (&rebinding(RELAY_D), NO_SCOPE),
    );
}

#[test]
fn n7_relayed_inform_from_a_disabled_address_gets_no_answer() {
    let world = Layout::default().world();
    let inform = |relay| ask(MessageType::Inform, Some(relay), |a| a.ciaddr = Some(A));
    check(
        &world,
        "N7",
        (&inform(RELAY_S), Got::DisabledScope),
        (&inform(RELAY_D), NO_SCOPE),
    );
}

#[test]
fn n8_direct_inform_from_a_disabled_address_is_dropped_as_before() {
    let world = Layout::default().world();
    let direct = ask(MessageType::Inform, None, |a| a.ciaddr = Some(A));
    let in_d = ask(MessageType::Inform, Some(RELAY_D), |a| a.ciaddr = Some(A));
    check(&world, "N8", (&direct, NO_SCOPE), (&in_d, NO_SCOPE));
}

#[test]
fn n9_release_and_decline_of_a_disabled_address_are_answered_as_before() {
    let world = Layout::default().world();
    let release = ask(MessageType::Release, None, |a| {
        a.ciaddr = Some(A);
        a.server_id = Some(SERVER);
    });
    let decline = |relay| {
        ask(MessageType::Decline, Some(relay), |a| {
            a.requested = Some(A);
            a.server_id = Some(SERVER);
        })
    };
    let release_in_d = ask(MessageType::Release, Some(RELAY_D), |a| {
        a.ciaddr = Some(A);
        a.server_id = Some(SERVER);
    });
    check(
        &world,
        "N9 release",
        (&release, NO_SCOPE),
        (&release_in_d, NO_SCOPE),
    );
    check(
        &world,
        "N9 decline",
        (&decline(RELAY_S), Got::Ignore(IgnoreReason::NotHolder)),
        (&decline(RELAY_D), NO_SCOPE),
    );
}

#[test]
fn n10_deleted_and_other_network_addresses_are_naked_and_not_authoritative_s_is_silent() {
    let world = Layout::default().world();
    let nak = Got::Reply(MessageType::Nak);
    for (what, addr) in [
        ("deleted scope", DELETED),
        ("disabled scope not in X", IN_E),
    ] {
        assert_eq!(
            got(&run(&world, &init_reboot(Some(RELAY_S), addr))),
            nak,
            "N10 init-reboot, {what}"
        );
        let rebinding = ask(MessageType::Request, Some(RELAY_S), |a| {
            a.ciaddr = Some(addr);
        });
        assert_eq!(got(&run(&world, &rebinding)), nak, "N10 rebinding, {what}");
        // An INFORM outside the shared network gets the selected scope's options as before.
        let inform = ask(MessageType::Inform, Some(RELAY_S), |a| {
            a.ciaddr = Some(addr);
        });
        assert_eq!(
            got(&run(&world, &inform)),
            Got::Reply(MessageType::Ack),
            "N10 inform, {what}"
        );
    }

    let world = Layout {
        authoritative: false,
        ..Layout::default()
    }
    .world();
    let quiet = Got::Ignore(IgnoreReason::NotAuthoritative);
    assert_eq!(
        got(&run(&world, &init_reboot(Some(RELAY_S), A))),
        Got::DisabledScope,
        "N10 not authoritative, disabled scope of X: the check runs before the refusal"
    );
    for (what, addr) in [
        ("deleted scope", DELETED),
        ("disabled scope not in X", IN_E),
    ] {
        assert_eq!(
            got(&run(&world, &init_reboot(Some(RELAY_S), addr))),
            quiet,
            "N10 not authoritative, {what}"
        );
    }
}

// Cases the rows do not name, decided by the rule "S has a shared network and a disabled
// scope of that shared network holds the address".

#[test]
fn every_disabled_scope_of_the_shared_network_counts_not_only_the_first() {
    let world = Layout {
        disabled: vec![("192.0.2.128/26", true)],
        ..Layout::default()
    }
    .world();
    for addr in [A, ip("192.0.2.150")] {
        assert_eq!(
            got(&run(&world, &init_reboot(Some(RELAY_S), addr))),
            Got::DisabledScope,
            "{addr}"
        );
    }
}

#[test]
fn a_disabled_scope_of_another_shared_network_is_naked() {
    let world = Layout {
        disabled: vec![("192.0.2.128/26", false)],
        ..Layout::default()
    }
    .world();
    assert_eq!(
        got(&run(&world, &init_reboot(Some(RELAY_S), ip("192.0.2.150")))),
        Got::Reply(MessageType::Nak)
    );
}

#[test]
fn s_without_a_shared_network_naks_as_before() {
    let world = Layout {
        s_shared: false,
        ..Layout::default()
    }
    .world();
    assert_eq!(
        got(&run(&world, &init_reboot(Some(RELAY_S), A))),
        Got::Reply(MessageType::Nak)
    );
}

#[test]
fn the_edges_of_the_disabled_network() {
    let world = Layout::default().world();
    for addr in [ip("203.0.113.1"), ip("203.0.113.254")] {
        assert_eq!(
            got(&run(&world, &init_reboot(Some(RELAY_S), addr))),
            Got::DisabledScope,
            "{addr} inside D"
        );
    }
    for addr in [ip("203.0.112.255"), ip("203.0.114.0")] {
        assert_eq!(
            got(&run(&world, &init_reboot(Some(RELAY_S), addr))),
            Got::Reply(MessageType::Nak),
            "{addr} outside D"
        );
    }
}

#[test]
fn a_disabled_scope_that_covers_s() {
    let covering = Layout {
        disabled: vec![("198.51.100.0/24", true)],
        ..Layout::default()
    };
    let world = covering.world();
    assert_eq!(
        got(&run(
            &world,
            &init_reboot(Some(RELAY_S), ip("198.51.100.200"))
        )),
        Got::DisabledScope,
        "an address of the covering scope outside S"
    );
    // An address of S has a home: the check does not run, the answer is the one without
    // the covering scope.
    let plain = Layout::default().world();
    let in_s = init_reboot(Some(RELAY_S), ip("198.51.100.110"));
    assert_eq!(got(&run(&world, &in_s)), got(&run(&plain, &in_s)));
}

#[test]
fn a_scope_enabled_again_serves_its_clients() {
    // The same layout with D disabled is the INIT-REBOOT of row N4.
    let mut enabled = Layout {
        d_enabled: true,
        ..Layout::default()
    }
    .world();
    enabled.lease(CLIENT, true, A, BindingState::Active, 3_600);
    assert_eq!(
        got(&run(&enabled, &init_reboot(Some(RELAY_S), A))),
        Got::Reply(MessageType::Ack)
    );
}
