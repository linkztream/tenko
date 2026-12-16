//! A client with an address of a disabled scope that shares a shared network with an enabled
//! scope (RFC 2131 section 4.3.2: a server without a record of the client remains silent).
//!
//! The world: scope A `192.0.2.0/24` (relayed through 192.0.2.1) in shared network X; the
//! disabled scope D `203.0.113.0/26` in X; the disabled scope E `203.0.113.64/26` in no
//! shared network (a client that moved); `203.0.113.200` in no scope at all (a deleted
//! scope's). Scope B `198.51.100.0/24` is the listener's link.

mod engine_world;

use engine_world::{Ask, SERVER, World, ip, split_option, t0};
use ipnet::IpNet;
use tenko_core::{
    PrefixId,
    dhcp::{DdnsPolicy, SharedNetworkId},
};
use tenko_dhcp::{
    image::{DisabledScope, ImageBuilder},
    v4::{
        Message, MessageType, code,
        engine::{Action, Answer, IgnoreReason, Scratch},
    },
};

/// An address of D, in A's shared network.
const IN_D: &str = "203.0.113.10";
/// An address of E, outside A's shared network.
const IN_E: &str = "203.0.113.70";
/// An address of no scope.
const DELETED: &str = "203.0.113.200";

/// The world of the module comment; A is authoritative when `authoritative`, and in X
/// when `shared`.
fn world(authoritative: bool, shared_a: bool) -> World {
    let mut world = World::new();
    let shared = SharedNetworkId::generate();
    let mut builder = ImageBuilder::new(world.image.revision());
    let a = world.scope_of(ip("192.0.2.1")).prefix;
    let b = world.scope_of(SERVER).prefix;
    for scope in world.image.scopes() {
        let mut scope = scope.clone();
        if scope.prefix == a {
            scope.shared_network = shared_a.then_some(shared);
            scope.authoritative = authoritative;
        }
        if scope.prefix == a || scope.prefix == b {
            builder.scope(scope);
        }
    }
    for (network, shared_network) in [("203.0.113.0/26", Some(shared)), ("203.0.113.64/26", None)] {
        builder.disabled(
            PrefixId::generate(),
            DisabledScope {
                ddns: DdnsPolicy::default(),
                domain: None,
                network: network.parse::<IpNet>().expect("a network"),
                shared_network,
            },
        );
    }
    world.image = builder.build();
    world
}

/// A relayed request of client 0x40 through A's relay, edited by `edit`.
fn ask(kind: MessageType, edit: impl FnOnce(&mut Ask)) -> Ask {
    let mut ask = Ask::new(kind, 0x40);
    edit(&mut ask);
    ask
}

fn run(world: &World, bytes: &[u8], scratch: &mut Scratch) -> Answer {
    world.run(bytes, t0(), scratch)
}

fn init_reboot(addr: &str) -> Vec<u8> {
    ask(MessageType::Request, |a| a.requested = Some(ip(addr))).bytes()
}

fn rebinding(addr: &str) -> Vec<u8> {
    ask(MessageType::Request, |a| a.ciaddr = Some(ip(addr))).bytes()
}

fn inform(addr: &str) -> Vec<u8> {
    ask(MessageType::Inform, |a| a.ciaddr = Some(ip(addr))).bytes()
}

fn kind_of(answer: &Answer) -> Option<MessageType> {
    match answer.action {
        Action::Reply { kind, .. } | Action::CommitThenReply { kind, .. } => Some(kind),
        _ => None,
    }
}

const SILENT: Action = Action::Ignore(IgnoreReason::DisabledScope);

#[test]
fn init_reboot_with_an_address_of_a_disabled_sibling_is_silent() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    assert_eq!(run(&world, &init_reboot(IN_D), &mut scratch).action, SILENT);
}

// Option 50 in two portions (RFC 3396) is read as one value: the row does not change.
#[test]
fn init_reboot_with_the_address_in_portions_is_silent_too() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    let bytes = split_option(&init_reboot(IN_D), code::REQUESTED_ADDRESS, 2);
    assert_eq!(run(&world, &bytes, &mut scratch).action, SILENT);
}

#[test]
fn rebinding_through_the_relay_with_an_address_of_a_disabled_sibling_is_silent() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    assert_eq!(run(&world, &rebinding(IN_D), &mut scratch).action, SILENT);
}

#[test]
fn inform_through_the_relay_from_an_address_of_a_disabled_sibling_is_silent() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    assert_eq!(run(&world, &inform(IN_D), &mut scratch).action, SILENT);
}

#[test]
fn discover_asking_for_an_address_of_a_disabled_sibling_gets_an_offer_of_the_enabled_scope() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    let bytes = ask(MessageType::Discover, |a| a.requested = Some(ip(IN_D))).bytes();
    let answer = run(&world, &bytes, &mut scratch);
    let Action::Reply {
        kind: MessageType::Offer,
        len,
        ..
    } = answer.action
    else {
        panic!("no offer: {:?}", answer.action);
    };
    let offered = Message::parse(&scratch.reply[..len])
        .expect("a reply")
        .yiaddr();
    assert!(
        "192.0.2.0/24"
            .parse::<ipnet::Ipv4Net>()
            .expect("a network")
            .contains(&offered),
        "{offered}"
    );
}

#[test]
fn selecting_this_server_for_an_address_of_a_disabled_sibling_is_still_refused() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    let bytes = ask(MessageType::Request, |a| {
        a.requested = Some(ip(IN_D));
        a.server_id = Some(SERVER);
    })
    .bytes();
    assert_eq!(
        kind_of(&run(&world, &bytes, &mut scratch)),
        Some(MessageType::Nak)
    );
}

#[test]
fn an_address_of_a_deleted_scope_or_of_a_disabled_scope_of_another_link_is_still_refused() {
    let world = world(true, true);
    let mut scratch = Scratch::new();
    for addr in [DELETED, IN_E] {
        for bytes in [init_reboot(addr), rebinding(addr)] {
            assert_eq!(
                kind_of(&run(&world, &bytes, &mut scratch)),
                Some(MessageType::Nak),
                "{addr}"
            );
        }
        // An INFORM outside the shared network gets the selected scope's options as before.
        assert_eq!(
            kind_of(&run(&world, &inform(addr), &mut scratch)),
            Some(MessageType::Ack),
            "{addr}"
        );
    }
}

#[test]
fn a_scope_that_is_not_authoritative_is_silent_on_a_disabled_sibling_and_ignores_the_rest_as_before()
 {
    let world = world(false, true);
    let mut scratch = Scratch::new();
    for bytes in [init_reboot(IN_D), rebinding(IN_D)] {
        assert_eq!(run(&world, &bytes, &mut scratch).action, SILENT);
    }
    for addr in [DELETED, IN_E] {
        for bytes in [init_reboot(addr), rebinding(addr)] {
            assert_eq!(
                run(&world, &bytes, &mut scratch).action,
                Action::Ignore(IgnoreReason::NotAuthoritative),
                "{addr}"
            );
        }
    }
}

#[test]
fn a_scope_in_no_shared_network_refuses_an_address_of_a_disabled_scope_in_none_either() {
    let world = world(true, false);
    let mut scratch = Scratch::new();
    for bytes in [init_reboot(IN_E), init_reboot(IN_D)] {
        assert_eq!(
            kind_of(&run(&world, &bytes, &mut scratch)),
            Some(MessageType::Nak)
        );
    }
}
