//! What a policy that is switched on does to clients that hold an address, through the
//! engine's entry point ([MIGRATION.md](../../../docs/MIGRATION.md), "Check these by eye",
//! tells a person the same): its range counts also for the clients that it does not match, a
//! client keeps an address on the wrong side of it only until its lease ends, and in a shared
//! network the policies of the scope that a request selects count.
//!
//! The world is `engine_world`'s: scope C `203.0.113.0/24` (not authoritative, as every scope
//! that a takeover brings, pool .100 to .150, one day), where client :50 holds .120 for an
//! hour, and scope B `198.51.100.0/24` on the listener's link. Documentation addresses (RFC
//! 5737).

mod engine_world;

use std::net::Ipv4Addr;

use engine_world::{Ask, SERVER, World, at, ip, mac, t0};
use tenko_core::{
    HostId, InterfaceId, MacAddr, MirrorId, Principal, SystemComponent, Timestamp,
    dhcp::{
        AddressRange, Adopted, BindingState, Condition, Join, LeaseTimes, Match, OptionValue,
        Policy, PolicyAction, PolicyId, SharedNetworkId, Term,
    },
    ipam::Stamp,
};
use tenko_dhcp::{
    image::{ImageBuilder, ReservationImage, ScopeImage},
    lease::LeaseTable,
    v4::{
        Message, MessageType, code,
        engine::{Action, DropReason, IgnoreReason, Scratch},
    },
};

/// The relay of scope C.
const RELAY_C: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
/// The client of the world that holds 203.0.113.120.
const LAPTOP: u8 = 0x50;
/// The clients that the policies match.
const PRINTERS: [u8; 3] = [0x31, 0x32, 0x33];
/// The lease time of the scopes.
const DAY: u32 = 86_400;

fn c(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, last)
}

fn between(first: Ipv4Addr, last: Ipv4Addr) -> PolicyAction {
    PolicyAction {
        range: Some(AddressRange {
            first: first.into(),
            last: last.into(),
        }),
        ..PolicyAction::default()
    }
}

/// The policy number `order` of the scope that holds `scope`, for the MAC addresses of
/// `clients`.
fn policy(
    world: &World,
    scope: Ipv4Addr,
    order: u32,
    clients: &[u8],
    action: PolicyAction,
) -> Policy {
    let stamp = Stamp::new(t0(), Principal::system(SystemComponent::Dhcp));
    let pattern = |k: &u8| MacAddr::new(mac(*k)).to_string().parse().expect("a MAC");
    let term = |k| {
        Term::Match(Match::Mac {
            pattern: pattern(k),
        })
    };
    Policy {
        id: PolicyId::generate(),
        name: format!("policy-{order}"),
        scope: Some(world.scope_of(scope).prefix),
        order,
        enabled: true,
        condition: Condition {
            join: Join::Or,
            terms: clients.iter().map(term).collect(),
        },
        action,
        description: None,
        created: stamp.clone(),
        updated: stamp,
    }
}

/// Switches `policies` on, each with the time server 192.0.2.9 (option 42).
fn switch_on(world: &mut World, policies: Vec<Policy>) {
    let mut builder = ImageBuilder::new(world.image.revision());
    for scope in world.image.scopes() {
        builder.scope(scope.clone());
    }
    for reservation in world.image.reservations() {
        assert!(builder.reservation(reservation.clone()).is_none());
    }
    for policy in &policies {
        let time_server = OptionValue::v4(code::NTP_SERVERS, vec![192, 0, 2, 9]);
        builder.policy_options(policy.id, vec![time_server]);
    }
    builder
        .policies(policies)
        .limits(world.image.limits().clone())
        .relays(world.image.relay_trust().clone());
    world.image = builder.build();
}

/// A request of client `k` through the relay of scope C.
fn relayed(kind: MessageType, k: u8) -> Ask {
    Ask {
        giaddr: Some(RELAY_C),
        prl: vec![code::SUBNET_MASK, code::NTP_SERVERS],
        ..Ask::new(kind, k)
    }
}

/// The renewal of client `k` from its address `addr` (RENEWING).
fn renewal(k: u8, addr: Ipv4Addr) -> Ask {
    Ask {
        giaddr: None,
        ciaddr: Some(addr),
        ..relayed(MessageType::Request, k)
    }
}

/// What a client hears.
#[derive(Debug, PartialEq, Eq)]
struct Heard {
    kind: MessageType,
    addr: Ipv4Addr,
    /// Its lease time and whether it got the policies' option 42.
    settings: (Option<u32>, bool),
}

/// The answer to `ask` at `now`, its lease change committed; the action when there is none.
fn run(world: &mut World, ask: &Ask, now: Timestamp) -> Result<Heard, Action> {
    let mut scratch = Scratch::new();
    let action = world.run(&ask.bytes(), now, &mut scratch).action;
    let (Action::Reply { len, .. } | Action::CommitThenReply { len, .. }) = action else {
        return Err(action);
    };
    if matches!(action, Action::CommitThenReply { .. }) {
        world.commit(&scratch.change);
    }
    let reply = Message::parse(&scratch.reply[..len]).expect("the reply parses");
    Ok(Heard {
        kind: reply.message_type().expect("53").expect("a type"),
        addr: reply.yiaddr(),
        settings: (
            reply.lease_time().expect("51"),
            reply.option(code::NTP_SERVERS).expect("42").is_some(),
        ),
    })
}

/// DISCOVER and REQUEST of client `k` in scope C, which asks for `wanted`: the address it
/// leases.
fn lease(world: &mut World, k: u8, wanted: Ipv4Addr, now: Timestamp) -> Result<Ipv4Addr, Action> {
    let mut ask = relayed(MessageType::Discover, k);
    ask.requested = Some(wanted);
    let offer = run(world, &ask, now)?;
    let mut ask = relayed(MessageType::Request, k);
    (ask.requested, ask.server_id) = (Some(offer.addr), Some(SERVER));
    let answer = run(world, &ask, now)?;
    assert_eq!((answer.kind, answer.addr), (MessageType::Ack, offer.addr));
    Ok(answer.addr)
}

/// Whether the client `k` keeps the address `addr` that it holds, by each request that a client
/// with a lease sends: the renewal, the rebinding and the one after a restart. All three agree;
/// without an answer the scope's silence is the reason.
fn keeps(world: &mut World, k: u8, addr: Ipv4Addr, now: Timestamp) -> bool {
    let mut rebinding = relayed(MessageType::Request, k);
    rebinding.ciaddr = Some(addr);
    let mut restart = relayed(MessageType::Request, k);
    restart.requested = Some(addr);
    let kept = [renewal(k, addr), rebinding, restart].map(|ask| match run(world, &ask, now) {
        Ok(heard) if heard.kind == MessageType::Ack => {
            assert_eq!(heard.addr, addr);
            true
        }
        Ok(heard) => {
            assert_eq!(heard.kind, MessageType::Nak);
            assert!(world.scope_of(addr).authoritative);
            false
        }
        Err(action) => {
            assert_eq!(action, Action::Ignore(IgnoreReason::NotAuthoritative));
            assert!(!world.scope_of(addr).authoritative);
            false
        }
    });
    assert!(kept.iter().all(|each| *each == kept[0]), "{kept:?}");
    kept[0]
}

/// A policy with the range .120 to .122 is switched on while a client that it does not match
/// holds .120 and one that it matches holds .110, under leases of Tenko's or of Windows'.
/// Neither is renewed; each keeps its address at the latest until its lease ends and then gets
/// one on its own side, or, for a client of the policy, none while the range is full. A
/// reserved address stays on either side.
#[test]
fn a_range_that_is_switched_on_takes_the_address_of_a_client_on_its_wrong_side() {
    let [printer, second, third] = PRINTERS;
    let (camera, scanner) = (0x40, 0x34);
    let held = [
        (LAPTOP, c(120)),
        (printer, c(110)),
        (camera, c(122)),
        (scanner, c(140)),
    ];
    let inside = |addr| (c(120)..=c(122)).contains(&addr);
    for (authoritative, adopted) in [(false, true), (false, false), (true, false)] {
        let mut world = World::new();
        let prefix = world.scope_of(c(0)).prefix;
        let reserved = held[2..].iter().map(|(k, addr)| ReservationImage {
            scope: prefix,
            addr: *addr,
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity: [&[0, 1][..], &mac(*k)].concat(),
            options: Vec::new(),
        });
        let edit = |scope: &mut ScopeImage| {
            if scope.prefix == prefix {
                scope.authoritative = authoritative;
            }
        };
        world.reserve(edit, reserved);
        let set_leases = |world: &mut World| {
            for (k, addr) in held {
                // The table keeps a row of a later client time.
                world.leases.remove(world.vrf, addr);
                world.lease(k, true, addr, BindingState::Active, 3_600);
                let mut row = world.leases.lease(world.vrf, addr).expect("the row");
                row.adopted = adopted.then(|| Adopted {
                    mirror: MirrorId::generate(),
                    sequence: 7,
                    guessed: false,
                });
                world.leases.apply(row);
            }
        };
        set_leases(&mut world);
        let kept = held.map(|(k, addr)| keeps(&mut world, k, addr, at(1_800)));
        assert_eq!(kept, [true; 4], "without the policy");

        set_leases(&mut world);
        let clients = [printer, second, third, scanner];
        let on = policy(&world, c(0), 1, &clients, between(c(120), c(122)));
        switch_on(&mut world, vec![on]);
        let now = at(1_800);
        let kept = held.map(|(k, addr)| keeps(&mut world, k, addr, now));
        assert_eq!(kept, [false, false, true, true], "with the policy");

        // While the laptop's lease lasts nobody else gets .120: of the range .121 alone is
        // free, and what is free outside it does not count for the policy's clients.
        assert_eq!(lease(&mut world, second, c(120), now), Ok(c(121)));
        let full = Err(Action::Drop(DropReason::PoolFull));
        assert_eq!(lease(&mut world, printer, c(110), now), full);
        let other = lease(&mut world, 0x51, c(121), now).expect("an address");
        assert!(!inside(other), "{other}");

        // The leases have ended.
        let now = at(3_601);
        let moved = lease(&mut world, LAPTOP, c(120), now).expect("another address");
        assert!(!inside(moved), "{moved}");
        assert_eq!(lease(&mut world, printer, c(110), now), Ok(c(120)));
        assert_eq!(lease(&mut world, third, c(110), now), full);
    }
}

/// A client on the wrong side of a range that asks anew before its lease ends gets another
/// address at once.
#[test]
fn a_client_that_starts_anew_moves_to_its_side_of_the_range_at_once() {
    let mut world = World::new();
    let on = policy(&world, c(0), 1, &PRINTERS, between(c(120), c(122)));
    switch_on(&mut world, vec![on]);
    let moved = lease(&mut world, LAPTOP, c(120), at(60)).expect("another address");
    assert!(!(c(120)..=c(122)).contains(&moved), "{moved}");
}

/// Of two policies with a range that match a client, the first one's range counts alone: the
/// client loses an address in the second range, which then goes to nobody.
#[test]
fn a_second_range_for_the_same_clients_goes_to_nobody() {
    let mut world = World::new();
    let printer = PRINTERS[0];
    world.lease(printer, true, c(130), BindingState::Active, 3_600);
    let ranges = [(1, 120, 121), (2, 130, 131)].map(|(order, first, last)| {
        let range = between(c(first), c(last));
        policy(&world, c(0), order, &PRINTERS, range)
    });
    switch_on(&mut world, ranges.into());
    assert!(!keeps(&mut world, printer, c(130), at(1_800)));
    let now = at(3_601);
    let got = lease(&mut world, printer, c(130), now).expect("in the first range");
    assert!((c(120)..=c(121)).contains(&got), "{got}");
    let got = lease(&mut world, LAPTOP, c(130), now).expect("outside both");
    assert!(!(c(120)..=c(121)).contains(&got) && !(c(130)..=c(131)).contains(&got));
}

/// The scopes B and C share a network, and client :50 holds an address of C. The policies of
/// the scope that its request selects count, whichever scope its address is in, and the range
/// of a policy goes only to requests that select the policy's own scope.
#[test]
fn in_a_shared_network_the_policies_of_the_selected_scope_count() {
    let shared = Some(SharedNetworkId::generate());
    let (b, held) = (ip("198.51.100.0"), c(120));
    let world = |owner: Ipv4Addr, action: PolicyAction| {
        let mut world = World::new();
        world.reserve(|scope| scope.shared_network = shared, []);
        let on = policy(&world, owner, 1, &[LAPTOP], action);
        switch_on(&mut world, vec![on]);
        world
    };
    // A DISCOVER from the listener's link selects B; one through the relay of C, and a
    // renewal from the address in C, select C.
    let mut on_the_link = relayed(MessageType::Discover, LAPTOP);
    on_the_link.giaddr = None;
    let through_the_relay = relayed(MessageType::Discover, LAPTOP);
    let requests = [
        (b, &on_the_link),
        (c(0), &through_the_relay),
        (c(0), &renewal(LAPTOP, held)),
    ];

    let leased = PolicyAction {
        lease: Some(LeaseTimes::fixed(600)),
        ..PolicyAction::default()
    };
    for owner in [b, c(0)] {
        for (selected, ask) in requests {
            let heard = run(&mut world(owner, leased.clone()), ask, t0()).expect("an answer");
            let settings = if selected == owner {
                (Some(600), true)
            } else {
                (Some(DAY), false)
            };
            assert_eq!((heard.addr, heard.settings), (held, settings), "{owner}");
        }
    }

    let of_b = between(ip("198.51.100.150"), ip("198.51.100.151"));
    let heard = requests.map(|(_, ask)| run(&mut world(b, of_b.clone()), ask, t0()));
    let addrs = heard.map(|heard| heard.expect("an answer").addr);
    assert!((ip("198.51.100.150")..=ip("198.51.100.151")).contains(&addrs[0]));
    assert_eq!(addrs[1..], [held, held]);

    let of_c = between(c(120), c(121));
    let heard = requests.map(|(_, ask)| run(&mut world(c(0), of_c.clone()), ask, t0()));
    let addrs = heard.map(|heard| heard.expect("an answer").addr);
    assert!(!(c(120)..=c(121)).contains(&addrs[0]), "{}", addrs[0]);
    assert_eq!(addrs[1..], [held, held]);
}
