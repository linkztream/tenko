//! A reservation imported from Windows keeps Windows' key S (WP14.2) and holds for every
//! client whose key is S: option 61 without its type octet, else the `chaddr`, whatever the
//! type octet or hardware type. An exact reservation wins over it, and it wins over one by
//! MAC, with and without option 61; its address is the client's in every form at the offer
//! and at the commit, and never another key's. Through the engine's entry point and the committer's batch, on the production
//! table and the reference one, with the lab's measured clients (`windows_world`).
//!
//! The world is `engine_world`'s: scope A `192.0.2.0/24` behind the relay 192.0.2.1 (client
//! :20 reserved by MAC at .20), scope B `198.51.100.0/24` on the listener's link.
//! Documentation addresses (RFC 5737).

mod engine_world;
mod windows_world;

use std::net::Ipv4Addr;

use engine_world::{Ask, SERVER, World, ip, mac, t0};
use tenko_core::{
    HostId, InterfaceId, NodeId,
    dhcp::{BindingState, LeaseEventKind, lease::WINDOWS_KEY_TAG},
};
use tenko_dhcp::{
    image::ReservationImage,
    lease::PendingChange,
    v4::{
        MessageType,
        engine::{Action, DropReason, HashedAllocator, IgnoreReason, OfferTable, Scratch},
    },
};
use windows_world::*;

/// The marked reservation's address, relayed scope A, outside the pool.
const RESERVED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 40);
/// A pool address of scope A.
const POOL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 150);

/// A reservation of `addr` keyed by `identity`.
fn reservation(world: &World, addr: Ipv4Addr, identity: Vec<u8>) -> ReservationImage {
    ReservationImage {
        scope: world.scope_of(addr).prefix,
        addr,
        host: HostId::generate(),
        interface: InterfaceId::generate(),
        identity,
        options: Vec::new(),
    }
}

/// The identity of a reservation by Windows' key `key`.
fn marked(key: &[u8]) -> Vec<u8> {
    [&[WINDOWS_KEY_TAG][..], key].concat()
}

/// Tables whose image reserves [`RESERVED`] for `key`, scope A not authoritative when
/// `authoritative` is false.
fn reserved(key: &[u8], authoritative: bool) -> Tables {
    let mut tables = Tables::new();
    let held = reservation(&tables.world, RESERVED, marked(key));
    let a = tables.world.scope_of(RESERVED).prefix;
    tables.world.reserve(
        |scope| scope.authoritative &= authoritative || scope.prefix != a,
        [held],
    );
    tables
}

/// A row Tenko made itself for `form` at `addr`, active for an hour.
fn put(tables: &mut Tables, (chaddr, id): &Form, addr: Ipv4Addr) {
    let scope = tables.world.scope_of(addr).prefix;
    let lease = PendingChange::new(
        LeaseEventKind::Granted,
        tables.world.vrf,
        scope,
        addr,
        1,
        chaddr,
        id.as_deref(),
        BindingState::Active,
        t0(),
        engine_world::at(3_600),
    )
    .to_lease(NodeId(1), None);
    tables.put(lease);
}

fn discover(form: &Form) -> Ask {
    ask(form, MessageType::Discover)
}

/// A SELECTING REQUEST of `addr`.
fn select(form: &Form, addr: Ipv4Addr) -> Ask {
    let mut ask = ask(form, MessageType::Request);
    ask.requested = Some(addr);
    ask.server_id = Some(SERVER);
    ask
}

/// An INIT-REBOOT REQUEST of `addr`.
fn reboot(form: &Form, addr: Ipv4Addr) -> Ask {
    let mut ask = ask(form, MessageType::Request);
    ask.requested = Some(addr);
    ask
}

/// A form of another client: no option 61 and another `chaddr`.
const STRANGER: Form = ([0x02, 0x50, 0x4c, 0x00, 0x09, 0x99], None);

/// Every measured client gets its reservation under every form of its key S (the measured
/// one, option 61 of type 00, 01, 06 and ff with S, no option 61 with `chaddr` S): offered
/// at DISCOVER, acknowledged at SELECTING and INIT-REBOOT; and an INFORM of a restricted
/// scope is answered for it alone. A stranger is offered a pool address.
#[test]
fn every_fixture_reservation_matches_its_client_in_every_type_octet() {
    for fixture in FIXTURES {
        let mut tables = reserved(&fixture.key(), true);
        assert_ne!(
            tables.offer(&discover(&STRANGER)),
            Some(RESERVED),
            "{}",
            fixture.name
        );
        for form in fixture.forms() {
            let what = format!("{} {form:?}", fixture.name);
            assert_eq!(tables.offer(&discover(&form)), Some(RESERVED), "{what}");
            assert!(
                is_ack(tables.run(&select(&form, RESERVED)).0),
                "SELECTING {what}"
            );
            assert!(
                is_ack(tables.run(&reboot(&form, RESERVED)).0),
                "INIT-REBOOT {what}"
            );
        }
        tables.world.reserve(|scope| scope.restricted = true, []);
        for form in fixture.forms() {
            let mut inform = ask(&form, MessageType::Inform);
            inform.ciaddr = Some(POOL);
            assert!(
                matches!(
                    tables.run(&inform).0,
                    Action::Reply {
                        kind: MessageType::Ack,
                        ..
                    }
                ),
                "INFORM {} {form:?}",
                fixture.name
            );
        }
        let mut inform = ask(&STRANGER, MessageType::Inform);
        inform.ciaddr = Some(POOL);
        assert_eq!(tables.run(&inform).0, Action::Drop(DropReason::Filtered));
    }
}

/// The key of a request with option 61 is that option without its type octet, never its
/// `chaddr`: fixture g's `chaddr` is its S, and with option 61 of another key it is another
/// client.
#[test]
fn a_chaddr_equal_to_s_does_not_match_when_option_61_is_another() {
    let tables = reserved(&G.key(), true);
    let form = (G.chaddr, Some(vec![1, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]));
    assert_eq!(G.chaddr.to_vec(), G.key());
    let offered = tables.offer(&discover(&form));
    assert!(
        offered.is_some() && offered != Some(RESERVED),
        "{offered:?}"
    );
    assert_eq!(
        tables.run(&reboot(&form, RESERVED)).0,
        Action::Ignore(IgnoreReason::NoRecord)
    );
}

/// For a client that sends option 61 `01` and its MAC M: a reservation by that identifier
/// wins, then one by Windows' key M, then one by MAC M. A client without option 61 has no
/// exact identifier: it gets the reservation by Windows' key M before the one by MAC M.
#[test]
fn an_exact_then_a_windows_reservation_beat_a_mac_one() {
    let m = mac(0x20);
    let exact = Ipv4Addr::new(192, 0, 2, 41);
    let windows_pc: Form = (m, Some([&[1][..], &m].concat()));
    let bare: Form = (m, None);
    // The world reserves 192.0.2.20 for MAC :20.
    let mut tables = reserved(&m, true);
    assert_eq!(tables.offer(&discover(&windows_pc)), Some(RESERVED));
    assert_eq!(tables.offer(&discover(&bare)), Some(RESERVED));
    let by_id = reservation(&tables.world, exact, identity_of(&windows_pc));
    tables.world.reserve(|_| {}, [by_id]);
    assert_eq!(tables.offer(&discover(&windows_pc)), Some(exact));
    assert_eq!(tables.offer(&discover(&bare)), Some(RESERVED));
    // Without the reservation by MAC, Windows' key holds for every form of M.
    let only = reserved(&[0x02, 0x50, 0x4c, 0x00, 0x09, 0x20], true);
    let pc: Form = (
        [0x02, 0x50, 0x4c, 0x00, 0x09, 0x20],
        Some(vec![1, 0x02, 0x50, 0x4c, 0x00, 0x09, 0x20]),
    );
    assert_eq!(only.offer(&discover(&pc)), Some(RESERVED));
}

/// Windows' key S of another value than the `chaddr` M: with option 61 `ff` and S from M the
/// reservation by key is offered and acknowledged; the same machine without option 61 gets
/// the reservation by MAC M.
#[test]
fn option_61_of_the_key_beats_the_mac_reservation_of_the_chaddr() {
    let m = mac(0x20);
    let key = [0x02, 0x50, 0x4c, 0x00, 0x09, 0x41, 0x42];
    let keyed: Form = (m, Some([&[0xff][..], &key].concat()));
    let bare: Form = (m, None);
    let mut tables = reserved(&key, true);
    for (form, want) in [(keyed, RESERVED), (bare, ip("192.0.2.20"))] {
        assert_eq!(tables.offer(&discover(&form)), Some(want), "{form:?}");
        let (action, change) = tables.run(&select(&form, want));
        assert!(is_ack(action), "{form:?} {action:?}");
        tables.commit(&change).expect("committed");
        assert_eq!(tables.held(want).client.identity(), identity_of(&form));
    }
}

/// The upgrade case: a client with option 61 `ff` and S held the MAC reservation's address
/// P before the key's reservation R won over it. Its INIT-REBOOT or rebinding at P gets one
/// NAK in an authoritative scope and no answer in one that is not (a takeover's scope), where
/// it keeps P unrenewed until that lease ends; its DISCOVER then gets R and its REQUEST of R
/// is acknowledged, and the commit ends its row at P, in the same scope.
#[test]
fn a_client_holding_the_mac_reservation_moves_to_the_key_one() {
    let m = mac(0x20);
    let p = ip("192.0.2.20");
    let key = [0x02, 0x50, 0x4c, 0x00, 0x09, 0x41, 0x42];
    let keyed: Form = (m, Some([&[0xff][..], &key].concat()));
    for authoritative in [true, false] {
        let mut tables = reserved(&key, authoritative);
        let old = moves_to(&mut tables, &keyed, p, RESERVED, authoritative);
        assert_eq!(old.state, BindingState::Expired, "{authoritative}");
        // The machine without option 61 still gets P: its key is its `chaddr`, not S.
        assert_eq!(tables.offer(&discover(&(m, None))), Some(p));
    }
}

/// The upgrade case without option 61 in one scope: a client of MAC M that held its MAC
/// reservation's address P, where a reservation by Windows' key M at R now comes first,
/// moves to R as above, and the commit of R ends its row at P. IPAM refuses this pair in
/// one scope for new rows; the case covers rows older than that rule.
#[test]
fn a_client_without_option_61_holding_its_mac_reservation_moves_to_its_key_one() {
    let m = mac(0x20);
    for authoritative in [true, false] {
        let mut tables = reserved(&m, authoritative);
        let old = moves_to(
            &mut tables,
            &(m, None),
            ip("192.0.2.20"),
            RESERVED,
            authoritative,
        );
        assert_eq!(old.state, BindingState::Expired, "{authoritative}");
    }
}

/// The documented limit (`docs/dhcp.md` section 8.1): the usual upgrade case without option
/// 61 has the MAC reservation's address P and the key's R in sibling scopes of a shared
/// network. The client moves to R as above, but the commit ends rows in R's scope only, so
/// its row at P stays active until its end.
#[test]
fn a_moved_client_keeps_its_row_in_a_sibling_scope_until_its_end() {
    let m = mac(0x20);
    let (p, r) = (ip("192.0.2.20"), ip("198.51.100.40"));
    for authoritative in [true, false] {
        let mut tables = Tables::new();
        let held = reservation(&tables.world, r, marked(&m));
        let shared = Some(tenko_core::dhcp::SharedNetworkId::generate());
        tables.world.reserve(
            |scope| {
                scope.shared_network = shared;
                scope.authoritative = authoritative;
            },
            [held],
        );
        let old = moves_to(&mut tables, &(m, None), p, r, authoritative);
        assert_eq!(old.state, BindingState::Active, "{authoritative}");
        assert_eq!(old.ends, engine_world::at(3_600), "{authoritative}");
    }
}

/// `form`, holding a row at `p`, is refused there once (a NAK in an authoritative scope, no
/// answer in one that is not) at INIT-REBOOT and at a rebinding, is offered `r` and
/// acknowledged; returns the row at `p` after the commit of `r`.
fn moves_to(
    tables: &mut Tables,
    form: &Form,
    p: Ipv4Addr,
    r: Ipv4Addr,
    authoritative: bool,
) -> tenko_core::dhcp::Lease {
    put(tables, form, p);
    let refused = |action: Action| {
        if authoritative {
            matches!(
                action,
                Action::Reply {
                    kind: MessageType::Nak,
                    ..
                }
            )
        } else {
            action == Action::Ignore(IgnoreReason::NotAuthoritative)
        }
    };
    let mut rebind = ask(form, MessageType::Request);
    rebind.broadcast = true;
    rebind.ciaddr = Some(p);
    for asking in [reboot(form, p), rebind] {
        let (action, _) = tables.run(&asking);
        assert!(refused(action), "{authoritative} {action:?}");
    }
    assert_eq!(tables.offer(&discover(form)), Some(r));
    let (action, change) = tables.run(&select(form, r));
    assert!(is_ack(action), "{authoritative} {action:?}");
    tables.commit(&change).expect("committed");
    let (action, _) = tables.run(&reboot(form, r));
    assert!(is_ack(action), "{authoritative} {action:?}");
    let old = tables.held(p);
    assert_eq!(old.client.identity(), identity_of(form));
    old
}

/// Option 61 of type `00` or `ff` whose six-octet body is another machine's MAC address Y,
/// with a reservation by Windows' key Y: the client takes that reservation ahead of the
/// reservation of its own MAC address, as Windows matched it.
#[test]
fn option_61_carrying_another_mac_takes_that_key_before_its_own_mac() {
    let m = mac(0x20);
    let y = mac(0x21);
    let tables = reserved(&y, true);
    for kind in [0x00, 0xff] {
        let form: Form = (m, Some([&[kind][..], &y].concat()));
        assert_eq!(
            tables.offer(&discover(&form)),
            Some(RESERVED),
            "{kind:#04x}"
        );
    }
    assert_eq!(tables.offer(&discover(&(m, None))), Some(ip("192.0.2.20")));
}

/// A machine with a reservation by MAC M in one scope and one by Windows' key M in a sibling
/// scope of its shared network (IPAM refuses the pair within one scope) gets the key's
/// address in both forms, as a Windows server gave it: its network boot without option 61
/// and its operating system with option 61 `01` and M.
#[test]
fn a_mac_and_a_key_reservation_in_sibling_scopes_give_one_address_to_a_network_boot() {
    let m = mac(0x20);
    let by_key = ip("198.51.100.40");
    let mut tables = Tables::new();
    let held = reservation(&tables.world, by_key, marked(&m));
    let shared = Some(tenko_core::dhcp::SharedNetworkId::generate());
    tables
        .world
        .reserve(|scope| scope.shared_network = shared, [held]);
    let firmware: Form = (m, None);
    let system: Form = (m, Some([&[1][..], &m].concat()));
    assert_eq!(tables.offer(&discover(&firmware)), Some(by_key));
    assert_eq!(tables.offer(&discover(&system)), Some(by_key));
}

/// The residual of a reservation by Windows' key S: a host that sends S under another type
/// octet and `chaddr` is its client too, and takes R from the client of S that holds a bound
/// lease there.
#[test]
fn another_form_of_the_key_takes_the_reserved_address_from_a_bound_lease() {
    let key = [0x02, 0x50, 0x4c, 0x00, 0x09, 0x41, 0x42];
    let holder: Form = (mac(0x30), Some([&[1][..], &key].concat()));
    let claimant: Form = (mac(0x31), Some([&[0xff][..], &key].concat()));
    let mut tables = reserved(&key, true);
    put(&mut tables, &holder, RESERVED);
    assert_eq!(tables.offer(&discover(&claimant)), Some(RESERVED));
    let (action, change) = tables.run(&select(&claimant, RESERVED));
    assert!(is_ack(action), "{action:?}");
    tables.commit(&change).expect("the commit replaces the row");
    assert_eq!(
        tables.held(RESERVED).client.identity(),
        identity_of(&claimant)
    );
}

/// i2: the client's row at its reservation under another type octet (i1, `00` and S) is
/// its own: the REQUEST of `01` and S takes it, and the commit replaces the row.
#[test]
fn a_client_in_another_type_octet_replaces_its_own_row_at_commit() {
    let mut tables = reserved(&I2.key(), true);
    put(&mut tables, &I2.typed(0), RESERVED);
    let (action, change) = tables.run(&select(&I2.measured(), RESERVED));
    assert!(is_ack(action), "{action:?}");
    let row = tables.commit(&change).expect("the commit replaces the row");
    assert_eq!(row.client.identity(), identity_of(&I2.measured()));
    assert_eq!(
        tables.held(RESERVED).client.identity(),
        identity_of(&I2.measured())
    );
}

/// Another key's row at the reservation stops it: the client is served from the pool, a
/// REQUEST of the address is refused, and the row stays.
#[test]
fn a_windows_reservation_never_replaces_another_clients_row() {
    let mut tables = reserved(&D.key(), true);
    put(&mut tables, &STRANGER, RESERVED);
    let offered = tables.offer(&discover(&D.measured()));
    assert!(
        offered.is_some() && offered != Some(RESERVED),
        "{offered:?}"
    );
    let (action, _) = tables.run(&select(&D.measured(), RESERVED));
    assert!(
        matches!(
            action,
            Action::Reply {
                kind: MessageType::Nak,
                ..
            }
        ),
        "{action:?}"
    );
    assert_eq!(
        tables.held(RESERVED).client.identity(),
        identity_of(&STRANGER)
    );
}

/// A RELEASE or a DECLINE of the reserved address in another form of the key, or by another
/// `chaddr`, is not the row's holder and is ignored; the holder's own RELEASE commits.
#[test]
fn a_release_or_decline_by_another_form_is_ignored() {
    let mut tables = reserved(&I2.key(), true);
    put(&mut tables, &I2.typed(0), RESERVED);
    let release = |form: &Form| {
        let mut release = ask(form, MessageType::Release);
        (release.ciaddr, release.giaddr) = (Some(RESERVED), None);
        release
    };
    for form in [I2.measured(), I2.typed(0xff), STRANGER] {
        let mut decline = ask(&form, MessageType::Decline);
        (decline.requested, decline.server_id) = (Some(RESERVED), Some(SERVER));
        for message in [release(&form), decline] {
            assert_eq!(
                tables.run(&message).0,
                Action::Ignore(IgnoreReason::NotHolder),
                "{form:?} {:?}",
                message.kind
            );
        }
    }
    assert_eq!(tables.run(&release(&I2.typed(0))).0, Action::Commit);
}

/// Replacing the client's own row under another form takes one offer token, as replacing a
/// MAC reservation's row does: with one offer a second (a bucket of ten), the forms take the
/// address from each other ten times and the eleventh replace is limited.
#[test]
fn replacing_its_own_row_takes_one_offer_token() {
    let mut tables = Tables::of(World::limited(
        tenko_dhcp::guard::DhcpProfile::Standard,
        tenko_core::dhcp::DhcpLimits {
            offers_per_second: Some(1),
            renew_cache_percent: Some(0),
            ..tenko_core::dhcp::DhcpLimits::default()
        },
    ));
    let held = reservation(&tables.world, RESERVED, marked(&B.key()));
    tables.world.reserve(|_| {}, [held]);
    put(&mut tables, &B.typed(1), RESERVED);
    let forms = [B.measured(), B.typed(1)];
    let replaces = (0..12)
        .take_while(|n| {
            let mut scratch = Scratch::new();
            let [index, _] = tables.tables();
            let action = tables.run_on(index, &select(&forms[n % 2], RESERVED), &mut scratch);
            if action == Action::Drop(DropReason::Limited) {
                return false;
            }
            assert!(is_ack(action), "{n}: {action:?}");
            tables.commit(&scratch.change.clone()).expect("replaced");
            true
        })
        .count();
    assert_eq!(replaces, 10);
}

/// A pool address is never compared by Windows' key: when another client holds the
/// reservation, the client of `ff` and S is not offered the pool row of `00` and S, a row
/// Tenko made for another identity.
#[test]
fn a_pool_lease_of_00_s_is_never_offered_to_ff_s() {
    let mut tables = reserved(&C.key(), true);
    put(&mut tables, &STRANGER, RESERVED);
    put(&mut tables, &C.typed(0), POOL);
    let mut asking = discover(&C.typed(0xff));
    asking.requested = Some(POOL);
    let offered = tables.offer(&asking);
    assert!(
        offered.is_some() && offered != Some(POOL) && offered != Some(RESERVED),
        "{offered:?}"
    );
}

/// The offer of the reservation is held under its key: another form of the key is offered
/// the address while the offer holds, a stranger is not.
#[test]
fn the_offer_of_a_windows_reservation_holds_for_every_form() {
    let tables = reserved(&A.key(), true);
    for (index, leases) in tables.tables().into_iter().enumerate() {
        let offers = OfferTable::with_capacity(64);
        let mut scratch = Scratch::new();
        let run = |ask: &Ask, scratch: &mut Scratch| {
            let action = tables.run_with(leases, &offers, &HashedAllocator, ask, scratch);
            offered(action, scratch)
        };
        assert_eq!(run(&discover(&A.measured()), &mut scratch), Some(RESERVED));
        for form in A.forms() {
            assert_eq!(
                run(&discover(&form), &mut scratch),
                Some(RESERVED),
                "{index} {form:?}"
            );
        }
        let mut stranger = discover(&STRANGER);
        stranger.requested = Some(RESERVED);
        assert_ne!(run(&stranger, &mut scratch), Some(RESERVED), "{index}");
    }
}

/// An adopted row at a reservation by Windows' key M, while a person's reservation by MAC M
/// holds another address: in the takeover's scope, which is not authoritative, the client
/// with option 61 `01` and M is the reservation by key's, as on Windows: its renewal at the
/// adopted address is acknowledged, a DISCOVER gets that address, and the adopted row stays.
#[test]
fn an_adopted_row_and_the_reservation_agree_on_the_address() {
    let m = mac(0x20);
    let mut tables = reserved(&m, false);
    // Adopted as Windows keeps it, option 61 `01` and M.
    let form: Form = (m, Some([&[1][..], &m].concat()));
    put(&mut tables, &form, RESERVED);
    let mut row = tables.held(RESERVED);
    row.adopted = Some(tenko_core::dhcp::Adopted {
        mirror: tenko_core::MirrorId::generate(),
        sequence: 7,
        guessed: false,
    });
    tables.put(row);
    let mut rebind = ask(&form, MessageType::Request);
    rebind.broadcast = true;
    rebind.ciaddr = Some(RESERVED);
    let (action, _) = tables.run(&rebind);
    assert!(is_ack(action), "{action:?}");
    assert_eq!(tables.offer(&discover(&form)), Some(RESERVED));
    assert!(
        tables.held(RESERVED).adopted.is_some(),
        "the adopted row stays"
    );
    for leases in tables.tables() {
        assert!(leases.get(tables.world.vrf, RESERVED).is_some());
    }
}
