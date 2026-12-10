//! Windows' key on a takeover's rows (WP14.2, the owner's decision of 2026-12-09, a
//! deviation from RFC 2131 section 4.2) through the engine's entry point and the committer's
//! batch, on the production table and the reference one. Windows stores every client
//! identifier without its type octet and keys a client by it, else by its `chaddr`; the
//! adoption stores that key S with the type octet Windows' DHCID shows. While an adopted row
//! is bound, a request whose key is S is its client on every path, local, relayed and
//! routed, whatever its type octet; of several such rows, the one at the address asked for,
//! else the latest; an ended row not yet expired gives its address back. Any other key is
//! another client, and a row Tenko made itself matches its exact identity only. The row's
//! identity is never rewritten. Rows of E76 and E78; and the relay counter a takeover's check
//! reads.
//!
//! The clients are the lab's measured ones (the fixture bytes of the WP14.2 lab order, zone
//! `corp.example.test`). The world is `engine_world`'s: scope A `192.0.2.0/24` behind the
//! relay 192.0.2.1, scope B `198.51.100.0/24` on the listener's link; both authoritative, so
//! that a request the rule does not cover gets a NAK. Documentation addresses (RFC 5737).

mod engine_world;
mod windows_world;

use std::net::{Ipv4Addr, SocketAddrV4};

use engine_world::{Ask, RELAY, SERVER, World, at, ip, t0};
use tenko_core::{
    NodeId, Revision,
    dhcp::{BindingState, Lease, LeaseEventKind, lease::windows_key},
    dns::DnsName,
    serde_util::HexBytes,
};
use tenko_dhcp::{
    allocator::{Allocator, ReferenceAllocator},
    ddns::dhcid::dhcid,
    feed::{Change, Delta, DhcpData},
    lease::expiry::expired,
    lease::{LeaseFollower, LeaseTable, MemLeaseTable, PendingChange, SharedLeases, batch},
    v4::{
        MessageType,
        engine::{self, Action, HashedAllocator, IgnoreReason, Scratch},
    },
};
use windows_world::*;

/// What an action is, without its length and destination, to compare two clients' answers.
fn outcome(action: Action) -> String {
    match action {
        Action::Reply { kind, .. } => format!("reply {kind:?}"),
        Action::CommitThenReply { kind, .. } => format!("commit {kind:?}"),
        other => format!("{other:?}"),
    }
}

/// A broadcast REQUEST without a server identifier and with `ciaddr`, as a Windows client
/// sends after its unanswered unicast ones: on the listener's link (renewing), through the
/// relay (rebinding), or unicast from another network (a renewal routed to the server).
fn renewals(form: &Form, local: Ipv4Addr, relayed: Ipv4Addr) -> [Ask; 3] {
    let mut renew = ask(form, MessageType::Request);
    renew.giaddr = None;
    renew.broadcast = true;
    renew.ciaddr = Some(local);
    let mut rebind = ask(form, MessageType::Request);
    rebind.broadcast = true;
    rebind.ciaddr = Some(relayed);
    let mut routed = ask(form, MessageType::Request);
    routed.giaddr = None;
    routed.ciaddr = Some(relayed);
    [renew, rebind, routed]
}

/// The other requests of a client, local or relayed: INIT-REBOOT, DISCOVER, SELECTING,
/// RELEASE and DECLINE of `addr`.
fn others(form: &Form, giaddr: Option<Ipv4Addr>, addr: Ipv4Addr) -> [Ask; 5] {
    let of = |kind| {
        let mut ask = ask(form, kind);
        ask.giaddr = giaddr;
        ask
    };
    let mut reboot = of(MessageType::Request);
    reboot.requested = Some(addr);
    let discover = of(MessageType::Discover);
    let mut select = of(MessageType::Request);
    select.requested = Some(addr);
    select.server_id = Some(SERVER);
    let mut release = of(MessageType::Release);
    release.ciaddr = Some(addr);
    release.server_id = Some(SERVER);
    let mut decline = of(MessageType::Decline);
    decline.requested = Some(addr);
    decline.server_id = Some(SERVER);
    [reboot, discover, select, release, decline]
}

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 131);
const RELAYED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 131);
const SECOND: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 132);

/// Tables with `fixture`'s adopted row at both addresses.
fn adopted(fixture: Fixture) -> Tables {
    let mut tables = Tables::new();
    tables.adopt(fixture, LOCAL, false);
    tables.adopt(fixture, RELAYED, false);
    tables
}

/// The same request from another client: no option 61 and another `chaddr`.
fn stranger(ask: &Ask) -> Ask {
    let mut ask = ask.clone();
    ask.chaddr = Some([0x02, 0x50, 0x4c, 0x00, 0x09, 0x99]);
    ask.id = None;
    ask
}

/// Every stored form and every request form of a measured client has its key S.
#[test]
fn every_form_of_a_measured_client_has_its_key() {
    for fixture in FIXTURES {
        let key = fixture.key();
        assert_eq!(windows_key(&fixture.stored().identity()), Some(&key[..]));
        for form in fixture.forms() {
            assert_eq!(windows_key(&identity_of(&form)), Some(&key[..]), "{form:?}");
        }
    }
}

/// The stored forms are the ones Windows' records were written for: the DHCID Tenko
/// computes for each is the record the lab measured.
#[test]
fn the_stored_forms_carry_the_measured_dhcid() {
    for fixture in FIXTURES {
        let name = DnsName::new(fixture.name).expect("a name");
        assert_eq!(
            dhcid(&fixture.stored(), &name),
            hex(fixture.dhcid),
            "{}",
            fixture.name
        );
    }
}

/// E76: every measured client, under every form of its key (each type octet, and no option
/// 61 with `chaddr` S), renews, rebinds and renews routed its adopted row, is acknowledged
/// at INIT-REBOOT and SELECTING, offered its address, and releases or declines it, local
/// and relayed; the commit keeps the row's identity, names and mark.
#[test]
fn every_type_octet_of_s_is_the_rows_client_on_every_path() {
    for fixture in FIXTURES {
        for form in fixture.forms() {
            let path = |what: &str| format!("{} {form:?} {what}", fixture.name);
            for (n, request) in renewals(&form, LOCAL, RELAYED).iter().enumerate() {
                let mut tables = adopted(fixture);
                let (action, change) = tables.run(request);
                assert!(is_ack(action), "{}: {action:?}", path(&n.to_string()));
                let held = tables.held(change.addr);
                let lease = tables.commit(&change).expect("the row's own client");
                assert_eq!(
                    (lease.client, lease.adopted, lease.hostname),
                    (held.client, held.adopted, held.hostname),
                    "{}",
                    path(&n.to_string())
                );
            }
            for (giaddr, addr) in [(None, LOCAL), (Some(RELAY), RELAYED)] {
                let [reboot, discover, select, release, decline] = others(&form, giaddr, addr);
                for request in [&reboot, &select] {
                    let mut tables = adopted(fixture);
                    let (action, change) = tables.run(request);
                    assert!(is_ack(action), "{}: {action:?}", path("request"));
                    assert_eq!(change.addr, addr);
                    let held = tables.held(addr);
                    let lease = tables.commit(&change).expect("committed");
                    assert_eq!(lease.client, held.client, "{}", path("request"));
                }
                assert_eq!(
                    adopted(fixture).offer(&discover),
                    Some(addr),
                    "{}",
                    path("discover")
                );
                for (request, state) in [
                    (&release, BindingState::Released),
                    (&decline, BindingState::Abandoned),
                ] {
                    let mut tables = adopted(fixture);
                    let (action, change) = tables.run(request);
                    assert_eq!(action, Action::Commit, "{}", path("release"));
                    let lease = tables.commit(&change).expect("committed");
                    assert_eq!((lease.state, lease.adopted), (state, None));
                }
            }
        }
    }
}

/// Another key is another client on every path, also the fixture's own `chaddr` without
/// option 61 when that `chaddr` is not S: it gets what a host of another hardware address
/// gets, and the row is unchanged.
#[test]
fn another_s_is_another_client() {
    for fixture in FIXTURES {
        let mut other = fixture.key();
        *other.last_mut().expect("a key") ^= 1;
        let mut forms: Vec<Form> = [0u8, 1, 0xff]
            .map(|kind| (fixture.chaddr, Some([&[kind][..], &other].concat())))
            .into();
        if fixture.key() != fixture.chaddr {
            forms.push((fixture.chaddr, None));
        }
        let tables = adopted(fixture);
        for form in forms {
            let [l_reboot, l_discover, l_select, l_release, l_decline] = others(&form, None, LOCAL);
            let [r_reboot, r_discover, r_select, r_release, r_decline] =
                others(&form, Some(RELAY), RELAYED);
            let [renew, rebind, routed] = renewals(&form, LOCAL, RELAYED);
            for request in [
                renew, rebind, routed, l_reboot, l_select, l_release, l_decline, r_reboot,
                r_select, r_release, r_decline,
            ] {
                let (action, change) = tables.run(&request);
                let (other, _) = tables.run(&stranger(&request));
                let what = format!("{} {form:?}", fixture.name);
                assert_eq!(outcome(action), outcome(other), "{what}");
                assert!(!is_ack(action) && action != Action::Commit, "{what}");
                assert!(![LOCAL, RELAYED].contains(&change.addr), "{what}");
            }
            for (discover, addr) in [(&l_discover, LOCAL), (&r_discover, RELAYED)] {
                assert_ne!(tables.offer(discover), Some(addr), "{form:?}");
            }
        }
    }
}

/// A row Tenko made itself matches its exact identity only: another type octet of the same
/// octets is another client, as RFC 2131 section 4.2 says.
#[test]
fn an_ordinary_row_is_its_exact_identity_only() {
    for fixture in FIXTURES {
        let mut tables = Tables::new();
        tables.row(fixture, LOCAL, None, t0(), at(3_600));
        let stored = fixture.stored().identity();
        for form in fixture.forms() {
            let [renew, ..] = renewals(&form, LOCAL, RELAYED);
            let (action, _) = tables.run(&renew);
            if identity_of(&form) == stored {
                assert!(is_ack(action), "{} {form:?}: {action:?}", fixture.name);
            } else {
                let (other, _) = tables.run(&stranger(&renew));
                assert_eq!(outcome(action), outcome(other), "{} {form:?}", fixture.name);
            }
        }
    }
}

/// Two bound adopted rows of one key in a scope (two Windows servers of one subnet): every
/// path takes the row at the address asked for, else the one with the latest `cltt`.
#[test]
fn several_rows_of_one_s_pick_the_asked_else_the_latest_on_every_path() {
    let two = || {
        let mut tables = Tables::new();
        tables.adopt(A, LOCAL, false);
        tables.row(A, SECOND, Some(true), at(60), at(3_660));
        tables
    };
    let form = A.measured();
    let mut discover = ask(&form, MessageType::Discover);
    discover.giaddr = None;
    assert_eq!(two().offer(&discover), Some(SECOND), "the latest");
    for addr in [LOCAL, SECOND] {
        let mut asked = discover.clone();
        asked.requested = Some(addr);
        assert_eq!(two().offer(&asked), Some(addr), "option 50");
        let [renew, ..] = renewals(&form, addr, RELAYED);
        let [reboot, _, select, release, decline] = others(&form, None, addr);
        for request in [&renew, &reboot, &select] {
            let mut tables = two();
            let (action, change) = tables.run(request);
            assert!(is_ack(action), "{addr}: {action:?}");
            assert_eq!(change.addr, addr);
            let held = tables.held(addr);
            let lease = tables.commit(&change).expect("committed");
            assert_eq!(lease.client, held.client);
        }
        for request in [&release, &decline] {
            let (action, change) = two().run(request);
            assert_eq!((action, change.addr), (Action::Commit, addr));
        }
    }
}

/// The audit names the sender: an adopted row renewed by its key from another `chaddr`
/// keeps its own identity, and the history event carries the sender's `chaddr`.
#[test]
fn the_history_names_the_sender_and_the_row_keeps_its_identity() {
    let tables = adopted(C);
    let sender = [0x02, 0x50, 0x4c, 0x00, 0x09, 0x42];
    let [renew, ..] = renewals(&(sender, C.measured().1), LOCAL, RELAYED);
    let (action, change) = tables.run(&renew);
    assert!(is_ack(action), "{action:?}");
    let previous = tables.held(LOCAL);
    let built = batch::build(
        &change,
        NodeId(1),
        Some(&previous),
        |lease| tables.index.index_after(lease, &[]),
        at(600),
    )
    .expect("built");
    assert_eq!(built.lease.client, previous.client, "the row's own");
    assert_eq!(built.history.client.chaddr.0, sender, "the sender");
    assert_eq!(built.history.client.client_id, C.stored().client_id);
}

/// A request without option 61 of `htype` 6 (IEEE 802) whose `chaddr` is S is the client of
/// the row stored without option 61, `htype` 1 and `chaddr` S: the key ignores `htype`.
#[test]
fn another_htype_without_option_61_matches_the_hardware_row() {
    let mut tables = adopted(G);
    let [mut renew, ..] = renewals(&(G.chaddr, None), LOCAL, RELAYED);
    renew.htype = Some(6);
    let (action, change) = tables.run(&renew);
    assert!(is_ack(action), "{action:?}");
    let held = tables.held(LOCAL);
    assert_eq!(tables.commit(&change).expect("renewed").client, held.client);
}

/// A bound row of the key wins over an ended one, also one with a later `cltt`.
#[test]
fn a_bound_row_wins_over_an_ended_one_of_its_key() {
    let mut tables = Tables::new();
    tables.adopt(A, LOCAL, false);
    tables.row(A, SECOND, Some(false), at(100), at(300));
    let form = A.measured();
    let mut discover = ask(&form, MessageType::Discover);
    discover.giaddr = None;
    assert_eq!(tables.offer(&discover), Some(LOCAL));
    let [renew, ..] = renewals(&form, LOCAL, RELAYED);
    let (action, change) = tables.run(&renew);
    assert!(is_ack(action), "{action:?}");
    assert_eq!(change.addr, LOCAL);
}

/// An adopted row that ended but was not yet expired gives its address to a request of its
/// key, and is no holder: the new lease is written at that address under the identity the
/// client presents, with the names the row recorded, so that the DDNS worker moves them.
#[test]
fn an_ended_adopted_row_gives_its_address_and_name_to_the_new_lease() {
    let mut tables = Tables::new();
    tables.row(A, LOCAL, Some(true), t0(), at(300));
    let form = A.typed(6);
    let mut discover = ask(&form, MessageType::Discover);
    discover.giaddr = None;
    assert_eq!(tables.offer(&discover), Some(LOCAL));
    assert_ne!(
        tables.offer(&stranger(&discover)),
        Some(LOCAL),
        "the rule, not the pool"
    );
    let [_, _, select, release, _] = others(&form, None, LOCAL);
    let (action, _) = tables.run(&release);
    assert_eq!(action, Action::Ignore(IgnoreReason::NotHolder));
    let (action, change) = tables.run(&select);
    assert!(is_ack(action), "{action:?}");
    let lease = tables.commit(&change).expect("a new binding");
    assert_eq!(lease.client.identity(), identity_of(&form));
    assert_eq!(
        lease.ddns.dhcid,
        Some(HexBytes(hex(A.dhcid))),
        "the recorded names"
    );
    assert_eq!(lease.adopted, None);
}

/// After a release, or once the row was expired, another form is another client: a new
/// binding of the address is written under the identity it presents, without the row's
/// names or mark.
#[test]
fn after_a_release_or_an_expiry_another_form_is_another_client() {
    let other = A.typed(1);
    let [.., release, _] = others(&A.measured(), None, LOCAL);
    let [_, _, select, ..] = others(&other, None, LOCAL);
    let mut released = adopted(A);
    let (action, change) = released.run(&release);
    assert_eq!(action, Action::Commit);
    released.commit(&change).expect("released");
    let mut ended = adopted(A);
    let row = expired(&ended.held(LOCAL), NodeId(1), at(300));
    ended.world.leases.apply(row.clone());
    ended.index.apply_at(row, Revision(3));
    for mut tables in [released, ended] {
        let (action, change) = tables.run(&select);
        assert!(is_ack(action), "{action:?}");
        let lease = tables.commit(&change).expect("a new binding");
        assert_eq!(lease.client.identity(), identity_of(&other));
        assert_eq!((lease.hostname, lease.adopted), (None, None));
    }
}

/// The committer's recheck: a change of another key over a bound adopted row, or of another
/// type octet over a row Tenko made, is another client's and refused; another type octet of
/// the adopted row's key renews it.
#[test]
fn the_commit_recheck_refuses_another_key() {
    let change = |tables: &Tables, id: &str| {
        PendingChange::new(
            LeaseEventKind::Renewed,
            tables.world.vrf,
            tables.world.scope_of(LOCAL).prefix,
            LOCAL,
            1,
            &A.chaddr,
            Some(&hex(id)),
            BindingState::Active,
            at(600),
            at(4_200),
        )
    };
    let refused = Err(batch::BuildError::HeldByOther);
    let mut tables = adopted(A);
    assert_eq!(
        tables.commit(&change(&tables, "00504c35420000000b")),
        refused
    );
    let held = tables.held(LOCAL);
    let lease = tables
        .commit(&change(&tables, "06504c35420000000a"))
        .expect("renewed");
    assert_eq!((lease.client, lease.adopted), (held.client, held.adopted));
    let mut plain = Tables::new();
    plain.row(A, LOCAL, None, t0(), at(3_600));
    assert_eq!(plain.commit(&change(&plain, "00504c35420000000a")), refused);
}

/// A row whose identity was guessed and one a record verified match alike and keep their
/// mark across renewals; an adopted row's early renewal is answered from the renewal cache
/// like any other.
#[test]
fn a_guessed_and_a_verified_row_match_alike() {
    let form = C.typed(0);
    let [renew, ..] = renewals(&form, LOCAL, RELAYED);
    for guessed in [false, true] {
        let mut cached = Tables::of(World::limited(
            tenko_dhcp::guard::DhcpProfile::Lab,
            tenko_core::dhcp::DhcpLimits {
                renew_cache_percent: Some(90),
                ..tenko_core::dhcp::DhcpLimits::default()
            },
        ));
        cached.adopt(C, LOCAL, guessed);
        let (action, _) = cached.run(&renew);
        assert_eq!(outcome(action), "reply Ack", "cached, {guessed}");
        let mut tables = Tables::new();
        tables.adopt(C, LOCAL, guessed);
        let mark = tables.held(LOCAL).adopted;
        let (action, change) = tables.run(&renew);
        assert!(is_ack(action), "{guessed}: {action:?}");
        assert_eq!(tables.commit(&change).expect("renewed").adopted, mark);
    }
}

/// An INIT-REBOOT for another address than the adopted row's gets the same answer under
/// every form of its key: all are known, so all get a NAK.
#[test]
fn an_init_reboot_for_another_address_gets_the_same_answer_under_every_form() {
    let tables = adopted(G);
    for form in G.forms() {
        let [reboot, ..] = others(&form, None, ip("198.51.100.140"));
        assert_eq!(outcome(tables.run(&reboot).0), "reply Nak", "{form:?}");
    }
}

/// The committer judges the adopted row bound by the clock guard's time as the engine does:
/// during a forward hold, another form's renewal 30 s after the row's end by the wall clock
/// renews the row, keeping its identity and mark.
#[test]
fn the_commit_recheck_uses_the_clock_guard_as_the_engine_does() {
    let mut tables = Tables::new();
    tables.adopt(G, LOCAL, true);
    let held = tables.held(LOCAL);
    let (chaddr, id) = G.typed(1);
    let change = PendingChange::new(
        LeaseEventKind::Renewed,
        tables.world.vrf,
        held.scope,
        LOCAL,
        1,
        &chaddr,
        id.as_deref(),
        BindingState::Active,
        at(3_630),
        at(7_200),
    );
    let _hold = tenko_core::clock::testing::hold_jump(60_000, t0());
    assert!(change.is_adopted_client_of(&held));
    assert!(!batch::held_by_other(&change, Some(&held), at(3_630)));
    let lease = change.to_lease(NodeId(1), Some(&held));
    assert_eq!((lease.client, lease.adopted), (held.client, held.adopted));
}

/// i1 then i2 is one client: the row's identity and mark are byte-identical after renewals
/// under every form of its key in turn.
#[test]
fn the_stored_identity_never_changes_across_renewals() {
    let mut tables = adopted(I2);
    let stored = tables.held(LOCAL);
    let forms = I2.forms();
    for n in 0..2 * forms.len() {
        let [renew, ..] = renewals(&forms[n % forms.len()], LOCAL, RELAYED);
        let (action, change) = tables.run(&renew);
        assert!(is_ack(action), "renewal {n}: {action:?}");
        let lease = tables.commit(&change).expect("committed");
        assert_eq!(lease.client, stored.client, "renewal {n}");
        assert_eq!(lease.adopted, stored.adopted, "renewal {n}");
    }
}

/// A DISCOVER under another form takes nothing from the client's bound row: it is offered
/// the row's address, and the renewal under the measured form that follows with those
/// offers held is acknowledged with that address, with both allocators.
#[test]
fn a_discover_under_another_form_never_gets_the_renewal_a_nak() {
    let mut tables = Tables::new();
    tables.adopt(G, LOCAL, true);
    let mut discover = ask(&G.typed(1), MessageType::Discover);
    discover.giaddr = None;
    let [renew, ..] = renewals(&G.measured(), LOCAL, RELAYED);
    let allocators: [&dyn Allocator; 2] = [&HashedAllocator, &ReferenceAllocator];
    for allocator in allocators {
        for leases in tables.tables() {
            let offers = engine::OfferTable::with_capacity(64);
            let mut scratch = Scratch::new();
            let action = tables.run_with(leases, &offers, allocator, &discover, &mut scratch);
            assert_eq!(offered(action, &scratch), Some(LOCAL), "{action:?}");
            let action = tables.run_with(leases, &offers, allocator, &renew, &mut scratch);
            assert!(is_ack(action), "{action:?}");
            assert_eq!(scratch.change.addr, LOCAL);
        }
    }
}

/// The client of an adopted row is exempt from the limits on new clients in a DISCOVER
/// under another form (`leases_per_mac`, which counts the row of its MAC address, and the
/// offer rate), as a client that holds a lease by its identity is.
#[test]
fn another_form_is_exempt_from_the_limits_on_new_clients() {
    let mut tables = Tables::of(World::limited(
        tenko_dhcp::guard::DhcpProfile::Lab,
        tenko_core::dhcp::DhcpLimits {
            leases_per_mac: Some(1),
            offers_per_second: Some(1),
            ..tenko_core::dhcp::DhcpLimits::default()
        },
    ));
    tables.adopt(G, LOCAL, true);
    let mut discover = ask(&G.typed(0), MessageType::Discover);
    discover.giaddr = None;
    for n in 0..3 {
        assert_eq!(tables.offer(&discover), Some(LOCAL), "DISCOVER {n}");
    }
}

/// The adopted rows follow the feed and a restart: an image install, a delta that adds a
/// later row of the key, and one that removes it again.
#[test]
fn the_adopted_rows_follow_the_feed() {
    let mut tables = Tables::new();
    tables.adopt(A, LOCAL, false);
    let adopted = tables.held(LOCAL);
    let scope = adopted.scope;
    let mut data = DhcpData {
        revision: Revision(5),
        ..DhcpData::default()
    };
    data.leases.insert((adopted.vrf, LOCAL), adopted.clone());
    let mut follower = LeaseFollower::new(SharedLeases::default());
    follower.install(&data);
    let key = A.key();
    let found = |follower: &LeaseFollower, asked: Option<Ipv4Addr>| {
        follower
            .leases()
            .read()
            .adopted_row(scope, &key, asked, at(600))
            .map(|row| row.addr)
    };
    assert_eq!(found(&follower, None), Some(LOCAL), "after the install");
    let second = Lease {
        addr: SECOND,
        cltt: at(60),
        ..adopted.clone()
    };
    let row_key = (second.vrf, second.addr);
    follower
        .apply(&Delta {
            from: Revision(5),
            to: Revision(6),
            changes: vec![Change::Lease(row_key, Some(second))],
        })
        .expect("applied");
    assert_eq!(found(&follower, None), Some(SECOND), "the latest");
    assert_eq!(found(&follower, Some(LOCAL)), Some(LOCAL), "the one asked");
    follower
        .apply(&Delta {
            from: Revision(6),
            to: Revision(7),
            changes: vec![Change::Lease(row_key, None)],
        })
        .expect("applied");
    assert_eq!(found(&follower, None), Some(LOCAL), "the second removed");
    // A row Tenko made itself at the address, the same key without the mark.
    let unmarked = Lease {
        adopted: None,
        cltt: at(120),
        ..adopted
    };
    follower
        .apply(&Delta {
            from: Revision(7),
            to: Revision(8),
            changes: vec![Change::Lease((unmarked.vrf, LOCAL), Some(unmarked))],
        })
        .expect("applied");
    assert_eq!(found(&follower, None), None, "an unmarked row");
    assert!(
        MemLeaseTable::default()
            .adopted_row(scope, &key, None, at(600))
            .is_none()
    );
}

/// The relay counter: a trusted relay's packet for a link no served scope covers counts
/// under its entry and that link; a served scope's packet, an untrusted sender, or a link
/// outside the entry's links count nothing.
#[test]
fn the_relay_counter_counts_per_entry_and_link_only_for_unserved_links() {
    let world = World::trusting(
        tenko_dhcp::guard::DhcpProfile::Standard,
        Some(&["192.0.2.1/32=192.0.2.0/24+198.18.0.0/24"]),
    );
    let relay = "192.0.2.1/32".parse().expect("a prefix");
    let off: Ipv4Addr = ip("198.18.0.1");
    let send = |giaddr: Ipv4Addr, source: Ipv4Addr| {
        let mut ask = Ask::new(MessageType::Discover, CLIENT);
        ask.giaddr = Some(giaddr);
        world.run_from(
            &ask.bytes(),
            SocketAddrV4::new(source, 67),
            at(60),
            &mut Scratch::new(),
        )
    };
    for _ in 0..3 {
        send(off, RELAY);
    }
    send(RELAY, RELAY);
    send(ip("198.18.1.1"), RELAY);
    send(off, ip("192.0.2.2"));
    let report = world.guard.relay_report(Some(&world.image));
    assert_eq!(report.seen.len(), 1, "{:?}", report.seen);
    let seen = &report.seen[0];
    assert_eq!(
        (seen.relay, seen.link, seen.count, seen.last),
        (relay, "198.18.0.0/24".parse().expect("a link"), 3, at(60))
    );
    assert_eq!(report.seen_at(relay, seen.link), Some(at(60)));
    assert_eq!(
        report.seen_at(relay, "192.0.2.0/24".parse().expect("a link")),
        None
    );
}
