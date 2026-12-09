//! A takeover's guessed identity (WP14.2, owner decision F210, a deviation from RFC 2131
//! section 4.2) through the engine's entry point, on the production table and the reference
//! one: an adopted row whose identity was guessed (option 61 of type 1 with the MAC address)
//! is the client's under either form of its hardware address, no option 61 or that option
//! 61, on every path, local, relayed and routed, while it is the only adopted row of the
//! scope with that address and until it is released or ends; any other identifier is another
//! client. The commit goes through the committer's batch and never rewrites the row's
//! identity. Rows of E76 and E78; and the relay counter a takeover's check reads.
//!
//! The world is `engine_world`'s: scope A `192.0.2.0/24` behind the relay 192.0.2.1, scope B
//! `198.51.100.0/24` on the listener's link; both authoritative, so that a request the rule
//! does not cover gets a NAK. Documentation addresses (RFC 5737) and MACs (RFC 7042) only.

mod engine_world;

use std::net::{Ipv4Addr, SocketAddrV4};

use engine_world::{Ask, RELAY, SERVER, World, at, ip, mac, t0};
use tenko_core::{
    MirrorId, NodeId, Revision,
    dhcp::{Adopted, BindingState, Lease, LeaseEventKind},
};
use tenko_dhcp::{
    allocator::{Allocator, ReferenceAllocator, SingleNode},
    feed::{Change, Delta, DhcpData},
    lease::expiry::expired,
    lease::{
        LeaseFollower, LeaseIndex, LeaseTable, MemLeaseTable, PendingChange, SharedLeases, batch,
    },
    v4::{
        MessageType,
        engine::{self, Action, Context, HashedAllocator, ListenMode, Received, Scratch},
    },
};

/// The client of the tests: the row is adopted for its MAC address.
const CLIENT: u8 = 0x31;

/// An identity form of option 61 (none: the hardware address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Option 61 of type 1 with the MAC address.
    Type1,
    /// No option 61.
    Hardware,
    /// An RFC 4361 DUID: type 255, an IAID and a DUID-LL.
    Duid,
    /// Option 61 of type 1 with another MAC address.
    Foreign,
}

const FORMS: [Form; 3] = [Form::Type1, Form::Hardware, Form::Duid];

/// The two forms of the client's hardware address, and two identifiers of another client.
const BOTH: [Form; 2] = [Form::Type1, Form::Hardware];
const THIRD: [Form; 2] = [Form::Duid, Form::Foreign];

impl Form {
    fn client_id(self, k: u8) -> Option<Vec<u8>> {
        match self {
            Self::Type1 => Some([&[1][..], &mac(k)].concat()),
            Self::Hardware => None,
            Self::Duid => Some([&[255, 0, 0, 0, 7, 0, 3, 0, 1][..], &mac(k)].concat()),
            Self::Foreign => Some([&[1][..], &mac(k.wrapping_add(1))].concat()),
        }
    }

    fn ask(self, kind: MessageType, k: u8) -> Ask {
        let mut ask = Ask::new(kind, k);
        ask.with_id = false;
        ask.id = self.client_id(k);
        ask
    }
}

/// The world, its rows in a production table beside the reference one.
struct Tables {
    world: World,
    index: LeaseIndex,
}

impl Tables {
    fn new() -> Self {
        Self::of(World::new())
    }

    fn of(world: World) -> Self {
        let index = LeaseIndex::from_rows(
            world
                .leases
                .rows()
                .values()
                .map(|lease| (lease.clone(), Revision(1))),
            Revision(1),
        );
        Self { world, index }
    }

    /// Adopts a row of client `k`'s MAC address at `addr`, keyed by `form`, until an hour
    /// after `t0`.
    fn adopt(&mut self, k: u8, form: Form, addr: Ipv4Addr, guessed: bool) {
        let scope = self.world.scope_of(addr).prefix;
        let id = form.client_id(k);
        let mut lease = PendingChange::new(
            LeaseEventKind::Granted,
            self.world.vrf,
            scope,
            addr,
            1,
            &mac(k),
            id.as_deref(),
            BindingState::Active,
            t0(),
            at(3_600),
        )
        .to_lease(NodeId(1), None);
        lease.hostname = Some("printer".to_owned());
        lease.adopted = Some(Adopted {
            mirror: MirrorId::generate(),
            sequence: 7,
            guessed,
        });
        self.world.leases.apply(lease.clone());
        self.index.apply_at(lease, Revision(2));
    }

    fn tables(&self) -> [&dyn LeaseTable; 2] {
        [&self.index, &self.world.leases]
    }

    /// Runs `ask` against `leases`, with offers of its own so that each run starts without
    /// one.
    fn run_on(&self, leases: &dyn LeaseTable, ask: &Ask, scratch: &mut Scratch) -> Action {
        let offers = engine::OfferTable::with_capacity(64);
        self.run_with(leases, &offers, &HashedAllocator, ask, scratch)
    }

    /// Runs `ask` against `leases` and `offers` with `allocator` at `now`.
    fn run_with(
        &self,
        leases: &dyn LeaseTable,
        offers: &engine::OfferTable,
        allocator: &dyn Allocator,
        ask: &Ask,
        scratch: &mut Scratch,
    ) -> Action {
        let bytes = ask.bytes();
        let ctx = Context {
            image: &self.world.image,
            leases,
            offers,
            ownership: &SingleNode,
            allocator,
            settings: &self.world.settings,
            guard: &self.world.guard,
            accepting: true,
            now: at(600),
        };
        engine::handle(
            &ctx,
            &Received {
                bytes: &bytes,
                source: engine_world::source_of(&bytes),
                local: SERVER,
                mode: ListenMode::Relay,
            },
            scratch,
        )
        .action
    }

    /// Runs `ask` on both tables; they must agree. Returns the action and the change.
    fn run(&self, ask: &Ask) -> (Action, PendingChange) {
        let mut scratch = Scratch::new();
        let [index, reference] = self.tables();
        let first = self.run_on(index, ask, &mut scratch);
        let change = scratch.change.clone();
        assert_eq!(first, self.run_on(reference, ask, &mut scratch), "{ask:?}");
        (first, change)
    }

    /// Commits `change` as the committer does: the batch against the row held, then the
    /// row into both tables.
    fn commit(&mut self, change: &PendingChange) -> Result<Lease, batch::BuildError> {
        let previous = self.index.lease(change.vrf, change.addr);
        let built = batch::build(
            change,
            NodeId(1),
            previous.as_ref(),
            |lease| self.index.index_after(lease),
            at(600),
        )?;
        assert_eq!(
            built.history.client, built.lease.client,
            "the row's identity"
        );
        self.index.apply_at(built.lease.clone(), Revision(3));
        self.world.leases.apply(built.lease.clone());
        Ok(built.lease)
    }
}

fn is_ack(action: Action) -> bool {
    matches!(
        action,
        Action::CommitThenReply {
            kind: MessageType::Ack,
            ..
        }
    )
}

fn is_nak(action: Action) -> bool {
    matches!(
        action,
        Action::Reply {
            kind: MessageType::Nak,
            ..
        }
    )
}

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
fn renewals(form: Form, local: Ipv4Addr, relayed: Ipv4Addr) -> [Ask; 3] {
    let mut renew = form.ask(MessageType::Request, CLIENT);
    renew.giaddr = None;
    renew.broadcast = true;
    renew.ciaddr = Some(local);
    let mut rebind = form.ask(MessageType::Request, CLIENT);
    rebind.broadcast = true;
    rebind.ciaddr = Some(relayed);
    let mut routed = form.ask(MessageType::Request, CLIENT);
    routed.giaddr = None;
    routed.ciaddr = Some(relayed);
    [renew, rebind, routed]
}

/// The other requests of a client, local and relayed: INIT-REBOOT, DISCOVER, SELECTING,
/// RELEASE and DECLINE of the row's address `addr`.
fn others(form: Form, giaddr: Option<Ipv4Addr>, addr: Ipv4Addr) -> [Ask; 5] {
    let ask = |kind| {
        let mut ask = form.ask(kind, CLIENT);
        ask.giaddr = giaddr;
        ask
    };
    let mut reboot = ask(MessageType::Request);
    reboot.requested = Some(addr);
    let discover = ask(MessageType::Discover);
    let mut select = ask(MessageType::Request);
    select.requested = Some(addr);
    select.server_id = Some(SERVER);
    let mut release = ask(MessageType::Release);
    release.ciaddr = Some(addr);
    release.server_id = Some(SERVER);
    let mut decline = ask(MessageType::Decline);
    decline.requested = Some(addr);
    decline.server_id = Some(SERVER);
    [reboot, discover, select, release, decline]
}

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 131);
const RELAYED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 131);

/// Tables with a guessed row of the client at both addresses.
fn guessed() -> Tables {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    tables.adopt(CLIENT, Form::Type1, RELAYED, true);
    tables
}

/// The offered address of an OFFER in `scratch`.
fn offered(action: Action, scratch: &Scratch) -> Option<Ipv4Addr> {
    let Action::Reply {
        kind: MessageType::Offer,
        len,
        ..
    } = action
    else {
        return None;
    };
    Some(
        tenko_dhcp::v4::Message::parse(&scratch.reply[..len])
            .expect("parsed")
            .yiaddr(),
    )
}

/// E76: a client of each identity kind renews and rebinds its adopted lease, keyed by its
/// own identity, and never gets a NAK; each commit of a row not guessed clears the mark.
#[test]
fn each_identity_kind_renews_and_rebinds_its_adopted_lease() {
    for form in FORMS {
        for (n, ask) in renewals(form, LOCAL, RELAYED).iter().enumerate() {
            let mut tables = Tables::new();
            tables.adopt(CLIENT, form, LOCAL, false);
            tables.adopt(CLIENT, form, RELAYED, false);
            let (action, change) = tables.run(ask);
            assert!(is_ack(action), "{form:?} path {n}: {action:?}");
            let lease = tables.commit(&change).expect("committed");
            assert_eq!(lease.adopted, None, "{form:?} path {n}");
        }
    }
}

/// The renewal cache answers an early renewal without a write; an adopted row not guessed
/// commits its first REQUEST, so that its mark clears.
#[test]
fn an_adopted_row_bypasses_the_renewal_cache() {
    let mut tables = Tables::of(World::limited(
        tenko_dhcp::guard::DhcpProfile::Lab,
        tenko_core::dhcp::DhcpLimits {
            renew_cache_percent: Some(90),
            ..tenko_core::dhcp::DhcpLimits::default()
        },
    ));
    tables.adopt(CLIENT, Form::Type1, LOCAL, false);
    let [renew, ..] = renewals(Form::Type1, LOCAL, RELAYED);
    let (action, change) = tables.run(&renew);
    assert!(is_ack(action), "{action:?}");
    tables.commit(&change).expect("committed");
    // Committed and no longer adopted: the next early renewal is answered from the cache.
    let (action, _) = tables.run(&renew);
    assert!(
        matches!(
            action,
            Action::Reply {
                kind: MessageType::Ack,
                ..
            }
        ),
        "{action:?}"
    );
}

/// A guessed row keeps its mark, so its early renewal under either form is answered from
/// the renewal cache like any other.
#[test]
fn a_guessed_rows_early_renewal_is_answered_from_the_cache() {
    let mut tables = Tables::of(World::limited(
        tenko_dhcp::guard::DhcpProfile::Lab,
        tenko_core::dhcp::DhcpLimits {
            renew_cache_percent: Some(90),
            ..tenko_core::dhcp::DhcpLimits::default()
        },
    ));
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    for form in BOTH {
        let [renew, ..] = renewals(form, LOCAL, RELAYED);
        let (action, _) = tables.run(&renew);
        assert_eq!(outcome(action), "reply Ack", "{form:?}: {action:?}");
    }
}

/// E76: under either form the client renews, rebinds and renews routed from another network
/// its guessed row; the commit keeps the row's identity, names and mark.
#[test]
fn a_guessed_row_is_renewed_under_either_form_on_every_path() {
    for form in BOTH {
        for (n, ask) in renewals(form, LOCAL, RELAYED).iter().enumerate() {
            let mut tables = guessed();
            let (action, change) = tables.run(ask);
            assert!(is_ack(action), "{form:?} path {n}: {action:?}");
            let held = tables.index.lease(change.vrf, change.addr).expect("a row");
            let lease = tables.commit(&change).expect("the row's own client");
            assert_eq!(
                lease.client, held.client,
                "{form:?} path {n}: never rewritten"
            );
            assert_eq!(
                lease.adopted, held.adopted,
                "{form:?} path {n}: the mark stays"
            );
            assert_eq!(lease.hostname.as_deref(), Some("printer"));
        }
    }
}

/// E76: under either form the client is acknowledged at INIT-REBOOT and SELECTING, offered
/// its address in a DISCOVER, and releases or declines it, local and relayed.
#[test]
fn a_guessed_row_is_the_clients_under_either_form_on_the_other_paths() {
    for form in BOTH {
        for (giaddr, addr) in [(None, LOCAL), (Some(RELAY), RELAYED)] {
            let [reboot, discover, select, release, decline] = others(form, giaddr, addr);
            for ask in [&reboot, &select] {
                let mut tables = guessed();
                let (action, change) = tables.run(ask);
                assert!(is_ack(action), "{form:?} {addr}: {action:?}");
                assert_eq!(change.addr, addr);
                let held = tables.index.lease(change.vrf, addr).expect("a row");
                assert_eq!(
                    tables.commit(&change).expect("committed").client,
                    held.client
                );
            }
            let tables = guessed();
            for leases in tables.tables() {
                let mut scratch = Scratch::new();
                let action = tables.run_on(leases, &discover, &mut scratch);
                assert_eq!(
                    offered(action, &scratch),
                    Some(addr),
                    "{form:?}: {action:?}"
                );
            }
            for (ask, state) in [
                (&release, BindingState::Released),
                (&decline, BindingState::Abandoned),
            ] {
                let mut tables = guessed();
                let (action, change) = tables.run(ask);
                assert_eq!(action, Action::Commit, "{form:?} {addr} {state:?}");
                let lease = tables.commit(&change).expect("committed");
                assert_eq!((lease.state, lease.adopted), (state, None));
            }
        }
    }
}

/// A third identifier with the client's hardware address (a DUID, or option 61 of type 1
/// with another MAC address) is another client on every path: it gets what a host with
/// another hardware address gets, and the row is unchanged.
#[test]
fn a_third_identifier_is_another_client_on_every_path() {
    let stranger = |ask: &Ask| {
        let mut ask = ask.clone();
        ask.client = CLIENT.wrapping_add(9);
        ask.id = None;
        ask
    };
    for form in THIRD {
        let [renew, rebind, routed] = renewals(form, LOCAL, RELAYED);
        let [l_reboot, l_discover, l_select, l_release, l_decline] = others(form, None, LOCAL);
        let [r_reboot, r_discover, r_select, r_release, r_decline] =
            others(form, Some(RELAY), RELAYED);
        let asks = [
            renew, rebind, routed, l_reboot, l_select, l_release, l_decline, r_reboot, r_select,
            r_release, r_decline,
        ];
        for ask in &asks {
            let tables = guessed();
            let (action, change) = tables.run(ask);
            let (other, _) = tables.run(&stranger(ask));
            assert_eq!(outcome(action), outcome(other), "{form:?} {ask:?}");
            assert!(
                !is_ack(action) && action != Action::Commit,
                "{form:?}: {action:?}"
            );
            assert_ne!(change.addr, LOCAL);
            assert_ne!(change.addr, RELAYED);
        }
        let tables = guessed();
        for (discover, addr) in [(&l_discover, LOCAL), (&r_discover, RELAYED)] {
            for leases in tables.tables() {
                let mut scratch = Scratch::new();
                let action = tables.run_on(leases, discover, &mut scratch);
                let got = offered(action, &scratch).expect("an offer");
                assert_ne!(got, addr, "{form:?}: not the row's address");
            }
        }
    }
}

/// No equivalence for a row whose identity was not guessed, or with two adopted rows of one
/// MAC address in the scope: the other form's renewal gets a NAK as before. The committer
/// refuses the other form over a row not guessed or of another MAC address; that the row is
/// the only one of its MAC address is the engine's check, which the committer cannot see.
#[test]
fn no_other_form_without_a_guess_or_with_two_rows() {
    let [renew, ..] = renewals(Form::Hardware, LOCAL, RELAYED);
    let mut not_guessed = Tables::new();
    not_guessed.adopt(CLIENT, Form::Type1, LOCAL, false);
    let mut two = Tables::new();
    two.adopt(CLIENT, Form::Type1, LOCAL, true);
    two.adopt(CLIENT, Form::Duid, ip("198.51.100.132"), true);
    for tables in [&not_guessed, &two] {
        let (action, _) = tables.run(&renew);
        assert!(is_nak(action), "{action:?}");
    }
    // The committer's own check: the other form over a row not guessed, or of another MAC.
    let other_form = |tables: &Tables, k: u8| {
        PendingChange::new(
            LeaseEventKind::Renewed,
            tables.world.vrf,
            tables.world.scope_of(LOCAL).prefix,
            LOCAL,
            1,
            &mac(k),
            None,
            BindingState::Active,
            at(600),
            at(4_200),
        )
    };
    let refused = Err(batch::BuildError::HeldByOther);
    let change = other_form(&not_guessed, CLIENT);
    assert_eq!(not_guessed.commit(&change), refused);
    let mut other = guessed();
    let change = other_form(&other, CLIENT.wrapping_add(1));
    assert_eq!(other.commit(&change), refused, "another MAC address");
}

/// After a release, or once the row ended, the other form is another client: a new binding
/// of the address is written under the identity it presents, without the row's names or mark.
#[test]
fn after_a_release_or_an_end_the_other_form_is_another_client() {
    let [.., select, release, _] = others(Form::Hardware, None, LOCAL);
    let mut released = guessed();
    let (action, change) = released.run(&release);
    assert_eq!(action, Action::Commit);
    released.commit(&change).expect("released");
    let mut ended = guessed();
    let row = ended.index.lease(ended.world.vrf, LOCAL).expect("a row");
    let row = expired(&row, NodeId(1), at(300));
    ended.world.leases.apply(row.clone());
    ended.index.apply_at(row, Revision(3));
    for mut tables in [released, ended] {
        let (action, change) = tables.run(&select);
        assert!(is_ack(action), "{action:?}");
        let lease = tables.commit(&change).expect("a new binding");
        assert_eq!(lease.client.client_id, None, "the identity it presents");
        assert_eq!((lease.hostname, lease.adopted), (None, None));
    }
}

/// An ended row that keeps its mark does not count: beside it, the bound guessed row of the
/// same MAC address is still the client's under the other form.
#[test]
fn an_ended_row_of_the_same_mac_does_not_block_the_other_form() {
    let mut tables = guessed();
    let other = ip("198.51.100.132");
    tables.adopt(CLIENT, Form::Type1, other, true);
    let row = tables.index.lease(tables.world.vrf, other).expect("a row");
    let row = expired(&row, NodeId(1), at(300));
    tables.world.leases.apply(row.clone());
    tables.index.apply_at(row, Revision(3));
    let [renew, ..] = renewals(Form::Hardware, LOCAL, RELAYED);
    let (action, change) = tables.run(&renew);
    assert!(is_ack(action), "{action:?}");
    assert_eq!(change.addr, LOCAL);
}

/// An INIT-REBOOT for another address than the guessed row's gets the same answer under
/// either form: both are known, so both get a NAK.
#[test]
fn an_init_reboot_for_another_address_gets_the_same_answer_under_either_form() {
    let tables = guessed();
    let answers = BOTH.map(|form| {
        let [reboot, ..] = others(form, None, ip("198.51.100.140"));
        outcome(tables.run(&reboot).0)
    });
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], "reply Nak");
}

/// The committer judges the guessed row bound by the clock guard's time as the engine does:
/// during a forward hold, the other form's renewal 30 s after the row's end by the wall
/// clock renews the row, keeping its identity and mark.
#[test]
fn the_commit_recheck_uses_the_clock_guard_as_the_engine_does() {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let held = tables.index.lease(tables.world.vrf, LOCAL).expect("a row");
    let change = PendingChange::new(
        LeaseEventKind::Renewed,
        tables.world.vrf,
        held.scope,
        LOCAL,
        1,
        &mac(CLIENT),
        None,
        BindingState::Active,
        at(3_630),
        at(7_200),
    );
    let _hold = tenko_core::clock::testing::hold_jump(60_000, t0());
    assert!(change.is_guessed_form_of(&held));
    assert!(!batch::held_by_other(&change, Some(&held), at(3_630)));
    let lease = change.to_lease(NodeId(1), Some(&held));
    assert_eq!((lease.client, lease.adopted), (held.client, held.adopted));
}

/// The row's identity is byte-identical after any number of renewals under either form.
#[test]
fn the_stored_identity_never_changes_across_renewals() {
    let mut tables = guessed();
    let stored = tables.index.lease(tables.world.vrf, LOCAL).expect("a row");
    for n in 0..6 {
        let [renew, ..] = renewals(BOTH[n % 2], LOCAL, RELAYED);
        let (action, change) = tables.run(&renew);
        assert!(is_ack(action), "renewal {n}: {action:?}");
        let lease = tables.commit(&change).expect("committed");
        assert_eq!(
            lease.client.identity(),
            stored.client.identity(),
            "renewal {n}"
        );
        assert_eq!(lease.adopted, stored.adopted, "renewal {n}");
    }
}

/// A DISCOVER under the other form takes nothing from the client's bound row: it is offered
/// the row's address, and the renewal under the stored form that follows with those offers
/// held is acknowledged with that address, with both allocators.
#[test]
fn a_discover_under_the_other_form_never_gets_the_renewal_a_nak() {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let mut discover = Form::Hardware.ask(MessageType::Discover, CLIENT);
    discover.giaddr = None;
    let [renew, ..] = renewals(Form::Type1, LOCAL, RELAYED);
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

/// The client of a guessed row is exempt from the limits on new clients in a DISCOVER under
/// the other form (`leases_per_mac`, which counts the row of its MAC address, and the offer
/// rate), as a client that holds a lease by its identity is.
#[test]
fn the_other_form_is_exempt_from_the_limits_on_new_clients() {
    let mut tables = Tables::of(World::limited(
        tenko_dhcp::guard::DhcpProfile::Lab,
        tenko_core::dhcp::DhcpLimits {
            leases_per_mac: Some(1),
            offers_per_second: Some(1),
            ..tenko_core::dhcp::DhcpLimits::default()
        },
    ));
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let mut discover = Form::Hardware.ask(MessageType::Discover, CLIENT);
    discover.giaddr = None;
    for n in 0..3 {
        for leases in tables.tables() {
            let mut scratch = Scratch::new();
            let action = tables.run_on(leases, &discover, &mut scratch);
            assert_eq!(
                offered(action, &scratch),
                Some(LOCAL),
                "DISCOVER {n}: {action:?}"
            );
        }
    }
}

/// The adopted index follows the feed: an image install, a delta that adds a second row
/// of the MAC address, and one that removes it again.
#[test]
fn the_adopted_index_follows_the_feed() {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let adopted = tables
        .world
        .leases
        .lease(tables.world.vrf, LOCAL)
        .expect("a row");
    let scope = adopted.scope;
    let mut data = DhcpData {
        revision: Revision(5),
        ..DhcpData::default()
    };
    data.leases.insert((adopted.vrf, LOCAL), adopted.clone());
    let mut follower = LeaseFollower::new(SharedLeases::default());
    follower.install(&data);
    let found = |follower: &LeaseFollower| {
        follower
            .leases()
            .read()
            .guessed(scope, 1, &mac(CLIENT), at(600))
            .map(|row| row.addr)
    };
    assert_eq!(found(&follower), Some(LOCAL), "after the install");
    let second = Lease {
        addr: ip("198.51.100.132"),
        ..adopted
    };
    let key = (second.vrf, second.addr);
    follower
        .apply(&Delta {
            from: Revision(5),
            to: Revision(6),
            changes: vec![Change::Lease(key, Some(second))],
        })
        .expect("applied");
    assert_eq!(
        found(&follower),
        None,
        "two adopted rows of one MAC address"
    );
    follower
        .apply(&Delta {
            from: Revision(6),
            to: Revision(7),
            changes: vec![Change::Lease(key, None)],
        })
        .expect("applied");
    assert_eq!(found(&follower), Some(LOCAL), "the second removed");
    assert!(
        MemLeaseTable::default()
            .guessed(scope, 1, &mac(CLIENT), at(600))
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
