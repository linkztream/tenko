//! The rekey rule of a takeover (WP14.2, Windows takeover plan section 2.8, the RFC 2131
//! section 4.2 deviation Q7) through the engine's entry point, on the production table and
//! the reference one: an adopted row whose identity was guessed is the client's row when its
//! hardware address asks and no other adopted row of the scope carries that address, on
//! every path, local and relayed; the commit goes through the committer's batch and clears
//! the mark. Rows of E76 and E78; and the relay counter a takeover's check reads.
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
}

const FORMS: [Form; 3] = [Form::Type1, Form::Hardware, Form::Duid];

impl Form {
    fn client_id(self, k: u8) -> Option<Vec<u8>> {
        match self {
            Self::Type1 => Some([&[1][..], &mac(k)].concat()),
            Self::Hardware => None,
            Self::Duid => Some([&[255, 0, 0, 0, 7, 0, 3, 0, 1][..], &mac(k)].concat()),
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

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 131);
const RELAYED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 131);

/// E76: a client of each identity kind renews and rebinds its adopted lease, keyed by its
/// own identity, and never gets a NAK; each commit clears the mark.
#[test]
fn each_identity_kind_renews_and_rebinds_its_adopted_lease() {
    for form in FORMS {
        for (n, ask) in renewals(form, LOCAL, RELAYED).iter().enumerate() {
            let mut tables = Tables::new();
            tables.adopt(CLIENT, form, LOCAL, false);
            tables.adopt(CLIENT, form, RELAYED, false);
            let (action, change) = tables.run(ask);
            assert!(is_ack(action), "{form:?} path {n}: {action:?}");
            assert!(!change.rekey_adopted, "keyed by its own identity");
            let lease = tables.commit(&change).expect("committed");
            assert_eq!(lease.adopted, None, "{form:?} path {n}");
        }
    }
}

/// The renewal cache answers an early renewal without a write; an adopted row always
/// commits, so that its mark clears at the first REQUEST.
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

/// E76 with the identity guessed wrong (option 61 of type 1 adopted, the client sends none
/// or a DUID): renewing and rebinding, local and relayed, acknowledged; the commit writes the
/// client's identity, keeps the row's name and clears the mark. A renewal routed from
/// another network is ignored (the rekey rule never applies to it), and the REBINDING that
/// follows through the relay takes the row.
#[test]
fn a_wrong_guess_is_renewed_and_rebound_on_every_path() {
    for form in [Form::Hardware, Form::Duid] {
        let [renew, rebind, routed] = renewals(form, LOCAL, RELAYED);
        for (n, ask) in [&renew, &rebind, &routed].into_iter().enumerate() {
            let mut tables = Tables::new();
            tables.adopt(CLIENT, Form::Type1, LOCAL, true);
            tables.adopt(CLIENT, Form::Type1, RELAYED, true);
            let (mut action, mut change) = tables.run(ask);
            let ask = if n == 2 {
                assert_eq!(
                    action,
                    Action::Ignore(engine::IgnoreReason::NoRecord),
                    "{form:?} routed"
                );
                (action, change) = tables.run(&rebind);
                &rebind
            } else {
                ask
            };
            assert!(is_ack(action), "{form:?} path {n}: {action:?}");
            assert!(change.rekey_adopted);
            let lease = tables
                .commit(&change)
                .expect("the rekey is no other client");
            assert_eq!(
                lease.client.client_id.map(|id| id.0),
                form.client_id(CLIENT)
            );
            assert_eq!(lease.adopted, None);
            assert_eq!(
                lease.hostname.as_deref(),
                Some("printer"),
                "the same client"
            );
            // The client index follows: the next renewal is an ordinary one.
            let (action, change) = tables.run(ask);
            assert!(is_ack(action), "{form:?} path {n} again: {action:?}");
            assert!(!change.rekey_adopted);
        }
    }
}

/// The attack the routed exclusion closes: a host off the link sends a unicast REQUEST with
/// the victim's address and MAC address and an identifier of its own. It is ignored, and
/// the row is unchanged.
#[test]
fn a_routed_renewal_never_takes_a_guessed_row() {
    let tables = {
        let mut tables = Tables::new();
        tables.adopt(CLIENT, Form::Type1, RELAYED, true);
        tables
    };
    let held = |tables: &Tables| tables.index.lease(tables.world.vrf, RELAYED);
    let before = held(&tables);
    for form in [Form::Hardware, Form::Duid] {
        let [.., routed] = renewals(form, LOCAL, RELAYED);
        let (action, change) = tables.run(&routed);
        assert_eq!(
            action,
            Action::Ignore(engine::IgnoreReason::NoRecord),
            "{form:?}"
        );
        assert!(!change.rekey_adopted, "{form:?}");
    }
    assert_eq!(held(&tables), before);
}

/// A DISCOVER alone takes nothing from the real holder: another host broadcasts a DISCOVER
/// with the holder's MAC address and an identifier of its own and is offered the guessed
/// row's address; the holder's renewal that follows is still acknowledged with that address,
/// with both allocators.
#[test]
fn a_discover_with_the_holders_mac_never_gets_the_holder_a_nak() {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let mut discover = Form::Duid.ask(MessageType::Discover, CLIENT);
    discover.giaddr = None;
    let [renew, ..] = renewals(Form::Type1, LOCAL, RELAYED);
    let allocators: [&dyn Allocator; 2] = [&HashedAllocator, &ReferenceAllocator];
    for allocator in allocators {
        for leases in tables.tables() {
            let offers = engine::OfferTable::with_capacity(64);
            let mut scratch = Scratch::new();
            let action = tables.run_with(leases, &offers, allocator, &discover, &mut scratch);
            assert!(
                matches!(
                    action,
                    Action::Reply {
                        kind: MessageType::Offer,
                        ..
                    }
                ),
                "{action:?}"
            );
            let action = tables.run_with(leases, &offers, allocator, &renew, &mut scratch);
            assert!(is_ack(action), "{action:?}");
            assert_eq!(scratch.change.addr, LOCAL);
            assert!(!scratch.change.rekey_adopted, "the holder's own row");
        }
    }
}

/// A client the rekey rule gives a row is exempt from the limits on new clients in a
/// DISCOVER (`leases_per_mac`, which counts the adopted row of its MAC address, and the
/// offer rate), as a client that holds a lease by its identity is.
#[test]
fn a_rekey_client_is_exempt_from_the_limits_on_new_clients() {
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
            let action = tables.run_on(leases, &discover, &mut Scratch::new());
            assert!(
                matches!(
                    action,
                    Action::Reply {
                        kind: MessageType::Offer,
                        ..
                    }
                ),
                "DISCOVER {n}: {action:?}"
            );
        }
    }
}

/// E76: INIT-REBOOT with a wrong guess is acknowledged with the adopted address, local and relayed.
#[test]
fn a_wrong_guess_is_acked_at_init_reboot() {
    for (giaddr, addr) in [(None, LOCAL), (Some(RELAY), RELAYED)] {
        let mut tables = Tables::new();
        tables.adopt(CLIENT, Form::Type1, addr, true);
        let mut reboot = Form::Hardware.ask(MessageType::Request, CLIENT);
        reboot.giaddr = giaddr;
        reboot.requested = Some(addr);
        let (action, change) = tables.run(&reboot);
        assert!(is_ack(action), "{addr}: {action:?}");
        assert_eq!(change.addr, addr);
        tables.commit(&change).expect("committed");
    }
}

/// E76: DISCOVER with a wrong guess is offered the adopted address, and the SELECTING
/// REQUEST that follows is acknowledged.
#[test]
fn a_wrong_guess_is_offered_its_address_and_acked_when_selecting() {
    for (giaddr, addr) in [(None, LOCAL), (Some(RELAY), RELAYED)] {
        let mut tables = Tables::new();
        tables.adopt(CLIENT, Form::Type1, addr, true);
        let mut discover = Form::Hardware.ask(MessageType::Discover, CLIENT);
        discover.giaddr = giaddr;
        let mut scratch = Scratch::new();
        for leases in tables.tables() {
            let action = tables.run_on(leases, &discover, &mut scratch);
            let Action::Reply {
                kind: MessageType::Offer,
                len,
                ..
            } = action
            else {
                panic!("an offer: {action:?}");
            };
            let offer = tenko_dhcp::v4::Message::parse(&scratch.reply[..len]).expect("parsed");
            assert_eq!(offer.yiaddr(), addr);
        }
        let mut select = Form::Hardware.ask(MessageType::Request, CLIENT);
        select.giaddr = giaddr;
        select.requested = Some(addr);
        select.server_id = Some(SERVER);
        let (action, change) = tables.run(&select);
        assert!(is_ack(action), "{addr}: {action:?}");
        assert!(tables.commit(&change).expect("committed").adopted.is_none());
    }
}

/// E78: no rekey for a row whose identity was not guessed, for two adopted rows of one MAC
/// address in the scope, or for another MAC address: the renewal gets a NAK as before, and
/// the committer refuses the change even if it were flagged.
#[test]
fn no_rekey_without_a_guess_with_two_rows_or_for_another_mac() {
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
    let mut other = Tables::new();
    other.adopt(CLIENT, Form::Type1, LOCAL, true);
    let mut thief = Form::Hardware.ask(MessageType::Request, 0x32);
    thief.giaddr = None;
    thief.ciaddr = Some(LOCAL);
    let (action, _) = other.run(&thief);
    assert!(is_nak(action), "{action:?}");
    // The committer's own check: a flagged change of another MAC, or over a row not guessed.
    let flagged = |tables: &Tables, k: u8| {
        let mut change = PendingChange::new(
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
        );
        change.rekey_adopted = true;
        change
    };
    let refused = Err(batch::BuildError::HeldByOther);
    let thief = flagged(&other, 0x32);
    assert_eq!(other.commit(&thief), refused);
    let unguessed = flagged(&not_guessed, CLIENT);
    assert_eq!(not_guessed.commit(&unguessed), refused);
}

/// A RELEASE or DECLINE under the client's own identity before its first REQUEST is
/// ignored: the guessed row is not its row until a REQUEST commits it.
#[test]
fn a_release_before_the_first_request_is_ignored() {
    let mut tables = Tables::new();
    tables.adopt(CLIENT, Form::Type1, LOCAL, true);
    let mut release = Form::Hardware.ask(MessageType::Release, CLIENT);
    release.giaddr = None;
    release.ciaddr = Some(LOCAL);
    release.server_id = Some(SERVER);
    let mut decline = Form::Hardware.ask(MessageType::Decline, CLIENT);
    decline.requested = Some(RELAYED);
    tables.adopt(CLIENT, Form::Type1, RELAYED, true);
    for ask in [release, decline] {
        let (action, _) = tables.run(&ask);
        assert_eq!(
            action,
            Action::Ignore(engine::IgnoreReason::NotHolder),
            "{ask:?}"
        );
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
            .rekey(scope, 1, &mac(CLIENT))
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
            .rekey(scope, 1, &mac(CLIENT))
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
