//! Windows' key on a takeover's rows (WP14.2, owner decision F210 and its follow-up, a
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

use std::net::{Ipv4Addr, SocketAddrV4};

use engine_world::{Ask, RELAY, SERVER, World, at, ip, t0};
use tenko_core::{
    MacAddr, MirrorId, NodeId, Revision, Timestamp,
    dhcp::{Adopted, BindingState, ClientKey, Lease, LeaseEventKind, lease::windows_key},
    dns::DnsName,
    ir::dhcp::IrClientId,
    serde_util::HexBytes,
};
use tenko_dhcp::{
    adopt,
    allocator::{Allocator, ReferenceAllocator, SingleNode},
    ddns::dhcid::dhcid,
    feed::{Change, Delta, DhcpData},
    lease::expiry::expired,
    lease::{
        LeaseFollower, LeaseIndex, LeaseTable, MemLeaseTable, PendingChange, SharedLeases, batch,
    },
    v4::{
        MessageType,
        engine::{
            self, Action, Context, HashedAllocator, IgnoreReason, ListenMode, Received, Scratch,
        },
    },
};

/// The `client` octet of the requests: their transaction id only, the `chaddr` is the
/// fixture's.
const CLIENT: u8 = 0x31;

/// A client measured in the lab: its `chaddr`, the option 61 it sent, its Windows key S,
/// its name and the DHCID Windows wrote there (RFC 4701 rdata).
#[derive(Debug, Clone, Copy)]
struct Fixture {
    name: &'static str,
    chaddr: [u8; 6],
    sent: Option<&'static str>,
    key: &'static str,
    dhcid: &'static str,
}

const A: Fixture = Fixture {
    name: "pl5b-a.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0a],
    sent: Some("00504c35420000000a"),
    key: "504c35420000000a",
    dhcid: "00010106b3e493aad0cb0d4d23742fdcc90d1bdebf6272237c5588371a37b78298835c",
};
const B: Fixture = Fixture {
    name: "pl5b-b.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0b],
    sent: Some("ff0b0c0d0e00020000ab11504c3542"),
    key: "0b0c0d0e00020000ab11504c3542",
    dhcid: "000201851c257d85306868a3802efcd7c42a9d9149b5fa94281389fbbbc79fabd02264",
};
const C: Fixture = Fixture {
    name: "pl5b-c.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0c],
    sent: Some("0102504cff0001"),
    key: "02504cff0001",
    dhcid: "0001019f752c50e5a372b1a9743d967e97c0072b253f13cd391800d71da50e4e3a3a44",
};
const D: Fixture = Fixture {
    name: "pl5b-d.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0d],
    sent: Some("060a0b0c0d0e0f"),
    key: "0a0b0c0d0e0f",
    dhcid: "00010140e53c0a80522a577300ae2048acd83a3d7a31267c077752e7d7733b8d81ee22",
};
const G: Fixture = Fixture {
    name: "pl5c-g.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x14],
    sent: None,
    key: "02504c000114",
    dhcid: "0000017fe5ccba822bd62b8886a7de31eb9eff0634e4580be85f3711b67cddaf0e8c6e",
};
/// i2: option 61 of type 01 after i1 sent type 00 with the same octets.
const I2: Fixture = Fixture {
    name: "pl5c-i2.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x13],
    sent: Some("010a1b2c3d4e5f"),
    key: "0a1b2c3d4e5f",
    dhcid: "000101d256324b56bf00e666abc398bf62d65fd9c52154aa5fb6384100c84e80a766dd",
};
const FIXTURES: [Fixture; 6] = [A, B, C, D, G, I2];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A request's `chaddr` and option 61.
type Form = ([u8; 6], Option<Vec<u8>>);

impl Fixture {
    fn key(self) -> Vec<u8> {
        hex(self.key)
    }

    /// The row's identity as the adoption stores it ([`adopt::identity`]) from the key the
    /// exporter pushes (six octets as a MAC address) and Windows' DHCID at the name: S with
    /// the type octet the DHCID's type code shows, the record verified.
    fn stored(self) -> ClientKey {
        let key = self.key();
        let mac = <[u8; 6]>::try_from(key.as_slice()).ok().map(MacAddr::new);
        let pushed = IrClientId {
            mac,
            client_id: mac.is_none().then_some(HexBytes(key)),
        };
        let name = DnsName::new(self.name).expect("a name");
        let (stored, guessed) = adopt::identity(&pushed, Some((&name, &hex(self.dhcid))));
        assert!(!guessed, "{}: Windows' DHCID verifies", self.name);
        stored
    }

    /// The form the client sent in the lab.
    fn measured(self) -> Form {
        (self.chaddr, self.sent.map(hex))
    }

    /// The form of option 61 of type `kind` with S.
    fn typed(self, kind: u8) -> Form {
        (self.chaddr, Some([&[kind][..], &self.key()].concat()))
    }

    /// Every form of its key S: the measured one, option 61 of each type octet with S, and
    /// no option 61 with `chaddr` S when S is a MAC address.
    fn forms(self) -> Vec<Form> {
        let mut out = vec![self.measured()];
        out.extend([0u8, 1, 6, 0xff].map(|kind| self.typed(kind)));
        if let Ok(mac) = <[u8; 6]>::try_from(self.key().as_slice()) {
            out.push((mac, None));
        }
        out
    }
}

/// A request of `kind` in `form`.
fn ask((chaddr, id): &Form, kind: MessageType) -> Ask {
    let mut ask = Ask::new(kind, CLIENT);
    ask.chaddr = Some(*chaddr);
    ask.with_id = false;
    ask.id.clone_from(id);
    ask
}

/// The identity of a request in `form` ([`ClientKey::identity`]).
fn identity_of((chaddr, id): &Form) -> Vec<u8> {
    ClientKey {
        htype: 1,
        chaddr: HexBytes(chaddr.to_vec()),
        client_id: id.clone().map(HexBytes),
    }
    .identity()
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

    /// Adopts `fixture`'s row at `addr`, from `t0` until an hour later.
    fn adopt(&mut self, fixture: Fixture, addr: Ipv4Addr, guessed: bool) {
        self.row(fixture, addr, Some(guessed), t0(), at(3_600));
    }

    /// A row of `fixture`'s stored identity at `addr` from `cltt` until `ends`, adopted
    /// with `mark`, or a row Tenko made itself.
    fn row(
        &mut self,
        fixture: Fixture,
        addr: Ipv4Addr,
        mark: Option<bool>,
        cltt: Timestamp,
        ends: Timestamp,
    ) {
        let scope = self.world.scope_of(addr).prefix;
        let stored = fixture.stored();
        let mut lease = PendingChange::new(
            LeaseEventKind::Granted,
            self.world.vrf,
            scope,
            addr,
            stored.htype,
            &stored.chaddr.0,
            stored.client_id.as_ref().map(|id| id.0.as_slice()),
            BindingState::Active,
            cltt,
            ends,
        )
        .to_lease(NodeId(1), None);
        lease.hostname = Some("printer".to_owned());
        lease.ddns.dhcid = Some(HexBytes(hex(fixture.dhcid)));
        lease.adopted = mark.map(|guessed| Adopted {
            mirror: MirrorId::generate(),
            sequence: 7,
            guessed,
        });
        self.put(lease);
    }

    /// Puts `lease` into both tables.
    fn put(&mut self, lease: Lease) {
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

    /// The address both tables offer for `ask`, a DISCOVER.
    fn offer(&self, ask: &Ask) -> Option<Ipv4Addr> {
        let [index, reference] = self.tables().map(|leases| {
            let mut scratch = Scratch::new();
            let action = self.run_on(leases, ask, &mut scratch);
            offered(action, &scratch)
        });
        assert_eq!(index, reference, "{ask:?}");
        index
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
        assert_eq!(built.history.client, change.client(), "the sender");
        self.index.apply_at(built.lease.clone(), Revision(3));
        self.world.leases.apply(built.lease.clone());
        Ok(built.lease)
    }

    fn held(&self, addr: Ipv4Addr) -> Lease {
        self.index.lease(self.world.vrf, addr).expect("a row")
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
        |lease| tables.index.index_after(lease),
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
