//! The clients the WP14.2 lab measured (the fixture bytes of its lab order, zone
//! `corp.example.test`) and the engine's world with its rows in a production table beside the
//! reference one: shared by the tests of Windows' key on adopted rows and on reservations.

#![allow(dead_code, reason = "each test binary uses a part of the world")]

use std::net::Ipv4Addr;

use crate::engine_world::{self, Ask, SERVER, World, at, t0};
use tenko_core::{
    MacAddr, MirrorId, NodeId, Revision, Timestamp,
    dhcp::{Adopted, BindingState, ClientKey, Lease, LeaseEventKind},
    dns::DnsName,
    ir::dhcp::IrClientId,
    serde_util::HexBytes,
};
use tenko_dhcp::{
    adopt,
    allocator::{Allocator, SingleNode},
    lease::{LeaseIndex, LeaseTable, PendingChange, batch},
    v4::{
        MessageType,
        engine::{self, Action, Context, HashedAllocator, ListenMode, Received, Scratch},
    },
};

/// The `client` octet of the requests: their transaction id only, the `chaddr` is the
/// fixture's.
pub const CLIENT: u8 = 0x31;

/// A client measured in the lab: its `chaddr`, the option 61 it sent, its Windows key S,
/// its name and the DHCID Windows wrote there (RFC 4701 rdata).
#[derive(Debug, Clone, Copy)]
pub struct Fixture {
    pub name: &'static str,
    pub chaddr: [u8; 6],
    pub sent: Option<&'static str>,
    pub key: &'static str,
    pub dhcid: &'static str,
}

pub const A: Fixture = Fixture {
    name: "pl5b-a.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0a],
    sent: Some("00504c35420000000a"),
    key: "504c35420000000a",
    dhcid: "00010106b3e493aad0cb0d4d23742fdcc90d1bdebf6272237c5588371a37b78298835c",
};
pub const B: Fixture = Fixture {
    name: "pl5b-b.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0b],
    sent: Some("ff0b0c0d0e00020000ab11504c3542"),
    key: "0b0c0d0e00020000ab11504c3542",
    dhcid: "000201851c257d85306868a3802efcd7c42a9d9149b5fa94281389fbbbc79fabd02264",
};
pub const C: Fixture = Fixture {
    name: "pl5b-c.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0c],
    sent: Some("0102504cff0001"),
    key: "02504cff0001",
    dhcid: "0001019f752c50e5a372b1a9743d967e97c0072b253f13cd391800d71da50e4e3a3a44",
};
pub const D: Fixture = Fixture {
    name: "pl5b-d.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x0d],
    sent: Some("060a0b0c0d0e0f"),
    key: "0a0b0c0d0e0f",
    dhcid: "00010140e53c0a80522a577300ae2048acd83a3d7a31267c077752e7d7733b8d81ee22",
};
pub const G: Fixture = Fixture {
    name: "pl5c-g.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x14],
    sent: None,
    key: "02504c000114",
    dhcid: "0000017fe5ccba822bd62b8886a7de31eb9eff0634e4580be85f3711b67cddaf0e8c6e",
};
/// i2: option 61 of type 01 after i1 sent type 00 with the same octets.
pub const I2: Fixture = Fixture {
    name: "pl5c-i2.corp.example.test",
    chaddr: [0x02, 0x50, 0x4c, 0x00, 0x01, 0x13],
    sent: Some("010a1b2c3d4e5f"),
    key: "0a1b2c3d4e5f",
    dhcid: "000101d256324b56bf00e666abc398bf62d65fd9c52154aa5fb6384100c84e80a766dd",
};
pub const FIXTURES: [Fixture; 6] = [A, B, C, D, G, I2];

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A request's `chaddr` and option 61.
pub type Form = ([u8; 6], Option<Vec<u8>>);

impl Fixture {
    pub fn key(self) -> Vec<u8> {
        hex(self.key)
    }

    /// The row's identity as the adoption stores it ([`adopt::identity`]) from the key the
    /// exporter pushes (six octets as a MAC address) and Windows' DHCID at the name: S with
    /// the type octet the DHCID's type code shows, the record verified.
    pub fn stored(self) -> ClientKey {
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
    pub fn measured(self) -> Form {
        (self.chaddr, self.sent.map(hex))
    }

    /// The form of option 61 of type `kind` with S.
    pub fn typed(self, kind: u8) -> Form {
        (self.chaddr, Some([&[kind][..], &self.key()].concat()))
    }

    /// Every form of its key S: the measured one, option 61 of each type octet with S, and
    /// no option 61 with `chaddr` S when S is a MAC address.
    pub fn forms(self) -> Vec<Form> {
        let mut out = vec![self.measured()];
        out.extend([0u8, 1, 6, 0xff].map(|kind| self.typed(kind)));
        if let Ok(mac) = <[u8; 6]>::try_from(self.key().as_slice()) {
            out.push((mac, None));
        }
        out
    }
}

/// A request of `kind` in `form`.
pub fn ask((chaddr, id): &Form, kind: MessageType) -> Ask {
    let mut ask = Ask::new(kind, CLIENT);
    ask.chaddr = Some(*chaddr);
    ask.with_id = false;
    ask.id.clone_from(id);
    ask
}

/// The identity of a request in `form` ([`ClientKey::identity`]).
pub fn identity_of((chaddr, id): &Form) -> Vec<u8> {
    ClientKey {
        htype: 1,
        chaddr: HexBytes(chaddr.to_vec()),
        client_id: id.clone().map(HexBytes),
    }
    .identity()
}

/// The world, its rows in a production table beside the reference one.
pub struct Tables {
    pub world: World,
    pub index: LeaseIndex,
}

impl Tables {
    pub fn new() -> Self {
        Self::of(World::new())
    }

    pub fn of(world: World) -> Self {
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
    pub fn adopt(&mut self, fixture: Fixture, addr: Ipv4Addr, guessed: bool) {
        self.row(fixture, addr, Some(guessed), t0(), at(3_600));
    }

    /// A row of `fixture`'s stored identity at `addr` from `cltt` until `ends`, adopted
    /// with `mark`, or a row Tenko made itself.
    pub fn row(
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
    pub fn put(&mut self, lease: Lease) {
        self.world.leases.apply(lease.clone());
        self.index.apply_at(lease, Revision(2));
    }

    pub fn tables(&self) -> [&dyn LeaseTable; 2] {
        [&self.index, &self.world.leases]
    }

    /// Runs `ask` against `leases`, with offers of its own so that each run starts without
    /// one.
    pub fn run_on(&self, leases: &dyn LeaseTable, ask: &Ask, scratch: &mut Scratch) -> Action {
        let offers = engine::OfferTable::with_capacity(64);
        self.run_with(leases, &offers, &HashedAllocator, ask, scratch)
    }

    /// Runs `ask` against `leases` and `offers` with `allocator` at `now`.
    pub fn run_with(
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
    pub fn run(&self, ask: &Ask) -> (Action, PendingChange) {
        let mut scratch = Scratch::new();
        let [index, reference] = self.tables();
        let first = self.run_on(index, ask, &mut scratch);
        let change = scratch.change.clone();
        assert_eq!(first, self.run_on(reference, ask, &mut scratch), "{ask:?}");
        (first, change)
    }

    /// The address both tables offer for `ask`, a DISCOVER.
    pub fn offer(&self, ask: &Ask) -> Option<Ipv4Addr> {
        let [index, reference] = self.tables().map(|leases| {
            let mut scratch = Scratch::new();
            let action = self.run_on(leases, ask, &mut scratch);
            offered(action, &scratch)
        });
        assert_eq!(index, reference, "{ask:?}");
        index
    }

    /// Commits `change` as the committer does: the batch against the row held, with the
    /// client's other active rows in the scope ended, then the rows into both tables.
    pub fn commit(&mut self, change: &PendingChange) -> Result<Lease, batch::BuildError> {
        let previous = self.index.lease(change.vrf, change.addr);
        let ended = batch::end_other(change, self.world.leases.rows().values(), NodeId(1));
        let ended_keys: Vec<_> = ended.iter().map(|(row, _)| (row.vrf, row.addr)).collect();
        let built = batch::build(
            change,
            NodeId(1),
            previous.as_ref(),
            |lease| self.index.index_after(lease, &ended_keys),
            at(600),
        )?;
        assert_eq!(built.history.client, change.client(), "the sender");
        for row in ended
            .into_iter()
            .map(|(row, _)| row)
            .chain([built.lease.clone()])
        {
            self.index.apply_at(row.clone(), Revision(3));
            self.world.leases.apply(row);
        }
        Ok(built.lease)
    }

    pub fn held(&self, addr: Ipv4Addr) -> Lease {
        self.index.lease(self.world.vrf, addr).expect("a row")
    }
}
pub fn is_ack(action: Action) -> bool {
    matches!(
        action,
        Action::CommitThenReply {
            kind: MessageType::Ack,
            ..
        }
    )
}

/// The offered address of an OFFER in `scratch`.
pub fn offered(action: Action, scratch: &Scratch) -> Option<Ipv4Addr> {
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
