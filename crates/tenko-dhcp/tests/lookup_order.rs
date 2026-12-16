//! The order of the DHCPv4 reservation lookup when rows marked with Windows' key S take
//! part (rows a takeover of a Windows DHCP server writes; Windows served any request whose
//! key was S). A request's key is option 61 without its type octet when it carries option
//! 61, else its `chaddr`.
//!
//! With option 61 the order is: the exact identity (the whole option 61), then a marked row
//! whose key is option 61 without its type octet, then the hardware identity (`chaddr`).
//! Without option 61 it is: a marked row whose key is the `chaddr`, then the hardware
//! identity, so one machine gets the same address with and without option 61. Each step
//! searches the scope and its shared network's siblings before the next step starts. Every
//! case without a marked row of the request's key keeps its old precedence.
//!
//! Each case runs through the image builder and both lookups: `client_reservation` (the
//! scope and its siblings) and `reservation_of` (the one scope). Documentation addresses
//! (RFC 5737) and MAC addresses (RFC 7042).

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use tenko_core::{
    HostId, InterfaceId, PrefixId, RangeId, Revision, VrfId,
    dhcp::{
        DdnsPolicy, LeaseTimes, SharedNetworkId,
        lease::{ClientKey, WINDOWS_KEY_TAG},
    },
    serde_util::HexBytes,
};
use tenko_dhcp::image::{ConfigImage, ImageBuilder, PoolImage, ReservationImage, ScopeImage};

/// The client's hardware address.
const M: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];
/// Another hardware address.
const X: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x02];
/// A nine-octet Windows key (as a GUID-style client identifier would leave).
const S9: [u8; 9] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x10, 0x11, 0x12, 0x13];

/// The scopes: A and B share a network, C stands alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    A,
    B,
    C,
}

/// One reservation row: its scope, its address and its stored identity.
type Row = (Scope, &'static str, Vec<u8>);

/// A row marked with Windows' key `key`.
fn marked(key: &[u8]) -> Vec<u8> {
    [&[WINDOWS_KEY_TAG][..], key].concat()
}

/// A row keyed by the hardware identity of Ethernet `chaddr`.
fn hardware(chaddr: &[u8]) -> Vec<u8> {
    key(chaddr, None)
}

/// A row keyed by the exact option 61 `option`.
fn exact(option: &[u8]) -> Vec<u8> {
    key(&X, Some(option))
}

/// Option 61 of type `kind` with `rest`.
fn option61(kind: u8, rest: &[u8]) -> Vec<u8> {
    [&[kind][..], rest].concat()
}

/// The identity the engine computes for a request (`ClientKey::identity`).
fn key(chaddr: &[u8], option: Option<&[u8]>) -> Vec<u8> {
    ClientKey {
        htype: 1,
        chaddr: HexBytes(chaddr.to_vec()),
        client_id: option.map(|id| HexBytes(id.to_vec())),
    }
    .identity()
}

struct Case {
    name: String,
    rows: Vec<Row>,
    /// The scope the request selects.
    at: Scope,
    /// Option 61, when the request carries it.
    option: Option<Vec<u8>>,
    /// The request's `chaddr`.
    chaddr: [u8; 6],
    /// The address `client_reservation` must return.
    across: Option<&'static str>,
    /// The address `reservation_of` in the request's scope must return.
    within: Option<&'static str>,
}

struct World {
    image: ConfigImage,
    prefixes: [PrefixId; 3],
}

impl World {
    fn prefix(&self, scope: Scope) -> PrefixId {
        self.prefixes[scope as usize]
    }
}

fn scope_image(prefix: PrefixId, network: &str, shared: Option<SharedNetworkId>) -> ScopeImage {
    let network: Ipv4Net = network.parse().expect("a network");
    ScopeImage {
        prefix,
        revision: Revision::ZERO,
        vrf: VrfId::generate(),
        network,
        authoritative: true,
        restricted: false,
        server_id: None,
        lease: LeaseTimes::default(),
        shared_network: shared,
        pools: vec![PoolImage {
            range: RangeId::generate(),
            first: network.network(),
            last: network.broadcast(),
            lease: LeaseTimes::default(),
            classes: Vec::new(),
            options: Vec::new(),
        }],
        excluded: Vec::new(),
        options: Vec::new(),
        classes: Vec::new(),
        ddns: DdnsPolicy::default(),
    }
}

fn world(rows: &[Row]) -> World {
    let prefixes = [
        PrefixId::generate(),
        PrefixId::generate(),
        PrefixId::generate(),
    ];
    let shared = Some(SharedNetworkId::generate());
    let mut builder = ImageBuilder::new(Revision(1));
    builder
        .scope(scope_image(prefixes[0], "192.0.2.0/25", shared))
        .scope(scope_image(prefixes[1], "192.0.2.128/25", shared))
        .scope(scope_image(prefixes[2], "198.51.100.0/24", None));
    for (scope, addr, identity) in rows {
        let row = ReservationImage {
            scope: prefixes[*scope as usize],
            addr: addr.parse::<Ipv4Addr>().expect("an address"),
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity: identity.clone(),
            options: Vec::new(),
        };
        assert!(builder.reservation(row).is_none(), "a row was dropped");
    }
    World {
        image: builder.build(),
        prefixes,
    }
}

/// Runs every case and fails once with every mismatch listed.
fn check(cases: &[Case]) {
    let mut wrong = Vec::new();
    for case in cases {
        let world = world(&case.rows);
        let identity = key(&case.chaddr, case.option.as_deref());
        let hardware = key(&case.chaddr, None);
        let addr = |found: Option<&ReservationImage>| found.map(|row| row.addr.to_string());
        let scope = world.image.scope(world.prefix(case.at)).expect("the scope");
        let across = addr(world.image.client_reservation(scope, &identity, &hardware));
        let within = addr(
            world
                .image
                .reservation_of(world.prefix(case.at), &identity, &hardware),
        );
        let want = |want: Option<&str>| want.map(str::to_owned);
        if across != want(case.across) {
            wrong.push(format!(
                "{}: client_reservation gave {across:?}, the contract says {:?}",
                case.name, case.across
            ));
        }
        if within != want(case.within) {
            wrong.push(format!(
                "{}: reservation_of gave {within:?}, the contract says {:?}",
                case.name, case.within
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

const TYPES: [u8; 4] = [0x00, 0x01, 0xff, 0x7f];

/// A marked row and a hardware row of the request's `chaddr` in the same scope: with option
/// 61 the marked row wins, for every type octet.
#[test]
fn with_option_61_a_marked_row_wins_over_the_hardware_row_in_the_same_scope() {
    let cases: Vec<Case> = TYPES
        .iter()
        .map(|&kind| Case {
            name: format!("type {kind:#04x}"),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::A, "192.0.2.20", hardware(&M)),
            ],
            at: Scope::A,
            option: Some(option61(kind, &S9)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        })
        .collect();
    check(&cases);
}

/// The hardware row in a sibling scope: with option 61 the marked row in the request's
/// scope wins; and a marked row in a sibling wins over a hardware row in the request's own
/// scope (each step searches every sibling before the next step).
#[test]
fn with_option_61_a_marked_row_wins_over_a_hardware_row_across_siblings() {
    let mut cases = Vec::new();
    for &kind in &TYPES {
        cases.push(Case {
            name: format!("marked in A, hardware in B, from A, type {kind:#04x}"),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::B, "192.0.2.150", hardware(&M)),
            ],
            at: Scope::A,
            option: Some(option61(kind, &S9)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        });
        cases.push(Case {
            name: format!("marked in A, hardware in B, from B, type {kind:#04x}"),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::B, "192.0.2.150", hardware(&M)),
            ],
            at: Scope::B,
            option: Some(option61(kind, &S9)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.150"),
        });
    }
    check(&cases);
}

/// Without option 61 a marked row of another key (not the `chaddr`) never matches: the
/// hardware row wins, in the same scope and from a sibling, and with no hardware row
/// nothing is found.
#[test]
fn without_option_61_a_marked_row_of_another_key_never_matches() {
    let cases = [
        Case {
            name: "same scope".into(),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::A, "192.0.2.20", hardware(&M)),
            ],
            at: Scope::A,
            option: None,
            chaddr: M,
            across: Some("192.0.2.20"),
            within: Some("192.0.2.20"),
        },
        Case {
            name: "hardware in sibling".into(),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::B, "192.0.2.150", hardware(&M)),
            ],
            at: Scope::A,
            option: None,
            chaddr: M,
            across: Some("192.0.2.150"),
            within: None,
        },
        Case {
            name: "marked S9 only".into(),
            rows: vec![(Scope::A, "192.0.2.40", marked(&S9))],
            at: Scope::A,
            option: None,
            chaddr: M,
            across: None,
            within: None,
        },
    ];
    check(&cases);
}

/// A six-octet key S equal to the `chaddr` M, marked at R, beside a hardware row of M at P:
/// the marked row wins both with option 61 `01`+M (no exact row) and without option 61, in
/// the same scope and when either row is in a sibling (the network boot and the operating
/// system get the same address). An exact row of `01`+M in a sibling still wins over R.
#[test]
fn a_marked_mac_key_wins_with_and_without_option_61() {
    let rows = |hardware_in: Scope| {
        vec![
            (Scope::A, "192.0.2.40", marked(&M)),
            (
                hardware_in,
                if hardware_in == Scope::A {
                    "192.0.2.20"
                } else {
                    "192.0.2.150"
                },
                hardware(&M),
            ),
        ]
    };
    let cases = [
        Case {
            name: "same scope, option 61 01+M".into(),
            rows: rows(Scope::A),
            at: Scope::A,
            option: Some(option61(1, &M)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        },
        Case {
            name: "sibling, option 61 01+M".into(),
            rows: rows(Scope::B),
            at: Scope::A,
            option: Some(option61(1, &M)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        },
        Case {
            name: "same scope, no option 61".into(),
            rows: rows(Scope::A),
            at: Scope::A,
            option: None,
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        },
        Case {
            name: "hardware in sibling B, no option 61, from A".into(),
            rows: rows(Scope::B),
            at: Scope::A,
            option: None,
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        },
        Case {
            // The marked step searches every sibling before the hardware step starts.
            name: "marked in sibling A, hardware in own scope B, no option 61, from B".into(),
            rows: rows(Scope::B),
            at: Scope::B,
            option: None,
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.150"),
        },
        Case {
            name: "exact 01+M in sibling B beats marked M in A, option 61 01+M, from A".into(),
            rows: vec![
                (Scope::B, "192.0.2.130", exact(&option61(1, &M))),
                (Scope::A, "192.0.2.40", marked(&M)),
                (Scope::A, "192.0.2.20", hardware(&M)),
            ],
            at: Scope::A,
            option: Some(option61(1, &M)),
            chaddr: M,
            across: Some("192.0.2.130"),
            within: Some("192.0.2.40"),
        },
    ];
    check(&cases);
}

/// An exact row (option 61 `ff`+S) at Q beside a marked row S at R: Q for `ff`+S, R for
/// `00`+S; also with a hardware row of the `chaddr` present, and with Q in a sibling.
#[test]
fn an_exact_row_wins_over_a_marked_row_of_its_key() {
    let mut cases = Vec::new();
    for with_hardware in [false, true] {
        let mut rows = vec![
            (Scope::A, "192.0.2.30", exact(&option61(0xff, &S9))),
            (Scope::A, "192.0.2.40", marked(&S9)),
        ];
        if with_hardware {
            rows.push((Scope::A, "192.0.2.20", hardware(&M)));
        }
        cases.push(Case {
            name: format!("ff+S, hardware row {with_hardware}"),
            rows: rows.clone(),
            at: Scope::A,
            option: Some(option61(0xff, &S9)),
            chaddr: M,
            across: Some("192.0.2.30"),
            within: Some("192.0.2.30"),
        });
        cases.push(Case {
            name: format!("00+S, hardware row {with_hardware}"),
            rows,
            at: Scope::A,
            option: Some(option61(0x00, &S9)),
            chaddr: M,
            across: Some("192.0.2.40"),
            within: Some("192.0.2.40"),
        });
    }
    // The exact row in a sibling still comes first.
    cases.push(Case {
        name: "ff+S, exact row in sibling B".into(),
        rows: vec![
            (Scope::B, "192.0.2.130", exact(&option61(0xff, &S9))),
            (Scope::A, "192.0.2.40", marked(&S9)),
            (Scope::A, "192.0.2.20", hardware(&M)),
        ],
        at: Scope::A,
        option: Some(option61(0xff, &S9)),
        chaddr: M,
        across: Some("192.0.2.130"),
        within: Some("192.0.2.40"),
    });
    check(&cases);
}

/// No marked row: the old precedence holds (the client identifier, then the MAC, each over
/// the scope and its siblings).
#[test]
fn without_marked_rows_the_precedence_is_unchanged() {
    let client_id = option61(1, &M);
    let other_id = option61(0xff, &[0, 0, 0, 1, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
    let rows = || {
        vec![
            (Scope::A, "192.0.2.20", hardware(&M)),
            (Scope::B, "192.0.2.150", exact(&client_id)),
            (Scope::C, "198.51.100.20", hardware(&M)),
        ]
    };
    let cases = [
        Case {
            name: "no option 61 in A: the MAC row".into(),
            rows: rows(),
            at: Scope::A,
            option: None,
            chaddr: M,
            across: Some("192.0.2.20"),
            within: Some("192.0.2.20"),
        },
        Case {
            name: "option 61 01+M in C: the MAC row".into(),
            rows: rows(),
            at: Scope::C,
            option: Some(client_id.clone()),
            chaddr: M,
            across: Some("198.51.100.20"),
            within: Some("198.51.100.20"),
        },
        Case {
            name: "another identifier from M in C: the MAC row".into(),
            rows: rows(),
            at: Scope::C,
            option: Some(other_id.clone()),
            chaddr: M,
            across: Some("198.51.100.20"),
            within: Some("198.51.100.20"),
        },
        Case {
            name: "the client-id row in sibling B wins over the MAC row in A".into(),
            rows: rows(),
            at: Scope::A,
            option: Some(client_id.clone()),
            chaddr: M,
            across: Some("192.0.2.150"),
            within: Some("192.0.2.20"),
        },
        Case {
            name: "another identifier from A: the MAC row".into(),
            rows: rows(),
            at: Scope::A,
            option: Some(other_id.clone()),
            chaddr: M,
            across: Some("192.0.2.20"),
            within: Some("192.0.2.20"),
        },
        Case {
            name: "the client-id row holds for its identifier only".into(),
            rows: vec![(Scope::B, "192.0.2.150", exact(&client_id))],
            at: Scope::B,
            option: Some(other_id),
            chaddr: M,
            across: None,
            within: None,
        },
        Case {
            name: "another chaddr finds nothing".into(),
            rows: rows(),
            at: Scope::A,
            option: None,
            chaddr: X,
            across: None,
            within: None,
        },
    ];
    check(&cases);
}

/// Option 61 whose key matches no marked row falls to the hardware row; a marked row keyed
/// by the `chaddr` does not hold a request whose option 61 carries another key; a marked row
/// keyed by the `chaddr` holds a request without option 61 when no hardware row does.
#[test]
fn an_unmatched_key_falls_to_the_hardware_row() {
    let cases = [
        Case {
            name: "option 61 01+X, marked S9, hardware M".into(),
            rows: vec![
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::A, "192.0.2.20", hardware(&M)),
            ],
            at: Scope::A,
            option: Some(option61(1, &X)),
            chaddr: M,
            across: Some("192.0.2.20"),
            within: Some("192.0.2.20"),
        },
        Case {
            name: "option 61 01+X, marked M only".into(),
            rows: vec![(Scope::A, "192.0.2.40", marked(&M))],
            at: Scope::A,
            option: Some(option61(1, &X)),
            chaddr: M,
            across: None,
            within: None,
        },
        Case {
            name: "no option 61, marked M only, from sibling B".into(),
            rows: vec![(Scope::A, "192.0.2.40", marked(&M))],
            at: Scope::B,
            option: None,
            chaddr: M,
            across: Some("192.0.2.40"),
            within: None,
        },
    ];
    check(&cases);
}

/// Option 61 of one octet (a type octet and an empty key) never matches a marked row, not
/// even one stored with an empty key; it falls to the hardware row or to nothing.
#[test]
fn an_option_61_of_one_octet_never_matches_a_marked_row() {
    let mut cases = Vec::new();
    for &kind in &TYPES {
        cases.push(Case {
            name: format!("type {kind:#04x} alone, hardware row"),
            rows: vec![
                (Scope::A, "192.0.2.41", vec![WINDOWS_KEY_TAG]),
                (Scope::A, "192.0.2.40", marked(&S9)),
                (Scope::A, "192.0.2.20", hardware(&M)),
            ],
            at: Scope::A,
            option: Some(vec![kind]),
            chaddr: M,
            across: Some("192.0.2.20"),
            within: Some("192.0.2.20"),
        });
        cases.push(Case {
            name: format!("type {kind:#04x} alone, no hardware row"),
            rows: vec![
                (Scope::A, "192.0.2.41", vec![WINDOWS_KEY_TAG]),
                (Scope::A, "192.0.2.40", marked(&M)),
            ],
            at: Scope::A,
            option: Some(vec![kind]),
            chaddr: M,
            across: None,
            within: None,
        });
    }
    check(&cases);
}
