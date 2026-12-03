//! `ptr_place` against the engine (`placement.rs`): for generated reverse zones, a PTR put
//! where the rule places it is what `Index::resolve` answers for the address's reverse name,
//! and a PTR put where the rule refuses is not, or is one no write may make.

mod support;

use std::{collections::BTreeSet, convert::Infallible, net::IpAddr};

use proptest::prelude::*;
use support::{cname, dname, internal, name, ns, rrset, zone};
use tenko_core::dns::{
    DnsName, Origin, RecordData, RrSet, RrSetKey, Rtype, ScopeName, Zone, ZoneId, ZoneKind,
    check_node,
};
use tenko_dns::{
    DnsData, Index, Lookup,
    index::{Chain, ScopeOf},
    placement::{NoPlace, Place, Zones, ptr_place},
    tree::ZoneIndex,
};
use tenko_net::reverse::{classless_ptr_name, ptr_name};

struct Scoped(ScopeName);

impl ScopeOf for Scoped {
    fn scope_of(&self, _zone: ZoneId) -> &ScopeName {
        &self.0
    }
}

const PARENT: &str = "2.0.192.in-addr.arpa";
const UPPER: &str = "0.192.in-addr.arpa";
const BLOCKS: [&str; 5] = ["64/26", "64/27", "96/27", "0/25", "68/30"];
const IPS: [&str; 5] = [
    "192.0.2.65",
    "192.0.2.70",
    "192.0.2.100",
    "192.0.2.10",
    "2001:db8::1",
];
const KINDS: [ZoneKind; 4] = [
    ZoneKind::Primary,
    ZoneKind::Secondary,
    ZoneKind::Forward,
    ZoneKind::Stub,
];
const ORIGINS: [Origin; 4] = [Origin::Ipam, Origin::Manual, Origin::Ad, Origin::Transfer];
const TARGET: &str = "host.example.test";
/// `2001:db8::/32` and `2001:db8::/64`.
const V6_32: &str = "8.b.d.0.1.0.0.2.ip6.arpa";
const V6_64: &str = "0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";

/// One generated world: the zones (with whether IPAM keeps each block) and their rows.
#[derive(Debug, Clone)]
struct World {
    data: DnsData,
    frozen: BTreeSet<ZoneId>,
}

fn kind_zone(apex: &str, kind: ZoneKind, served: bool) -> Zone {
    let mut zone = zone(apex);
    zone.kind = kind;
    zone.served = served;
    zone
}

fn plain(ip: &str) -> String {
    ptr_name(ip.parse().expect("ip"))
}

/// The CNAME at an address's plain name, by kind: exact glue into a block, another
/// octet's name in it, a foreign name, or the next address's plain name (a chain).
fn glue(ip: &str, choice: u8, block: &str) -> RecordData {
    let Ok(IpAddr::V4(v4)) = ip.parse() else {
        return cname("elsewhere.example.test");
    };
    let apex = format!("{block}.{PARENT}");
    match choice {
        0 => cname(&classless_ptr_name(v4, &apex)),
        1 => cname(&format!("{}.{apex}", v4.octets()[3].wrapping_add(1))),
        2 => cname("elsewhere.example.test"),
        _ => cname(&plain(
            IPS[(IPS.iter().position(|x| *x == ip).unwrap_or(0) + 1) % 4],
        )),
    }
}

type Shape = (
    (usize, bool, bool, bool),
    Vec<(bool, bool, bool, usize)>,
    (bool, bool, usize),
    Vec<(usize, u8, usize, usize, bool)>,
    Vec<(u8, bool)>,
);

#[allow(
    clippy::too_many_lines,
    reason = "the zones and the rows of one generated world, in order"
)]
fn world((top, blocks, v6, glues, extra): Shape) -> World {
    let (kind, served, upper, root) = top;
    let mut data = DnsData::default();
    let mut frozen = BTreeSet::new();
    let mut add = |zone: Zone| {
        let id = zone.id;
        data.zones.insert(id, zone);
        id
    };
    let parent = add(kind_zone(PARENT, KINDS[kind], served));
    let upper = upper.then(|| add(kind_zone(UPPER, ZoneKind::Primary, true)));
    if root {
        let mut root = kind_zone("example.test", ZoneKind::Forward, true);
        root.name = DnsName::root();
        add(root);
    }
    let mut block_ids = Vec::new();
    for (index, (present, served, keep, kind)) in blocks.into_iter().enumerate() {
        if present {
            let id = add(kind_zone(
                &format!("{}.{PARENT}", BLOCKS[index]),
                KINDS[kind % 2],
                served,
            ));
            if !keep {
                frozen.insert(id);
            }
            block_ids.push((id, BLOCKS[index]));
        }
    }
    let v6_32 = v6.0.then(|| add(kind_zone(V6_32, ZoneKind::Primary, true)));
    let v6_64 = v6.1.then(|| add(kind_zone(V6_64, KINDS[v6.2 % 2], true)));
    // The IPv6 address's rows go into the zone that holds its name, as a person writes them.
    let v6_holder = v6_64.or(v6_32).unwrap_or(parent);
    let v6_wild = format!("*.{}", data.zones[&v6_holder].name);
    let scope = |inside: bool| {
        if inside {
            internal()
        } else {
            ScopeName::DEFAULT
        }
    };
    let mut put = |zone: ZoneId, inside: bool, owner: &str, data_: RecordData, origin: Origin| {
        let mut set = rrset(&data.zones[&zone], &scope(inside), owner, &[data_]);
        set.origin = origin;
        data.rrsets.insert(set.key(), set);
    };
    for (ip, choice, block, origin, inside) in glues {
        let (ip, block) = (IPS[ip % IPS.len()], BLOCKS[block % BLOCKS.len()]);
        let holder = if ip.contains(':') {
            v6_holder
        } else {
            upper.filter(|_| choice > 3).unwrap_or(parent)
        };
        put(
            holder,
            inside,
            &plain(ip),
            glue(ip, choice % 4, block),
            ORIGINS[origin % 4],
        );
    }
    for (what, inside) in extra {
        let first_block = block_ids
            .first()
            .map(|(id, label)| (*id, format!("{label}.{PARENT}")));
        // Below the `/64` apex, above the IPv6 address's name.
        let v6_cut = plain("2001:db8::1")
            .splitn(16, '.')
            .last()
            .unwrap_or_default()
            .to_owned();
        match (what % 13, upper, &first_block) {
            (0, Some(upper), _) => put(
                upper,
                inside,
                PARENT,
                ns("ns1.example.test"),
                Origin::Manual,
            ),
            (1, _, _) => put(
                parent,
                inside,
                &plain("192.0.2.70"),
                ns("ns1.example.test"),
                Origin::Manual,
            ),
            (2, _, _) => put(
                parent,
                inside,
                PARENT,
                dname("elsewhere.example.test"),
                Origin::Manual,
            ),
            (3, Some(upper), _) => put(
                upper,
                inside,
                PARENT,
                dname("elsewhere.example.test"),
                Origin::Manual,
            ),
            (4, _, Some((id, apex))) => {
                put(
                    *id,
                    inside,
                    &format!("70.{apex}"),
                    cname("elsewhere.example.test"),
                    Origin::Manual,
                );
            }
            (5, _, Some((id, apex))) => {
                put(
                    *id,
                    inside,
                    &format!("70.{apex}"),
                    ns("ns1.example.test"),
                    Origin::Manual,
                );
            }
            (6, _, _) => put(
                parent,
                inside,
                &format!("*.{PARENT}"),
                RecordData::Ptr {
                    target: name("wild.example.test"),
                },
                Origin::Manual,
            ),
            (7, _, _) => put(
                parent,
                inside,
                &format!("*.{PARENT}"),
                cname("elsewhere.example.test"),
                Origin::Manual,
            ),
            (8, ..) => put(
                v6_holder,
                inside,
                &v6_cut,
                ns("ns1.example.test"),
                Origin::Manual,
            ),
            (9, ..) => put(
                v6_holder,
                inside,
                &v6_cut,
                dname("elsewhere.example.test"),
                Origin::Manual,
            ),
            (11, ..) => put(
                v6_holder,
                inside,
                &v6_wild,
                RecordData::Ptr {
                    target: name("wild.example.test"),
                },
                Origin::Manual,
            ),
            (12, ..) => put(
                v6_holder,
                inside,
                &v6_wild,
                cname("elsewhere.example.test"),
                Origin::Manual,
            ),
            // The RFC 2317 delegation of the block in its parent.
            (10, _, Some((_, apex))) => {
                put(parent, inside, apex, ns("ns1.example.test"), Origin::Manual);
            }
            _ => {}
        }
    }
    World { data, frozen }
}

fn shapes() -> impl Strategy<Value = Shape> {
    (
        (0..4usize, any::<bool>(), any::<bool>(), any::<bool>()),
        prop::collection::vec(
            (any::<bool>(), any::<bool>(), any::<bool>(), 0..2usize),
            BLOCKS.len(),
        ),
        (any::<bool>(), any::<bool>(), 0..2usize),
        prop::collection::vec(
            (0..5usize, 0..8u8, 0..4usize, 0..4usize, any::<bool>()),
            0..6,
        ),
        prop::collection::vec((0..13u8, any::<bool>()), 0..4),
    )
}

fn ptr(zone: &Zone, scope: &ScopeName, owner: &DnsName) -> RrSet {
    rrset(
        zone,
        scope,
        owner.as_str(),
        &[RecordData::Ptr {
            target: name(TARGET),
        }],
    )
}

/// The PTR targets the engine answers for `owner` in the views that read `scope`, and how
/// many CNAMEs it followed; `None` when it answers no PTR.
fn answer(data: &DnsData, scope: &ScopeName, owner: &DnsName) -> Option<(Vec<DnsName>, usize)> {
    let index = ZoneIndex::build(data);
    let mut chain = Chain::default();
    match index.resolve(
        &Scoped(scope.clone()),
        &owner.to_wire(),
        Rtype::PTR,
        &mut chain,
    ) {
        Lookup::Answer { rrset, .. } => Some((
            rrset
                .rdata
                .iter()
                .filter_map(|rdata| match rdata.decode(Rtype::PTR) {
                    Ok(RecordData::Ptr { target }) => Some(target),
                    _ => None,
                })
                .collect(),
            chain.len(),
        )),
        _ => None,
    }
}

/// Where the rule places the PTR of `ip` for `scope` in `world`.
fn place(world: &World, ip: IpAddr, scope: &ScopeName) -> Place {
    let zones = Zones::new(world.data.zones.values().cloned());
    let rows = |key: &RrSetKey| {
        Ok::<_, Infallible>(
            world
                .data
                .rrsets
                .get(key)
                .map(|set| set.records().unwrap_or_default()),
        )
    };
    let Ok(place) = ptr_place(&rows, &zones, &world.frozen, ip, scope);
    place
}

/// Whether a PTR put at `owner` in `scope` of `zone` answers through the engine there.
fn answers_at(data: &DnsData, zone: &Zone, scope: &ScopeName, owner: &DnsName) -> bool {
    let mut data = data.clone();
    let set = ptr(zone, scope, owner);
    data.rrsets.insert(set.key(), set);
    answer(&data, scope, owner).is_some_and(|(targets, _)| targets == [name(TARGET)])
}

fn check(world: &World) {
    let zones = Zones::new(world.data.zones.values().cloned());
    for ip in IPS {
        let ip: IpAddr = ip.parse().expect("ip");
        let plain = name(&ptr_name(ip));
        let answering = zones.answering(&plain).map(|zone| (zone.id, zone.kind));
        for scope in [ScopeName::DEFAULT, internal()] {
            let mut data = world.data.clone();
            match place(world, ip, &scope) {
                Ok((zone, owner)) => {
                    let zone = &world.data.zones[&zone];
                    assert_eq!(zone.kind, ZoneKind::Primary);
                    let scopes: Vec<ScopeName> = if owner == plain {
                        vec![scope.clone()]
                    } else {
                        zone.scopes.iter().map(|s| s.name.clone()).collect()
                    };
                    for s in &scopes {
                        let set = ptr(zone, s, &owner);
                        data.rrsets.insert(set.key(), set);
                    }
                    // Placed by block where no primary or secondary zone answers the plain
                    // name: the outside parent's glue sends the client to the block.
                    let asked = match answering {
                        Some((_, ZoneKind::Primary | ZoneKind::Secondary)) => &plain,
                        _ => &owner,
                    };
                    let (targets, followed) = answer(&data, &scope, asked)
                        .unwrap_or_else(|| panic!("{ip} {scope:?}: no answer from {owner}"));
                    assert_eq!(targets, [name(TARGET)], "{ip} {scope:?}");
                    assert!(followed <= 1, "{ip} {scope:?}: {followed} CNAMEs");
                }
                Err(NoPlace::Cut { zone, name: at }) => {
                    let zone = &world.data.zones[&zone];
                    if plain.is_subdomain_of(&zone.name) {
                        assert!(
                            !answers_at(&data, zone, &scope, &plain),
                            "{ip} {scope:?}: the cut at {at} let the PTR answer"
                        );
                    } else {
                        // A block is checked in every scope, as a view picks the block's
                        // scope on its own: some scope of the block hides the PTR.
                        let IpAddr::V4(v4) = ip else {
                            unreachable!("a block holds IPv4 only")
                        };
                        let owner = name(&classless_ptr_name(v4, zone.name.as_str()));
                        assert!(
                            zone.scopes
                                .iter()
                                .any(|s| !answers_at(&data, zone, &s.name, &owner)),
                            "{ip} {scope:?}: the cut at {at} let the PTR answer"
                        );
                    }
                }
                Err(NoPlace::Alias { zone, name: at }) => {
                    // The engine answers a PTR before a CNAME at one node; the write rule
                    // is what forbids the two together.
                    let zone = &world.data.zones[&zone];
                    let held: Vec<&RrSet> = world
                        .data
                        .rrsets
                        .values()
                        .filter(|set| {
                            set.zone == zone.id && set.name == at && set.rtype == Rtype::CNAME
                        })
                        .collect();
                    assert!(!held.is_empty(), "{ip} {scope:?}: no CNAME at {at}");
                    for cname in held {
                        let set = ptr(zone, &cname.scope, &at);
                        let refused =
                            check_node(&zone.name, [cname, &set]).expect_err("CNAME and PTR");
                        assert_eq!(
                            tenko_core::error::Coded::code(&refused),
                            "dns.record.conflict"
                        );
                    }
                }
                Err(NoPlace::NotPrimary(zone)) => {
                    assert_ne!(
                        world.data.zones[&zone].kind,
                        ZoneKind::Primary,
                        "{ip} {scope:?}"
                    );
                }
                Err(NoPlace::NoZone) => {
                    assert!(answering.is_none(), "{ip} {scope:?}");
                    assert!(answer(&data, &scope, &plain).is_none(), "{ip} {scope:?}");
                }
                Err(NoPlace::TwoBlocks(blocks)) => {
                    assert!(blocks.len() >= 2, "{ip} {scope:?}");
                    assert!(blocks.iter().all(|block| !world.frozen.contains(block)));
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn ptr_placement_matches_reference_index_answer(shape in shapes()) {
        check(&world(shape));
    }
}

/// A world with a parent of kind `parent` and the blocks given (present, kept), all
/// served primaries.
fn blocks_world(
    parent: usize,
    blocks: &[(bool, bool)],
    glues: Vec<(usize, u8, usize, usize, bool)>,
) -> World {
    let mut all: Vec<(bool, bool, bool, usize)> = blocks
        .iter()
        .map(|&(present, keep)| (present, true, keep, 0))
        .collect();
    all.resize(BLOCKS.len(), (false, false, false, 0));
    world((
        (parent, true, false, false),
        all,
        (false, false, 0),
        glues,
        Vec::new(),
    ))
}

/// The parked branch's defects: a CNAME to another octet's name, and one to a name outside
/// every block, are never followed.
#[test]
fn cname_to_other_octet_and_foreign_cname_are_never_followed() {
    for choice in [1, 2, 3] {
        let world = blocks_world(0, &[(true, true)], vec![(1, choice, 0, 1, false)]);
        let place = place(
            &world,
            "192.0.2.70".parse().expect("ip"),
            &ScopeName::DEFAULT,
        );
        assert!(
            matches!(place, Err(NoPlace::Alias { .. })),
            "{choice}: {place:?}"
        );
        check(&world);
    }
}

/// Exact glue of any origin is followed into the block, and two kept blocks without a
/// zone to choose are refused while a frozen one beside a kept one is not.
#[test]
fn exact_glue_of_any_origin_is_followed_and_kept_blocks_decide() {
    let ip: IpAddr = "192.0.2.70".parse().expect("ip");
    for origin in 0..4 {
        let world = blocks_world(1, &[(true, true)], vec![(1, 0, 0, origin, false)]);
        assert_eq!(
            place(&world, ip, &ScopeName::DEFAULT).map(|(_, owner)| owner),
            Ok(name("70.64/26.2.0.192.in-addr.arpa")),
            "secondary parent, origin {origin}"
        );
    }
    for (kept, expect_two) in [(true, true), (false, false)] {
        let world = blocks_world(2, &[(true, true), (true, kept)], Vec::new());
        let place = place(&world, ip, &ScopeName::DEFAULT);
        assert_eq!(
            matches!(place, Err(NoPlace::TwoBlocks(_))),
            expect_two,
            "{place:?}"
        );
        if !expect_two {
            assert_eq!(
                place.map(|(_, owner)| owner),
                Ok(name("70.64/26.2.0.192.in-addr.arpa"))
            );
        }
    }
}

/// The promise to the IPAM writers: `default` always, then by name each scope whose
/// mapping takes the VRF or its tenant; nothing for a zone that is not primary. The zone's
/// own tenant does not narrow the answer: the caller has applied it.
#[test]
fn receiving_scopes_contract() {
    use tenko_core::{
        TenantId, VrfId,
        dns::{Publish, ZoneScope},
    };
    use tenko_dns::placement::{Owner, receiving_scopes};
    let owner = Owner {
        vrf: VrfId::generate(),
        tenant: TenantId::generate(),
    };
    let mapped = |text: &str, publish: Option<Publish>| ZoneScope {
        name: ScopeName::new(text).expect("scope"),
        description: None,
        publish,
    };
    let to = |vrfs: Vec<VrfId>, tenants: Vec<TenantId>| Some(Publish::To { vrfs, tenants });
    let names = |zone: &Zone| -> Vec<String> {
        receiving_scopes(zone, owner)
            .iter()
            .map(|scope| scope.as_str().to_owned())
            .collect()
    };
    let mut zone = zone("example.test");
    assert_eq!(
        names(&zone),
        ["default"],
        "the default scope; `internal` is unmapped"
    );
    zone.scopes.push(mapped("s3", Some(Publish::All)));
    zone.scopes
        .push(mapped("s2", to(Vec::new(), vec![owner.tenant])));
    zone.scopes
        .push(mapped("s1", to(vec![owner.vrf], Vec::new())));
    zone.scopes
        .push(mapped("s4", to(vec![VrfId::generate()], Vec::new())));
    zone.scopes
        .push(mapped("s5", to(Vec::new(), vec![TenantId::generate()])));
    assert_eq!(names(&zone), ["default", "s1", "s2", "s3"]);
    // A zone of a tenant answers alike: the caller decided that the zone takes the name.
    zone.tenant = Some(owner.tenant);
    assert_eq!(names(&zone), ["default", "s1", "s2", "s3"]);
    zone.tenant = Some(TenantId::generate());
    assert_eq!(names(&zone), ["default", "s1", "s2", "s3"]);
    zone.scopes
        .retain(|scope| scope.name.as_str() == "default" || scope.name.as_str() == "s4");
    assert_eq!(names(&zone), ["default"], "another VRF only");
    for kind in [
        ZoneKind::Secondary,
        ZoneKind::Stub,
        ZoneKind::Forward,
        ZoneKind::Rpz,
    ] {
        zone.kind = kind;
        assert!(receiving_scopes(&zone, owner).is_empty(), "{kind:?}");
    }
}
