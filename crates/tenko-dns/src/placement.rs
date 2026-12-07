//! Where the PTR record of an address lives: the zone and owner name Tenko's own index
//! answers the address's reverse name from, through an RFC 2317 CNAME when one stands
//! there, or why IPAM and DDNS write none. Both place PTRs by this one rule;
//! `tests/placement.rs` holds it to [`crate::Index::resolve`].
//!
//! | The reverse name | The PTR goes |
//! |---|---|
//! | in a primary or secondary zone, holding a CNAME whose one target is the address's name in the RFC 2317 zone that answers that target and holds the address (any origin: the engine follows any, and a takeover flip leaves `ad`) | to that block zone, when it is a primary |
//! | in a primary zone, holding no CNAME | there |
//! | in a secondary zone without that CNAME | nowhere: `NotPrimary` |
//! | below an NS set or a DNAME of the zone, or at another CNAME | nowhere: `Cut`, `Alias` |
//! | in a forward or stub zone, or in no zone | to the one kept, served RFC 2317 zone that holds the address; two: `TwoBlocks`; none: `NotPrimary` or `NoZone` |

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};

use tenko_core::{
    TenantId, VrfId,
    dns::{DnsName, Publish, RecordData, RrSetKey, Rtype, ScopeName, Zone, ZoneId, ZoneKind},
};
use tenko_net::reverse;

use crate::{DnsData, tree::ZoneIndex};

/// Why an address gets no PTR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoPlace {
    /// No zone of Tenko answers the reverse name and no RFC 2317 zone holds the address:
    /// nothing to write and nothing wrong.
    NoZone,
    /// The zone that answers is not a primary zone, which Tenko does not write.
    NotPrimary(ZoneId),
    /// An NS set (a delegation) or a DNAME at `name` in `zone` sends the query elsewhere.
    Cut {
        /// The zone.
        zone: ZoneId,
        /// The owner of the NS set or the DNAME.
        name: DnsName,
    },
    /// A CNAME at `name` in `zone` that is not the address's RFC 2317 glue, or one at the
    /// glue's target, where no PTR may stand beside it.
    Alias {
        /// The zone.
        zone: ZoneId,
        /// The owner of the CNAME.
        name: DnsName,
    },
    /// Two kept RFC 2317 zones hold the address and no zone answers its reverse name to
    /// choose between them.
    TwoBlocks(Vec<ZoneId>),
}

/// The zone and owner name of a PTR, or why there is none.
pub type Place = Result<(ZoneId, DnsName), NoPlace>;

/// The records of an RRset key, as the caller's plan sees them. An overlay may add or
/// remove only rows the same plan writes, in a batch at or before the PTR's batch; the
/// placement holds once those rows are stored.
pub type Rows<'a, E> = &'a dyn Fn(&RrSetKey) -> Result<Option<Vec<RecordData>>, E>;

/// The zones of every kind and the index that chooses the one a name is answered from.
#[derive(Debug, Clone, Default)]
pub struct Zones {
    zones: BTreeMap<ZoneId, Zone>,
    index: ZoneIndex,
}

impl Zones {
    /// The zones given. A root forward or stub zone answers as no zone does: the query goes
    /// on outside the zones.
    pub fn new(every: impl IntoIterator<Item = Zone>) -> Self {
        let zones: BTreeMap<ZoneId, Zone> = every.into_iter().map(|zone| (zone.id, zone)).collect();
        let data = DnsData {
            zones: zones
                .iter()
                .filter(|(_, zone)| {
                    !(zone.name.is_root()
                        && matches!(zone.kind, ZoneKind::Forward | ZoneKind::Stub))
                })
                .map(|(id, zone)| (*id, zone.clone()))
                .collect(),
            ..DnsData::default()
        };
        Self {
            index: ZoneIndex::build(&data),
            zones,
        }
    }

    /// The zone Tenko answers `name` from: the longest served apex of any kind.
    pub fn answering(&self, name: &DnsName) -> Option<&Zone> {
        let (id, _) = self.index.enclosing_zone(&name.to_wire())?;
        self.zones.get(&id)
    }

    /// The zone of an id.
    pub fn get(&self, id: ZoneId) -> Option<&Zone> {
        self.zones.get(&id)
    }
}

fn dns_name(text: &str) -> DnsName {
    // Built from digits, nibbles, `/` and a zone apex: a valid name by construction.
    DnsName::new(text).unwrap_or_else(|_| DnsName::root())
}

fn key(zone: &Zone, scope: &ScopeName, name: &DnsName, rtype: Rtype) -> RrSetKey {
    RrSetKey {
        zone: zone.id,
        scope: scope.clone(),
        name: name.clone(),
        rtype,
    }
}

/// Where the PTR of `ip` lives for the views that read `scope` of the zone that answers its
/// reverse name (module documentation); `frozen` are the RFC 2317 zones IPAM keeps no
/// longer, which take no address by block. The engine reads a scope that holds no data of
/// a zone in its default scope, so a scope other than `default` must hold the zone's data.
///
/// # Errors
///
/// The error of `rows`.
pub fn ptr_place<E>(
    rows: Rows<'_, E>,
    zones: &Zones,
    frozen: &BTreeSet<ZoneId>,
    ip: IpAddr,
    scope: &ScopeName,
) -> Result<Place, E> {
    let plain = dns_name(&reverse::ptr_name(ip));
    let Some(zone) = zones.answering(&plain) else {
        return by_block(rows, zones, frozen, ip, NoPlace::NoZone);
    };
    if !matches!(zone.kind, ZoneKind::Primary | ZoneKind::Secondary) {
        return by_block(rows, zones, frozen, ip, NoPlace::NotPrimary(zone.id));
    }
    if let Some(cut) = cut(rows, zone, &plain, scope)? {
        return Ok(Err(cut));
    }
    let primary = zone.kind == ZoneKind::Primary;
    let Some(cname) = rows(&key(zone, scope, &plain, Rtype::CNAME))? else {
        return Ok(if primary {
            Ok((zone.id, plain))
        } else {
            Err(NoPlace::NotPrimary(zone.id))
        });
    };
    let glue = match (ip, cname.as_slice()) {
        (IpAddr::V4(v4), [RecordData::Cname { target }]) => zones
            .answering(target)
            .filter(|block| holds(block, v4))
            .filter(|block| target == &owner_in(block, v4))
            .map(|block| (block, v4)),
        _ => None,
    };
    match glue {
        Some((block, v4)) => in_block(rows, block, v4),
        None if primary => Ok(Err(NoPlace::Alias {
            zone: zone.id,
            name: plain,
        })),
        None => Ok(Err(NoPlace::NotPrimary(zone.id))),
    }
}

/// Whose an IPAM name is: the VRF of its address and that VRF's tenant (never the host's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// The VRF of the address.
    pub vrf: VrfId,
    /// The tenant of that VRF.
    pub tenant: TenantId,
}

/// The scopes of `zone` that receive the IPAM name of `owner`: `default`, then by name each
/// scope whose mapping ([`Publish`]) takes the VRF or its tenant; none for a zone that is not
/// primary. Whether the zone takes the name at all (its own tenant) the caller decides first.
pub fn receiving_scopes(zone: &Zone, owner: Owner) -> Vec<ScopeName> {
    if zone.kind != ZoneKind::Primary {
        return Vec::new();
    }
    let mut scopes: Vec<ScopeName> = zone
        .scopes
        .iter()
        .filter(|scope| match &scope.publish {
            Some(Publish::All) => true,
            Some(Publish::To { vrfs, tenants }) => {
                vrfs.contains(&owner.vrf) || tenants.contains(&owner.tenant)
            }
            None => false,
        })
        .map(|scope| scope.name.clone())
        .collect();
    scopes.sort();
    scopes.insert(0, ScopeName::DEFAULT);
    scopes
}

/// Whether `zone` is an RFC 2317 zone whose block holds `ip`.
fn holds(zone: &Zone, ip: Ipv4Addr) -> bool {
    reverse::block_network(zone.name.as_str()).is_some_and(|(first, len)| {
        let mask = u32::MAX << (32 - u32::from(len));
        u32::from(ip) & mask == u32::from(first)
    })
}

/// The one kept, served RFC 2317 zone that holds `ip` and answers its name there; `none`
/// when there is no such zone.
fn by_block<E>(
    rows: Rows<'_, E>,
    zones: &Zones,
    frozen: &BTreeSet<ZoneId>,
    ip: IpAddr,
    none: NoPlace,
) -> Result<Place, E> {
    let IpAddr::V4(ip) = ip else {
        return Ok(Err(none));
    };
    let blocks: Vec<&Zone> = zones
        .zones
        .values()
        .filter(|zone| zone.kind == ZoneKind::Primary && !frozen.contains(&zone.id))
        .filter(|zone| holds(zone, ip))
        .filter(|zone| {
            zones
                .answering(&owner_in(zone, ip))
                .is_some_and(|answer| answer.id == zone.id)
        })
        .collect();
    match blocks.as_slice() {
        [] => Ok(Err(none)),
        [block] => in_block(rows, block, ip),
        _ => Ok(Err(NoPlace::TwoBlocks(
            blocks.iter().map(|zone| zone.id).collect(),
        ))),
    }
}

/// The owner name of `ip` in the RFC 2317 zone whose apex is `block`
/// (`70.64/26.2.0.192.in-addr.arpa`).
pub fn block_owner(block: &DnsName, ip: Ipv4Addr) -> DnsName {
    dns_name(&reverse::classless_ptr_name(ip, block.as_str()))
}

fn owner_in(block: &Zone, ip: Ipv4Addr) -> DnsName {
    block_owner(&block.name, ip)
}

/// The PTR of `ip` in the RFC 2317 zone `block`, which every scope of the zone must let
/// stand: a view picks the block's scope on its own.
fn in_block<E>(rows: Rows<'_, E>, block: &Zone, ip: Ipv4Addr) -> Result<Place, E> {
    let owner = owner_in(block, ip);
    if block.kind != ZoneKind::Primary {
        return Ok(Err(NoPlace::NotPrimary(block.id)));
    }
    for scope in block.scopes.iter().map(|scope| &scope.name) {
        if let Some(cut) = cut(rows, block, &owner, scope)? {
            return Ok(Err(cut));
        }
        if rows(&key(block, scope, &owner, Rtype::CNAME))?.is_some() {
            return Ok(Err(NoPlace::Alias {
                zone: block.id,
                name: owner,
            }));
        }
    }
    Ok(Ok((block.id, owner)))
}

/// As the index's guard (`tree.rs`, `guarded`): an NS set below the apex down to `owner`
/// itself delegates it, and a DNAME from the apex down to `owner`'s parent redirects it.
pub(crate) fn cut<E>(
    rows: Rows<'_, E>,
    zone: &Zone,
    owner: &DnsName,
    scope: &ScopeName,
) -> Result<Option<NoPlace>, E> {
    let mut at = Some(owner.clone());
    while let Some(name) = at.filter(|name| name.is_subdomain_of(&zone.name)) {
        let ns = name != zone.name && rows(&key(zone, scope, &name, Rtype::NS))?.is_some();
        let dname = &name != owner && rows(&key(zone, scope, &name, Rtype::DNAME))?.is_some();
        if ns || dname {
            return Ok(Some(NoPlace::Cut {
                zone: zone.id,
                name,
            }));
        }
        at = name.parent();
    }
    Ok(None)
}
