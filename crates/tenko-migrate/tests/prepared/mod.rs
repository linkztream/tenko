//! Tenko's copy of a mirrored scope as the prepare writes it, for the test stores that write
//! their rows directly: the pool range, the exclusions, the source's lease time as one fixed
//! time and the source's DDNS settings. The forward zone is what a person sets on top of it:
//! the run's own zone, so that the names of the scope have a place whether or not Windows
//! gives a domain. The network itself is the caller's.

// Each test binary uses a part of it.
#![allow(dead_code)]

use tenko_core::{
    PrefixId, RangeId,
    dhcp::{DdnsPolicy, ExclusionId, ExclusionRange, LeaseTimes, Scope, tables::EXCLUSIONS},
    dns::ZoneId,
    ipam::{Meta, Range, RangeRole, Stamp, Status},
    ir::dhcp::IrScope,
};
use tenko_ipam::tables::{PREFIX_RANGES, RANGES};
use tenko_store::WriteBatch;

/// Stages the pool range and the exclusions of `source` in Tenko's network `prefix`; the
/// range's id. A mirrored scope has one range.
pub fn stage_ranges(
    batch: &mut WriteBatch,
    prefix: PrefixId,
    source: &IrScope,
    stamp: &Stamp,
) -> RangeId {
    let [pool] = &source.ranges[..] else {
        panic!(
            "a mirrored scope has one range, not {}",
            source.ranges.len()
        );
    };
    let range = Range {
        id: RangeId::generate(),
        prefix,
        first: pool.first,
        last: pool.last,
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: Meta::new(stamp.clone()),
    };
    batch.put_typed(&RANGES, &range.id, &range).expect("range");
    batch
        .put_typed(&PREFIX_RANGES, &(prefix, range.id), &())
        .expect("index");
    for excluded in &source.exclusions {
        let exclusion = ExclusionRange {
            id: ExclusionId::generate(),
            scope: prefix,
            first: excluded.first,
            last: excluded.last,
            description: None,
            created: stamp.clone(),
        };
        batch
            .put_typed(&EXCLUSIONS, &(prefix, exclusion.id), &exclusion)
            .expect("exclusion");
    }
    range.id
}

/// Tenko's scope of the network `prefix` prepared from `source`: switched off, not
/// authoritative, its names in `forward_zone`.
pub fn scope(
    prefix: PrefixId,
    source: &IrScope,
    forward_zone: Option<ZoneId>,
    stamp: &Stamp,
) -> Scope {
    Scope {
        prefix,
        enabled: false,
        lease: source.lease_secs.map(LeaseTimes::fixed),
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy {
            forward_zone,
            ttl: None,
            ..source.ddns.clone().unwrap_or_default()
        },
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: stamp.clone(),
        updated: stamp.clone(),
    }
}
