//! What the prepare writes of a scope beside its own row: Windows' ranges and exclusions.
//! Shared by the takeover tests, which write a prepared scope's rows directly.

use tenko_core::{
    PrefixId, RangeId,
    dhcp::{ExclusionId, ExclusionRange, tables::EXCLUSIONS},
    ipam::{Meta, Range, RangeRole, Stamp, Status},
    ir::dhcp::IrRange,
};
use tenko_ipam::tables::{PREFIX_RANGES, RANGES};
use tenko_store::WriteBatch;

/// Stages the pools `ranges` and the `exclusions` of the scope of `prefix`.
pub fn stage(
    batch: &mut WriteBatch,
    prefix: PrefixId,
    ranges: &[IrRange],
    exclusions: &[IrRange],
    stamp: &Stamp,
) {
    for range in ranges {
        let row = Range {
            id: RangeId::generate(),
            prefix,
            first: range.first,
            last: range.last,
            role: RangeRole::DhcpPool,
            lease_secs: None,
            delegated_len: None,
            status: Status::Active,
            meta: Meta::new(stamp.clone()),
        };
        batch.put_typed(&RANGES, &row.id, &row).expect("range");
        batch
            .put_typed(&PREFIX_RANGES, &(prefix, row.id), &())
            .expect("index");
    }
    for range in exclusions {
        let row = ExclusionRange {
            id: ExclusionId::generate(),
            scope: prefix,
            first: range.first,
            last: range.last,
            description: None,
            created: stamp.clone(),
        };
        batch
            .put_typed(&EXCLUSIONS, &(prefix, row.id), &row)
            .expect("exclusion");
    }
}
