//! The one home of "the outcome of this write is unknown": `StoreError::outcome_unknown`
//! and, for an error that crossed a crate as its code, `StoreError::outcome_unknown_code`.
//! True for exactly the five errors after which the batch may still apply; every other
//! error is a refusal (nothing was applied).
//!
//! This file needs the two functions; it compiles once they exist.

use tenko_core::{Coded as _, Revision, TableName};
use tenko_store::StoreError;

/// One of each variant, and whether its outcome is unknown.
fn every_variant() -> Vec<(StoreError, bool)> {
    let table = TableName::from_static("ipam.rows");
    vec![
        (StoreError::PreconditionFailed(Vec::new()), false),
        (StoreError::IdempotencyMismatch, false),
        (StoreError::BatchTooLarge { size: 2, limit: 1 }, false),
        (StoreError::NoQuorum, true),
        (StoreError::Timeout, true),
        (StoreError::ShuttingDown, true),
        (StoreError::Stopped, true),
        (StoreError::DiskReserve { free: 1, needed: 2 }, false),
        (
            StoreError::Compacted {
                oldest: Revision(1),
            },
            false,
        ),
        (
            StoreError::ReservedTable {
                table: table.clone(),
            },
            false,
        ),
        (StoreError::PlaintextSecret { table }, false),
        (StoreError::Storage("a storage failure".to_owned()), true),
        (StoreError::Codec("a codec failure".to_owned()), false),
    ]
}

/// `outcome_unknown` is true exactly for the five, and the code form agrees.
#[test]
fn the_outcome_is_unknown_for_exactly_five_errors_and_the_code_agrees() {
    for (error, unknown) in every_variant() {
        assert_eq!(error.outcome_unknown(), unknown, "{error:?}");
        assert_eq!(
            StoreError::outcome_unknown_code(error.code()),
            unknown,
            "{}",
            error.code()
        );
    }
    for code in ["jobs.step.failed", "jobs.step.timeout", "sys.store", ""] {
        assert!(!StoreError::outcome_unknown_code(code), "{code}");
    }
}
