//! Format 10: a DNS zone scope records which IPAM names it receives, an empty migration.
//!
//! A zone scope may carry a mapping (`ZoneScope::publish`). A row written before has none,
//! which the new binary reads as "no IPAM names", as before. A binary of format 9 ignores the
//! key and would drop the mapping unseen at its next write of the zone, so it must not open a
//! directory that may hold one; the publish route refuses below format 10 for the same reason
//! during a rolling upgrade. Nothing is rewritten: the runner still commits the bump of the
//! stored format record and its audit record.

use tenko_store::{Mutation, ReadView};

use super::{Migration, MigrationError};

/// The migration from format 9 to format 10.
pub struct V10;

impl Migration for V10 {
    fn to(&self) -> u32 {
        10
    }

    fn summary(&self) -> &'static str {
        "raises the format to 10, in which a DNS zone scope records which IPAM names it receives \
         (dns.zones, scopes[].publish), so that a format 9 binary, which would drop that mapping \
         at its next write of the zone, refuses the data directory; no stored row changes"
    }

    fn plan(&self, _view: &dyn ReadView) -> Result<Vec<Mutation>, MigrationError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use tenko_store::{MemStore, ReadConsistency, Store};

    use super::*;

    #[tokio::test]
    async fn the_migration_produces_format_10_and_changes_no_row() {
        assert_eq!(V10.to(), 10);
        assert!(V10.summary().contains("publish"));
        let store = MemStore::default();
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let mutations = V10.plan(view.as_ref()).expect("plan");
        assert!(mutations.is_empty(), "{mutations:?}");
    }
}
