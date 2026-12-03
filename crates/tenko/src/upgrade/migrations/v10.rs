//! Format 10: a DNS zone scope records which IPAM names it receives, an empty migration.
//!
//! A zone scope may carry a mapping (`ZoneScope::publish`). A row written before has none,
//! which the new binary reads as "no IPAM names", as before. A binary of format 9 ignores the
//! key and would drop the mapping unseen at its next write of the zone, so it must not open a
//! directory that may hold one; the publish route refuses below format 10 for the same reason
//! during a rolling upgrade. Nothing is rewritten: the runner still commits the bump of the
//! stored format record and its audit record.
//!
//! The same binaries bump the view set (`tenko_dns::zone::views::view_set`) at every view
//! write, which a zone write that checks the views expects. The counter needs no migration
//! (absent, it reads 0); once the format is 10 no binary that skips the bump writes.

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
