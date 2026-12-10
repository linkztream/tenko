//! Format 11: an IPAM interface keeps Windows' key of a mirrored reservation, an empty
//! migration.
//!
//! An interface may carry `windows_key` (WP14.2), the key by which Windows matches a client
//! of a reservation that a mirror imports, with no MAC address or client identifier beside
//! it. A row written before has none and reads as before. A binary of format 10 would read
//! such an interface as one without an identifier, leave its reservation out and drop the
//! key at its next write of the interface, so it must not open a directory that may hold
//! one; the IPAM planner refuses to set a key below format 11
//! (`tenko_ipam::reserve::WINDOWS_KEY_FORMAT`) for the same reason during a rolling
//! upgrade. Nothing is rewritten: the runner still commits the bump of the stored format
//! record and its audit record.

use tenko_store::{Mutation, ReadView};

use super::{Migration, MigrationError};

/// The migration from format 10 to format 11.
pub struct V11;

impl Migration for V11 {
    fn to(&self) -> u32 {
        11
    }

    fn summary(&self) -> &'static str {
        "raises the format to 11, in which an IPAM interface keeps Windows' key of a mirrored \
         reservation (ipam.interfaces, windows_key), so that a format 10 binary, which would \
         drop the key at its next write of the interface, refuses the data directory; no \
         stored row changes"
    }

    fn plan(&self, _view: &dyn ReadView) -> Result<Vec<Mutation>, MigrationError> {
        Ok(Vec::new())
    }
}
