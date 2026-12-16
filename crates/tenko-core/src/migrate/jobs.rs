//! The job kinds of a takeover run (ADR 0038): one home for the strings that tenko-migrate
//! submits and that other packages recognize without depending on it.
//!
//! Inert shape: the values are empty until the package's product commit sets them.

/// The job kind of a scope's takeover.
pub const TAKEOVER: &str = "";
/// The job kind of the revert of a committed takeover.
pub const REVERT: &str = "";
