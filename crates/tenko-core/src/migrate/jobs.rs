//! The job kinds of a takeover run (ADR 0038): one home for the strings that tenko-migrate
//! submits and that other packages recognize without depending on it.

/// The job kind of a scope's takeover.
pub const TAKEOVER: &str = "migrate.takeover";
/// The job kind of the revert of a committed takeover.
pub const REVERT: &str = "migrate.takeover.revert";
