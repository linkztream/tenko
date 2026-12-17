//! The job kinds of a takeover run (ADR 0038): one home for the strings that tenko-migrate
//! submits and that other packages recognize without depending on it.

/// The job kind of a scope's takeover.
pub const TAKEOVER: &str = "migrate.takeover";
/// The job kind of the revert of a committed takeover.
pub const REVERT: &str = "migrate.takeover.revert";
/// The job kind of the restore of a takeover whose rollback failed: it puts back what the
/// takeover jobs of a window changed and ends their `silencing` records as `rolled_back`.
// copy-lint: allow duplicate-code the API's contract tests declare the kind as written, apart from this home
pub const RESTORE: &str = "migrate.takeover.restore";
/// The kinds whose open job holds its targets: a person's write of a scope or zone that such
/// a job targets is refused.
pub const HOLDING: [&str; 3] = [TAKEOVER, REVERT, RESTORE];
