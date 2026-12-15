//! The takeover findings (WP14.2, T4f-a): `migrate.takeover.both_silent`,
//! `migrate.mirror.scope_active` and `migrate.takeover.not_stopped`, judged per scope from the
//! stored takeover rows, this controller's push memory and the DHCP role's status.

/// The case of a finding: one text per (code, case).
pub mod cases {
    /// `both_silent` (the window is open) and `scope_active` (Windows answers again while the
    /// window is open).
    pub const WINDOW: &str = "window";
    /// `both_silent`: the window's job rolls back.
    pub const ROLLING_BACK: &str = "rolling_back";
    /// `both_silent`: the row stays `silencing` while its job is final or elsewhere.
    pub const STUCK: &str = "stuck";
    /// `both_silent`: the window rolled back.
    pub const ROLLED_BACK: &str = "rolled_back";
    /// `both_silent`: after the commit, Tenko's scope is absent or disabled.
    pub const SCOPE_OFF: &str = "scope_off";
    /// `both_silent`: after the commit, the DHCP role does not serve the scope.
    pub const NOT_SERVING: &str = "not_serving";
    /// `both_silent`: the takeover's job record cannot be read.
    pub const UNKNOWN: &str = "unknown";
    /// `both_silent`: a revert of the scope runs.
    pub const REVERTING: &str = "reverting";
    /// `both_silent`: the scope was reverted.
    pub const REVERTED: &str = "reverted";
    /// `scope_active`: Tenko serves and a Windows server has an interface of the scope bound.
    pub const TWO_ANSWER: &str = "two_answer";
    /// `scope_active`: Tenko serves and a Windows server runs whose bindings were not read.
    pub const UNREAD: &str = "unread";
}
