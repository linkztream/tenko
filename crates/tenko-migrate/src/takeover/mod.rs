//! The DHCP takeover of a mirrored scope (WP14.2, `docs/plans/windows-takeover-plan.md`
//! sections 2.7 to 2.10): Tenko adopts the scope's leases and names while the source's
//! servers are silent, commits, and the source's servers stop.
//!
//! | Module | What |
//! |---|---|
//! | [`check`] | step 1: what must hold before anything is written |
//! | [`job`] | the job `migrate.takeover` and its start |
//! | [`images`] | the before-images and their restore in a rollback |
//! | [`silence`] | the notices, the silence call, its delta and the commit |
//! | [`start`] | the start of a run's window and the run's view of it |
//! | [`revert`] | the revert of a committed window |
//! | [`restore`] | the restore of a takeover whose rollback failed |
//! | [`sweep`] | the deletion of a succeeded job's before-images |
//!
//! The lease rows are planned in `tenko_dhcp::adopt`, the records in
//! `tenko_dns::zone::adopt`.

pub mod check;
pub mod images;
pub mod job;
pub mod restore;
pub mod revert;
pub mod silence;
pub mod start;
pub mod sweep;
