//! The hold of a DHCP takeover on a network: the one home of the rules that tell whether a
//! takeover or its revert holds a scope or a zone against a person's write. They live here,
//! below the DHCP configuration service, because IPAM's renumbering of a prefix asks them too;
//! `tenko_dhcp::config` re-exports them.
//!
//! | Rule | Reads |
//! |---|---|
//! | [`open_job_targeting`] | the `jobs.by_target` rows of the object, the state rows of their jobs, and the record of an open one |
//! | [`governing_row`] | every row of `migrate.takeovers` (never purged) |
//! | [`scope_held`] | the two above, the prefix and the default VRF's two name rows |
//!
//! A job submitted after a writer's read and landing alone changes no row the writer expects,
//! so the writer's commit is not refused: the known gap of a person's scope write. A start
//! batch that rewrites each scope row of its window would close it.

use tenko_core::{
    JobId, ObjectRef, PrefixId, Revision, VrfId,
    codec::encode_key,
    migrate::{
        Takeover, TakeoverState,
        jobs::{REVERT, TAKEOVER},
        tables::TAKEOVERS,
    },
};
use tenko_jobs::{
    JobKind, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt, StoreError};

use crate::tables::{PREFIXES, TENANT_NAMES, VRF_NAMES};

/// The governing takeover row of the scope `cidr`: among the rows of `migrate.takeovers`
/// whose `scope` is `cidr`, every `RolledBack` row ignored (a rolled-back window restored the
/// state before it), the one with the highest store revision, never ordered by `at` (a clock
/// step can order `at` wrongly). None when no such row.
///
/// # Errors
///
/// The store's error.
pub fn governing_row(
    view: &dyn ReadView,
    cidr: ipnet::IpNet,
) -> Result<Option<(Takeover, Revision)>, StoreError> {
    let rows = view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)?;
    Ok(rows
        .into_iter()
        .filter(|(_, row, _)| row.scope == cidr && row.state != TakeoverState::RolledBack)
        .max_by_key(|(_, _, revision)| *revision)
        .map(|(_, row, revision)| (row, revision)))
}

/// The open job on the scope `prefix`: a job not final of kind `migrate.takeover` or
/// `migrate.takeover.revert` whose targets hold `ObjectRef::from(prefix)`, matched by kind
/// and targets only (a revert job stores no parameters).
///
/// # Errors
///
/// The store's error.
pub fn open_job_on(view: &dyn ReadView, prefix: PrefixId) -> Result<Option<JobId>, StoreError> {
    open_job_targeting(view, &ObjectRef::from(prefix))
}

/// The open job of kind `migrate.takeover` or `migrate.takeover.revert` whose targets hold
/// `target`: the rule of [`open_job_on`] for any object, a zone included. It reads the jobs
/// of `target` from `jobs.by_target` (written for every target at submission, never deleted)
/// and decodes only the record of one whose state row is not final, so the record of another
/// object's job is never read.
///
/// # Errors
///
/// The store's error.
pub fn open_job_targeting(
    view: &dyn ReadView,
    target: &ObjectRef,
) -> Result<Option<JobId>, StoreError> {
    let kinds = [TAKEOVER, REVERT].map(JobKind::from_static);
    let range = KeyRange::prefix(encode_key(target));
    for ((_, id), (), _) in view.scan_typed(&BY_TARGET, range, usize::MAX, false)? {
        if is_open(view, id)?
            && let Some((job, _)) = view.get_typed(&JOBS, &id)?
            && kinds.contains(&job.spec.kind)
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Whether the job `id` has the state row of a state that is not final.
fn is_open(view: &dyn ReadView, id: JobId) -> Result<bool, StoreError> {
    for state in JobState::ALL
        .into_iter()
        .filter(|state| !state.is_terminal())
    {
        if view
            .get(BY_STATE.name(), &BY_STATE.key(&(state, id)))?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The VRF named `default` of the tenant named `default`, when it exists: the VRF of every
/// takeover row, since a mirror finds Tenko's scope of a network there.
///
/// # Errors
///
/// The store's error.
pub fn default_vrf(view: &dyn ReadView) -> Result<Option<VrfId>, StoreError> {
    let default = "default".to_owned();
    let Some((tenant, _)) = view.get_typed(&TENANT_NAMES, &default)? else {
        return Ok(None);
    };
    Ok(view
        .get_typed(&VRF_NAMES, &(tenant, default))?
        .map(|(vrf, _)| vrf))
}

/// Whether a takeover holds the scope of `prefix` (network `cidr`) against a person's
/// write, and why: `job` while [`open_job_on`] finds a job; else, for a prefix of the
/// [`default_vrf`] (where every takeover row lies), `silencing` or `reverted` when the
/// [`governing_row`] is in that state; else none (a governing `Done` lets a person change a
/// taken-over scope). Every guard of a scope write asks this and nothing else.
///
/// # Errors
///
/// The store's error.
pub fn scope_held(
    view: &dyn ReadView,
    prefix: PrefixId,
    cidr: ipnet::IpNet,
) -> Result<Option<&'static str>, StoreError> {
    if open_job_on(view, prefix)?.is_some() {
        return Ok(Some("job"));
    }
    let vrf = view.get_typed(&PREFIXES, &prefix)?.map(|(row, _)| row.vrf);
    if vrf.is_none() || vrf != default_vrf(view)? {
        return Ok(None);
    }
    network_held(view, cidr)
}

/// The row part of [`scope_held`] for the network `cidr` of the default VRF: `silencing` or
/// `reverted` when the [`governing_row`] is in that state, else none. Alone it judges a
/// network that has no prefix yet, which no job can target.
///
/// # Errors
///
/// The store's error.
pub fn network_held(
    view: &dyn ReadView,
    cidr: ipnet::IpNet,
) -> Result<Option<&'static str>, StoreError> {
    Ok(match governing_row(view, cidr)?.map(|(row, _)| row.state) {
        Some(TakeoverState::Silencing) => Some("silencing"),
        Some(TakeoverState::Reverted) => Some("reverted"),
        _ => None,
    })
}

/// The detail of the refusal of a write to the scope of `cidr` that [`scope_held`] holds
/// for `reason`. True for a stuck `Silencing` row too: it promises no end of the hold.
pub fn held_detail(cidr: ipnet::IpNet, reason: &str) -> String {
    if reason == "reverted" {
        format!(
            "{cidr} was reverted to its source server: its scope is not switched on, created, deleted or moved to another network"
        )
    } else {
        format!("a takeover holds {cidr} ({reason}): it cannot be changed while the hold stands")
    }
}
