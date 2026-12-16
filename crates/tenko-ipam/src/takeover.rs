//! The hold of a DHCP takeover on a network: the one home of the rules that tell whether a
//! takeover or its revert holds a scope or a zone against a person's write. They live here,
//! below the DHCP configuration service, because IPAM's renumbering of a prefix asks them too;
//! `tenko_dhcp::config` re-exports them.
//!
//! | Rule | Reads |
//! |---|---|
//! | [`open_job_targeting`] | the `jobs.by_state` rows of the states not final, one `jobs.by_target` point read for each, and the record of a hit |
//! | [`open_job_targets`] | the `jobs.by_state` rows of the states not final and the record of each |
//! | [`governing_row`] | every row of `migrate.takeovers` (never purged) |
//! | [`scope_held`] | the first and the third above; for a `silencing` or `reverted` row the `jobs.by_target` row of the prefix and the row's job, then the prefix, the default VRF's two name rows and its `ipam.prefix_cidrs` row of the network |
//!
//! A job submitted after a writer's read and landing alone changes no row the writer expects,
//! so the writer's commit is not refused: the known gap of a person's scope write. A start
//! batch that rewrites each scope row of its window would close it.

use std::collections::BTreeMap;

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

use crate::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};

/// The job kinds that hold: a takeover and its revert.
const KINDS: [&str; 2] = [TAKEOVER, REVERT];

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
/// `target`: the rule of [`open_job_on`] for any object, a zone included. It goes over the
/// jobs not final (`jobs.by_state`), so its reads follow the open jobs of the node and not
/// the object's history, asks `jobs.by_target` (written for every target at submission) for
/// each, and decodes only the record of a hit, so the record of another object's job is
/// never read.
///
/// # Errors
///
/// The store's error.
pub fn open_job_targeting(
    view: &dyn ReadView,
    target: &ObjectRef,
) -> Result<Option<JobId>, StoreError> {
    let kinds = KINDS.map(JobKind::from_static);
    for state in JobState::ALL
        .into_iter()
        .filter(|state| !state.is_terminal())
    {
        let range = KeyRange::prefix(encode_key(&state));
        for ((_, id), (), _) in view.scan_typed(&BY_STATE, range, usize::MAX, false)? {
            if targeted(view, *target, id)?
                && let Some((job, _)) = view.get_typed(&JOBS, &id)?
                && kinds.contains(&job.spec.kind)
            {
                return Ok(Some(id));
            }
        }
    }
    Ok(None)
}

/// Every object an open takeover or revert job targets, with one such job: what
/// [`open_job_targeting`] answers for each object, read once for many objects.
///
/// # Errors
///
/// The store's error.
pub fn open_job_targets(view: &dyn ReadView) -> Result<BTreeMap<ObjectRef, JobId>, StoreError> {
    let mut targets = BTreeMap::new();
    for job in tenko_jobs::query::open_jobs(view, &KINDS.map(JobKind::from_static))? {
        for target in job.spec.targets {
            targets.entry(target).or_insert(job.id);
        }
    }
    Ok(targets)
}

/// Whether the job `id` was submitted with `target` among its targets.
fn targeted(view: &dyn ReadView, target: ObjectRef, id: JobId) -> Result<bool, StoreError> {
    Ok(view
        .get(BY_TARGET.name(), &BY_TARGET.key(&(target, id)))?
        .is_some())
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
/// write, and why: `job` while [`open_job_on`] finds a job; else `silencing` or `reverted`
/// when the [`governing_row`] is in that state and is the row of this prefix; else none (a
/// governing `Done` lets a person change a taken-over scope). Every guard of a scope write
/// asks this and nothing else.
///
/// The row is of this prefix when its own job targeted the prefix (the row's network by id,
/// asked before any name); else when the prefix is of the [`default_vrf`], where every row
/// lies; else when no VRF is the default or the default VRF has no prefix of `cidr`, since
/// which network the row means cannot be told after a rename; else it is the row of the
/// default VRF's own prefix of `cidr`, and does not hold this one.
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
    let Some((row, _)) = governing_row(view, cidr)? else {
        return Ok(None);
    };
    let Some(reason) = row_reason(row.state) else {
        return Ok(None);
    };
    if targeted(view, ObjectRef::from(prefix), row.job)? {
        return Ok(Some(reason));
    }
    let vrf = view.get_typed(&PREFIXES, &prefix)?.map(|(row, _)| row.vrf);
    let Some(default) = default_vrf(view)? else {
        return Ok(Some(reason));
    };
    if vrf == Some(default) || view.get_typed(&PREFIX_CIDRS, &(default, cidr))?.is_none() {
        return Ok(Some(reason));
    }
    Ok(None)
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
    Ok(governing_row(view, cidr)?.and_then(|(row, _)| row_reason(row.state)))
}

/// The reason a governing row in `state` holds for: `silencing` or `reverted`, else none.
fn row_reason(state: TakeoverState) -> Option<&'static str> {
    match state {
        TakeoverState::Silencing => Some("silencing"),
        TakeoverState::Reverted => Some("reverted"),
        _ => None,
    }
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
