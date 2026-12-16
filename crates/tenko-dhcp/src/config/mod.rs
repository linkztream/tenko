//! The configuration service (WP7.4, plan sections 2.3 and 2.4, ADR 0019): the DHCP
//! configuration in the replicated store, and the configuration image built from it.
//!
//! The `dhcp` role reads what this service writes and never writes it. Every write is
//! planned against a read view, checked with the rules of the model (`tenko_core::dhcp`)
//! and committed as one batch with its audit record through an inline job ([`jobs`]); a
//! batch expects the versions it read, so a concurrent change makes it stale and the
//! service plans again ([`ConfigLimits::max_attempts`]).
//!
//! | Module | What |
//! |---|---|
//! | [`settings`] | the server settings (`dhcp.settings`) |
//! | [`scopes`] | scopes keyed by their IPAM prefix, exclusions, the utilization of a scope |
//! | [`networks`] | shared networks |
//! | [`pools`] | pools: IPAM ranges of role `dhcp_pool` with their DHCP settings |
//! | [`options`] | the catalog, custom definitions, option sets by owner |
//! | [`classes`] | classes, policies and MAC filters as rows (their matching is WP8.4's) |
//! | [`effective`] | the options a client gets in a scope, and the matcher hook of WP8.4 |
//! | [`load`] | the rows of the image from a read view: everything, or what one scope needs |
//! | [`image`] | the configuration image built from the rows plus IPAM's reserved hosts |
//! | [`jobs`] | the inline job of every change |
//!
//! # One model with IPAM
//!
//! A scope is keyed by the prefix it serves (P3-Q4): the prefix must be a live IPAM network
//! (`dhcp.scope.not_network` for a supernet), and the scope's batch expects the prefix's
//! version, so a prefix deleted meanwhile makes it stale. IPAM refuses to delete a prefix
//! that has a scope (`dhcp.scope.attached`). Pools are IPAM ranges of role `dhcp_pool`,
//! created and changed through the IPAM routes; this service adds their settings
//! (`dhcp.pools`). Reservations are IPAM hosts of mode `reserved` and are never written
//! here.
//!
//! # Deleting
//!
//! Deleting an owner deletes its option set in the same batch (`docs/dhcp-contracts.md`
//! section 14). Deleting a scope deletes its exclusions, the settings and option sets of
//! its pools, and its policies with their option sets; the prefix and its ranges stay.
//! A class named by a scope, a pool or a policy, a definition an option set uses and a
//! shared network with scopes refuse deletion (`*.in_use`).

pub mod classes;
pub mod effective;
mod error;
pub mod image;
pub mod jobs;
pub mod load;
pub mod networks;
pub mod options;
pub mod pools;
pub mod scopes;
pub mod settings;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod image_tests;

#[cfg(test)]
mod testkit;

use std::sync::Arc;

use tenko_core::{
    ObjectRef, RequestCtx, Revision,
    dhcp::{OptionOwner, OptionSet, tables::OPTION_SETS},
    ipam::{Prefix, Stamp},
};
use tenko_ipam::jobs::{DirectJobs, JobSink};
use tenko_store::{ReadConsistency, ReadView, ReadViewExt, Store, WriteBatch};

pub use error::{ConfigError, ConfigResult};
pub use jobs::{WriteStep, Written};

/// Limits of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigLimits {
    /// Plans before a contended write gives up.
    pub max_attempts: u32,
}

impl Default for ConfigLimits {
    fn default() -> Self {
        Self { max_attempts: 16 }
    }
}

/// The configuration service. Cheap to share as `Arc<ConfigService>`.
pub struct ConfigService {
    store: Arc<dyn Store>,
    jobs: Arc<dyn JobSink>,
    limits: ConfigLimits,
    // Slice 8 follow-ups: the profile's DDNS rules, for the refusal of `replace`.
    profile: std::sync::OnceLock<crate::ddns::ProfileSource>,
}

impl std::fmt::Debug for ConfigService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigService")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Registers the step handler of the service (`dhcp.write`) with the job engine.
pub fn register_steps(engine: &mut tenko_jobs::JobEngine) {
    engine.register(Arc::new(WriteStep));
}

impl ConfigService {
    /// The service over `store`, writing through `jobs` (the job engine, with
    /// [`register_steps`] called before it starts).
    pub fn new(store: Arc<dyn Store>, jobs: Arc<dyn JobSink>, limits: ConfigLimits) -> Arc<Self> {
        Arc::new(Self {
            store,
            jobs,
            limits,
            profile: std::sync::OnceLock::new(),
        })
    }

    // Slice 8 follow-ups: the Hardened profile refuses `replace` at the write.
    /// Gives the service the profile's DDNS rules (the server does; the system settings
    /// live outside this crate). Under a profile that keeps name protection (Hardened) a
    /// scope, policy or server DDNS setting of `replace` is refused with
    /// `dhcp.ddns.invalid` (field `ddns.conflict`). Without a source nothing is refused. A
    /// second call changes nothing.
    pub fn set_profile(&self, source: crate::ddns::ProfileSource) {
        let _ = self.profile.set(source);
    }

    /// Refuses DDNS settings of `replace` that a write carries while the profile keeps name
    /// protection; `field` names the settings in the request. A caller checks them with it
    /// before its first write.
    ///
    /// # Errors
    ///
    /// `dhcp.ddns.invalid` (field `<field>.conflict`).
    pub fn refuse_replace(
        &self,
        view: &dyn ReadView,
        ddns: Option<&tenko_core::dhcp::DdnsPolicy>,
        field: &str,
    ) -> ConfigResult<()> {
        let replace =
            ddns.is_some_and(|ddns| ddns.conflict == tenko_core::dhcp::DdnsConflict::Replace);
        if replace
            && self
                .profile
                .get()
                .is_some_and(|source| source(view).always_protect)
        {
            return Err(tenko_core::dhcp::DhcpError::invalid(
                tenko_core::dhcp::codes::DDNS_INVALID,
                &format!("{field}.conflict"),
                "the Hardened profile keeps name protection: replace is not allowed",
            )
            .into());
        }
        Ok(())
    }

    /// Whether the profile in force is Hardened: the only profile whose DDNS rules keep name
    /// protection ([`crate::ddns::DdnsProfile::HARDENED`]), so the profile source the server
    /// gives the service tells it. False before the server gave one (tests and tools).
    pub(crate) fn hardened(&self, view: &dyn ReadView) -> bool {
        self.profile
            .get()
            .is_some_and(|source| source(view) == crate::ddns::DdnsProfile::HARDENED)
    }

    /// A service that runs its jobs in place, for tests and tools.
    pub fn with_direct_jobs(store: Arc<dyn Store>) -> Arc<Self> {
        let mut direct = DirectJobs::new(Arc::clone(&store));
        direct.register(Arc::new(WriteStep));
        Self::new(store, Arc::new(direct), ConfigLimits::default())
    }

    /// The store.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// A read view, at least at `at_least` when given (read-your-writes).
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn view(&self, at_least: Option<Revision>) -> ConfigResult<Arc<dyn ReadView>> {
        let consistency = match at_least {
            Some(revision) => ReadConsistency::AtLeast(revision),
            None => ReadConsistency::Local,
        };
        Ok(self.store.read(consistency).await?)
    }

    // WP7.5: the record of a node command executed in place.
    /// Commits `batch` (the row of a node command of the `dhcp` role and its audit
    /// record, staged by the caller) as an inline job `dhcp.edit`, as every write is.
    ///
    /// # Errors
    ///
    /// The job's or the store's error.
    pub async fn commit_record(
        &self,
        cx: &RequestCtx,
        summary: String,
        targets: Vec<ObjectRef>,
        batch: WriteBatch,
    ) -> ConfigResult<Written> {
        jobs::commit(self.jobs.as_ref(), cx, summary, targets, batch).await
    }

    /// Plans with `plan` against fresh views and commits its batch as an inline job,
    /// planning again after a stale write.
    pub(crate) async fn execute<T, F>(
        &self,
        cx: &RequestCtx,
        mut plan: F,
    ) -> ConfigResult<(T, Option<Written>)>
    where
        F: FnMut(&dyn ReadView) -> ConfigResult<Planned<T>>,
    {
        let mut last = None;
        for attempt in 0..self.limits.max_attempts {
            let consistency = if attempt == 0 {
                ReadConsistency::Local
            } else {
                ReadConsistency::Linearizable
            };
            let view = self.store.read(consistency).await?;
            let planned = plan(view.as_ref())?;
            drop(view);
            let Some(write) = planned.write else {
                return Ok((planned.result, None));
            };
            match jobs::commit(
                self.jobs.as_ref(),
                cx,
                write.summary,
                write.targets,
                write.batch,
            )
            .await
            {
                Ok(written) => return Ok((planned.result, Some(written))),
                Err(error) if error.is_stale() => last = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            ConfigError::new(
                error::PRECONDITION_FAILED,
                409,
                "the configuration changed meanwhile",
            )
        }))
    }

    /// [`ConfigService::execute`] for a plan that always writes.
    pub(crate) async fn execute_write<T, F>(
        &self,
        cx: &RequestCtx,
        plan: F,
    ) -> ConfigResult<(T, Written)>
    where
        F: FnMut(&dyn ReadView) -> ConfigResult<Planned<T>>,
    {
        let (result, written) = self.execute(cx, plan).await?;
        Ok((result, written.ok_or_else(nothing_written)?))
    }
}

/// A planned change: its result and, unless nothing changes, the batch.
pub(crate) struct Planned<T> {
    pub(crate) result: T,
    pub(crate) write: Option<PlannedWrite>,
}

pub(crate) struct PlannedWrite {
    pub(crate) batch: WriteBatch,
    pub(crate) summary: String,
    pub(crate) targets: Vec<ObjectRef>,
}

impl<T> Planned<T> {
    pub(crate) fn write(
        result: T,
        batch: WriteBatch,
        summary: String,
        targets: Vec<ObjectRef>,
    ) -> Self {
        Self {
            result,
            write: Some(PlannedWrite {
                batch,
                summary,
                targets,
            }),
        }
    }

    pub(crate) fn nothing(result: T) -> Self {
        Self {
            result,
            write: None,
        }
    }
}

/// A 412 when the caller's `If-Match` revision is not the row's.
pub(crate) fn check_expect(expect: Option<Revision>, current: Revision) -> ConfigResult<()> {
    match expect {
        Some(expect) if expect != current => Err(ConfigError::new(
            error::PRECONDITION_FAILED,
            412,
            format!(
                "the object changed since revision {}; it is at {}",
                expect.0, current.0
            ),
        )
        .param("expected", expect.0.to_string())
        .param("current", current.0.to_string())),
        _ => Ok(()),
    }
}

fn nothing_written() -> ConfigError {
    ConfigError::new(
        tenko_core::error::codes::INTERNAL,
        500,
        "the write reported no commit",
    )
}

/// The stamp of a write by `cx`.
pub(crate) fn stamp(cx: &RequestCtx) -> Stamp {
    Stamp::new(cx.now, cx.principal.clone())
}

/// Free text as stored: trimmed, and none when empty.
pub(crate) fn text(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// A live IPAM prefix.
///
/// # Errors
///
/// `ipam.not_found` when the prefix does not exist or is deleted.
pub(crate) fn live_prefix(
    view: &dyn ReadView,
    id: tenko_core::PrefixId,
) -> ConfigResult<(Prefix, Revision)> {
    match view.get_typed(&tenko_ipam::tables::PREFIXES, &id)? {
        Some((prefix, revision)) if !prefix.meta.is_deleted() => Ok((prefix, revision)),
        _ => Err(
            ConfigError::new("ipam.not_found", 404, format!("prefix {id} does not exist"))
                .param("kind", "prefix")
                .param("id", id.to_string()),
        ),
    }
}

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
) -> Result<Option<(tenko_core::migrate::Takeover, Revision)>, tenko_store::StoreError> {
    use tenko_core::migrate::{TakeoverState, tables::TAKEOVERS};
    let rows = view.scan_typed(&TAKEOVERS, tenko_store::KeyRange::all(), usize::MAX, false)?;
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
pub fn open_job_on(
    view: &dyn ReadView,
    prefix: tenko_core::PrefixId,
) -> Result<Option<tenko_core::JobId>, tenko_store::StoreError> {
    open_job_targeting(view, &ObjectRef::from(prefix))
}

/// The open job of kind `migrate.takeover` or `migrate.takeover.revert` whose targets hold
/// `target`: the rule of [`open_job_on`] for any object, a zone included.
///
/// # Errors
///
/// The store's error.
pub fn open_job_targeting(
    view: &dyn ReadView,
    target: &ObjectRef,
) -> Result<Option<tenko_core::JobId>, tenko_store::StoreError> {
    use tenko_core::migrate::jobs::{REVERT, TAKEOVER};
    let kinds = [TAKEOVER, REVERT].map(tenko_jobs::JobKind::from_static);
    Ok(tenko_jobs::query::open_jobs(view, &kinds)?
        .into_iter()
        .find(|job| job.spec.targets.contains(target))
        .map(|job| job.id))
}

/// Whether a takeover holds the scope of `prefix` (network `cidr`) against a person's
/// write, and why: `job` while [`open_job_on`] finds a job; else `silencing` or `reverted`
/// when the [`governing_row`] is in that state; else none (a governing `Done` lets a person
/// change a taken-over scope). Every guard of a scope write asks this and nothing else.
///
/// # Errors
///
/// The store's error.
pub fn scope_held(
    view: &dyn ReadView,
    prefix: tenko_core::PrefixId,
    cidr: ipnet::IpNet,
) -> Result<Option<&'static str>, tenko_store::StoreError> {
    use tenko_core::migrate::TakeoverState;
    if open_job_on(view, prefix)?.is_some() {
        return Ok(Some("job"));
    }
    Ok(match governing_row(view, cidr)?.map(|(row, _)| row.state) {
        Some(TakeoverState::Silencing) => Some("silencing"),
        Some(TakeoverState::Reverted) => Some("reverted"),
        _ => None,
    })
}

/// Refuses a person's write of the scope of `prefix` while [`scope_held`] holds it: 409
/// `migrate.takeover.running` with `reason` and `scope` (the network). A `reverted` hold
/// refuses only when `reverted` is set (switching the scope on, creating or deleting it). A
/// prefix without its IPAM row has no network to match and is not refused here.
///
/// # Errors
///
/// `migrate.takeover.running`, or the store's error.
pub fn refuse_held(
    view: &dyn ReadView,
    prefix: tenko_core::PrefixId,
    reverted: bool,
) -> ConfigResult<()> {
    let Some((row, _)) = view.get_typed(&tenko_ipam::tables::PREFIXES, &prefix)? else {
        return Ok(());
    };
    let cidr = row.cidr;
    let (reason, detail) = match scope_held(view, prefix, cidr)? {
        None => return Ok(()),
        Some("reverted") if !reverted => return Ok(()),
        Some(reason @ "reverted") => (
            reason,
            format!(
                "{cidr} was reverted to its source server: it is not switched on, created or deleted again"
            ),
        ),
        Some(reason) => (
            reason,
            format!("a takeover holds {cidr} ({reason}): change it once the takeover has ended"),
        ),
    };
    Err(
        ConfigError::new(tenko_core::migrate::codes::TAKEOVER_RUNNING, 409, detail)
            .param("reason", reason)
            .param("scope", cidr.to_string()),
    )
}

/// Stages the deletion of an owner's option set, when it has one.
pub(crate) fn delete_option_set(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    owner: OptionOwner,
) -> ConfigResult<()> {
    if let Some((_, revision)) = view.get_typed::<OptionOwner, OptionSet>(&OPTION_SETS, &owner)? {
        batch.expect_typed(&OPTION_SETS, &owner, Some(revision));
        batch.delete_typed(&OPTION_SETS, &owner);
    }
    Ok(())
}
