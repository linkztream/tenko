//! The revert of a committed takeover window: Tenko's scopes of the window switched off and
//! kept off, sent when the source's servers serve them. A person's revert of a `done` takeover
//! record submits one job of kind [`REVERT_JOB`] for every record of its window (the same run
//! and `silencing_at`); it targets every target of their takeover jobs, so it holds the scopes
//! and zones while it runs.
//!
//! | Step | Kind | Does |
//! |---|---|---|
//! | 1 | [`DISABLE`] | one batch: every scope of the window written with `enabled = false`, expecting the revision read, also when it is off already, and one `dhcp.scope.revert` audit per scope, naming the run |
//! | 2 | [`APPLIED`] | waits until this node's DHCP role serves an image with those writes, or serves nothing |
//! | 3 | [`CLOSE`] | one batch: every `done` record of the window `reverted`, `at` = step 1's end, expecting every scope row off or absent as read |
//!
//! Every step reads the window afresh: per target prefix the newest record of a takeover job
//! that targeted it and did not roll back. Each must be the governing record of its network
//! and still name the prefix's network, and all must share one run and one `silencing_at`;
//! else the step fails and writes nothing. Leases and names stay as they are. A rerun writes
//! the same values again, and step 3 skips the records already `reverted`. Steps 1 and 3 stage
//! their batch, so it commits with the step's end; step 3 is all or nothing, so the records
//! are `reverted` exactly when the job succeeded. Nothing is undone on a rollback: the records
//! stay `done` and the scopes as they are, off unless one was switched on after step 1, and a
//! new revert goes on.
//!
//! A record with no mirror left (the finish, or a person, deleted them) is refused by the
//! route and by steps 1 and 3: nothing would then end or show the scope's silence, and the
//! source's servers are known to nobody. Steps 1 and 3 expect the account row of every mirror
//! they judged, so a delete that commits after their read refuses their batch, while a push,
//! which writes the mirror's own row and never its account, does not.
//!
//! A create or a switch-on of the window's own scope that was decided before the job was
//! submitted can land while it runs. Step 1 expects the absence of a row it found absent; steps
//! 2 and 3 refuse a scope that is on, and step 3 expects each row as it read it.
//!
//! A window is refused too, by the route and by steps 1 and 3 in their own view, while another
//! Tenko scope of any VRF answers addresses of one of its networks: with the window's scope off
//! that scope would answer beside the source's servers. The steps expect no row of such a
//! scope: one switched on after step 3's read is not refused.

#![allow(
    clippy::result_large_err,
    reason = "the errors are the CodedError of the API, handed on to problem details as they are"
)]

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_auth::model::USERS;
use tenko_core::{
    Coded as _, CodedError, DelegationId, JobId, MessageKey, ObjectKind, ObjectRef, PrefixId,
    RequestCtx, Revision, Timestamp,
    audit::AuditDraft,
    codec::to_cbor,
    dhcp::{audit::SCOPE_REVERT, tables::SCOPES},
    ipam::Stamp,
    migrate::{
        Mirror, Takeover, TakeoverId, TakeoverState, codes,
        tables::{MIRRORS, TAKEOVERS},
    },
    serde_util::HexBytes,
};
use tenko_ipam::{
    tables::PREFIXES,
    takeover::{answered_detail, answering, governing_row, open_job_on, served},
};
use tenko_jobs::{
    Job, JobEngine, JobKind, JobSpec, StepContext, StepError, StepHandler, StepKind, StepOutcome,
    StepPreview, StepSpec, tables::JOBS,
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, WriteBatch,
};

use super::{
    images::Writer,
    restore::{Refusal, submit_at},
    start::START_LOCK,
};
use crate::mirror::{RoleStatus, findings::members as mirrors_of};

/// The job kind of the revert of a committed takeover.
pub use tenko_core::migrate::jobs::REVERT as REVERT_JOB;

/// Step 1: the window's scopes switched off.
pub const DISABLE: StepKind = StepKind::from_static("migrate.takeover.revert.disable");
/// Step 2: this node's DHCP role serves the image without them.
pub const APPLIED: StepKind = StepKind::from_static("migrate.takeover.revert.applied");
/// Step 3: the window's records `reverted`.
pub const CLOSE: StepKind = StepKind::from_static("migrate.takeover.revert.close");

/// The timeout of step 2.
// shortcut: a first value; a measurement on a real link sets it.
pub const REVERT_APPLY_SECS: u64 = 120;

/// The timeout of steps 1 and 3, each one read and one batch staged with the step's end.
pub const WRITE_SECS: u64 = 60;

/// The label of the job and of its steps (`jobs.title.<kind>`).
const TITLE: &str = "jobs.title.migrate.takeover.revert";

/// What a refusal says that asks for the revert again. Every such refusal says it from here, the
/// route's own too: sent before Windows serves, the revert leaves the window's scopes without a
/// server.
pub const AGAIN: &str = "go back by hand as the takeover script's README says (\"Going back by \
                         hand\"), and send the revert again only when Windows serves every \
                         scope of the window";

/// The steps' parameters: none.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Params {}

/// The caller's right to change the scope of a prefix. An error refuses the revert with it.
pub use super::restore::Allowed;
/// One record of the window: the takeover record, its revision, Tenko's scope.
struct Member {
    row: Takeover,
    revision: Revision,
    prefix: PrefixId,
}

/// Submits the revert of the window of the takeover record `id`, under the start lock, so a
/// start or a restore sees it. `allowed` judges the scope of every prefix the job would target
/// before any answer that names one.
///
/// # Errors
///
/// `allowed`'s error; [`spec`]'s refusals; [`changed`]'s answer, and no job, when the record
/// changed before the job was written; the engine's and the store's errors.
pub async fn submit(
    engine: &JobEngine,
    cx: &RequestCtx,
    id: TakeoverId,
    allowed: &Allowed<'_>,
) -> Result<JobId, CodedError> {
    let _one = START_LOCK.lock().await;
    let view = (engine.store().read(ReadConsistency::Linearizable).await)
        .map_err(|error| error.to_coded_error())?;
    let (row, revision) = record(view.as_ref(), id)?;
    for prefix in prefixes(&targets(view.as_ref(), &row)?) {
        allowed(Some(prefix))?;
    }
    let spec = spec(view.as_ref(), &row)?;
    drop(view);
    match submit_at(engine, cx, spec, id, revision).await? {
        Some(job) => Ok(job),
        None => Err(changed(engine.store().as_ref(), id).await),
    }
}

/// The takeover record `id` in `view`, else 404 `migrate.takeover.not_found`.
fn record(view: &dyn ReadView, id: TakeoverId) -> Result<(Takeover, Revision), CodedError> {
    (view.get_typed(&TAKEOVERS, &id))
        .map_err(|error| error.to_coded_error())?
        .ok_or_else(|| CodedError::new(codes::TAKEOVER_NOT_FOUND, 404, "no such takeover"))
}

/// The refusal of a request decided on the takeover record `id` before it changed: [`moved`]
/// for the state it is in now. The error of the read when it cannot be read.
pub async fn changed(store: &dyn Store, id: TakeoverId) -> CodedError {
    let now = match store.read(ReadConsistency::Linearizable).await {
        Ok(view) => record(view.as_ref(), id),
        Err(error) => Err(error.to_coded_error()),
    };
    now.map_or_else(|error| error, |(row, _)| moved(row.state))
}

/// The spec of the revert of `row`'s window in `view`: params none, the targets the union of
/// the targets of the window's takeover jobs.
///
/// # Errors
///
/// 409 `migrate.takeover.state` with `params.reason`: `reverted` or `rolled_back` when the
/// window has nothing to revert, `window` when its records are not one committed window,
/// `renumbered` (and `params.scope`) when a scope's prefix has another network now; 409
/// `migrate.takeover.running` (`reason=job`, `job`, `scope`) while an open takeover, revert or
/// restore job targets a scope of the window; 409 `migrate.takeover.state` `no_mirror` (and
/// `params.scope`) when a record has no mirror left; 409 `migrate.takeover.scope_enabled` (and
/// `params.scope`) while another Tenko scope answers addresses of a network of the window; the
/// store's errors.
pub fn spec(view: &dyn ReadView, row: &Takeover) -> Result<JobSpec, CodedError> {
    if row.state == TakeoverState::RolledBack {
        return Err(rolled_back());
    }
    let targets = targets(view, row)?;
    let members = window(view, &targets)?;
    if !members.iter().any(|member| member.row.id == row.id) {
        return Err(not_one());
    }
    if members
        .iter()
        .all(|m| m.row.state == TakeoverState::Reverted)
    {
        return Err(reverted());
    }
    if members.iter().any(|m| m.row.state != TakeoverState::Done) {
        return Err(not_one());
    }
    for member in &members {
        if let Some(job) = open_job_on(view, member.prefix).map_err(|e| e.to_coded_error())? {
            return Err(running(member.row.scope, job));
        }
    }
    mirrors_kept(view, &members, None)?;
    alone(view, &members)?;
    let params = to_cbor(&Params {}).map_err(|error| error.to_coded_error())?;
    let step = |kind: StepKind, secs: u64| StepSpec {
        kind,
        params: HexBytes(params.to_vec()),
        timeout: Some(Duration::from_secs(secs)),
    };
    Ok(JobSpec {
        kind: JobKind::from_static(REVERT_JOB),
        title: MessageKey::from_static(TITLE),
        targets,
        steps: vec![
            step(DISABLE, WRITE_SECS),
            step(APPLIED, REVERT_APPLY_SECS),
            step(CLOSE, WRITE_SECS),
        ],
        timeout: Duration::from_secs(2 * WRITE_SECS + REVERT_APPLY_SECS),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    })
}

/// The run of a revert job: the run of the window it reverts, read from the record of its
/// first target prefix; none when that record is gone or has no run.
///
/// # Errors
///
/// The store's error.
pub fn run_of(view: &dyn ReadView, job: &Job) -> Result<Option<DelegationId>, StoreError> {
    let Some(prefix) = prefixes(&job.spec.targets).next() else {
        return Ok(None);
    };
    Ok(records(view)?.remove(&prefix).and_then(|(row, _)| row.run))
}

/// The union of the targets of the jobs of `row`'s window: the records with its run and its
/// `silencing_at`.
fn targets(view: &dyn ReadView, row: &Takeover) -> Result<Vec<ObjectRef>, CodedError> {
    let store = |error: StoreError| error.to_coded_error();
    let (Some(_), Some(_)) = (row.run, row.silencing_at) else {
        return Err(not_one());
    };
    let rows = (view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)).map_err(store)?;
    let mut targets: Vec<ObjectRef> = Vec::new();
    let window = rows.into_iter().map(|(_, other, _)| other).filter(|other| {
        other.run == row.run
            && other.silencing_at == row.silencing_at
            && other.state != TakeoverState::RolledBack
    });
    for member in window {
        let (job, _) = (view.get_typed(&JOBS, &member.job))
            .map_err(store)?
            .ok_or_else(not_one)?;
        for target in job.spec.targets {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

fn prefixes(targets: &[ObjectRef]) -> impl Iterator<Item = PrefixId> + '_ {
    (targets.iter())
        .filter(|target| target.kind == ObjectKind::Prefix)
        .map(|target| PrefixId::from_uuid(target.id))
}

/// Per prefix, the newest record, by store revision, that did not roll back of a takeover job
/// whose first target is the prefix (the job of a record targets its scope's prefix first). A
/// record whose job record is gone counts for no prefix.
fn records(view: &dyn ReadView) -> Result<BTreeMap<PrefixId, (Takeover, Revision)>, StoreError> {
    let mut newest: BTreeMap<PrefixId, (Takeover, Revision)> = BTreeMap::new();
    for (_, row, revision) in view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)? {
        if row.state == TakeoverState::RolledBack {
            continue;
        }
        let Some((job, _)) = view.get_typed(&JOBS, &row.job)? else {
            continue;
        };
        let Some(prefix) = prefixes(job.spec.targets.get(..1).unwrap_or_default()).next() else {
            continue;
        };
        if newest.get(&prefix).is_none_or(|(_, at)| revision > *at) {
            newest.insert(prefix, (row, revision));
        }
    }
    Ok(newest)
}

/// The window of the target prefixes `targets` in `view`, checked: per prefix its record
/// ([`records`]), which names the prefix's network and governs it, all of one run and one
/// `silencing_at`.
fn window(view: &dyn ReadView, targets: &[ObjectRef]) -> Result<Vec<Member>, Refusal> {
    let mut records = records(view)?;
    let mut members: Vec<Member> = Vec::new();
    for prefix in prefixes(targets) {
        let Some((row, revision)) = records.remove(&prefix) else {
            return Err(Refusal::Coded(not_one()));
        };
        let cidr = view.get_typed(&PREFIXES, &prefix)?.map(|(p, _)| p.cidr);
        if cidr != Some(row.scope) {
            return Err(Refusal::Coded(renumbered(row.scope)));
        }
        let governs = governing_row(view, row.scope)?.is_some_and(|(gov, _)| gov.id == row.id);
        let first = members.first().map(|m| (m.row.run, m.row.silencing_at));
        let one = first.is_none_or(|first| first == (row.run, row.silencing_at));
        if !governs || !one || row.run.is_none() {
            return Err(Refusal::Coded(not_one()));
        }
        members.push(Member {
            row,
            revision,
            prefix,
        });
    }
    if members.is_empty() {
        return Err(Refusal::Coded(not_one()));
    }
    Ok(members)
}

/// Every record of the window keeps a mirror (the record's mirror or its partner). With
/// `batch`, the account row of each mirror judged is expected as read: a mirror's delete
/// removes it with the mirror, a push never writes it. A mirror whose account row is absent
/// has its own row expected, which a push may refuse; the step then runs again.
fn mirrors_kept(
    view: &dyn ReadView,
    members: &[Member],
    mut batch: Option<&mut WriteBatch>,
) -> Result<(), Refusal> {
    let (rows, revisions): (Vec<Mirror>, Vec<Revision>) = view
        .scan_typed(&MIRRORS, KeyRange::all(), usize::MAX, false)?
        .into_iter()
        .map(|(_, mirror, revision)| (mirror, revision))
        .unzip();
    for member in members {
        let kept = mirrors_of(&member.row, &rows);
        if kept.is_empty() {
            return Err(Refusal::Coded(no_mirror(member.row.scope)));
        }
        let Some(batch) = batch.as_deref_mut() else {
            continue;
        };
        let judged = rows.iter().zip(&revisions);
        for (mirror, revision) in judged.filter(|(m, _)| kept.contains(&m.id)) {
            match view.get_typed(&USERS, &mirror.account)? {
                Some((_, at)) => batch.expect_typed(&USERS, &mirror.account, Some(at)),
                None => batch.expect_typed(&MIRRORS, &mirror.id, Some(*revision)),
            };
        }
    }
    Ok(())
}

/// No other Tenko scope, in any VRF, answers addresses of a network of the window. One around
/// it counts, unlike at the commit: once the window's own scope is off, the server takes the
/// longest network switched on that holds the address.
fn alone(view: &dyn ReadView, members: &[Member]) -> Result<(), Refusal> {
    let served = served(view)?;
    for Member { row, prefix, .. } in members {
        if !answering(&served, row.scope, Some(*prefix), true).is_empty() {
            let detail = answered_detail(row.scope, AGAIN);
            let refused = CodedError::new(codes::TAKEOVER_SCOPE_ENABLED, 409, detail);
            return Err(Refusal::Coded(
                refused.with_param("scope", row.scope.to_string()),
            ));
        }
    }
    Ok(())
}

fn no_mirror(scope: IpNet) -> CodedError {
    state(
        "no_mirror",
        &format!(
            "Tenko no longer knows the Windows server of {scope}: its mirrors are deleted, so its \
             takeover cannot be reverted. Go back by hand as the takeover script's README says \
             (\"Going back by hand\"): prepare every Windows server while Tenko serves, then make \
             Tenko silent, then turn Windows on, and close the run in place of the revert"
        ),
    )
    .with_param("scope", scope.to_string())
}

/// The refusal of the revert of a takeover that rolled back.
fn rolled_back() -> CodedError {
    state(
        "rolled_back",
        "the takeover rolled back: Tenko's scope was never switched on by it",
    )
}

/// The refusal of the revert of a window reverted already.
fn reverted() -> CodedError {
    state("reverted", "the takeover's window is reverted already")
}

/// The refusal of a request decided on another state of the takeover than `now`, the one that
/// holds: a takeover that rolled back or is reverted answers as its revert does, any other
/// `moved` with `params.row_state`.
pub fn moved(now: TakeoverState) -> CodedError {
    match now {
        TakeoverState::RolledBack => return rolled_back(),
        TakeoverState::Reverted => return reverted(),
        TakeoverState::Silencing | TakeoverState::Done => {}
    }
    let now = now.as_str();
    state(
        "moved",
        &format!(
            "the takeover is `{now}`, not in the state the request was decided on: read it again"
        ),
    )
    .with_param("row_state", now)
}

fn state(reason: &str, detail: &str) -> CodedError {
    CodedError::new(codes::TAKEOVER_STATE, 409, detail).with_param("reason", reason)
}

fn not_one() -> CodedError {
    state(
        "window",
        &format!(
            "the takeover's records are not one committed window: a record of it is not the \
             newest of its scope, not done, or of another run or window; or a scope of the window \
             was switched on while the revert ran: {AGAIN}"
        ),
    )
}

fn renumbered(scope: IpNet) -> CodedError {
    state(
        "renumbered",
        &format!(
            "the prefix of the takeover of {scope} has another network now: renumber it back, \
             then {AGAIN}"
        ),
    )
    .with_param("scope", scope.to_string())
}

fn running(scope: IpNet, job: JobId) -> CodedError {
    let detail = format!(
        "an open job holds {scope}: its takeover cannot be reverted until the job has ended. If \
         the takeover is still `done` then, {AGAIN}"
    );
    CodedError::new(codes::TAKEOVER_RUNNING, 409, detail)
        .with_param("reason", "job")
        .with_param("job", job.to_string())
        .with_param("scope", scope.to_string())
}

/// The window of the job `job` in `view`, read from its record's targets.
fn job_window(view: &dyn ReadView, job: JobId) -> Result<(Job, Vec<Member>), StepError> {
    let (record, _) = view
        .get_typed(&JOBS, &job)?
        .ok_or_else(|| StepError::InvalidParams(format!("job {job} is gone")))?;
    let members = window(view, &record.spec.targets)?;
    Ok((record, members))
}

/// The revision of `member`'s scope row in `view`, none without a row. A row switched on
/// refuses the step: the scope was created or switched on by a write decided before the job.
fn scope_off(view: &dyn ReadView, member: &Member) -> Result<Option<Revision>, Refusal> {
    match view.get_typed(&SCOPES, &member.prefix)? {
        Some((scope, _)) if scope.enabled => Err(Refusal::Coded(not_one())),
        found => Ok(found.map(|(_, revision)| revision)),
    }
}

/// The revert's step handlers.
pub struct RevertSteps {
    /// The store and the clock the batches are written and stamped with.
    pub writer: Writer,
    /// The status of this node's DHCP role; none on a node without one.
    pub role: Option<RoleStatus>,
    /// How often step 2 reads the role's status.
    pub poll: Duration,
}

impl RevertSteps {
    /// The three handlers, one per step.
    pub fn handlers(self: &Arc<Self>) -> Vec<Arc<dyn StepHandler>> {
        [DISABLE, APPLIED, CLOSE]
            .into_iter()
            .map(|kind| {
                Arc::new(Step {
                    kind,
                    steps: Arc::clone(self),
                }) as Arc<dyn StepHandler>
            })
            .collect()
    }

    /// Step 1: every scope of the window off, written again also when off already, so that a
    /// write decided on an older view of it is refused; one without its row is expected to stay
    /// so. The batch commits with the step's end.
    async fn disable(&self, cx: &StepContext) -> Result<(), StepError> {
        let now = self.writer.clock.now();
        let view = self
            .writer
            .store
            .read(ReadConsistency::Linearizable)
            .await?;
        let (_, members) = job_window(view.as_ref(), cx.job)?;
        if members.iter().any(|m| m.row.state != TakeoverState::Done) {
            return Err(Refusal::Coded(not_one()).into());
        }
        // One run for the whole window, as `window` checked.
        let run = (members.first().and_then(|m| m.row.run))
            .ok_or_else(|| Refusal::Coded(not_one()))?
            .to_string();
        let mut batch = WriteBatch::for_request(&cx.request);
        mirrors_kept(view.as_ref(), &members, Some(&mut batch))?;
        alone(view.as_ref(), &members)?;
        for member in &members {
            let audit = AuditDraft::success(SCOPE_REVERT, vec![ObjectRef::from(member.prefix)])
                .with_context("run", run.as_str());
            let Some((mut scope, revision)) = view.get_typed(&SCOPES, &member.prefix)? else {
                batch.expect_typed(&SCOPES, &member.prefix, None);
                batch.audit(audit.with_context("absent", member.row.scope.to_string()));
                continue;
            };
            scope.enabled = false;
            scope.updated = Stamp::new(now, cx.request.principal.clone());
            batch.expect_typed(&SCOPES, &member.prefix, Some(revision));
            batch.put_typed(&SCOPES, &member.prefix, &scope)?;
            batch.audit(audit);
        }
        tenko_jobs::stage(cx, batch)
    }

    /// Step 2: done when this node has no role, the role serves nothing, or it serves an
    /// image at least as new as the window's scope rows.
    async fn applied(&self, cx: &StepContext) -> Result<(), StepError> {
        let view = self
            .writer
            .store
            .read(ReadConsistency::Linearizable)
            .await?;
        let (_, members) = job_window(view.as_ref(), cx.job)?;
        let mut newest = Revision(0);
        for member in &members {
            let scope = scope_off(view.as_ref(), member)?;
            if member.row.state != TakeoverState::Done {
                return Err(Refusal::Coded(not_one()).into());
            }
            newest = newest.max(scope.unwrap_or(Revision(0)));
        }
        drop(view);
        let Some(role) = &self.role else {
            return Ok(());
        };
        loop {
            if let Some(status) = role()
                && (!status.serving || status.revision >= newest)
            {
                return Ok(());
            }
            if cx.deadline.is_some_and(|at| self.writer.clock.now() >= at) {
                return Err(StepError::Timeout);
            }
            // A cancel ends the wait at once.
            let view = self.writer.store.read(ReadConsistency::Local).await?;
            if (view.get_typed(&JOBS, &cx.job)?)
                .is_some_and(|(job, _)| job.cancel_requested.is_some())
            {
                return Err(StepError::Coded(Box::new(tenko_jobs::machine::canceled())));
            }
            tokio::time::sleep(self.poll).await;
        }
    }

    /// Step 3: every `done` record of the window `reverted`, at step 1's end. The step is all
    /// or nothing: its batch commits with the job's success, or not at all.
    async fn close(&self, cx: &StepContext) -> Result<(), StepError> {
        let view = self
            .writer
            .store
            .read(ReadConsistency::Linearizable)
            .await?;
        let (job, members) = job_window(view.as_ref(), cx.job)?;
        let at: Timestamp = (job.steps.first())
            .and_then(|step| step.finished)
            .ok_or_else(|| StepError::InvalidParams("step 1 has not ended".to_owned()))?;
        let mut batch = WriteBatch::for_request(&cx.request);
        mirrors_kept(view.as_ref(), &members, Some(&mut batch))?;
        alone(view.as_ref(), &members)?;
        for member in members {
            let scope = scope_off(view.as_ref(), &member)?;
            batch.expect_typed(&SCOPES, &member.prefix, scope);
            match member.row.state {
                TakeoverState::Reverted => continue,
                TakeoverState::Done => {}
                _ => return Err(Refusal::Coded(not_one()).into()),
            }
            let mut row = member.row;
            row.state = TakeoverState::Reverted;
            row.at = at;
            batch.expect_typed(&TAKEOVERS, &row.id, Some(member.revision));
            batch.put_typed(&TAKEOVERS, &row.id, &row)?;
        }
        tenko_jobs::stage(cx, batch)
    }
}

struct Step {
    kind: StepKind,
    steps: Arc<RevertSteps>,
}

#[async_trait::async_trait]
impl StepHandler for Step {
    fn kind(&self) -> StepKind {
        self.kind.clone()
    }

    fn idempotent(&self) -> bool {
        // Each step reads the window afresh and writes the same values again.
        true
    }

    fn all_or_nothing(&self) -> bool {
        // A record `reverted` keeps Tenko's scope off: only with the job's success.
        self.kind == CLOSE
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        let summary = if self.kind == DISABLE {
            "jobs.step.migrate_takeover_revert_disable"
        } else if self.kind == APPLIED {
            "jobs.step.migrate_takeover_revert_applied"
        } else {
            "jobs.step.migrate_takeover_revert_close"
        };
        Ok(StepPreview {
            summary: MessageKey::from_static(summary),
            args: BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        if self.kind == DISABLE {
            self.steps.disable(cx).await?;
        } else if self.kind == APPLIED {
            self.steps.applied(cx).await?;
        } else {
            self.steps.close(cx).await?;
        }
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        // The scopes stay as they are and the records `done`: a new revert goes on from there.
        Ok(())
    }
}
