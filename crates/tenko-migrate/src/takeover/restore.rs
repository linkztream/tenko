//! The way out of a takeover whose rollback failed: a job record `failed` while its takeover
//! record stays `silencing`. A person's revert of such a record submits one job of kind
//! [`RESTORE_JOB`] for the records of its window; its one step restores what their takeover
//! jobs changed, as their own rollback would have ([`images::restore_job`]), and ends each
//! record `rolled_back`. It changes Tenko's store only; it never decides who serves.
//!
//! The window of a record: the `silencing` records of its run with its `silencing_at`. The
//! job targets every target of their jobs, or the scope's prefix alone for a job whose
//! record is gone or does not decode, so it holds the scopes and zones while it runs. The
//! step reads, per target prefix, the `silencing` record of the prefix's network (at most one
//! per scope); a rerun finds the images and records left.

#![allow(
    clippy::result_large_err,
    reason = "the errors are the CodedError of the API, handed on to problem details as they are"
)]

use std::collections::BTreeMap;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_core::{
    Coded as _, CodedError, DelegationId, JobId, MessageKey, MirrorId, ObjectKind, ObjectRef,
    PrefixId, RequestCtx, Revision,
    codec::to_cbor,
    dhcp::{codes::SCOPE_NOT_FOUND, tables::SCOPES},
    migrate::{Takeover, TakeoverId, TakeoverState, codes, tables::TAKEOVERS},
    serde_util::HexBytes,
};
use tenko_dhcp::adopt::Scope;
use tenko_ipam::{
    tables::{PREFIX_CIDRS, PREFIXES},
    takeover::{default_vrf, open_job_on},
};
use tenko_jobs::{
    JobEngine, JobError, JobKind, JobSpec, JobState, StepContext, StepError, StepHandler, StepKind,
    StepOutcome, StepPreview, StepSpec,
    tables::{BY_STATE, JOBS},
};
use tenko_store::{KeyRange, ReadConsistency, ReadView, ReadViewExt as _, StoreError, WriteBatch};

use super::{
    images::{self, Writer},
    job::ADOPT_SECS,
    revert::BY_HAND,
    start::START_LOCK,
};

/// The job kind of the restore.
pub use tenko_core::migrate::jobs::RESTORE as RESTORE_JOB;

/// The restore's only step.
pub const RESTORE_STEP: StepKind = StepKind::from_static("migrate.takeover.restore.images");

/// The timeout of the step and of the job. The rollback that failed had at least 1,200 s; a
/// run that times out still restores what its batches carried, so a short value costs reruns,
/// never data.
// shortcut: the adoption's first value; the lab times a /16 restore and this follows it.
pub const RESTORE_SECS: u64 = ADOPT_SECS;

/// The label of the job and of its step (`jobs.title.<kind>`).
const TITLE: &str = "jobs.title.migrate.takeover.restore";

/// The step's parameters: none.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Params {}

/// The caller's right to change a scope of the window: its prefix, or none for a record whose
/// network has no prefix. An error refuses the restore with it.
pub type Allowed<'a> = dyn Fn(Option<PrefixId>) -> Result<(), CodedError> + Send + Sync + 'a;

/// Submits the restore of the window of the `silencing` takeover record `id`, under the start
/// lock, so a start or another restore sees it. None when the record is not `silencing`, or
/// changed before the job was written.
/// `allowed` judges every scope the job would target before any other answer.
///
/// # Errors
///
/// `allowed`'s error for a scope of the window; 409 `migrate.takeover.running` (`reason=job`,
/// `job`, `scope`) while a job of the window is not final or an open takeover, revert or
/// restore job targets a scope of the window; 404 `dhcp.scope.not_found` for a record whose
/// job is gone and whose network has no prefix in the default VRF; a job record of the window
/// not final that does not decode, as the store's codec error; the engine's and the store's
/// errors.
pub async fn submit(
    engine: &JobEngine,
    cx: &RequestCtx,
    id: TakeoverId,
    allowed: &Allowed<'_>,
) -> Result<Option<JobId>, CodedError> {
    let _one = START_LOCK.lock().await;
    let store = |error: StoreError| error.to_coded_error();
    let view = (engine.store().read(ReadConsistency::Linearizable).await).map_err(store)?;
    let Some((spec, revision)) = plan(view.as_ref(), id, allowed).map_err(CodedError::from)? else {
        return Ok(None);
    };
    drop(view);
    submit_at(engine, cx, spec, id, revision).await
}

/// Submits `spec` for the takeover record `id` as read at `revision`: the job's own batch
/// expects the record there. None, and no job, when the record changed since.
pub(super) async fn submit_at(
    engine: &JobEngine,
    cx: &RequestCtx,
    spec: JobSpec,
    id: TakeoverId,
    revision: Revision,
) -> Result<Option<JobId>, CodedError> {
    // A replayed key would answer another job than this one.
    let cx = RequestCtx {
        idempotency: None,
        ..cx.clone()
    };
    let mut fence = WriteBatch::for_request(&cx);
    fence.expect_typed(&TAKEOVERS, &id, Some(revision));
    match engine.submit_with(spec, &cx, fence.into()).await {
        Ok(job) => Ok(Some(job)),
        Err(JobError::Store(StoreError::PreconditionFailed(_))) => Ok(None),
        Err(error) => Err(error.to_coded_error()),
    }
}

/// A refusal of the restore or the revert, or a step's failure: the API's coded error, or the
/// store's.
pub(super) enum Refusal {
    Coded(CodedError),
    Store(StoreError),
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<Refusal> for CodedError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Coded(error) => error,
            Refusal::Store(error) => error.to_coded_error(),
        }
    }
}

impl From<Refusal> for StepError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Coded(error) => Self::Coded(Box::new(error)),
            Refusal::Store(error) => Self::Store(error),
        }
    }
}

/// The spec of the restore of `id`'s window in `view` and the revision of the record `id`, or
/// none when it is not `silencing`.
/// Every scope it would target passes `allowed` before a refusal that names one.
fn plan(
    view: &dyn ReadView,
    id: TakeoverId,
    allowed: &Allowed<'_>,
) -> Result<Option<(JobSpec, Revision)>, Refusal> {
    let Some((row, revision)) = view.get_typed(&TAKEOVERS, &id)? else {
        return Ok(None);
    };
    if row.state != TakeoverState::Silencing {
        return Ok(None);
    }
    let rows = view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)?;
    let window = rows.into_iter().map(|(_, row, _)| row).filter(|other| {
        other.state == TakeoverState::Silencing
            && other.run == row.run
            && other.silencing_at == row.silencing_at
    });
    let mut targets: Vec<ObjectRef> = Vec::new();
    // The first refusal in the window's order, answered once every scope passed `allowed`.
    let mut refused: Option<Refusal> = None;
    for member in window {
        if refused.is_none() && open(view, member.job)? {
            // Decoded as every guard decodes a hit: a record that does not decode refuses.
            refused = Some(match view.get_typed(&JOBS, &member.job) {
                Ok(_) => Refusal::Coded(running(member.scope, member.job)),
                Err(error) => Refusal::Store(error),
            });
        }
        // The record's own scope, whatever its job targets.
        let prefix = by_network(view, member.scope)?;
        allowed(prefix).map_err(Refusal::Coded)?;
        let raw = view.get(JOBS.name(), &JOBS.key(&member.job))?;
        let decoded = raw.and_then(|raw| JOBS.decode(&raw.value).ok());
        let own = match (decoded, prefix) {
            (Some(job), _) => job.spec.targets,
            (None, Some(prefix)) => vec![ObjectRef::from(prefix)],
            (None, None) => {
                refused.get_or_insert(Refusal::Coded(no_prefix(member.scope)));
                Vec::new()
            }
        };
        for target in own {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    for target in targets.iter().filter(|t| t.kind == ObjectKind::Prefix) {
        allowed(Some(PrefixId::from_uuid(target.id))).map_err(Refusal::Coded)?;
    }
    if let Some(refused) = refused {
        return Err(refused);
    }
    for target in targets.iter().filter(|t| t.kind == ObjectKind::Prefix) {
        let prefix = PrefixId::from_uuid(target.id);
        if let Some(job) = open_job_on(view, prefix)? {
            let scope = view.get_typed(&PREFIXES, &prefix)?;
            let scope = scope.map_or(row.scope, |(prefix, _)| prefix.cidr);
            return Err(Refusal::Coded(running(scope, job)));
        }
    }
    let params = to_cbor(&Params {}).map_err(|error| Refusal::Coded(error.to_coded_error()))?;
    let timeout = std::time::Duration::from_secs(RESTORE_SECS);
    let spec = JobSpec {
        kind: JobKind::from_static(RESTORE_JOB),
        title: MessageKey::from_static(TITLE),
        targets,
        steps: vec![StepSpec {
            kind: RESTORE_STEP,
            params: HexBytes(params.to_vec()),
            timeout: Some(timeout),
        }],
        timeout,
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    };
    Ok(Some((spec, revision)))
}

/// Whether `job` is not final: its record is there and a `jobs.by_state` row of a state not
/// final names it (an index read; the record is not decoded).
fn open(view: &dyn ReadView, job: JobId) -> Result<bool, StoreError> {
    if view.get(JOBS.name(), &JOBS.key(&job))?.is_none() {
        return Ok(false);
    }
    for state in JobState::ALL.into_iter().filter(|s| !s.is_terminal()) {
        if view
            .get(BY_STATE.name(), &BY_STATE.key(&(state, job)))?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The default VRF's prefix of `cidr`, where every takeover record lies.
fn by_network(view: &dyn ReadView, cidr: IpNet) -> Result<Option<PrefixId>, StoreError> {
    let Some(vrf) = default_vrf(view)? else {
        return Ok(None);
    };
    Ok(view
        .get_typed(&PREFIX_CIDRS, &(vrf, cidr))?
        .map(|(prefix, _)| prefix))
}

fn running(scope: IpNet, job: JobId) -> CodedError {
    let detail = format!(
        "an open job holds {scope}: its takeover cannot be restored until the job has ended. \
         {BY_HAND}"
    );
    CodedError::new(codes::TAKEOVER_RUNNING, 409, detail)
        .with_param("reason", "job")
        .with_param("job", job.to_string())
        .with_param("scope", scope.to_string())
}

fn no_prefix(cidr: IpNet) -> CodedError {
    CodedError::new(
        SCOPE_NOT_FOUND,
        404,
        format!(
            "{cidr} has no prefix in the default VRF: its takeover cannot be restored. {BY_HAND}"
        ),
    )
    .with_param("prefix", cidr.to_string())
}

/// One record the step restores: its job and run, Tenko's scope and the window's mirrors.
type Member = ((JobId, Option<DelegationId>), PrefixId, Vec<MirrorId>);

/// The records the step restores, in `view`: per target prefix of `job`, the `silencing`
/// record of the prefix's network.
fn members(view: &dyn ReadView, job: JobId) -> Result<Vec<Member>, StepError> {
    let (record, _) = view
        .get_typed(&JOBS, &job)?
        .ok_or_else(|| StepError::InvalidParams(format!("job {job} is gone")))?;
    let silencing: Vec<Takeover> = view
        .scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)?
        .into_iter()
        .map(|(_, row, _)| row)
        .filter(|row| row.state == TakeoverState::Silencing)
        .collect();
    let mut out = Vec::new();
    let prefixes = (record.spec.targets.iter())
        .filter(|target| target.kind == ObjectKind::Prefix)
        .map(|target| PrefixId::from_uuid(target.id));
    for prefix in prefixes {
        let (Some((row, _)), Some(_)) = (
            view.get_typed(&PREFIXES, &prefix)?,
            view.get_typed(&SCOPES, &prefix)?,
        ) else {
            return Err(gone(view, prefix));
        };
        for member in silencing.iter().filter(|member| member.scope == row.cidr) {
            let mirrors = std::iter::once(member.mirror)
                .chain(member.partner.as_ref().map(|partner| partner.mirror))
                .collect();
            out.push(((member.job, member.run), prefix, mirrors));
        }
    }
    Ok(out)
}

/// The error of a scope whose prefix or row is gone: [`Scope::read`]'s.
fn gone(view: &dyn ReadView, scope: PrefixId) -> StepError {
    match Scope::read(view, scope) {
        Err(error) => StepError::coded(&error),
        Ok(_) => StepError::Coded(Box::new(CodedError::new(
            SCOPE_NOT_FOUND,
            404,
            format!("the prefix of the DHCPv4 scope {scope} does not exist"),
        ))),
    }
}

/// The step's handler.
pub struct RestoreStep {
    /// What writes the batches: the takeover job's writer.
    pub writer: Writer,
}

#[async_trait::async_trait]
impl StepHandler for RestoreStep {
    fn kind(&self) -> StepKind {
        RESTORE_STEP
    }

    fn idempotent(&self) -> bool {
        // A rerun finds the images and records left.
        true
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(StepPreview {
            summary: MessageKey::from_static(TITLE),
            args: BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let view = cx.store.read(ReadConsistency::Linearizable).await?;
        let members = members(view.as_ref(), cx.job)?;
        drop(view);
        let writer = &self.writer;
        let request = cx.request.clone().at(writer.clock.now());
        let deadline = cx.deadline.unwrap_or(request.now);
        for (job, scope, mirrors) in members {
            images::restore_job(writer, &request, job, scope, &mirrors, deadline).await?;
        }
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        // What landed restores the state before the window; nothing to undo.
        Ok(())
    }
}
