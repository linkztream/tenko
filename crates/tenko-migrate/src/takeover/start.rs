//! The start of a run's takeover window, and the run's view of the window's jobs.
//!
//! The start submits one takeover job per plan scope that has none in the window yet, each in
//! one batch with the run row that lists it and the scope's own row written again unchanged,
//! so that a person's write of the scope that read before the start is refused. A scope that has a window job is answered from
//! its record and checked no further, so a repeated start converges and a scope is never
//! started twice in one window.
//!
//! | Refusal | Code |
//! |---|---|
//! | the run, its plan or its window is gone | `migrate.run.not_found`, `migrate.takeover.state` |
//! | a window job without its record or parameters | `migrate.takeover.state` (`missing`) |
//! | no window mirror's stored snapshot holds a scope | `migrate.mirror.scope_not_found` |
//! | the window's binding, freshness, clock or scope rule ([`check::window`]) | its code |
//! | no Tenko scope of the network in the default VRF | `dhcp.scope.not_found` |
//! | [`window_conflict`] | `migrate.takeover.running` (`job`, `silencing`, `done`) |
//! | the Tenko scope is switched on | `migrate.takeover.scope_enabled` |
//! | the window changed during the start, or [`MAX_LOST`] submits lost on a revision | `auth.conflict` |

#![allow(clippy::result_large_err, reason = "the coded error a route answers")]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net};
use serde::{Serialize, Serializer};
use tenko_core::{
    Coded as _, CodedError, DelegationId, JobId, MirrorId, NodeId, ObjectKind, PrefixId,
    RequestCtx, Revision, Timestamp,
    codec::from_cbor,
    dhcp::{
        BindingState, Scope,
        codes::SCOPE_NOT_FOUND,
        tables::{LEASES, SCOPES},
    },
    migrate::{
        TakeoverCounts, TakeoverId, TakeoverState, WAIT_SECS, codes,
        plan::TakeoverPlan,
        run::{RunRecord, RunWindow},
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS, TAKEOVERS},
    },
};
use tenko_ipam::{
    tables::{PREFIX_CIDRS, PREFIXES},
    takeover::{default_vrf, governing_row, open_job_on},
};
use tenko_jobs::{Job, JobEngine, JobError, JobState, StepState, tables::JOBS};
use tenko_store::{KeyRange, ReadConsistency, ReadView, ReadViewExt as _, StoreError, WriteBatch};
use tokio::sync::Mutex;
use utoipa::ToSchema;

use super::{
    check,
    job::{self, ADOPT_SECS, Adopted, Params},
    silence::SILENCE_BUDGET_MAX,
};
use crate::mirror::MirrorService;

/// Held from a start's first read to its last submit, and by every other submit of a
/// takeover or revert job and the module switch: two starts on this node see each other's jobs.
pub static START_LOCK: Mutex<()> = Mutex::const_new(());

/// What the node says about a start, asked once under [`START_LOCK`], in the linearizable view
/// that shows a scope left to start: an error refuses the start, and nothing is submitted. A
/// start with nothing to start does not ask. The notice and the silence call ask it too,
/// before they write. The server refuses while the stored module
/// choice lacks the DHCP or the DNS module, while an update waits for its restart or its
/// confirmation, and while the node does not run the dhcp and the dns role or its dhcp role
/// gives no DHCPv4 address ([`leases_v4`](tenko_dhcp::role::DhcpStatus::leases_v4), read at
/// each call); set with [`MirrorService::with_start_gate`].
pub type StartGate = Arc<dyn Fn(&dyn ReadView) -> Result<(), CodedError> + Send + Sync>;

/// How long a person has to decide between the adoption and the notice.
pub const DECIDE_SECS: u64 = 900;

/// The longest time from a window's first job start to its last adoption's end, twice over.
/// shortcut: the safe bound for 256 scopes, `WAIT_SECS + 256 × ADOPT_SECS`, until the lab
/// measures the window; too long only keeps the guards on longer.
#[allow(clippy::cast_lossless, reason = "`u64::from` is not const")]
pub const ADOPT_WINDOW_SECS: u64 = WAIT_SECS as u64 + 256 * ADOPT_SECS;

/// The submits of one start that may lose on a revision before it refuses.
pub const MAX_LOST: usize = 3;

/// How long after the commit a lease row first counts as Tenko's own answer.
pub const ANSWER_SECS: u64 = 60;

/// Why a start may not take a scope: `job` (another open takeover, revert or restore job holds
/// its prefix), `silencing` or `done` (its governing row; `done`: an earlier takeover is
/// committed, and its revert is the last step of the way back by hand).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conflict {
    /// `job`, `silencing` or `done`.
    pub reason: &'static str,
    /// The open job, for `job`.
    pub job: Option<JobId>,
}

/// Whether a start conflicts with the scope `(prefix, cidr)`: an open job on the prefix that is
/// not in `own_jobs`, else a governing row `Silencing` or `Done`; a `Reverted` row or none is no
/// conflict.
///
/// # Errors
///
/// The store's error.
pub fn window_conflict(
    view: &dyn ReadView,
    (prefix, cidr): (PrefixId, IpNet),
    own_jobs: &[JobId],
) -> Result<Option<Conflict>, StoreError> {
    if let Some(job) = open_job_on(view, prefix)?
        && !own_jobs.contains(&job)
    {
        return Ok(Some(Conflict {
            reason: "job",
            job: Some(job),
        }));
    }
    let reason = governing_row(view, cidr)?.and_then(|(row, _)| match row.state {
        TakeoverState::Silencing => Some("silencing"),
        TakeoverState::Done => Some("done"),
        _ => None,
    });
    Ok(reason.map(|reason| Conflict { reason, job: None }))
}

/// A takeover job of a window and its scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = WindowStartedJob)]
pub struct WindowJob {
    /// The scope.
    #[schema(value_type = String, example = "192.0.2.0/24")]
    pub scope: IpNet,
    /// The job.
    pub job: JobId,
}

/// What a start answers: every takeover job of the window (`POST /migrate/runs/{id}/takeover`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = WindowStarted)]
pub struct Started {
    /// Every job of the window, in its order.
    pub jobs: Vec<WindowJob>,
    /// The jobs this start submitted (202 when any, else 200); not sent.
    #[serde(skip)]
    pub submitted: usize,
}

/// A scope the precheck passed, with what its submit needs.
struct Planned {
    spec: tenko_jobs::JobSpec,
    prefix: PrefixId,
    row: Scope,
    revision: Revision,
}

/// Starts `run`'s window: one job per plan scope without a window job, under [`START_LOCK`].
///
/// # Errors
///
/// The refusals of the module's table; the engine's and the store's errors.
pub async fn plan_start(
    engine: &JobEngine,
    service: &Arc<MirrorService>,
    cx: &RequestCtx,
    run: DelegationId,
) -> Result<Started, CodedError> {
    let _one = START_LOCK.lock().await;
    // A replay of a key would answer another job than the run row names.
    let cx = RequestCtx {
        idempotency: None,
        ..cx.clone()
    };
    let (mut first, mut own, mut lost) = (None::<RunWindow>, Vec::new(), 0);
    loop {
        let view = read(engine).await?;
        let (record, revision, plan) = run_of(view.as_ref(), run)?;
        let window = record.window.clone().ok_or_else(|| state(run, "window"))?;
        let first = first.get_or_insert(window.clone()).clone();
        let jobs = window_jobs(view.as_ref(), &window.jobs)?;
        let rest: Vec<Ipv4Net> = (plan.scopes.iter())
            .filter(|net| jobs.iter().all(|done| done.scope != IpNet::V4(**net)))
            .copied()
            .collect();
        if rest.is_empty() {
            let submitted = own.len();
            return Ok(Started { jobs, submitted });
        }
        // Once per start: a later round finishes what the gate let in.
        if lost == 0
            && let Some(gate) = service.start_gate()
        {
            gate(view.as_ref())?;
        }
        let reading = (service.reading().await).map_err(|error| error.to_coded_error())?;
        let work = (Arc::clone(service), Arc::clone(&view), record.clone(), plan);
        // Off the runtime's threads: the window rule decodes every stored snapshot.
        let planned = tokio::task::spawn_blocking(move || {
            let _reading = reading;
            let (service, view, record, plan) = work;
            precheck(view.as_ref(), &service, (&record, &plan), &rest)
        })
        .await
        .map_err(|error| CodedError::internal(format!("the check stopped: {error}")))??;
        if !submit_all((engine, &cx, &first), (record, revision), planned, &mut own).await? {
            lost += 1;
            if lost >= MAX_LOST {
                return Err(conflict());
            }
        }
    }
}

/// Submits `planned` in order, the first against `record` as the precheck read it, each later
/// one against the run row read again, whose window must still be `first` (as the start first
/// read it) with the jobs in `own` added; false when a submit lost on a revision.
async fn submit_all(
    (engine, cx, first): (&JobEngine, &RequestCtx, &RunWindow),
    (mut record, mut revision): (RunRecord, Revision),
    planned: Vec<Planned>,
    own: &mut Vec<JobId>,
) -> Result<bool, CodedError> {
    for (n, planned) in planned.into_iter().enumerate() {
        if n > 0 {
            (record, revision, _) = run_of(read(engine).await?.as_ref(), record.id)?;
        }
        let mut now = record.window.clone();
        if let Some(now) = &mut now {
            now.jobs.retain(|job| !own.contains(job));
        }
        if now.as_ref() != Some(first) {
            return Err(conflict());
        }
        let id = JobId::generate();
        if let Some(window) = &mut record.window {
            window.jobs.push(id);
        }
        let mut batch = WriteBatch::for_request(cx);
        batch.expect_typed(&RUNS, &record.id, Some(revision));
        // Written again unchanged: a person's scope write that read before this batch
        // expects the old revision, and is refused.
        batch.expect_typed(&SCOPES, &planned.prefix, Some(planned.revision));
        batch
            .put_typed(&SCOPES, &planned.prefix, &planned.row)
            .map_err(|error| error.to_coded_error())?;
        batch
            .put_typed(&RUNS, &record.id, &record)
            .map_err(|error| error.to_coded_error())?;
        let submitted = engine
            .submit_with_id(planned.spec, cx, batch.into(), id)
            .await;
        match submitted {
            Ok(_) => own.push(id),
            Err(JobError::Store(StoreError::PreconditionFailed(_))) => return Ok(false),
            Err(error) => return Err(error.to_coded_error()),
        }
    }
    Ok(true)
}

/// The checks of the scopes `rest` in one view, in the order of the module's table.
fn precheck(
    view: &dyn ReadView,
    service: &MirrorService,
    (record, plan): (&RunRecord, &TakeoverPlan),
    rest: &[Ipv4Net],
) -> Result<Vec<Planned>, CodedError> {
    let window = record
        .window
        .as_ref()
        .ok_or_else(|| state(record.id, "window"))?;
    let ids: Vec<MirrorId> = window.mirrors.iter().map(|bound| bound.mirror).collect();
    check::window(view, service, (record, plan), &ids).map_err(|error| error.to_coded_error())?;
    let (mut starts, mut holds) = (BTreeMap::new(), Vec::new());
    for id in &ids {
        let (row, _) = view
            .get_typed(&MIRRORS, id)
            .map_err(|error| error.to_coded_error())?
            .ok_or_else(|| state(*id, "mirror_gone"))?;
        let (stored, _) = view
            .get_typed(&SNAPSHOTS, id)
            .map_err(|error| error.to_coded_error())?
            .ok_or_else(|| state(*id, "snapshot_gone"))?;
        starts.insert(
            *id,
            service
                .newest(*id, row.token)
                .map_or(0, |push| push.sequence),
        );
        let scopes: BTreeSet<IpNet> = stored
            .envelope
            .dhcp
            .scopes
            .iter()
            .map(|scope| scope.cidr)
            .collect();
        holds.push((*id, scopes));
    }
    let vrf = default_vrf(view).map_err(|error| error.to_coded_error())?;
    let silence = Duration::from_secs(ADOPT_WINDOW_SECS + DECIDE_SECS + SILENCE_BUDGET_MAX);
    let mut planned = Vec::new();
    for scope in rest {
        let cidr = IpNet::V4(*scope);
        let mirror = (holds.iter().find(|(_, scopes)| scopes.contains(&cidr)))
            .map(|(id, _)| *id)
            .ok_or_else(|| {
                let detail = format!("no stored snapshot of the window's mirrors holds {cidr}");
                let error = CodedError::new(codes::MIRROR_SCOPE_NOT_FOUND, 404, detail);
                let first = ids.first().map(ToString::to_string).unwrap_or_default();
                error
                    .with_param("mirror", first)
                    .with_param("scope", cidr.to_string())
            })?;
        let prefix = (vrf.map(|vrf| view.get_typed(&PREFIX_CIDRS, &(vrf, cidr))))
            .transpose()
            .map_err(|error| error.to_coded_error())?
            .flatten()
            .map(|(prefix, _)| prefix);
        let found = (prefix.map(|prefix| view.get_typed(&SCOPES, &prefix)))
            .transpose()
            .map_err(|error| error.to_coded_error())?
            .flatten();
        let (Some(prefix), Some((row, revision))) = (prefix, found) else {
            return Err(
                CodedError::new(SCOPE_NOT_FOUND, 404, format!("{cidr} has no DHCP scope"))
                    .with_param("prefix", cidr.to_string()),
            );
        };
        if let Some(conflict) = window_conflict(view, (prefix, cidr), &window.jobs)
            .map_err(|error| error.to_coded_error())?
        {
            let detail = format!(
                "a takeover holds {cidr} ({}): it cannot be started",
                conflict.reason
            );
            let error = CodedError::new(codes::TAKEOVER_RUNNING, 409, detail)
                .with_param("reason", conflict.reason)
                .with_param("scope", cidr.to_string());
            return Err(match conflict.job {
                Some(job) => error.with_param("job", job.to_string()),
                None => error,
            });
        }
        refuse_answered(view, (prefix, cidr), row.enabled)?;
        let params = Params {
            run: record.id,
            mirror,
            scope: cidr,
            starts: starts.clone(),
        };
        let spec = job::spec(view, &params, prefix, silence)?;
        planned.push(Planned {
            spec,
            prefix,
            row,
            revision,
        });
    }
    Ok(planned)
}

/// Each window job with its scope, in the window's order.
fn window_jobs(view: &dyn ReadView, jobs: &[JobId]) -> Result<Vec<WindowJob>, CodedError> {
    (jobs.iter())
        .map(|id| {
            let scope = (job_of(view, *id)
                .map_err(|error| error.to_coded_error())?
                .as_ref())
            .and_then(scope_of)
            .ok_or_else(|| state(*id, "missing"))?;
            Ok(WindowJob { scope, job: *id })
        })
        .collect()
}

/// A window job's record; none when it is gone or does not decode (a warning).
fn job_of(view: &dyn ReadView, id: JobId) -> Result<Option<Job>, StoreError> {
    match view.get_typed(&JOBS, &id) {
        Err(StoreError::Codec(error)) => {
            tracing::warn!(job = %id, %error, "a window job's record does not decode: missing");
            Ok(None)
        }
        found => Ok(found?.map(|(job, _)| job)),
    }
}

/// The scope of a takeover job, from its parameters.
fn scope_of(job: &Job) -> Option<IpNet> {
    let step = job.spec.steps.first()?;
    from_cbor::<Params>(&step.params.0)
        .ok()
        .map(|params| params.scope)
}

async fn read(engine: &JobEngine) -> Result<Arc<dyn ReadView>, CodedError> {
    let read = engine.store().read(ReadConsistency::Linearizable);
    read.await.map_err(|error| error.to_coded_error())
}

/// The run row with its revision, and its plan.
fn run_of(
    view: &dyn ReadView,
    run: DelegationId,
) -> Result<(RunRecord, Revision, TakeoverPlan), CodedError> {
    let gone = || {
        CodedError::new(codes::RUN_NOT_FOUND, 404, format!("run {run} is gone"))
            .with_param("id", run.to_string())
    };
    let (record, revision) = view
        .get_typed(&RUNS, &run)
        .map_err(|error| error.to_coded_error())?
        .ok_or_else(gone)?;
    let (plan, _) = view
        .get_typed(&RUN_PLANS, &run)
        .map_err(|error| error.to_coded_error())?
        .ok_or_else(gone)?;
    Ok((record, revision, plan))
}

fn state(what: impl std::fmt::Display, reason: &str) -> CodedError {
    let detail = format!("{what}: the window is not where the start needs it ({reason})");
    CodedError::new(codes::TAKEOVER_STATE, 409, detail).with_param("reason", reason)
}

fn conflict() -> CodedError {
    tenko_auth::AuthError::Conflict
        .to_coded_error()
        .with_param("reason", "window")
}

/// One takeover job of a run's window as `GET /migrate/runs/{id}` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = WindowJobView)]
pub struct Entry {
    /// The scope; null without the job's record.
    #[schema(value_type = Option<String>, example = "192.0.2.0/24")]
    pub scope: Option<IpNet>,
    /// The job.
    pub job: JobId,
    /// The job's state, or `missing` when its record is gone or cannot be read (a warning).
    #[serde(serialize_with = "state_or_missing")]
    #[schema(value_type = String)]
    pub state: Option<JobState>,
    /// The index, from 0, of the first step that is not done (0 the check, 1 the wait for
    /// the push, 2 the adoption, 3 the silence); null once the job is final.
    pub step: Option<u16>,
    /// Whether a cancel was asked for.
    pub cancel_requested: Option<bool>,
    /// The code of the job's error.
    pub error_code: Option<String>,
    /// The job's own deadline (its first step's start plus its timeout); null before its
    /// first step starts.
    pub deadline: Option<Timestamp>,
    /// The state of this job's takeover record; null before the silencing notice.
    pub row_state: Option<TakeoverState>,
    /// That record's counts.
    pub counts: Option<TakeoverCounts>,
    /// Whether Tenko's scope is switched on; null when its row is gone.
    pub scope_enabled: Option<bool>,
    /// Once the record is `done`: the newest client transaction this node answered in the
    /// scope more than 60 s after the commit; null before.
    pub answered_at: Option<Timestamp>,
}

#[allow(
    clippy::ref_option,
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde's `serialize_with` calls"
)]
fn state_or_missing<S: Serializer>(state: &Option<JobState>, out: S) -> Result<S::Ok, S::Error> {
    match state {
        Some(state) => state.serialize(out),
        None => out.serialize_str("missing"),
    }
}

/// The items the window's adoptions skipped (`GET /migrate/runs/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = WindowSkipped)]
pub struct Skipped {
    /// The window jobs whose adoption (step index 2) is done.
    pub jobs_done: usize,
    /// The items those adoptions skipped.
    pub total: usize,
    /// Per skip code, the number of items; null while a job's causes are missing (shown as
    /// "cause missing", never as none skipped).
    pub by_code: Option<BTreeMap<String, usize>>,
}

/// The run's view of its window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunTakeover {
    /// One entry per window job, in the window's order.
    pub takeover: Vec<Entry>,
    /// None before a window job's adoption is done.
    pub skipped: Option<Skipped>,
}

/// The view of `record`'s window in `view`, the lease rows answered by `node`.
///
/// # Errors
///
/// The store's error.
pub fn run_view(
    view: &dyn ReadView,
    record: &RunRecord,
    node: NodeId,
) -> Result<RunTakeover, StoreError> {
    let jobs = record
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.jobs);
    let mut takeover = Vec::with_capacity(jobs.len());
    // Per window job past step index 2, its output; none when absent or not decoding.
    let mut done: Vec<Option<Adopted>> = Vec::new();
    for id in jobs {
        let Some(job) = job_of(view, *id)? else {
            takeover.push(Entry {
                scope: None,
                job: *id,
                state: None,
                step: None,
                cancel_requested: None,
                error_code: None,
                deadline: None,
                row_state: None,
                counts: None,
                scope_enabled: None,
                answered_at: None,
            });
            continue;
        };
        if let Some(step) = job
            .steps
            .get(2)
            .filter(|step| step.state == StepState::Done)
        {
            let output = (step.output.as_ref()).map(|bytes| from_cbor::<Adopted>(&bytes.0));
            if !matches!(output, Some(Ok(_))) {
                tracing::warn!(job = %id, "an adoption output is absent or does not decode: causes missing");
            }
            done.push(output.and_then(Result::ok));
        }
        let row = view
            .get_typed(&TAKEOVERS, &TakeoverId::for_job(*id))?
            .map(|(row, _)| row);
        let prefix = (job.spec.targets.first())
            .filter(|target| target.kind == ObjectKind::Prefix)
            .map(|target| PrefixId::from_uuid(target.id));
        let scope = scope_of(&job);
        let enabled = match prefix {
            Some(prefix) => view
                .get_typed(&SCOPES, &prefix)?
                .map(|(row, _)| row.enabled),
            None => None,
        };
        let answered_at = match (&row, prefix, scope) {
            (Some(row), Some(prefix), Some(IpNet::V4(net))) if row.state == TakeoverState::Done => {
                let after = row
                    .committed_at
                    .and_then(|at| at.checked_add(Duration::from_secs(ANSWER_SECS)));
                answered_at(view, prefix, net, after, node)?
            }
            _ => None,
        };
        takeover.push(Entry {
            scope,
            job: *id,
            state: Some(job.state),
            step: (!job.state.is_terminal())
                .then(|| job.steps.iter().find(|step| step.state != StepState::Done))
                .flatten()
                .map(|step| step.index),
            cancel_requested: Some(job.cancel_requested.is_some()),
            error_code: job.error.as_ref().map(|error| error.code.to_string()),
            deadline: job.deadline(),
            row_state: row.as_ref().map(|row| row.state),
            counts: row.map(|row| row.counts),
            scope_enabled: enabled,
            answered_at,
        });
    }
    let skipped = (!done.is_empty()).then(|| Skipped {
        jobs_done: done.len(),
        total: done
            .iter()
            .flatten()
            .map(|adopted| adopted.skipped.len())
            .sum(),
        by_code: done.iter().try_fold(BTreeMap::new(), |mut sum, adopted| {
            for (code, n) in adopted.as_ref().and_then(by_code)? {
                *sum.entry(code).or_default() += n;
            }
            Some(sum)
        }),
    });
    Ok(RunTakeover { takeover, skipped })
}

/// A window job whose adoption (step index 2) is done, with its output; none when the output
/// is absent or does not decode (a warning).
#[derive(Debug, Clone)]
pub struct Adoption {
    /// The job.
    pub job: JobId,
    /// Its scope.
    pub scope: Option<IpNet>,
    /// The adoption's output.
    pub adopted: Option<Adopted>,
}

impl Adoption {
    /// The skipped items in the order of `skipped`, each once per code (`code` alone when
    /// given); with no valid causes every item once without a code, none under a `code`.
    pub fn rows(&self, code: Option<&str>) -> Vec<(&str, Option<&str>)> {
        let Some(adopted) = &self.adopted else {
            return Vec::new();
        };
        let items: Vec<&str> = adopted.skipped.iter().map(String::as_str).collect();
        let Some(causes) = valid_causes(adopted) else {
            return match code {
                Some(_) => Vec::new(),
                None => items.into_iter().map(|item| (item, None)).collect(),
            };
        };
        let mut rows: Vec<(u32, &str)> = (causes.iter())
            .filter(|(name, _)| code.is_none_or(|code| code == name.as_str()))
            .flat_map(|(name, at)| at.iter().map(move |at| (*at, name.as_str())))
            .collect();
        rows.sort_by_key(|(at, _)| *at);
        // `valid_causes` proved every position inside `skipped`.
        (rows.into_iter())
            .filter_map(|(at, name)| Some((*items.get(usize::try_from(at).ok()?)?, Some(name))))
            .collect()
    }

    /// The items listed without a code: all of them when the causes are not valid. An output
    /// that does not decode, and a job record that does not decode, count 0 here: the run's
    /// view shows the first as `skipped.by_code` null and the second as a `takeover` entry in
    /// the state `missing`.
    pub fn unknown(&self) -> usize {
        (self.adopted.as_ref())
            .filter(|adopted| valid_causes(adopted).is_none())
            .map_or(0, |adopted| adopted.skipped.len())
    }
}

/// The window jobs of `record` whose adoption is done, in the window's order.
///
/// # Errors
///
/// The store's error.
pub fn adoptions(view: &dyn ReadView, record: &RunRecord) -> Result<Vec<Adoption>, StoreError> {
    let jobs = record
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.jobs);
    let mut done = Vec::new();
    for id in jobs {
        let Some(job) = job_of(view, *id)? else {
            continue;
        };
        let Some(step) = (job.steps.get(2)).filter(|step| step.state == StepState::Done) else {
            continue;
        };
        let output = (step.output.as_ref()).map(|bytes| from_cbor::<Adopted>(&bytes.0));
        if !matches!(output, Some(Ok(_))) {
            tracing::warn!(job = %id, "an adoption output is absent or does not decode: causes missing");
        }
        done.push(Adoption {
            job: *id,
            scope: scope_of(&job),
            adopted: output.and_then(Result::ok),
        });
    }
    Ok(done)
}

/// Per code, the number of items `adopted` skipped with it; none when its causes are not
/// valid ([`valid_causes`]).
fn by_code(adopted: &Adopted) -> Option<BTreeMap<String, usize>> {
    Some(
        valid_causes(adopted)?
            .iter()
            .map(|(code, positions)| (code.clone(), positions.len()))
            .collect(),
    )
}

/// The causes of `adopted`; none, with a warning, when they are absent or break their rule
/// (positions ascending, inside `skipped`, each item under a code).
fn valid_causes(adopted: &Adopted) -> Option<&BTreeMap<String, Vec<u32>>> {
    let causes = adopted.causes.as_ref();
    let mut seen = vec![false; adopted.skipped.len()];
    let valid = causes.is_some_and(|causes| {
        causes.values().all(|positions| {
            positions.windows(2).all(|pair| pair[0] < pair[1])
                && positions.iter().all(|at| {
                    let slot = usize::try_from(*at).ok().and_then(|at| seen.get_mut(at));
                    slot.map(|slot| *slot = true).is_some()
                })
        })
    });
    if !(valid && seen.iter().all(|seen| *seen)) {
        tracing::warn!(
            items = adopted.skipped.len(),
            "the causes of a takeover's skipped items are absent or broken: shown as missing"
        );
        return None;
    }
    causes
}

/// The greatest client transaction time after `after` among the `Active` lease rows of the
/// scope `net` (Tenko's `prefix`) that `node` wrote (a RELEASE or a DECLINE also writes
/// `cltt` and is not answered): one ordered read of the scope's addresses.
fn answered_at(
    view: &dyn ReadView,
    prefix: PrefixId,
    net: Ipv4Net,
    after: Option<Timestamp>,
    node: NodeId,
) -> Result<Option<Timestamp>, StoreError> {
    let (Some(after), Some((row, _))) = (after, view.get_typed(&PREFIXES, &prefix)?) else {
        return Ok(None);
    };
    let range = KeyRange::between(
        LEASES.key(&(row.vrf, net.network())),
        LEASES.key(&(row.vrf, net.broadcast())),
    );
    let leases = view.scan_typed(&LEASES, range, usize::MAX, false)?;
    Ok((leases.into_iter())
        .map(|(_, lease, _)| lease)
        .filter(|lease| {
            lease.state == BindingState::Active && lease.node == node && lease.cltt > after
        })
        .map(|lease| lease.cltt)
        .max())
}

/// Refuses the start of `cidr` while a Tenko scope answers addresses of it: its own scope
/// `prefix` switched on (`enabled`), or another scope of any VRF at, around or inside it.
fn refuse_answered(
    view: &dyn ReadView,
    (prefix, cidr): (PrefixId, IpNet),
    enabled: bool,
) -> Result<(), CodedError> {
    let detail = if enabled {
        format!("Tenko's scope {cidr} is switched on: switch it off to take it over")
    } else if !tenko_ipam::takeover::answering(
        &tenko_ipam::takeover::served(view).map_err(|error| error.to_coded_error())?,
        cidr,
        Some(prefix),
        true,
    )
    .is_empty()
    {
        tenko_ipam::takeover::answered_detail(cidr, "run the takeover")
    } else {
        return Ok(());
    };
    Err(CodedError::new(codes::TAKEOVER_SCOPE_ENABLED, 409, detail)
        .with_param("scope", cidr.to_string()))
}
