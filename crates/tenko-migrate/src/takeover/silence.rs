//! The silencing notice and the silence call of a run's window: the evidence that the
//! source's servers are silent, the delta and the commit that hands every scope of the window
//! from the source's servers to Tenko. Both act on every job of the window or refuse and
//! write nothing (a refused delta leaves its chunks restorable by the rollback). Past the
//! window's deadline the engine rolls every job back; a cancel needs no trusted clock.
//!
//! | Call | Refused | Code |
//! |---|---|---|
//! | both | a window job not waiting at its silence step, canceled, of another kind or run | `migrate.takeover.state` |
//! | notice | the clock guard holds the clock | `sys.clock.held` (503) |
//! | notice | step 1's window, diff and zone rules ([`check`]) | their codes |
//! | notice | a newest push without bindings, or with none on | `migrate.takeover.no_final_push` (`unread`, `quiet`) |
//! | notice | a budget under [`SILENCE_BUDGET_MIN`], a scope's own lease time unknown, a job's deadline before the budget's end; a commit that could exceed the store's batch limit | `migrate.takeover.budget` (`lease`, `unknown`, `job`, `size`) |
//! | notice | a scope or zone row changed since step 1, also while the notice runs | `migrate.takeover.state` (`changed`, `scope` or `zone`) |
//! | silence | a note over [`tenko_jobs::MAX_NOTE_BYTES`] bytes or with a hidden character | `sys.invalid_request` (400) |
//! | both | an empty window; no notice, a row not `silencing`, a deadline unset | `migrate.takeover.state` |
//! | silence | the two newest pushes of a window mirror are no evidence | `migrate.takeover.no_final_push` |
//! | silence | an absent lease ending after [`ABSENT_GRACE_SECS`]; a new skip in the delta, but for a client's lease at an address Tenko leases to nobody (`outside_pool`) where the job wrote no row | `migrate.takeover.absent`, `migrate.takeover.skips` |
//! | silence | a scope, zone or row changed since step 1 or the notice | `migrate.takeover.state` (`changed`) |

#![allow(clippy::result_large_err, reason = "the coded error a route answers")]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    Coded as _, CodedError, DelegationId, JobId, MirrorId, ObjectRef, RequestCtx, Revision,
    TableName, Timestamp,
    audit::{AuditDraft, AuditOutcome},
    clock::HELD,
    codec::{from_cbor, to_cbor},
    dhcp::{audit::SCOPE_TAKEOVER, tables::SCOPES},
    dns::{Zone, ZoneId, tables::ZONES},
    error::codes::INVALID_REQUEST,
    ipam::Stamp,
    ir::dhcp::{IrBinding, IrLeaseState},
    migrate::{
        SkippedItem, Takeover, TakeoverId, TakeoverPartner, TakeoverState,
        audit::{TAKEOVER_NOTICE, TAKEOVER_SILENCE},
        codes, mirror_object,
        plan::TakeoverPlan,
        run::RunRecord,
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS, TAKEOVERS},
    },
};
use tenko_dhcp::config::ConfigError;
use tenko_jobs::{
    Job, JobEngine, JobError, JobKind, JobState, StagedWrite, StepState, tables::JOBS,
};
use tenko_store::{
    FailedPrecondition, ReadConsistency, ReadView, ReadViewExt as _, StoreError, WriteBatch,
};
use tokio::sync::Mutex;

use super::{
    check::{self, CLOCK_SECS, Checked, SHOWN},
    images::{self, Writer},
    job::{Adopted, Params, TAKEOVER_JOB, snapshots},
};
use crate::mirror::{
    MirrorError, MirrorService,
    service::{NewestLeases, Reads},
};

/// The longest silence budget: the most time Tenko's scopes stay off after the notice.
pub const SILENCE_BUDGET_MAX: u64 = 600;
/// The shortest silence budget the notice accepts. Assumed until lab row L10 measures it.
pub const SILENCE_BUDGET_MIN: u64 = 120;
/// The margin for the commit to reach the DHCP role. Assumed until it is measured.
pub const APPLY_SECS: u64 = 30;
/// How long after the silence call a lease the newest pushes no longer hold may still run.
pub const ABSENT_GRACE_SECS: u64 = 60;

/// The index of the job's silence step.
const SILENCE_STEP: u16 = 3;

/// What the notice counts per scope for the commit's writes it cannot read beforehand: at
/// least twice their estimated largest size (WP14.2 T5 contract, section 4.0).
const COMMIT_HEADROOM: usize = 8_192;
/// The silence call's note at its largest, with its context key.
const NOTE_TERM: usize = tenko_jobs::MAX_NOTE_BYTES + 64;

/// The notice and the silence call of every run on this node, with what they keep in
/// memory.
pub struct Silence {
    engine: JobEngine,
    service: Arc<MirrorService>,
    writer: Writer,
    /// Held for each call, so notices and silence calls of all runs run one at a time: the
    /// evidence refusals already audited, by run, notice, mirror and reason (at most once
    /// each; a restart forgets them).
    audited: Mutex<BTreeSet<(DelegationId, Timestamp, MirrorId, &'static str)>>,
}

/// What the notice answers: the window's stored values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// When the notice was accepted, by Tenko's clock.
    pub silencing_at: Timestamp,
    /// The window's one deadline.
    pub deadline: Timestamp,
    /// Per window mirror, the bindings a rollback restores.
    pub restore: BTreeMap<MirrorId, Vec<IrBinding>>,
}

/// What the notice judges again of a job: its mirror, its scope and step 1's output.
type Rechecked = (MirrorId, ipnet::IpNet, Option<Checked>);

/// One job of the window as the store holds it, with its takeover row.
struct Member {
    job: Job,
    revision: Revision,
    params: Params,
    row: Option<(Takeover, Revision)>,
}

impl Member {
    fn state(&self) -> Option<TakeoverState> {
        self.row.as_ref().map(|(row, _)| row.state)
    }

    /// The silence step's state while the job waits there without a cancel.
    fn waiting(&self) -> Option<&StepState> {
        let step = self.job.steps.get(usize::from(SILENCE_STEP))?;
        let waits = self.job.state == JobState::Waiting && self.job.cancel_requested.is_none();
        (waits && matches!(step.state, StepState::WaitingForManual { .. })).then_some(&step.state)
    }

    /// The silence step's deadline, once the notice set it.
    fn deadline(&self) -> Option<Timestamp> {
        match self.waiting()? {
            StepState::WaitingForManual { deadline, .. } => *deadline,
            _ => None,
        }
    }

    /// The outputs of step 1 and step 3.
    fn outputs(&self) -> Result<(Checked, Adopted), CodedError> {
        let output = |index: usize| {
            let bytes = self
                .job
                .steps
                .get(index)
                .and_then(|step| step.output.as_ref());
            bytes.ok_or_else(|| self.refused("no_output"))
        };
        let decode = |error: tenko_core::codec::CodecError| error.to_coded_error();
        Ok((
            from_cbor(&output(0)?.0).map_err(decode)?,
            from_cbor(&output(2)?.0).map_err(decode)?,
        ))
    }

    fn refused(&self, state: &str) -> CodedError {
        refused_state(&self.job.id, state)
    }
}

fn refused_state(id: &dyn std::fmt::Display, state: &str) -> CodedError {
    let detail = format!("{id}: the window is not where this call needs it ({state})");
    CodedError::new(codes::TAKEOVER_STATE, 409, detail)
        .with_param("id", id.to_string())
        .with_param("state", state.to_owned())
}

fn no_final_push(mirror: MirrorId, reason: &str) -> CodedError {
    let detail = format!("the pushes of mirror {mirror} are no evidence ({reason})");
    CodedError::new(codes::TAKEOVER_NO_FINAL_PUSH, 409, detail)
        .with_param("mirror", mirror.to_string())
        .with_param("reason", reason.to_owned())
}

fn budget_refused(reason: &str, params: &[(&str, String)]) -> CodedError {
    let detail = format!("the silence budget is too short or unknown ({reason})");
    let error = CodedError::new(codes::TAKEOVER_BUDGET, 409, detail).with_param("reason", reason);
    (params.iter()).fold(error, |error, (key, value)| {
        error.with_param(*key, value.clone())
    })
}

/// The notice's refusal of a window whose commit could exceed the store's batch `limit`.
fn too_large(
    size: usize,
    limit: usize,
    scopes: usize,
    [bindings, jobs, zones]: [usize; 3],
) -> CodedError {
    let detail = format!(
        "the commit of this window would need up to {size} bytes in one write and the store \
         takes at most {limit}. A window takes every scope of its servers, so it cannot be made \
         smaller. The largest parts: the servers' interface bindings stored with each scope \
         ({bindings} B), the job records with their skipped items ({jobs} B), the zones \
         ({zones} B). Reduce those (fewer interface bindings on the DHCP servers, fewer \
         skipped items), or this release cannot take over this window."
    );
    let params = [
        ("size", size),
        ("limit", limit),
        ("scopes", scopes),
        ("bindings", bindings),
        ("jobs", jobs),
        ("zones", zones),
    ];
    let error = CodedError::new(codes::TAKEOVER_BUDGET, 409, detail).with_param("reason", "size");
    (params.iter()).fold(error, |error, (key, value)| {
        error.with_param(*key, value.to_string())
    })
}

/// The refusal of `run` when its `what` (`scope` or `zone`) `name` is no longer at the
/// revision step 1 read: step 1 keeps that revision, so no later call passes.
fn changed(run: DelegationId, what: &str, name: String) -> CodedError {
    let detail = format!(
        "{run}: the {what} {name} changed since step 1 read it; cancel this window and start a \
         new one"
    );
    CodedError::new(codes::TAKEOVER_STATE, 409, detail)
        .with_param("id", run.to_string())
        .with_param("state", "changed")
        .with_param("reason", "changed")
        .with_param(what, name)
}

/// The rows of step 1 a batch expects at step 1's revisions, each with its [`changed`]
/// refusal.
type Expected = Vec<(TableName, Bytes, CodedError)>;

/// The name of `zone` as a person sees it (its apex), from its row `value` as read; its id
/// when the row is gone or cannot be decoded.
fn zone_name(zone: &ZoneId, value: Option<&[u8]>) -> String {
    (value.and_then(|value| from_cbor::<Zone>(value).ok()))
        .map_or_else(|| zone.to_string(), |row| row.name.to_string())
}

/// `batch` expects the `table` row `key` at step 1's `revision`, and `expected` keeps its
/// `refusal`.
fn expect_at(
    (batch, expected): (&mut WriteBatch, &mut Expected),
    (table, key): (&TableName, Bytes),
    revision: Revision,
    refusal: CodedError,
) {
    batch.expect_version(table.clone(), key.clone(), Some(revision));
    expected.push((table.clone(), key, refusal));
}

/// The bytes of `member`'s rows that the commit puts or expects, as the store counts them:
/// its job record, its scope row, and its zone preconditions with the targets its job audit
/// names. The scope row and every zone row of step 1 must still be at the revision step 1
/// read, else [`changed`]; `batch` expects them there, so a write that lands before it
/// commits refuses it, and `expected` keeps their refusals.
fn commit_rows(
    view: &dyn ReadView,
    (run, member, checked): (DelegationId, &Member, &Checked),
    batch: &mut WriteBatch,
    expected: &mut Expected,
) -> Result<[usize; 3], CodedError> {
    let row = |table: &TableName, key: &[u8]| {
        let found = view.get(table, key).map_err(store)?;
        let size =
            table.as_str().len() + key.len() + found.as_ref().map_or(0, |row| row.value.len());
        Ok::<_, CodedError>((size, found.map(|row| row.revision)))
    };
    let mut expect = |table: &TableName, key: Bytes, (found, step_1), refusal| {
        if found != Some(step_1) {
            return Err(refusal);
        }
        expect_at((&mut *batch, &mut *expected), (table, key), step_1, refusal);
        Ok(())
    };
    let (job, _) = row(JOBS.name(), &JOBS.key(&member.job.id))?;
    let key = SCOPES.key(&checked.scope);
    let (scope, revision) = row(SCOPES.name(), &key)?;
    let refusal = changed(run, "scope", member.params.scope.to_string());
    expect(SCOPES.name(), key, (revision, checked.scope_rev), refusal)?;
    let targets = to_cbor(&member.job.spec.targets).map_err(|error| error.to_coded_error())?;
    let mut zones = targets.len();
    let forward = (checked.forward.iter()).map(|(zone, _, revision)| (zone, revision));
    for (zone, revision) in forward.chain(&checked.reverse) {
        let key = ZONES.key(zone);
        let found = view.get(ZONES.name(), &key).map_err(store)?;
        zones += ZONES.name().as_str().len() + key.len() + 8;
        let name = zone_name(zone, found.as_ref().map(|row| &row.value[..]));
        expect(
            ZONES.name(),
            key,
            (found.map(|row| row.revision), *revision),
            changed(run, "zone", name),
        )?;
    }
    Ok([job, scope, zones])
}

/// The [`changed`] refusal of the first row of `expected` that `error` names as a failed
/// precondition.
fn changed_in(error: &JobError, expected: &Expected) -> Option<CodedError> {
    let JobError::Store(StoreError::PreconditionFailed(failures)) = error else {
        return None;
    };
    failures.iter().find_map(|failure| match failure {
        FailedPrecondition::Version { table, key, .. } => (expected.iter())
            .find(|(at, row, _)| at == table && row == key)
            .map(|(.., refusal)| refusal.clone()),
        FailedPrecondition::Counter { .. } => None,
    })
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the map_err adapter of store reads"
)]
fn store(error: StoreError) -> CodedError {
    error.to_coded_error()
}

/// A job error of a batch that expects the rows of `expected` as the call on `run` answers
/// it: the [`changed`] refusal of a row it names, else as [`job_error`].
fn answer(run: DelegationId, expected: &Expected) -> impl Fn(JobError) -> CodedError + '_ {
    move |error| changed_in(&error, expected).unwrap_or_else(|| job_error(run)(error))
}

/// A job error as the call on `run` answers it: a failed precondition of the call's own
/// writes is a changed row of the window, and a cancel that landed first a job not waiting.
fn job_error(run: DelegationId) -> impl Fn(JobError) -> CodedError {
    move |error| match error {
        JobError::Store(StoreError::PreconditionFailed(_)) => {
            refused_state(&run, "changed").with_param("reason", "changed")
        }
        error if error.to_coded_error().code == "jobs.canceled" => {
            refused_state(&run, "not_waiting")
        }
        error => error.to_coded_error(),
    }
}

/// The silence step of every member, as the engine's set calls list them.
fn items(members: &[Member]) -> Vec<(JobId, u16)> {
    (members.iter())
        .map(|member| (member.job.id, SILENCE_STEP))
        .collect()
}

/// A push's bindings, once read with at least one interface; else `unread`.
fn bindings(push: &NewestLeases) -> Result<&[IrBinding], &'static str> {
    (push.bindings.as_deref())
        .filter(|list| !list.is_empty())
        .ok_or("unread")
}

/// `count` and the first [`SHOWN`] of `items`, as a refusal lists them.
fn listed(error: CodedError, key: &str, items: &[String]) -> CodedError {
    error
        .with_param("count", items.len().to_string())
        .with_param(key, items[..items.len().min(SHOWN)].join(","))
}

/// The run's record, plan and window jobs: every job a takeover of the run, one per plan
/// scope.
fn window(
    view: &dyn ReadView,
    run: DelegationId,
) -> Result<(RunRecord, TakeoverPlan, Vec<Member>), CodedError> {
    let gone = || {
        CodedError::new(codes::RUN_NOT_FOUND, 404, format!("run {run} is gone"))
            .with_param("id", run.to_string())
    };
    let (record, _) = view
        .get_typed(&RUNS, &run)
        .map_err(store)?
        .ok_or_else(gone)?;
    let (plan, _) = (view.get_typed(&RUN_PLANS, &run).map_err(store)?).ok_or_else(gone)?;
    let jobs = record.window.as_ref().map(|window| window.jobs.clone());
    let mut members = Vec::new();
    for id in jobs.unwrap_or_default() {
        let (job, revision) = (view.get_typed(&JOBS, &id).map_err(store)?)
            .ok_or_else(|| refused_state(&id, "missing"))?;
        let params = (job.spec.kind == JobKind::from_static(TAKEOVER_JOB))
            .then(|| job.spec.steps.first())
            .flatten()
            .and_then(|step| from_cbor::<Params>(&step.params.0).ok())
            .filter(|params| params.run == run)
            .ok_or_else(|| refused_state(&id, "other"))?;
        let row = (view.get_typed(&TAKEOVERS, &TakeoverId::for_job(id))).map_err(store)?;
        members.push(Member {
            job,
            revision,
            params,
            row,
        });
    }
    let scopes: Vec<_> = members.iter().map(|member| member.params.scope).collect();
    let planned: BTreeSet<_> = plan.scopes.iter().map(|net| (*net).into()).collect();
    if scopes.is_empty()
        || scopes.len() != planned.len()
        || scopes.iter().collect::<BTreeSet<_>>() != planned.iter().collect()
    {
        return Err(refused_state(&run, "jobs"));
    }
    Ok((record, plan, members))
}

/// The window's bound mirrors with their rows' tokens.
fn bound_mirrors(
    view: &dyn ReadView,
    record: &RunRecord,
) -> Result<Vec<(MirrorId, Vec<u8>, tenko_core::ApiTokenId)>, CodedError> {
    let bound = record
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.mirrors);
    (bound.iter())
        .map(|bound| {
            let (row, _) = (view.get_typed(&MIRRORS, &bound.mirror).map_err(store)?)
                .ok_or_else(|| refused_state(&bound.mirror, "mirror_gone"))?;
            Ok((bound.mirror, bound.hash.0.clone(), row.token))
        })
        .collect()
}

/// The silence budget in seconds: `min(SILENCE_BUDGET_MAX, L_min/2 - APPLY_SECS -
/// CLOCK_SECS)`, `L_min` the shortest of each plan scope's own lease time, the lease time of
/// every enabled policy of the scope or of its server, and the MCLT of each failover relation
/// listing it, in the stored snapshot of every window mirror holding the scope.
fn budget(
    view: &dyn ReadView,
    plan: &TakeoverPlan,
    mirrors: &[MirrorId],
) -> Result<u64, CodedError> {
    let mut lowest: BTreeMap<ipnet::IpNet, u32> = BTreeMap::new();
    for mirror in mirrors {
        let (stored, _) = (view.get_typed(&SNAPSHOTS, mirror).map_err(store)?)
            .ok_or_else(|| refused_state(mirror, "snapshot_gone"))?;
        let ir = &stored.envelope.dhcp;
        for scope in ir.scopes.iter().filter(|scope| match scope.cidr {
            ipnet::IpNet::V4(net) => plan.scopes.contains(&net),
            ipnet::IpNet::V6(_) => false,
        }) {
            let cidr = scope.cidr;
            let own = scope
                .lease_secs
                .ok_or_else(|| budget_refused("unknown", &[("scope", cidr.to_string())]))?;
            let policies = (ir.policies.iter())
                .filter(|policy| policy.enabled && policy.scope.is_none_or(|at| at == cidr))
                .filter_map(|policy| policy.lease_secs);
            let mclt = (ir.failover.iter())
                .filter(|relation| relation.scopes.contains(&cidr))
                .filter_map(|relation| relation.mclt_secs);
            let shortest = policies.chain(mclt).fold(own, u32::min);
            let entry = lowest.entry(cidr).or_insert(shortest);
            *entry = (*entry).min(shortest);
        }
    }
    let mut budget = SILENCE_BUDGET_MAX;
    for net in &plan.scopes {
        let scope = ipnet::IpNet::V4(*net);
        let lease = *lowest
            .get(&scope)
            .ok_or_else(|| budget_refused("unknown", &[("scope", scope.to_string())]))?;
        let half = (u64::from(lease) / 2).saturating_sub(APPLY_SECS + CLOCK_SECS);
        if half < SILENCE_BUDGET_MIN {
            let params = [
                ("scope", scope.to_string()),
                ("lease_secs", lease.to_string()),
                ("budget_secs", half.to_string()),
            ];
            return Err(budget_refused("lease", &params));
        }
        budget = budget.min(half);
    }
    Ok(budget)
}

/// Whether `a` and `b`, the two newest pushes of a mirror, prove its servers silent since
/// `since`: both after it, `b` newer, both read with bindings, none on and every interface
/// of `restore` listed off in `b`, with the bound
/// configuration `hash`, within [`CLOCK_SECS`] of Tenko's clock, and every active lease of
/// `b` held by `a` at its address for the same client, ending no later. Else the reason and,
/// for `granted` and an interface `b` leaves out, the address.
fn evidence(
    held: Option<(Arc<NewestLeases>, Option<Arc<NewestLeases>>)>,
    since: Timestamp,
    (hash, restore): (&[u8], &[IrBinding]),
) -> Result<Arc<NewestLeases>, (&'static str, Option<IpAddr>)> {
    let Some((b, Some(a))) = held else {
        return Err(("second", None));
    };
    if a.received <= since || b.sequence <= a.sequence {
        return Err(("second", None));
    }
    for push in [&a, &b] {
        if bindings(push)
            .map_err(|reason| (reason, None))?
            .iter()
            .any(|binding| binding.bound)
        {
            return Err(("bound", None));
        }
    }
    // An interface B leaves out is not proven off.
    let listed = bindings(&b).unwrap_or_default();
    let off = |address| listed.iter().any(|it| it.address == address && !it.bound);
    if let Some(missing) = restore.iter().find(|binding| !off(binding.address)) {
        return Err(("bound", Some(missing.address)));
    }
    if a.hash != hash || b.hash != hash {
        return Err(("hash", None));
    }
    if check::skewed(&a) || check::skewed(&b) {
        return Err(("stale", None));
    }
    let active = |state| {
        matches!(
            state,
            IrLeaseState::Active | IrLeaseState::ActiveReservation
        )
    };
    let before: HashMap<IpAddr, _> = (a.leases.iter()).map(|lease| (lease.ip, lease)).collect();
    for lease in b.leases.iter().filter(|lease| active(lease.state)) {
        let held = before.get(&lease.ip).is_some_and(|old| {
            old.client == lease.client
                && active(old.state)
                && match (old.expires, lease.expires) {
                    (None, _) => true,
                    (Some(old), Some(new)) => new <= old,
                    (Some(_), None) => false,
                }
        });
        if !held {
            return Err(("granted", Some(lease.ip)));
        }
    }
    Ok(b)
}

impl Silence {
    /// The calls over `engine`, the pushes `service` holds and the chunks `writer` writes.
    pub fn new(engine: JobEngine, service: Arc<MirrorService>, writer: Writer) -> Self {
        Self {
            engine,
            service,
            writer,
            audited: Mutex::default(),
        }
    }

    /// What the node says before the notice and the commit, as before a start: a node that
    /// would not serve the window refuses here.
    fn gate(&self, view: &dyn ReadView) -> Result<(), CodedError> {
        self.service.start_gate().map_or(Ok(()), |gate| gate(view))
    }

    async fn view(&self) -> Result<Arc<dyn ReadView>, CodedError> {
        let read = self.engine.store().read(ReadConsistency::Linearizable);
        read.await.map_err(store)
    }

    /// The notice of `run`'s window: one `silencing` row per scope and the window's deadline
    /// on every job, in one batch. Called again while every row is `silencing`, it answers
    /// the stored values and sets only a deadline still missing.
    ///
    /// # Errors
    ///
    /// The refusals of the module's table.
    #[allow(
        clippy::too_many_lines,
        reason = "the call's steps, read top to bottom"
    )]
    pub async fn notice(&self, cx: &RequestCtx, run: DelegationId) -> Result<Notice, CodedError> {
        let _one = self.audited.lock().await;
        if tenko_core::clock::trusted_now().is_err() {
            let detail = "the clock is held; send the notice once it is trusted";
            return Err(CodedError::new(HELD, 503, detail));
        }
        let now = self.engine.clock().now();
        let view = self.view().await?;
        self.gate(view.as_ref())?;
        let (record, plan, members) = window(view.as_ref(), run)?;
        if let Some(member) = members.iter().find(|member| member.waiting().is_none()) {
            return Err(member.refused("not_waiting"));
        }
        let mirrors = bound_mirrors(view.as_ref(), &record)?;
        let ids: Vec<MirrorId> = mirrors.iter().map(|(id, ..)| *id).collect();

        // The second notice: the stored values.
        if members
            .iter()
            .all(|member| member.state() == Some(TakeoverState::Silencing))
        {
            let rows = members.iter().filter_map(|member| member.row.as_ref());
            let mut restore = BTreeMap::new();
            let mut silencing_at = None;
            for (row, _) in rows {
                restore.extend(row.restore.clone());
                silencing_at = silencing_at.or(row.silencing_at);
            }
            let silencing_at = silencing_at.ok_or_else(|| refused_state(&run, "no_notice"))?;
            // Written in one batch with the rows: a job without it was changed by hand, and
            // gets the window's one; with none left the window's deadline is unknown.
            let deadline = members.iter().find_map(Member::deadline);
            let deadline = deadline.ok_or_else(|| refused_state(&run, "no_deadline"))?;
            let missing: Vec<Member> = members
                .into_iter()
                .filter(|member| member.deadline().is_none())
                .collect();
            if !missing.is_empty() {
                (self.engine)
                    .set_manual_deadlines(&items(&missing), deadline, cx, StagedWrite::default())
                    .await
                    .map_err(job_error(run))?;
            }
            return Ok(Notice {
                silencing_at,
                deadline,
                restore,
            });
        }
        if let Some(member) = members.iter().find(|member| member.row.is_some()) {
            return Err(member.refused("row"));
        }

        // Step 1's window and diff rules again, on what the node holds now.
        let reading = self
            .service
            .reading()
            .await
            .map_err(|error| error.to_coded_error())?;
        let work = (
            Arc::clone(&self.service),
            Arc::clone(&view),
            record.clone(),
            plan.clone(),
        );
        // A job without step 1's output is refused below, before anything is written.
        let scopes: Vec<Rechecked> = (members.iter())
            .map(|member| {
                let checked = member.outputs().ok().map(|(checked, _)| checked);
                (member.params.mirror, member.params.scope, checked)
            })
            .collect();
        let ids_all = ids.clone();
        // Off the runtime's threads: each diff decodes its stored snapshot.
        let rechecked = tokio::task::spawn_blocking(move || {
            let _reading = reading;
            let (service, view, record, plan) = work;
            let mut reads = Reads::default();
            let mut judge = |(mirror, scope, checked): &Rechecked| -> Result<(), MirrorError> {
                let (diff, push) = service.diff_in(view.as_ref(), *mirror, *scope, &mut reads)?;
                check::agreed(&diff, &push)?;
                if let Some(checked) = checked {
                    let reverse = checked.reverse.keys();
                    let named = check::names(view.as_ref(), checked.scope, reverse, &plan)?;
                    // The adoption took the clients' names over by step 1's answer.
                    if check::renamed(view.as_ref(), checked, named, &plan)? {
                        let error = changed(record.id, "scope", scope.to_string());
                        return Err(ConfigError::from_coded(error).into());
                    }
                }
                Ok(())
            };
            // Pair by pair, so that each snapshot is decoded once; the answer is the first
            // refusal in the window's order all the same.
            let mut order: Vec<usize> = (0..scopes.len()).collect();
            order.sort_by_key(|at| {
                let (mirror, _, checked) = &scopes[*at];
                let pair = checked
                    .as_ref()
                    .and_then(|checked| checked.mirrors.iter().min());
                (*pair.unwrap_or(mirror), *mirror)
            });
            let mut refused: Option<(usize, MirrorError)> = None;
            for at in order {
                if (refused.as_ref()).is_none_or(|(first, _)| at < *first)
                    && let Err(error) = judge(&scopes[at])
                {
                    refused = Some((at, error));
                }
            }
            if let Some((_, error)) = refused {
                return Err(error);
            }
            check::window(view.as_ref(), &service, (&record, &plan), &ids_all)
        })
        .await
        .map_err(|error| CodedError::internal(format!("the check stopped: {error}")))?;
        rechecked.map_err(|error| error.to_coded_error())?;

        let mut restore = BTreeMap::new();
        for (mirror, _, token) in &mirrors {
            let newest = self.service.newest(*mirror, *token);
            let list = (newest.as_deref().ok_or("unread").and_then(bindings))
                .map_err(|reason| no_final_push(*mirror, reason))?;
            if !list.iter().any(|binding| binding.bound) {
                return Err(no_final_push(*mirror, "quiet"));
            }
            restore.insert(*mirror, list.to_vec());
        }
        let budget = budget(view.as_ref(), &plan, &ids)?;
        let deadline = after(now, budget);
        if let Some(member) = members
            .iter()
            .find(|member| member.job.deadline().is_none_or(|end| end < deadline))
        {
            return Err(budget_refused("job", &[("job", member.job.id.to_string())]));
        }

        let mut batch = WriteBatch::for_request(cx);
        let mut objects = Vec::new();
        let mut named = BTreeSet::new();
        let [mut jobs, mut scopes, mut zones] = [0; 3];
        let mut expected = Expected::new();
        for member in &members {
            let (checked, adopted) = member.outputs()?;
            let [job, scope, near] = commit_rows(
                view.as_ref(),
                (run, member, &checked),
                &mut batch,
                &mut expected,
            )?;
            jobs += job;
            scopes += scope;
            zones += near;
            let id = TakeoverId::for_job(member.job.id);
            let sequence = |mirror: &MirrorId| adopted.sequences.get(mirror).copied().unwrap_or(0);
            let partner = match checked.mirrors.get(1) {
                Some(partner) => {
                    let (row, _) = (view.get_typed(&MIRRORS, partner).map_err(store)?)
                        .ok_or_else(|| refused_state(partner, "mirror_gone"))?;
                    Some(TakeoverPartner {
                        mirror: *partner,
                        sequence: sequence(partner),
                        leases_hash: row.leases_hash.unwrap_or_default(),
                    })
                }
                None => None,
            };
            let mirror = *checked
                .mirrors
                .first()
                .ok_or_else(|| member.refused("no_mirror"))?;
            let row = Takeover {
                id,
                mirror,
                scope: member.params.scope,
                sequence: sequence(&mirror),
                state: TakeoverState::Silencing,
                counts: adopted.counts,
                partner,
                job: member.job.id,
                at: now,
                by: (member.job.created.by.user()).ok_or_else(|| member.refused("no_user"))?,
                run: Some(run),
                silencing_at: Some(now),
                restore: (checked.mirrors.iter())
                    .filter_map(|mirror| Some((*mirror, restore.get(mirror)?.clone())))
                    .collect(),
                committed_at: None,
                final_seq: BTreeMap::new(),
            };
            batch.expect_typed(&TAKEOVERS, &id, None);
            batch.put_typed(&TAKEOVERS, &id, &row).map_err(store)?;
            objects.push(ObjectRef::from(checked.scope));
            named.insert(row.mirror);
            named.extend(row.partner.as_ref().map(|partner| partner.mirror));
            let own = view.get_typed(&MIRRORS, &row.mirror).map_err(store)?;
            named.extend(own.and_then(|(own, _)| own.partner));
        }
        // M(R) of every new row, written again unchanged at the revision read: a delete of
        // one of them and this notice cannot both commit (contract row G2b).
        for mirror in named {
            let key = MIRRORS.key(&mirror);
            if let Some(found) = view.get(MIRRORS.name(), &key).map_err(store)? {
                batch.expect_version(MIRRORS.name().clone(), key.clone(), Some(found.revision));
                batch.put(MIRRORS.name().clone(), key, found.value);
            }
        }
        let audit = AuditDraft::success(TAKEOVER_NOTICE, objects)
            .with_context("state", "silencing".to_owned())
            .with_context("deadline", deadline.to_string());
        batch.audit(audit);
        // The commit's size, before Windows is told to be silent: this batch, the rows the
        // commit rewrites or expects as stored now, and the headroom of each scope.
        // The step-1 revisions the batch expects are counted in the zones and the headroom.
        let step_1 = (expected.iter())
            .map(|(table, key, _)| table.as_str().len() + key.len() + 8)
            .sum::<usize>();
        let bindings = batch.payload_size().saturating_sub(step_1);
        let n = members.len();
        let size = bindings + jobs + scopes + zones + n * COMMIT_HEADROOM + NOTE_TERM;
        let limit = self.engine.store().max_batch_bytes();
        if size > limit {
            return Err(too_large(size, limit, n, [bindings, jobs, zones]));
        }
        (self.engine)
            .set_manual_deadlines(&items(&members), deadline, cx, batch.into())
            .await
            .map_err(answer(run, &expected))?;
        Ok(Notice {
            silencing_at: now,
            deadline,
            restore,
        })
    }

    /// The silence call of `run`'s window: the evidence, the delta and the commit. Called
    /// again after the commit, it answers success and writes nothing. `note`, the person's
    /// word on the window (at most [`tenko_jobs::MAX_NOTE_BYTES`] bytes, as the notice
    /// counts it, and no hidden character), is the context `note` of the commit's success
    /// audit `migrate.takeover.silence`. Its context `skipped_new` holds the number of the
    /// leases that the delta skipped and step 3 did not, and the first 20 addresses.
    ///
    /// # Errors
    ///
    /// The refusals of the module's table, and the engine's refusals of the commit
    /// (`jobs.step.deadline_passed`, `jobs.timeout`, `sys.clock.held`); a cancel that landed
    /// first is `migrate.takeover.state`.
    #[allow(
        clippy::too_many_lines,
        reason = "the call's steps, read top to bottom"
    )]
    pub async fn silence(
        &self,
        cx: &RequestCtx,
        run: DelegationId,
        note: Option<&str>,
    ) -> Result<(), CodedError> {
        // Before any read, as the override reason of a mirror delete; the refusal never
        // repeats the note.
        if note.is_some_and(|note| {
            note.len() > tenko_jobs::MAX_NOTE_BYTES
                || tenko_core::text::first_hidden(note).is_some()
        }) {
            let detail = format!(
                "`note` holds at most {} bytes, with no control character and no character \
                 that hides or reorders text",
                tenko_jobs::MAX_NOTE_BYTES
            );
            return Err(CodedError::new(INVALID_REQUEST, 400, detail));
        }
        let mut audited = self.audited.lock().await;
        let view = self.view().await?;
        let (record, _, members) = window(view.as_ref(), run)?;
        let committed = |member: &Member| {
            member.job.state == JobState::Succeeded && member.state() == Some(TakeoverState::Done)
        };
        if members.iter().all(committed) {
            return Ok(());
        }
        let mut deadlines = Vec::new();
        let mut silencing_at = None;
        let mut restore = BTreeMap::new();
        for member in &members {
            let Some(deadline) = member.deadline() else {
                return Err(member.refused("not_waiting"));
            };
            let Some((row, _)) = member
                .row
                .as_ref()
                .filter(|(row, _)| row.state == TakeoverState::Silencing)
            else {
                return Err(member.refused("not_silencing"));
            };
            deadlines.push(deadline);
            silencing_at = silencing_at.or(row.silencing_at);
            restore.extend(row.restore.clone());
        }
        let since = silencing_at.ok_or_else(|| refused_state(&run, "no_notice"))?;
        // After the notice the source is silent: the refusal says what keeps it from staying so.
        self.gate(view.as_ref()).map_err(|error| {
            let until = deadlines
                .iter()
                .min()
                .map_or_else(String::new, ToString::to_string);
            let detail = format!(
                "{}. The notice made the source's DHCP servers silent: if this cannot be put \
                 right before the window's deadline ({until}), the window rolls back, and the \
                 source's DHCP servers must answer again: turn their bindings on again (the \
                 restore lines the takeover script printed)",
                error.detail
            );
            CodedError { detail, ..error }
        })?;
        // Before any write: after the batch a scope at or inside a network would still win
        // addresses of it (a scope around it would not).
        let served = tenko_ipam::takeover::served(view.as_ref()).map_err(store)?;
        for member in &members {
            let (checked, _) = member.outputs()?;
            let scope = member.params.scope;
            if !tenko_ipam::takeover::answering(&served, scope, Some(checked.scope), false)
                .is_empty()
            {
                let answered = tenko_ipam::takeover::answered_detail(scope);
                let detail = format!("{run}: {answered}");
                return Err(CodedError::new(codes::TAKEOVER_STATE, 409, detail)
                    .with_param("id", run.to_string())
                    .with_param("state", "changed")
                    .with_param("reason", "changed")
                    .with_param("scope", scope.to_string()));
            }
        }

        // The evidence: the two newest pushes of every window mirror.
        let mut newest = BTreeMap::new();
        let mut tokens = BTreeMap::new();
        for (mirror, hash, token) in bound_mirrors(view.as_ref(), &record)? {
            tokens.insert(mirror, token);
            let restored = restore.get(&mirror).map_or(&[][..], Vec::as_slice);
            match evidence(
                self.service.newest_two(mirror, token),
                since,
                (&hash, restored),
            ) {
                Ok(b) => {
                    newest.insert(mirror, b);
                }
                Err((reason, address)) => {
                    let mut error = no_final_push(mirror, reason);
                    if let Some(address) = address {
                        error = error.with_param("address", address.to_string());
                    }
                    if matches!(reason, "bound" | "granted")
                        && audited.insert((run, since, mirror, reason))
                    {
                        let mut batch = WriteBatch::for_request(cx);
                        batch.idempotency = None;
                        let mut draft =
                            AuditDraft::success(TAKEOVER_SILENCE, vec![mirror_object(mirror)]);
                        draft.outcome = AuditOutcome::Failed {
                            code: codes::TAKEOVER_NO_FINAL_PUSH.into(),
                        };
                        batch.audit(draft.with_context("reason", reason.to_owned()));
                        self.engine.store().propose(batch).await.map_err(store)?;
                    }
                    return Err(error);
                }
            }
        }

        // The delta: every job planned from its mirrors' B, absent leases checked before any
        // chunk, then the chunks fenced by every window job's record.
        let now = self.engine.clock().now();
        let request = cx.clone().at(now);
        let mut planned = Vec::new();
        for member in &members {
            let (checked, adopted) = member.outputs()?;
            let held = (checked.mirrors.iter())
                .map(|mirror| {
                    newest
                        .get(mirror)
                        .cloned()
                        .ok_or_else(|| member.refused("mirror"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let pushes = snapshots(view.as_ref(), &checked.mirrors, held)
                .map_err(|error| error.to_coded_error())?;
            let job = (member.job.id, run);
            let prepared = images::prepare(&self.writer, &request, job, &checked, pushes)
                .await
                .map_err(|error| error.to_coded_error())?;
            planned.push((prepared, checked, adopted));
        }
        let until = after(now, ABSENT_GRACE_SECS);
        let mut absent = Vec::new();
        for (prepared, ..) in &planned {
            let found = prepared
                .absent_after(view.as_ref(), until)
                .map_err(|error| error.to_coded_error())?;
            absent.extend(found.iter().map(ToString::to_string));
        }
        if !absent.is_empty() {
            let detail = "a lease the newest pushes no longer hold runs on: wait for it to end, then call again";
            let error = CodedError::new(codes::TAKEOVER_ABSENT, 409, detail);
            return Err(listed(error, "addresses", &absent));
        }
        let fence: Vec<(JobId, Revision)> = (members.iter())
            .map(|member| (member.job.id, member.revision))
            .collect();
        let mut commits = Vec::new();
        let mut skips = Vec::new();
        let mut skipped_new = Vec::new();
        for ((member, (prepared, checked, adopted)), deadline) in
            members.iter().zip(planned).zip(deadlines)
        {
            let own = prepared.own();
            let pass = (prepared.apply(None, (&fence, deadline)).await)
                .map_err(|error| error.to_coded_error())?;
            // Windows gave a client an address that IPAM held all along: nobody changed anything,
            // and a refusal would leave the network without a server and mend nothing. The counts,
            // the chunk's audit and the commit's hold the skip.
            let harmless = |item: &SkippedItem| {
                item.code == codes::skip::OUTSIDE_POOL
                    && (item.item.parse()).is_ok_and(|address| !own.contains(&address))
            };
            for new in (pass.skipped.iter()).filter(|item| !adopted.skipped.contains(&item.item)) {
                if harmless(new) {
                    skipped_new.push(new.item.clone());
                } else {
                    skips.push(format!("{}={}", new.item, new.code));
                }
            }
            commits.push((member, checked, pass.counts));
        }
        if !skips.is_empty() {
            let detail = "the delta skipped what the adoption did not: show the list, then cancel the window";
            let error = CodedError::new(codes::TAKEOVER_SKIPS, 409, detail);
            return Err(listed(error, "items", &skips));
        }
        for (mirror, b) in &newest {
            if self
                .service
                .newest(*mirror, tokens[mirror])
                .is_none_or(|now| now.sequence != b.sequence)
            {
                return Err(no_final_push(*mirror, "moved"));
            }
        }

        // The commit: every scope on, every row done, every job succeeded, one batch.
        let mut batch = WriteBatch::for_request(cx);
        let mut objects = Vec::new();
        let mut expected = Expected::new();
        for (member, checked, counts) in commits {
            objects.push(ObjectRef::from(checked.scope));
            let (mut scope, _) = (view.get_typed(&SCOPES, &checked.scope).map_err(store)?)
                .ok_or_else(|| member.refused("scope_gone"))?;
            scope.enabled = true;
            scope.updated = Stamp::new(now, cx.principal.clone());
            let refusal = changed(run, "scope", member.params.scope.to_string());
            let key = SCOPES.key(&checked.scope);
            expect_at(
                (&mut batch, &mut expected),
                (SCOPES.name(), key),
                checked.scope_rev,
                refusal,
            );
            batch
                .put_typed(&SCOPES, &checked.scope, &scope)
                .map_err(store)?;
            let forward = checked
                .forward
                .iter()
                .map(|(zone, _, revision)| (zone, revision));
            for (zone, revision) in forward.chain(&checked.reverse) {
                let key = ZONES.key(zone);
                let found = view.get(ZONES.name(), &key).map_err(store)?;
                let name = zone_name(zone, found.as_ref().map(|row| &row.value[..]));
                expect_at(
                    (&mut batch, &mut expected),
                    (ZONES.name(), key),
                    *revision,
                    changed(run, "zone", name),
                );
            }
            let (mut row, revision) = member.row.clone().ok_or_else(|| member.refused("row"))?;
            row.state = TakeoverState::Done;
            row.at = now;
            row.committed_at = Some(now);
            row.counts = counts;
            row.final_seq = (checked.mirrors.iter())
                .filter_map(|mirror| Some((*mirror, newest.get(mirror)?.sequence)))
                .collect();
            batch.expect_typed(&TAKEOVERS, &row.id, Some(revision));
            batch.put_typed(&TAKEOVERS, &row.id, &row).map_err(store)?;
            batch.audit(AuditDraft::success(
                SCOPE_TAKEOVER,
                vec![ObjectRef::from(checked.scope)],
            ));
        }
        let mut audit = AuditDraft::success(TAKEOVER_SILENCE, objects);
        if let Some(note) = note {
            audit = audit.with_context("note", note);
        }
        if !skipped_new.is_empty() {
            // The first ones only: the notice counted the commit's size with a fixed headroom.
            let count = skipped_new.len();
            let first = skipped_new[..count.min(SHOWN)].join(",");
            audit = audit.with_context("skipped_new", format!("{count}: {first}"));
        }
        batch.audit(audit);
        (self.engine)
            .complete_final_manual_set(&items(&members), None, cx, batch.into())
            .await
            .map_err(answer(run, &expected))?;
        Ok(())
    }
}

/// `at` plus `secs`, saturating at `at`.
fn after(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).unwrap_or(at)
}
