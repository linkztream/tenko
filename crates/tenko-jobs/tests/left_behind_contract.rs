//! A step handler that fails and names a manual task for what it left behind
//! (`StepError::LeftBehind`), through the engine's public interface:
//!
//! - from `execute`: the step fails, the job rolls back and the step waits for the named
//!   task as its undo task, all in one batch; earlier steps are compensated as before. The
//!   task wins over the compensation also when the error is the store's unknown outcome.
//! - from `compensate`: the named task becomes the step's undo task, and the job keeps the
//!   error that started the rollback.
//! - completing the task compensates the step; the job ends `rolled_back` with the
//!   handler's error. The task is logged after the rollback, never as a forward task, and a
//!   restarted engine reads it again.
//! - without a task, a failed step and `NotCompensable` behave as before; a leader change
//!   before the batch is stored runs an idempotent step again and interrupts any other; a
//!   cancel and the final manual set cannot reach the task.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use tenko_core::{
    Coded as _, CodedError, JobId, MessageKey, NodeId, ObjectRef,
    audit::{AuditOutcome, AuditRecord},
    cluster::LEADER_EPOCH,
};
use tenko_jobs::{
    EngineConfig, Job, JobAction, JobError, JobState, ManualTask, RunnerExit, RunnerHandle,
    StagedWrite, StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview,
    StepState, Transition, TransitionEvent,
    machine::UNDO_STEP,
    testing::{Scripted, TestEngine, spec, step, within},
};
use tenko_store::{ReadConsistency, ReadView, Store, StoreError, WriteBatch};

const BELOW: &str = "jobs.test.below";
const LEAVES: &str = "jobs.test.leaves";

/// The error a handler fails with.
fn broken() -> CodedError {
    CodedError::new("jobs.test.broken", 502, "the device did not answer")
}

/// The task a handler names for what it left, with values. Its `undo` is ignored.
fn leftover() -> ManualTask {
    ManualTask {
        instruction: MessageKey::from_static("jobs.test.remove_leftover"),
        args: BTreeMap::from([("address".to_owned(), "192.0.2.10".to_owned())]),
        undo: Some(MessageKey::from_static("jobs.test.never_shown")),
    }
}

fn left_behind(error: CodedError, task: ManualTask) -> StepError {
    StepError::LeftBehind {
        error: Box::new(error),
        task: Box::new(task),
    }
}

/// A handler whose `execute` fails with `error` and names [`leftover`].
fn leaves(error: CodedError) -> Scripted {
    Scripted::new(LEAVES).outcomes(vec![Err(left_behind(error, leftover()))])
}

fn engine_with(handlers: &[&Scripted]) -> TestEngine {
    let mut t = TestEngine::new();
    for handler in handlers {
        t.register(Arc::new((*handler).clone()));
    }
    t
}

async fn submit(t: &TestEngine, handlers: &[&Scripted]) -> JobId {
    let steps = handlers
        .iter()
        .map(|handler| step(&handler.kind()))
        .collect();
    within(t.engine.submit(spec(steps), &t.ctx()))
        .await
        .expect("the job is accepted")
}

fn waits_for_a_person(job: &Job, step: usize) -> bool {
    matches!(job.steps[step].state, StepState::WaitingForManual { .. })
}

/// Waits until the job ends or step `step` waits for a person.
async fn settled(t: &TestEngine, id: JobId, step: usize) -> Job {
    t.wait_for(id, |job| {
        job.state.is_terminal() || waits_for_a_person(job, step)
    })
    .await
}

/// The task step `step` waits for; panics with the job when it waits for none.
fn task_of(job: &Job, step: usize) -> ManualTask {
    match &job.steps[step].state {
        StepState::WaitingForManual { task, .. } => task.clone(),
        other => panic!("step {step} waits for a person, not {other:?}; {job:#?}"),
    }
}

/// The named task, its values and message included, is the undo task.
fn assert_is_leftover(task: &ManualTask, job: &Job) {
    assert_eq!(task.instruction, leftover().instruction, "{job:#?}");
    assert_eq!(task.args, leftover().args, "{job:#?}");
}

async fn complete(t: &TestEngine, id: JobId, step: u16) {
    within(
        t.engine
            .complete_manual(id, step, Some("removed by hand".to_owned()), &t.ctx()),
    )
    .await
    .expect("the undo task is completed");
}

fn step_rows(rows: &[Transition], step: u16) -> Vec<&Transition> {
    rows.iter()
        .filter(|row| row.event == TransitionEvent::Step && row.step == Some(step))
        .collect()
}

/// The job, in one rollback cycle: step 1 failed with `error` and waits for the named
/// task, the job rolls back with `error`, step 0 is compensated.
async fn rolled_back_to_the_task(error: CodedError) -> Rolled {
    let below = Scripted::new(BELOW);
    let failing = leaves(error.clone());
    let t = engine_with(&[&below, &failing]);
    let runner = t.engine.start().expect("runner");
    let id = submit(&t, &[&below, &failing]).await;
    let job = settled(&t, id, 1).await;
    assert_eq!(job.state, JobState::RollingBack, "{job:#?}");
    assert_is_leftover(&task_of(&job, 1), &job);
    assert_eq!(job.error, Some(error), "the handler's error is the job's");
    let job = t
        .wait_for(id, |job| job.steps[0].state == StepState::Compensated)
        .await;
    assert_eq!(job.state, JobState::RollingBack, "{job:#?}");
    Rolled {
        t,
        id,
        below,
        failing,
        runner,
    }
}

/// A job rolled back to the task of its failed step 1, with its runner.
struct Rolled {
    t: TestEngine,
    id: JobId,
    below: Scripted,
    failing: Scripted,
    runner: RunnerHandle,
}

/// In one batch the step fails, the job rolls back with the handler's error and the
/// step waits for the named task; the step below is compensated and the failing step is
/// never compensated.
#[tokio::test]
async fn a_failed_step_that_names_a_task_waits_for_it_in_the_rollback_batch() {
    let Rolled {
        t,
        id,
        below,
        failing,
        runner: _runner,
    } = rolled_back_to_the_task(broken()).await;
    assert_eq!(below.compensated(), 1);
    assert_eq!(failing.compensated(), 0, "the task is its undo");

    let rows = t.transitions(id).await;
    assert!(
        step_rows(&rows, 1).iter().any(
            |row| matches!(&row.step_state, Some(StepState::Failed { error }) if *error == broken())
        ),
        "the step's own failure is in the log: {rows:#?}"
    );

    let job = ObjectRef::from(id);
    let audit = t.audit().await;
    let records: Vec<&AuditRecord> = audit
        .iter()
        .filter(|record| {
            record.draft.objects.contains(&job)
                && record.draft.action.as_str() == "jobs.job.roll_back"
        })
        .collect();
    assert_eq!(records.len(), 1, "one roll back: {audit:#?}");
    let record = records[0];
    assert_eq!(
        record.draft.outcome,
        AuditOutcome::Failed {
            code: broken().code
        }
    );
    assert_eq!(
        record
            .draft
            .details
            .context
            .get("error")
            .map(String::as_str),
        Some("jobs.test.broken")
    );
    let step_changes: Vec<Option<&str>> = record
        .draft
        .details
        .changes
        .iter()
        .filter(|change| change.field == "steps[1].state")
        .map(|change| change.new.as_deref())
        .collect();
    assert!(
        step_changes.contains(&Some("failed"))
            && step_changes.contains(&Some("waiting_for_manual")),
        "the failure and the undo task are in the roll back's batch: {record:#?}"
    );
}

/// Waits until the job ends or step `step` waits for a task other than the named one.
async fn past_the_task(t: &TestEngine, id: JobId, step: usize) -> Job {
    t.wait_for(id, |job| {
        job.state.is_terminal()
            || matches!(&job.steps[step].state,
                StepState::WaitingForManual { task, .. } if task.instruction != leftover().instruction)
    })
    .await
}

/// Completing the named task compensates the step; the job ends `rolled_back` with
/// the handler's error, and the task's own `undo` opens no further task.
#[tokio::test]
async fn completing_the_named_task_ends_the_job_rolled_back_with_the_handlers_error() {
    let Rolled {
        t,
        id,
        failing,
        runner: _runner,
        ..
    } = rolled_back_to_the_task(broken()).await;
    complete(&t, id, 1).await;
    let job = past_the_task(&t, id, 1).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.steps[1].state, StepState::Compensated);
    assert_eq!(job.error, Some(broken()));
    assert_eq!(failing.compensated(), 0);
}

/// Every log row of the named task comes after the job's roll back and is a row of
/// the rollback, so it is never read as a task of the job going forward.
#[tokio::test]
async fn the_named_task_is_logged_after_the_roll_back_never_as_a_forward_task() {
    let Rolled {
        t,
        id,
        runner: _runner,
        ..
    } = rolled_back_to_the_task(broken()).await;
    let rows = t.transitions(id).await;
    let roll_back = rows
        .iter()
        .find(|row| row.event == TransitionEvent::Job && row.action == Some(JobAction::RollBack))
        .unwrap_or_else(|| panic!("the job rolled back: {rows:#?}"))
        .seq;
    let task_rows: Vec<&Transition> = step_rows(&rows, 1)
        .into_iter()
        .filter(|row| matches!(row.step_state, Some(StepState::WaitingForManual { .. })))
        .collect();
    assert!(!task_rows.is_empty(), "{rows:#?}");
    for row in task_rows {
        assert!(row.seq > roll_back, "after the roll back: {rows:#?}");
        assert_eq!(
            row.state,
            JobState::RollingBack,
            "a row of the rollback: {row:#?}"
        );
    }
}

/// A named task with the store's unknown outcome as the error wins over the
/// compensation of the step.
#[tokio::test]
async fn a_named_task_wins_over_the_compensation_of_an_unknown_outcome() {
    let unknown = CodedError::new(StoreError::TIMEOUT, 503, "store operation timed out");
    assert!(StoreError::outcome_unknown_code(&unknown.code));
    let Rolled {
        below,
        failing,
        runner: _runner,
        ..
    } = rolled_back_to_the_task(unknown).await;
    assert_eq!(failing.compensated(), 0, "the handler said what is left");
    assert_eq!(below.compensated(), 1);
}

/// A compensation that cannot undo and names a task makes that task the step's undo
/// task; the job keeps the error that started the rollback.
#[tokio::test]
async fn a_compensation_that_names_a_task_makes_it_the_undo_task() {
    let undo_error = CodedError::new("jobs.test.undo_broken", 502, "the undo did not answer");
    let below = Scripted::new(BELOW).compensations(vec![Err(left_behind(undo_error, leftover()))]);
    let failing = Scripted::new(LEAVES).outcomes(vec![Err(StepError::Coded(Box::new(broken())))]);
    let t = engine_with(&[&below, &failing]);
    let _runner = t.engine.start().expect("runner");
    let id = submit(&t, &[&below, &failing]).await;
    let job = settled(&t, id, 0).await;
    assert_eq!(job.state, JobState::RollingBack, "{job:#?}");
    assert_is_leftover(&task_of(&job, 0), &job);
    assert_eq!(
        job.error,
        Some(broken()),
        "the compensation's error is not the job's"
    );
    assert_eq!(below.compensated(), 1);

    complete(&t, id, 0).await;
    let job = past_the_task(&t, id, 0).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(job.error, Some(broken()));
}

/// A step that fails and names a task above a step whose compensation names one: the
/// rollback waits for both, and ends once both are completed.
#[tokio::test]
async fn two_steps_that_name_tasks_wait_for_both_in_one_rollback() {
    let other = ManualTask {
        instruction: MessageKey::from_static("jobs.test.restore_port"),
        args: BTreeMap::from([("port".to_owned(), "7".to_owned())]),
        undo: None,
    };
    let below = Scripted::new(BELOW).compensations(vec![Err(left_behind(
        CodedError::new("jobs.test.undo_broken", 502, "the undo did not answer"),
        other.clone(),
    ))]);
    let failing = leaves(broken());
    let t = engine_with(&[&below, &failing]);
    let _runner = t.engine.start().expect("runner");
    let id = submit(&t, &[&below, &failing]).await;
    let job = t
        .wait_for(id, |job| {
            job.state.is_terminal() || (waits_for_a_person(job, 0) && waits_for_a_person(job, 1))
        })
        .await;
    assert_eq!(job.state, JobState::RollingBack, "{job:#?}");
    assert_is_leftover(&task_of(&job, 1), &job);
    let task = task_of(&job, 0);
    assert_eq!(
        (task.instruction, task.args),
        (other.instruction, other.args)
    );

    complete(&t, id, 1).await;
    let job = within(t.engine.job(id)).await.expect("job");
    assert_eq!(
        job.state,
        JobState::RollingBack,
        "one task is still open: {job:#?}"
    );
    complete(&t, id, 0).await;
    let job = t.wait_for(id, |job| job.state.is_terminal()).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.error, Some(broken()));
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(job.steps[1].state, StepState::Compensated);
}

/// A step that fails with its own error and names no task is left alone: no
/// compensation, no undo task.
#[tokio::test]
async fn a_failure_that_names_no_task_leaves_the_step_alone() {
    let below = Scripted::new(BELOW);
    let failing = Scripted::new(LEAVES).outcomes(vec![Err(StepError::Coded(Box::new(broken())))]);
    let t = engine_with(&[&below, &failing]);
    let _runner = t.engine.start().expect("runner");
    let id = submit(&t, &[&below, &failing]).await;
    let job = t.wait_for(id, |job| job.state.is_terminal()).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.steps[1].state, StepState::Failed { error: broken() });
    assert_eq!(failing.compensated(), 0);
    assert_eq!(below.compensated(), 1);
    let rows = t.transitions(id).await;
    assert!(
        !step_rows(&rows, 1)
            .iter()
            .any(|row| matches!(row.step_state, Some(StepState::WaitingForManual { .. }))),
        "{rows:#?}"
    );
}

/// A compensation that answers `NotCompensable` still opens the generic undo task.
#[tokio::test]
async fn not_compensable_without_a_task_opens_the_generic_undo_task() {
    let below = Scripted::new(BELOW).compensations(vec![Err(StepError::NotCompensable)]);
    let failing = Scripted::new(LEAVES).outcomes(vec![Err(StepError::Coded(Box::new(broken())))]);
    let t = engine_with(&[&below, &failing]);
    let _runner = t.engine.start().expect("runner");
    let id = submit(&t, &[&below, &failing]).await;
    let job = settled(&t, id, 0).await;
    let task = task_of(&job, 0);
    assert_eq!(task.instruction, UNDO_STEP);
    assert_eq!(task.args["step"], "0");
    assert_eq!(task.args["kind"], BELOW);
}

/// What a step handler of [`Deposes`] has seen.
#[derive(Debug, Default)]
struct DeposedCalls {
    executions: AtomicUsize,
    compensated_outputs: Mutex<Vec<Option<Vec<u8>>>>,
}

/// A step whose first `execute` lets another controller take office (it bumps the leader
/// epoch) and then fails naming [`leftover`]: the runner's batch of that answer fails on
/// its fence. Later calls succeed.
#[derive(Debug, Clone)]
struct Deposes {
    idempotent: bool,
    calls: Arc<DeposedCalls>,
}

impl Deposes {
    fn executions(&self) -> usize {
        self.calls.executions.load(Ordering::SeqCst)
    }
}

async fn take_office(store: &dyn Store, cx: &StepContext) -> u64 {
    let view = store
        .read(ReadConsistency::Local)
        .await
        .expect("read the epoch");
    let current = view.counter(&LEADER_EPOCH).expect("the epoch counter");
    let mut batch = WriteBatch::new(cx.request.principal.clone(), cx.request.now);
    batch.preconditions.push(tenko_store::fence(current));
    batch.bump(LEADER_EPOCH);
    store.propose(batch).await.expect("take office");
    current + 1
}

#[async_trait::async_trait]
impl StepHandler for Deposes {
    fn kind(&self) -> StepKind {
        StepKind::from_static(LEAVES)
    }

    fn idempotent(&self) -> bool {
        self.idempotent
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(StepPreview {
            summary: MessageKey::from_static("jobs.test.preview"),
            args: BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        if self.calls.executions.fetch_add(1, Ordering::SeqCst) == 0 {
            take_office(cx.store.as_ref(), cx).await;
            return Err(left_behind(broken(), leftover()));
        }
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        self.calls
            .compensated_outputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(output.map(<[u8]>::to_vec));
        Ok(())
    }
}

/// The leader changes between the handler's answer and its stored batch. The old
/// runner ends deposed with the step still running; the next leader's runner takes over.
async fn a_leader_change_before_the_batch(idempotent: bool) -> (TestEngine, Job, Deposes) {
    let mut t = TestEngine::new();
    let handler = Deposes {
        idempotent,
        calls: Arc::default(),
    };
    t.register(Arc::new(handler.clone()));
    let mut next = t.sibling(EngineConfig {
        node: NodeId(2),
        ..EngineConfig::default()
    });
    next.register(Arc::new(handler.clone()));

    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let epoch = view.counter(&LEADER_EPOCH).expect("the epoch counter");
    drop(view);
    let mut runner = t.engine.start_leader(epoch).expect("runner");
    let id = within(t.engine.submit(spec(vec![step(&handler.kind())]), &t.ctx()))
        .await
        .expect("submit");
    assert_eq!(within(runner.wait()).await, RunnerExit::Deposed { epoch });
    let job = within(t.engine.job(id)).await.expect("job");
    assert_eq!(
        job.steps[0].state,
        StepState::Running,
        "the answer was not stored: {job:#?}"
    );

    let _next = next
        .engine
        .start_leader(epoch + 1)
        .expect("the next leader's runner");
    let job = next.wait_for(id, |job| job.state.is_terminal()).await;
    (next, job, handler)
}

/// An idempotent step runs again under the next leader and its new answer counts.
#[tokio::test]
async fn a_leader_change_before_the_batch_runs_an_idempotent_step_again() {
    let (_t, job, handler) = a_leader_change_before_the_batch(true).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(handler.executions(), 2);
    assert_eq!(job.steps[0].attempts, 2);
}

/// A step that is not idempotent is interrupted and compensated without output; the
/// task of the lost answer is never opened.
#[tokio::test]
async fn a_leader_change_before_the_batch_interrupts_a_step_that_is_not_idempotent() {
    let (t, job, handler) = a_leader_change_before_the_batch(false).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(
        job.error.as_ref().map(|error| error.code.as_ref()),
        Some("jobs.step.interrupted")
    );
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(handler.executions(), 1, "never runs twice");
    assert_eq!(
        *handler
            .calls
            .compensated_outputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec![None]
    );
    let rows = t.transitions(job.id).await;
    assert!(
        !rows
            .iter()
            .any(|row| matches!(row.step_state, Some(StepState::WaitingForManual { .. }))),
        "{rows:#?}"
    );
}

/// A cancel while the named task waits is refused with 409, as during any rollback,
/// and writes nothing.
#[tokio::test]
async fn a_cancel_while_the_named_task_waits_is_refused() {
    let Rolled {
        t,
        id,
        runner: _runner,
        ..
    } = rolled_back_to_the_task(broken()).await;
    let revision = t.revision();
    let refused = within(t.engine.cancel(id, &t.ctx()))
        .await
        .expect_err("a rolling-back job cannot be canceled");
    assert_eq!(
        refused,
        JobError::InvalidTransition {
            from: JobState::RollingBack,
            action: "cancel"
        }
    );
    assert_eq!(refused.http_status(), 409);
    assert_eq!(t.revision(), revision, "a refusal writes nothing");
    let job = within(t.engine.job(id)).await.expect("job");
    assert_is_leftover(&task_of(&job, 1), &job);
}

/// The final manual set cannot complete the named task: it needs a waiting job.
#[tokio::test]
async fn the_final_manual_set_cannot_complete_the_named_task() {
    let Rolled {
        t,
        id,
        runner: _runner,
        ..
    } = rolled_back_to_the_task(broken()).await;
    let revision = t.revision();
    let refused = within(t.engine.complete_final_manual_set(
        &[(id, 1)],
        None,
        &t.ctx(),
        StagedWrite::default(),
    ))
    .await
    .expect_err("a rolling-back job has no final task to complete");
    assert_eq!(refused.to_coded_error().code, "jobs.step.not_waiting");
    assert_eq!(t.revision(), revision, "a refusal writes nothing");
    let job = within(t.engine.job(id)).await.expect("job");
    assert_is_leftover(&task_of(&job, 1), &job);
}

/// A job that waits for a named task is read again by a restarted engine, which ends the
/// rollback once the task is completed without calling the handler again.
#[tokio::test]
async fn a_job_waiting_for_a_named_task_is_read_again_after_a_restart() {
    let Rolled { t, id, runner, .. } = rolled_back_to_the_task(broken()).await;
    runner.abort();
    let mut restarted = t.sibling(EngineConfig::default());
    let below = Scripted::new(BELOW);
    let failing = leaves(broken());
    restarted.register(Arc::new(below.clone()));
    restarted.register(Arc::new(failing.clone()));
    let _runner = restarted.engine.start().expect("runner");

    let job = within(restarted.engine.job(id)).await.expect("job");
    assert_eq!(job.state, JobState::RollingBack, "{job:#?}");
    assert_is_leftover(&task_of(&job, 1), &job);
    complete(&restarted, id, 1).await;
    let job = past_the_task(&restarted, id, 1).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.error, Some(broken()));
    assert_eq!((below.executions(), below.compensated()), (0, 0));
    assert_eq!((failing.executions(), failing.compensated()), (0, 0));
}
