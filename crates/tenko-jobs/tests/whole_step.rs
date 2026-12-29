//! A step that is all or nothing: its staged write and its end commit together or not at all.
//! A cancel stored, or the job's deadline passed, before that commit drops the step's result
//! and its staged write, and the job rolls back as if the process had died before the commit;
//! once the commit has landed the job is final and a cancel is refused. A step that is not
//! all or nothing keeps its result and its write, then rolls back, as before.
//!
//! Written from the contract and the public interfaces, not from the engine's code. Each test
//! cuts one job at one moment around the commit of its last step (while the handler runs,
//! between its answer and the commit, with the commit's outcome unknown, after the commit) by
//! one cause (a cancel, the job's deadline, the runner's death), and judges what the store
//! holds after every batch: the staged row and the job's state, never one without the other.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{JobId, RequestCtx, Revision, SystemComponent, TableName};
use tenko_jobs::{
    Clock as _, EngineConfig, Job, JobEngine, JobError, JobState, MockClock, RunnerHandle,
    StagedWrite, StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview,
    tables::JOBS,
    testing::{Scripted, spec, step, within},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, Mutation,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter,
    WriteBatch,
};

const ROWS: TableName = TableName::from_static("ipam.whole_rows");
const KEY: &[u8] = b"r";
/// Past the job's deadline: [`spec`] gives a job one hour.
const PAST_THE_DEADLINE: Duration = Duration::from_secs(2 * 3600);

/// The row the step under test stages.
fn staged_row(cx: &StepContext) -> StagedWrite {
    let mut batch = WriteBatch::for_request(&cx.request);
    batch.put(ROWS, Bytes::from_static(KEY), Bytes::from_static(b"v"));
    batch.into()
}

// ---------------------------------------------------------------------------------------
// The step under test.

/// The last step of every job here: idempotent, gated, staging [`staged_row`]. `whole` is its
/// answer to whether it is all or nothing.
#[derive(Clone)]
struct Last {
    scripted: Scripted,
    whole: bool,
}

#[async_trait::async_trait]
impl StepHandler for Last {
    fn kind(&self) -> StepKind {
        self.scripted.kind()
    }

    fn idempotent(&self) -> bool {
        true
    }

    // The contract does not name the handler's new answer; this name is a guess, and the one
    // place to change when the engine names it otherwise.
    fn all_or_nothing(&self) -> bool {
        self.whole
    }

    async fn preview(&self, params: &[u8], view: &dyn ReadView) -> Result<StepPreview, StepError> {
        self.scripted.preview(params, view).await
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        self.scripted.execute(params, cx).await
    }

    async fn compensate(
        &self,
        params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        self.scripted.compensate(params, output, cx).await
    }
}

// ---------------------------------------------------------------------------------------
// The store, which sees every batch.

type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What happens to the batch that carries the staged row (the step's commit).
enum AtCommit {
    /// The hook runs, then the commit is proposed.
    Before(Hook),
    /// The commit lands or not, the hook runs, and the answer is `Timeout`.
    Unknown { land: bool, then: Hook },
    /// The commit lands or not, and is never answered: the process dies there.
    Die { land: bool },
}

/// What the store held after one batch.
#[derive(Debug)]
struct Held {
    revision: Revision,
    row: bool,
    job: Option<JobState>,
}

/// A `MemStore` that proposes one batch at a time and notes after each what it holds.
#[derive(Default)]
struct Observed {
    inner: MemStore,
    order: tokio::sync::Mutex<()>,
    held: Mutex<Vec<Held>>,
    at_commit: Mutex<Option<AtCommit>>,
    died: tokio::sync::Notify,
}

impl Observed {
    fn arm(&self, at_commit: AtCommit) {
        *self
            .at_commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(at_commit);
    }

    async fn row(&self) -> bool {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        view.get(&ROWS, KEY).expect("read").is_some()
    }

    async fn land(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let _one_at_a_time = self.order.lock().await;
        let committed = self.inner.propose(batch).await?;
        let view = self.inner.read(ReadConsistency::Local).await?;
        let job = view.scan_typed(&JOBS, KeyRange::all(), 2, false)?;
        assert!(job.len() <= 1, "one job per test");
        let held = Held {
            revision: committed.revision,
            row: view.get(&ROWS, KEY)?.is_some(),
            job: job.first().map(|(_, job, _)| job.state),
        };
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(held);
        Ok(committed)
    }

    /// At every revision: the row is there if and only if the job has succeeded.
    fn assert_row_if_and_only_if_succeeded(&self) {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        for at in held.iter() {
            assert_eq!(
                at.row,
                at.job == Some(JobState::Succeeded),
                "at revision {}: {at:?}; all: {held:#?}",
                at.revision.0
            );
        }
    }
}

#[async_trait::async_trait]
impl Store for Observed {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let commit = batch
            .mutations
            .iter()
            .any(|mutation| matches!(mutation, Mutation::Put { table, .. } if *table == ROWS));
        let at_commit = if commit {
            self.at_commit
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        match at_commit {
            None => self.land(batch).await,
            Some(AtCommit::Before(hook)) => {
                hook.await;
                self.land(batch).await
            }
            Some(AtCommit::Unknown { land, then }) => {
                if land {
                    self.land(batch).await.expect("setup: the commit lands");
                }
                then.await;
                Err(StoreError::Timeout)
            }
            Some(AtCommit::Die { land }) => {
                if land {
                    self.land(batch).await.expect("setup: the commit lands");
                }
                self.died.notify_one();
                std::future::pending().await
            }
        }
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

// ---------------------------------------------------------------------------------------
// One job, cut once.

/// When the job is cut, around the commit of its last step.
#[derive(Debug, Clone, Copy)]
enum Moment {
    /// While the handler runs, before it answers.
    Running,
    /// After the handler answered, before the commit is proposed.
    Answered,
    /// The commit answered `Timeout`, after it landed or without landing.
    Unknown { land: bool },
    /// After the commit landed and was answered.
    After,
}

/// What cuts it.
#[derive(Debug, Clone, Copy)]
enum By {
    Cancel,
    Deadline,
    /// The runner dies, and a new one starts.
    Death,
    /// The runner stops gracefully while the step runs (a shutdown, a leader handover); with
    /// no runner, a cancel (`cancel`) or the passed deadline is stored, and a new one starts.
    Stop {
        cancel: bool,
    },
}

/// How the job ended.
struct Ended {
    job: Job,
    store: Arc<Observed>,
    last: Scripted,
    canceled: Option<Result<(), JobError>>,
}

fn ctx(clock: &MockClock) -> RequestCtx {
    RequestCtx::system(SystemComponent::Jobs).at(clock.now())
}

/// Runs a job of a first step and the gated last step, cuts it at `moment` by `by`, and
/// waits until it ends.
async fn cut(whole: bool, moment: Moment, by: By) -> Ended {
    let store = Arc::new(Observed::default());
    let clock = MockClock::default();
    let mut engine = JobEngine::with_clock(
        Arc::clone(&store) as Arc<dyn Store>,
        EngineConfig::default(),
        Arc::new(clock.clone()),
    );
    let first = Scripted::new("jobs.test.first").idempotent(true);
    let last = Scripted::new("jobs.test.last")
        .idempotent(true)
        .gated()
        .staging(staged_row);
    engine.register(Arc::new(first.clone()));
    engine.register(Arc::new(Last {
        scripted: last.clone(),
        whole,
    }));
    let mut runner = engine.start().expect("runner");
    let id = engine
        .submit(
            spec(vec![step(&first.kind()), step(&last.kind())]),
            &ctx(&clock),
        )
        .await
        .expect("submit");
    last.wait_started(1).await;

    let canceled = Arc::new(Mutex::new(None));
    let act: Hook = {
        let (engine, clock, canceled) = (engine.clone(), clock.clone(), Arc::clone(&canceled));
        Box::pin(async move {
            match by {
                By::Cancel | By::Stop { cancel: true } => {
                    let result = engine.cancel(id, &ctx(&clock)).await;
                    *canceled.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
                }
                By::Deadline | By::Stop { cancel: false } => clock.advance(PAST_THE_DEADLINE),
                By::Death => {}
            }
        })
    };
    let restart = async |runner: RunnerHandle| {
        runner.abort();
        // `abort` does not wait: a call still alive could take the release meant for the new one.
        tenko_core::testing::wait_until_async("the old call is gone", async || last.running() == 0)
            .await;
        engine.start().expect("restart")
    };
    match (moment, by) {
        (moment, By::Stop { .. }) => runner = stop(moment, runner, &last, act, &engine).await,
        (Moment::Running, By::Death) => {
            runner = restart(runner).await;
            last.release(1);
        }
        (Moment::Running, _) => {
            act.await;
            last.release(1);
        }
        (Moment::After, _) => {
            last.release(1);
            ended(&engine, id).await;
            if matches!(by, By::Death) {
                runner = restart(runner).await;
            } else {
                act.await;
            }
        }
        (Moment::Answered | Moment::Unknown { .. }, By::Death) => {
            let land = matches!(moment, Moment::Unknown { land: true });
            store.arm(AtCommit::Die { land });
            last.release(1);
            within(store.died.notified()).await;
            runner = restart(runner).await;
            last.release(1);
        }
        (Moment::Answered, _) => {
            store.arm(AtCommit::Before(act));
            last.release(1);
        }
        (Moment::Unknown { land }, _) => {
            store.arm(AtCommit::Unknown { land, then: act });
            last.release(1);
        }
    }
    let job = ended(&engine, id).await;
    drop(runner);
    let canceled = canceled
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    Ended {
        job,
        store,
        last,
        canceled,
    }
}

/// [`By::Stop`] at `moment`: the runner stops while the step runs, the step answers, `act`
/// runs with no runner, and a new runner starts.
async fn stop(
    moment: Moment,
    runner: RunnerHandle,
    last: &Scripted,
    act: Hook,
    engine: &JobEngine,
) -> RunnerHandle {
    assert!(
        matches!(moment, Moment::Running),
        "a stop cuts a running step"
    );
    let mut stopping = Box::pin(runner.stop());
    // The first poll raises the stop; the stop then waits for the step in flight.
    assert!(
        futures::poll!(stopping.as_mut()).is_pending(),
        "the step runs"
    );
    last.release(1);
    within(stopping).await;
    act.await;
    engine.start().expect("restart")
}

async fn ended(engine: &JobEngine, id: JobId) -> Job {
    tenko_core::testing::wait_until_async("the job ends", async || {
        engine
            .job(id)
            .await
            .ok()
            .filter(|job| job.state.is_terminal())
    })
    .await
}

impl Ended {
    async fn row(&self) -> bool {
        self.store.row().await
    }

    /// Ended as `state`, the row there if and only if `state` is `Succeeded`, at the end and
    /// at every revision before it.
    async fn assert_ended(&self, state: JobState, case: &str) {
        assert_eq!(self.job.state, state, "{case}: {:#?}", self.job);
        assert_eq!(self.row().await, state == JobState::Succeeded, "{case}");
        self.store.assert_row_if_and_only_if_succeeded();
    }

    /// The last step's result is dropped: no output kept.
    fn assert_result_dropped(&self, case: &str) {
        assert_eq!(self.job.steps[1].output, None, "{case}: {:#?}", self.job);
    }

    /// The cancel was refused: the job was final.
    fn assert_cancel_refused(&self, case: &str) {
        assert!(
            matches!(
                self.canceled,
                Some(Err(JobError::InvalidTransition {
                    from: JobState::Succeeded,
                    ..
                }))
            ),
            "{case}: {:?}",
            self.canceled
        );
    }
}

// ---------------------------------------------------------------------------------------
// A cancel.

/// A cancel stored while the step that is all or nothing runs, or after it answered and
/// before its commit, or while a commit that did not land was answered `Timeout`: the result
/// and the staged row are dropped and the job ends `canceled`; never the row without a
/// succeeded job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_before_the_commit_drops_the_result_and_the_staged_write() {
    for moment in [
        Moment::Running,
        Moment::Answered,
        Moment::Unknown { land: false },
    ] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Cancel).await;
        ended.assert_ended(JobState::Canceled, &case).await;
        ended.assert_result_dropped(&case);
    }
}

/// A commit that landed, answered `Timeout` or answered: the cancel after it is refused, and
/// the job stays `succeeded` with its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_after_the_commit_landed_is_refused() {
    for moment in [Moment::Unknown { land: true }, Moment::After] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Cancel).await;
        ended.assert_ended(JobState::Succeeded, &case).await;
        ended.assert_cancel_refused(&case);
        assert_eq!(ended.last.executions(), 1, "{case}");
    }
}

// ---------------------------------------------------------------------------------------
// The job's deadline.

/// The job's deadline passed while the step that is all or nothing runs, or while a commit
/// that did not land was answered `Timeout`: nothing of the staged write lands and the job
/// rolls back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deadline_passed_before_the_commit_drops_the_staged_write() {
    for moment in [Moment::Running, Moment::Unknown { land: false }] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Deadline).await;
        ended.assert_ended(JobState::RolledBack, &case).await;
        ended.assert_result_dropped(&case);
    }
}

/// The deadline passes after the handler answered, as the commit is proposed: the engine
/// decided before it, so either end is allowed, but never the row without a succeeded job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deadline_passing_as_the_commit_is_proposed_never_splits_the_row_from_the_job() {
    let ended = cut(true, Moment::Answered, By::Deadline).await;
    assert!(
        matches!(ended.job.state, JobState::Succeeded | JobState::RolledBack),
        "{:#?}",
        ended.job
    );
    let state = ended.job.state;
    ended.assert_ended(state, "answered").await;
}

/// The deadline passes after the commit landed, answered `Timeout` or answered: the job stays
/// `succeeded` with its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deadline_after_the_commit_landed_leaves_the_job_succeeded() {
    for moment in [Moment::Unknown { land: true }, Moment::After] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Deadline).await;
        ended.assert_ended(JobState::Succeeded, &case).await;
    }
}

// ---------------------------------------------------------------------------------------
// The runner's death.

/// The runner dies while the step runs, or after it answered, or with its commit sent and not
/// landed: the new runner runs the step again and the job succeeds with its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_dying_before_the_commit_landed_runs_the_step_again() {
    for moment in [
        Moment::Running,
        Moment::Answered,
        Moment::Unknown { land: false },
    ] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Death).await;
        ended.assert_ended(JobState::Succeeded, &case).await;
        assert_eq!(ended.last.executions(), 2, "{case}");
    }
}

/// The runner dies after the commit landed, answered or not: the commit ended the job, and
/// the step does not run again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_dying_after_the_commit_landed_finds_the_job_ended() {
    for moment in [Moment::Unknown { land: true }, Moment::After] {
        let case = format!("{moment:?}");
        let ended = cut(true, moment, By::Death).await;
        ended.assert_ended(JobState::Succeeded, &case).await;
        assert_eq!(ended.last.executions(), 1, "{case}");
    }
}

// ---------------------------------------------------------------------------------------
// The runner's graceful stop.

/// The runner stops while the step runs and the step answers done; then, with no runner, a
/// cancel is stored or the job's deadline passes. The answer was never committed: the next
/// runner rolls the job back, and at no revision is the row there under a job that has not
/// succeeded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_stopping_as_the_step_answers_leaves_its_result_to_the_next_start() {
    for (cancel, state) in [(true, JobState::Canceled), (false, JobState::RolledBack)] {
        let case = if cancel { "cancel" } else { "deadline" };
        let ended = cut(true, Moment::Running, By::Stop { cancel }).await;
        ended.assert_ended(state, case).await;
        ended.assert_result_dropped(case);
        assert_eq!(ended.last.executions(), 1, "{case}");
    }
}

// ---------------------------------------------------------------------------------------
// A step that is not all or nothing.

/// A cancel stored while a step that is not all or nothing runs, or after it answered and
/// before its commit: its result, its output and its staged row are kept, then the job is
/// rolled back to `canceled`, the step compensated with its output. A receipt is never lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_that_is_not_all_or_nothing_keeps_its_result_under_a_cancel() {
    for moment in [Moment::Running, Moment::Answered] {
        let case = format!("{moment:?}");
        let ended = cut(false, moment, By::Cancel).await;
        assert_eq!(
            ended.job.state,
            JobState::Canceled,
            "{case}: {:#?}",
            ended.job
        );
        assert!(ended.row().await, "{case}: the staged row is kept");
        assert_eq!(
            ended.last.compensated_outputs(),
            [Some(b"out-1".to_vec())],
            "{case}: compensated with its output"
        );
    }
}
