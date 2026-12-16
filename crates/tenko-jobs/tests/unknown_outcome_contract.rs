//! A step whose own write answers with an unknown outcome, on a Raft store: an idempotent
//! step runs again (bounded by the stored attempts), any other step is compensated, and a
//! job commit whose answer was lost does not commit its staged writes twice.
//!
//! The store's test hook `HOLD_APPLY` (a file in its data directory) holds every apply, so
//! a write is logged and lands only once the file is gone. The steps here hold the apply
//! around their own write, which then answers `Timeout` and lands right after. The engine's
//! clock is a mock clock that only moves when a test moves it.

use std::{
    fs,
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    CodedError, JobId, Principal, RequestCtx, SystemComponent, TableName, Timestamp,
    audit::{AuditAction, AuditDraft},
    testing::{TempDir, wait_until_async_within},
};
use tenko_jobs::{
    EngineConfig, Job, JobEngine, JobState, MockClock, StepContext, StepError, StepHandler,
    StepKind, StepOutcome, StepPreview, StepState,
    machine::UNDO_STEP,
    tables::{BY_STATE, JOBS},
    testing::{Scripted, spec, step},
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
    tables::AUDIT,
    test_hooks::HOLD_APPLY,
};
use tokio::sync::watch;

const ROWS: TableName = TableName::from_static("ipam.unknown_rows");
/// A guard against a hang only: the longest row runs four attempts of a few seconds each.
const WAIT: Duration = Duration::from_secs(120);
const AUDITED: &str = "ipam.test.sealed_once";

fn store_config(data_dir: PathBuf) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(data_dir);
    config.fsync_probe_samples = 0;
    // test-lint: allow deadline the store's write timeout under test, not a wait of the test
    config.write_timeout = Duration::from_secs(1);
    config
}

/// A test hook's file, removed when dropped: also when a test or a step fails, since a held
/// apply would keep the runtime from closing.
struct Hook(PathBuf);

impl Hook {
    fn hold(store: &RaftStore) -> Self {
        let path = store.config().data_dir.join(HOLD_APPLY);
        fs::write(&path, b"").expect("hold the applies");
        Self(path)
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// An engine on a Raft store with a mock clock.
struct Harness {
    engine: JobEngine,
    store: RaftStore,
    clock: MockClock,
}

impl Harness {
    async fn new() -> Self {
        let store = RaftStore::open_temp(store_config(PathBuf::from("unused")))
            .await
            .expect("open");
        Self::on(store)
    }

    fn on(store: RaftStore) -> Self {
        let clock = MockClock::default();
        let engine = JobEngine::with_clock(
            Arc::new(store.clone()),
            EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        Self {
            engine,
            store,
            clock,
        }
    }

    fn ctx(&self) -> RequestCtx {
        RequestCtx::system(SystemComponent::Jobs).at(tenko_jobs::Clock::now(&self.clock))
    }

    async fn submit(&self, steps: Vec<tenko_jobs::StepSpec>) -> JobId {
        self.engine
            .submit(spec(steps), &self.ctx())
            .await
            .expect("submit")
    }

    async fn wait_for(&self, id: JobId, what: &str, pred: impl Fn(&Job) -> bool) -> Job {
        wait_until_async_within(what, WAIT, async || {
            self.engine.job(id).await.ok().filter(|job| pred(job))
        })
        .await
    }

    async fn terminal(&self, id: JobId) -> Job {
        self.wait_for(id, "the job ends", |job| job.state.is_terminal())
            .await
    }

    async fn row(&self, id: JobId) -> bool {
        row_present(&self.store, id).await
    }
}

async fn row_present(store: &dyn Store, id: JobId) -> bool {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    view.get(&ROWS, id.0.as_bytes()).expect("get").is_some()
}

fn row_batch(cx: &StepContext, delete: bool) -> WriteBatch {
    let mut batch = WriteBatch::new(cx.request.principal.clone(), cx.request.now);
    if delete {
        batch.delete(ROWS, cx.job.0.as_bytes().to_vec());
    } else {
        batch.put(
            ROWS,
            cx.job.0.as_bytes().to_vec(),
            Bytes::from(cx.attempt.to_string()),
        );
    }
    batch
}

fn last_log_index(store: &RaftStore) -> u64 {
    store.raft().metrics().borrow().last_log_index.unwrap_or(0)
}

fn preview() -> StepPreview {
    StepPreview {
        summary: tenko_core::MessageKey::from_static("jobs.test.preview"),
        args: std::collections::BTreeMap::new(),
        changes: Vec::new(),
        manual: None,
        warnings: Vec::new(),
    }
}

#[derive(Debug, Default)]
struct Seen {
    attempts: Vec<u32>,
    deadlines: Vec<Option<Timestamp>>,
    compensations: usize,
}

/// A step that writes its row R with its own batch (`cx.store.propose`), holding the apply
/// around that write on the attempts up to `held`: the write answers `Timeout` and lands
/// once the hold ends. An attempt after those finds R and is done. Its compensation reads
/// the store and deletes R when it is there.
#[derive(Clone)]
struct SelfWriter {
    kind: StepKind,
    idempotent: bool,
    store: RaftStore,
    held: u32,
    /// This attempt never returns (a test aborts the runner meanwhile).
    stall: Option<u32>,
    not_compensable: bool,
    /// Moved forward during the first attempt.
    clock: Option<(MockClock, Duration)>,
    seen: Arc<Mutex<Seen>>,
    started: watch::Sender<u32>,
}

impl SelfWriter {
    fn new(kind: &'static str, store: &RaftStore) -> Self {
        Self {
            kind: StepKind::from_static(kind),
            idempotent: false,
            store: store.clone(),
            held: 1,
            stall: None,
            not_compensable: false,
            clock: None,
            seen: Arc::default(),
            started: watch::channel(0).0,
        }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until attempt `attempt` has started (its held write is under way, for a held
    /// attempt).
    async fn wait_started(&self, attempt: u32) {
        let mut started = self.started.subscribe();
        tokio::time::timeout(WAIT, started.wait_for(|n| *n >= attempt))
            .await
            .unwrap_or_else(|_| panic!("attempt {attempt} did not start; seen {:?}", self.seen()))
            .expect("the sender lives");
    }
}

#[async_trait::async_trait]
impl StepHandler for SelfWriter {
    fn kind(&self) -> StepKind {
        self.kind.clone()
    }

    fn idempotent(&self) -> bool {
        self.idempotent
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(preview())
    }

    async fn execute(&self, _params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        {
            let mut seen = self.seen();
            seen.attempts.push(cx.attempt);
            seen.deadlines.push(cx.deadline);
        }
        if self.stall == Some(cx.attempt) {
            self.started.send_replace(cx.attempt);
            std::future::pending::<()>().await;
        }
        if cx.attempt <= self.held {
            if let (1, Some((clock, by))) = (cx.attempt, &self.clock) {
                clock.advance(*by);
            }
            let hook = Hook::hold(&self.store);
            self.started.send_replace(cx.attempt);
            let written = cx.store.propose(row_batch(cx, false)).await;
            drop(hook);
            return match written {
                Ok(_) => Ok(StepOutcome::Done { output: None }),
                Err(error) => Err(StepError::Store(error)),
            };
        }
        self.started.send_replace(cx.attempt);
        if !row_present(cx.store.as_ref(), cx.job).await {
            cx.store.propose(row_batch(cx, false)).await?;
        }
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        self.seen().compensations += 1;
        if self.not_compensable {
            return Err(StepError::NotCompensable);
        }
        if row_present(cx.store.as_ref(), cx.job).await {
            cx.store.propose(row_batch(cx, true)).await?;
        }
        Ok(())
    }
}

/// An idempotent step's own write answers `Timeout` and lands: the step runs again,
/// finds its write and the job succeeds after two attempts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idempotent_step_runs_again_after_an_unknown_outcome() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.idempotent = true;
    h.engine.register(Arc::new(writer.clone()));
    let _runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    let job = h.terminal(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 2);
    assert!(h.row(id).await, "the landed write stays");
}

/// Every attempt answers `Timeout` and lands: once the reruns are used up the step is
/// compensated, which reads the store and removes R.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idempotent_step_out_of_reruns_is_compensated() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.idempotent = true;
    writer.held = u32::MAX;
    h.engine.register(Arc::new(writer.clone()));
    let _runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    let job = h.terminal(id).await;
    assert!(!h.row(id).await, "R is removed; {job:#?}");
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
}

/// A step that is not idempotent, whose own write answers `Timeout` and lands, is
/// compensated: R is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_that_is_not_idempotent_is_compensated_after_an_unknown_outcome() {
    let mut h = Harness::new().await;
    let writer = SelfWriter::new("jobs.test.self_write", &h.store);
    h.engine.register(Arc::new(writer.clone()));
    let _runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    let job = h.terminal(id).await;
    assert_eq!(job.steps[0].state, StepState::Compensated, "{job:#?}");
    assert!(!h.row(id).await, "R is removed");
    assert_eq!(writer.seen().attempts, vec![1], "it never runs twice");
}

/// A step that is not idempotent, whose own write answers `Timeout` and lands, and whose
/// handler cannot compensate: a manual undo task is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_outcome_that_cannot_be_compensated_opens_an_undo_task() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.not_compensable = true;
    h.engine.register(Arc::new(writer.clone()));
    let _runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    let job = h
        .wait_for(id, "the job ends or waits for a person", |job| {
            job.state.is_terminal()
                || matches!(job.steps[0].state, StepState::WaitingForManual { .. })
        })
        .await;
    match &job.steps[0].state {
        StepState::WaitingForManual { task, .. } => assert_eq!(task.instruction, UNDO_STEP),
        other => panic!("an undo task is open, not {other:?}; {job:#?}"),
    }
}

/// A refusal (a failed precondition, the disk reserve) and a domain error are not
/// unknown outcomes: one attempt and no compensation call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_or_a_domain_error_is_neither_rerun_nor_compensated() {
    let mut h = Harness::new().await;
    let errors = [
        StepError::Store(StoreError::PreconditionFailed(Vec::new())),
        StepError::Store(StoreError::DiskReserve { free: 1, needed: 2 }),
        StepError::Coded(Box::new(CodedError::new(
            "ipam.test.domain",
            409,
            "a domain error",
        ))),
    ];
    let kinds = [
        "jobs.test.precondition",
        "jobs.test.reserve",
        "jobs.test.domain",
    ];
    let handlers: Vec<Scripted> = errors
        .into_iter()
        .zip(kinds)
        .map(|(error, kind)| {
            Scripted::new(kind)
                .idempotent(true)
                .outcomes(vec![Err(error)])
        })
        .collect();
    for handler in &handlers {
        h.engine.register(Arc::new(handler.clone()));
    }
    let _runner = h.engine.start().expect("runner");
    for handler in &handlers {
        let id = h.submit(vec![step(&handler.kind())]).await;
        let job = h.terminal(id).await;
        assert_eq!(job.steps[0].attempts, 1, "{}: {job:#?}", handler.kind());
        assert_eq!(handler.executions(), 1, "{}", handler.kind());
        assert_eq!(handler.compensated(), 0, "{}", handler.kind());
    }
}

/// A restart before the result of a step that is not idempotent was committed: the
/// step counts as interrupted and is compensated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_before_the_result_commit_interrupts_a_step_that_is_not_idempotent() {
    let mut h = Harness::new().await;
    let writer = SelfWriter::new("jobs.test.self_write", &h.store);
    h.engine.register(Arc::new(writer.clone()));
    let runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    writer.wait_started(1).await;
    // The aborted call drops its hold: its write lands.
    runner.abort();
    let _runner = h.engine.start().expect("restart");
    let job = h.terminal(id).await;
    assert_eq!(
        job.error.as_ref().map(|error| error.code.as_ref()),
        Some("jobs.step.interrupted"),
        "{job:#?}"
    );
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(writer.seen().attempts, vec![1]);
}

/// The runner stops while the step's write is held; the rerun is
/// committed as pending, with its attempts kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_stop_after_an_unknown_outcome_leaves_the_step_pending() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.idempotent = true;
    h.engine.register(Arc::new(writer.clone()));
    let runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    writer.wait_started(1).await;
    tokio::time::timeout(WAIT, runner.stop())
        .await
        .expect("the runner stops");
    let job = h.engine.job(id).await.expect("job");
    assert_eq!(job.steps[0].state, StepState::Pending, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 1);
}

/// The runner is killed during the rerun: the restart finds the step running
/// and runs it again as an idempotent step, one attempt more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_during_the_rerun_runs_the_step_again() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.idempotent = true;
    writer.stall = Some(2);
    h.engine.register(Arc::new(writer.clone()));
    let runner = h.engine.start().expect("runner");
    let id = h.submit(vec![step(&writer.kind)]).await;
    let job = h
        .wait_for(id, "the rerun starts or the job ends", |job| {
            job.state.is_terminal() || *writer.started.borrow() >= 2
        })
        .await;
    assert!(!job.state.is_terminal(), "the step runs again; {job:#?}");
    runner.abort();
    let job = h.engine.job(id).await.expect("job");
    assert_eq!(job.steps[0].state, StepState::Running);
    assert_eq!(job.steps[0].attempts, 2);
    let _runner = h.engine.start().expect("restart");
    let job = h.terminal(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 3);
    assert_eq!(writer.seen().attempts, vec![1, 2, 3]);
}

/// A rerun's deadline counts from its own start (the step timeout), capped by the
/// job's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reruns_deadline_is_its_step_timeout_capped_by_the_jobs() {
    let mut h = Harness::new().await;
    let mut writer = SelfWriter::new("jobs.test.self_write", &h.store);
    writer.idempotent = true;
    writer.clock = Some((h.clock.clone(), Duration::from_secs(5 * 60)));
    h.engine.register(Arc::new(writer.clone()));
    let _runner = h.engine.start().expect("runner");
    let start = tenko_jobs::Clock::now(&h.clock);
    let mut job_spec = spec(vec![step(&writer.kind)]);
    job_spec.steps[0].timeout = Some(Duration::from_secs(10 * 60));
    job_spec.timeout = Duration::from_secs(12 * 60);
    let id = h.engine.submit(job_spec, &h.ctx()).await.expect("submit");
    let job = h.terminal(id).await;
    let at = |minutes: u64| start.checked_add(Duration::from_secs(minutes * 60));
    assert_eq!(
        writer.seen().deadlines,
        vec![at(10), at(12)],
        "the first attempt at its step timeout, the rerun at the job's deadline; {job:#?}"
    );
}

/// A step past its timeout fails with `jobs.step.timeout` and is compensated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_past_its_timeout_is_compensated() {
    let mut h = Harness::new().await;
    let slow = Scripted::new("jobs.test.slow").gated();
    h.engine.register(Arc::new(slow.clone()));
    let _runner = h.engine.start().expect("runner");
    let mut job_spec = spec(vec![step(&slow.kind())]);
    job_spec.steps[0].timeout = Some(Duration::from_secs(60));
    let id = h.engine.submit(job_spec, &h.ctx()).await.expect("submit");
    slow.wait_started(1).await;
    h.clock.advance(Duration::from_secs(120));
    let job = h.terminal(id).await;
    assert_eq!(
        job.error.as_ref().map(|error| error.code.as_ref()),
        Some("jobs.step.timeout"),
        "{job:#?}"
    );
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(slow.compensated(), 1);
}

/// A step that stages a put and one audit draft, then holds the apply so that the job
/// commit that carries them answers `Timeout` and lands once the hold ends.
#[derive(Clone)]
struct Stager {
    store: RaftStore,
    hold: Arc<Mutex<Option<(Hook, u64)>>>,
}

#[async_trait::async_trait]
impl StepHandler for Stager {
    fn kind(&self) -> StepKind {
        StepKind::from_static("jobs.test.stager")
    }

    fn idempotent(&self) -> bool {
        false
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(preview())
    }

    async fn execute(&self, _params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let mut batch = row_batch(cx, false);
        batch.audit(AuditDraft::success(
            AuditAction::from_static(AUDITED),
            Vec::new(),
        ));
        tenko_jobs::stage(cx, batch)?;
        let base = last_log_index(&self.store);
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Hook::hold(&self.store), base));
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        Ok(())
    }
}

async fn sealed(store: &RaftStore, action: &str) -> usize {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    view.scan_typed(&AUDIT, KeyRange::all(), 100_000, false)
        .expect("the audit table")
        .into_iter()
        .filter(|(_, record, _)| record.draft.action.as_ref() == action)
        .count()
}

/// A job commit that carries a step's staged writes answers `Timeout` and lands: its
/// audit draft is sealed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landed_job_commit_answered_timeout_seals_its_staged_draft_once() {
    let mut h = Harness::new().await;
    let stager = Stager {
        store: h.store.clone(),
        hold: Arc::default(),
    };
    // Idempotent: a landed commit answered `Timeout` leaves it running, and a step that is
    // not idempotent would then fail as interrupted (a known issue outside this row).
    let next = Scripted::new("jobs.test.next").idempotent(true);
    h.engine.register(Arc::new(stager.clone()));
    h.engine.register(Arc::new(next.clone()));
    let _runner = h.engine.start().expect("runner");
    let id = h
        .submit(vec![
            step(&tenko_jobs::StepHandler::kind(&stager)),
            step(&next.kind()),
        ])
        .await;
    let base = wait_until_async_within("the step holds the apply", WAIT, async || {
        stager
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(_, base)| *base)
    })
    .await;
    // The job commit and the runner's next try of it, after its `Timeout`, are both logged.
    wait_until_async_within("the job commit is tried twice", WAIT, async || {
        last_log_index(&h.store) >= base + 2
    })
    .await;
    drop(
        stager
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(),
    );
    let job = h.terminal(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(
        sealed(&h.store, AUDITED).await,
        1,
        "the draft is sealed once"
    );
}

/// A job stored `RollingBack` before the upgrade, step 0 already compensated and step 1
/// failed on an unknown outcome: step 1 is not compensated above an undone step, it gets a
/// manual undo task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_rollback_gives_an_unknown_outcome_above_an_undone_step_an_undo_task() {
    let mut h = Harness::new().await;
    let first = Scripted::new("jobs.test.first");
    let second = Scripted::new("jobs.test.second").gated();
    h.engine.register(Arc::new(first.clone()));
    h.engine.register(Arc::new(second.clone()));
    let runner = h.engine.start().expect("runner");
    let id = h
        .submit(vec![step(&first.kind()), step(&second.kind())])
        .await;
    second.wait_started(1).await;
    runner.abort();

    // The state an older engine left: rolling back, step 0 undone, step 1 skipped.
    let mut job = h.engine.job(id).await.expect("job");
    let error = CodedError::new(StoreError::TIMEOUT, 503, "store operation timed out");
    job.state = JobState::RollingBack;
    job.error = Some(error.clone());
    job.steps[0].state = StepState::Compensated;
    job.steps[1].state = StepState::Failed { error };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Jobs), job.created.at);
    batch.put_typed(&JOBS, &id, &job).expect("job");
    batch.delete(
        BY_STATE.name().clone(),
        BY_STATE.key(&(JobState::Running, id)),
    );
    batch
        .put_typed(&BY_STATE, &(JobState::RollingBack, id), &())
        .expect("index");
    h.store.propose(batch).await.expect("the old state");

    let _runner = h.engine.start().expect("after the upgrade");
    let job = h
        .wait_for(id, "the job ends or waits for a person", |job| {
            job.state.is_terminal()
                || matches!(job.steps[1].state, StepState::WaitingForManual { .. })
        })
        .await;
    match &job.steps[1].state {
        StepState::WaitingForManual { task, .. } => assert_eq!(task.instruction, UNDO_STEP),
        other => panic!("step 1 gets an undo task, not {other:?}; {job:#?}"),
    }
    assert_eq!(
        second.compensated(),
        0,
        "never compensated above an undone step"
    );
}

const CHILD: &str = "TENKO_UNKNOWN_OUTCOME_CHILD";
const LOGGED: &str = "JOB-COMMIT-LOGGED";

/// The process is killed after the job commit of a step's result was logged and before
/// its apply: the runner's first read after the restart sees it. The step is not
/// idempotent, so a runner that read the older state would fail the job as interrupted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_commit_logged_before_a_kill_is_seen_by_the_first_read() {
    let dir = TempDir::new("unknown-outcome-kill");
    let mut child = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "child_logs_a_job_commit_then_is_killed",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the child runs");
    let stdout = child.stdout.take().expect("its output");
    let logged = tokio::task::spawn_blocking(move || {
        BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            // libtest prints the test's name on the same line.
            .find_map(|line| {
                line.split_once(LOGGED)
                    .map(|(_, id)| id.trim().parse::<JobId>().expect("a job id"))
            })
    });
    let logged = tokio::time::timeout(WAIT, logged).await;
    child.kill().expect("kill the child");
    let _ = child.wait();
    let Ok(Ok(Some(id))) = logged else {
        panic!("the child printed the logged job commit: {logged:?}");
    };

    let data = child_data(dir.path());
    assert!(data.join(HOLD_APPLY).exists(), "killed with the apply held");
    fs::remove_file(data.join(HOLD_APPLY)).expect("release the applies");
    let store = RaftStore::open(store_config(data)).await.expect("reopen");
    let mut h = Harness::on(store);
    let once = Scripted::new("jobs.test.once");
    h.engine.register(Arc::new(once.clone()));
    let _runner = h.engine.start().expect("runner");
    let job = h.terminal(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(once.executions(), 0, "the step does not run again");
}

fn child_data(dir: &Path) -> PathBuf {
    dir.join("data")
}

/// A step that is not idempotent and holds the apply before its job commit.
struct HoldsItsCommit(RaftStore);

#[async_trait::async_trait]
impl StepHandler for HoldsItsCommit {
    fn kind(&self) -> StepKind {
        StepKind::from_static("jobs.test.once")
    }

    fn idempotent(&self) -> bool {
        false
    }

    async fn preview(
        &self,
        _params: &[u8],
        _view: &dyn ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(preview())
    }

    async fn execute(&self, _params: &[u8], _cx: &StepContext) -> Result<StepOutcome, StepError> {
        // Stays after the kill; the parent removes it.
        fs::write(self.0.config().data_dir.join(HOLD_APPLY), b"").expect("hold");
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        Ok(())
    }
}

#[test]
#[ignore = "the child process of a_job_commit_logged_before_a_kill_is_seen_by_the_first_read; runner: crates/tenko-jobs/tests/unknown_outcome.rs"]
fn child_logs_a_job_commit_then_is_killed() {
    let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else {
        // runner: crates/tenko-jobs/tests/unknown_outcome.rs (the parent test sets the variable)
        return;
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let mut config = store_config(child_data(&dir));
        // The commit must not answer before the parent kills this process.
        config.write_timeout = Duration::from_secs(600);
        let store = RaftStore::open(config).await.expect("open");
        let mut h = Harness::on(store.clone());
        h.engine.register(Arc::new(HoldsItsCommit(store.clone())));
        let _runner = h.engine.start().expect("runner");
        let id = h
            .submit(vec![step(&StepKind::from_static("jobs.test.once"))])
            .await;
        let held = store.config().data_dir.join(HOLD_APPLY);
        wait_until_async_within("the job commit is logged", WAIT, async || {
            let metrics = store.raft().metrics().borrow().clone();
            held.exists()
                && metrics.last_log_index > metrics.last_applied.map(|applied| applied.index)
        })
        .await;
        println!("{LOGGED} {id}");
        // Killed here. A parent that gave up never kills it, so it ends by itself.
        let _ = tokio::time::timeout(Duration::from_secs(60), std::future::pending::<()>()).await;
        std::process::exit(1);
    });
}
