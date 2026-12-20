//! The set commit (`complete_final_manual_set`), `submit_with`, the reserved step kind, the
//! run in step audits and `job_in_run`: the contract the DHCP takeover's commit builds on.
//! Also `open_jobs` and `submit_with_id`, the reading and the start the takeover's later
//! packages use (rows P1-2 to P1-10b of their contract).

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tenko_core::{
    Coded, DelegationId, JobId, MessageKey, ObjectRef, Principal, RequestCtx, Revision,
    SystemComponent, TableName,
    audit::{AuditAction, AuditDraft},
    clock::{HELD, testing::hold_jump},
};
use tenko_jobs::{
    Clock, DNSSEC_PARENT, EngineConfig, Job, JobEngine, JobError, JobKind, JobQuery, JobState,
    ManualTask, MockClock, SetOutcome, StagedWrite, StepOutcome, StepSpec, TAKEOVER_SILENCE,
    job_in_run,
    query::open_jobs,
    tables::{BY_STATE, BY_TARGET, JOBS, PREVIEWS},
    testing::{Scripted, TestEngine, manual, spec, step},
};
use tenko_store::{
    ChangeStream, Committed, CounterKey, DerivedIndex, KeyRange, Leadership, MemStore,
    ReadConsistency, ReadView, ReadViewExt, Store, StoreError, StoreStatus, Versioned, WatchFilter,
    WriteBatch,
};

const ROWS: TableName = TableName::from_static("migrate.test_rows");
const SILENCE: &str = "migrate.takeover.silence";

/// A write of `key`, expected at `expect` (`None`: absent), with an audit draft, as a caller
/// stages it.
fn row_write(t: &TestEngine, key: &[u8], expect: Option<Revision>) -> StagedWrite {
    let mut batch = WriteBatch::new(t.ctx().principal, t.clock.now());
    batch.expect_version(ROWS, key.to_vec(), expect);
    batch
        .put(ROWS, key.to_vec(), vec![0xF6])
        .audit(AuditDraft::success(
            AuditAction::from_static("migrate.test.write"),
            vec![],
        ));
    batch.into()
}

async fn row(t: &TestEngine, key: &[u8]) -> Option<Revision> {
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    view.get(&ROWS, key)
        .expect("read")
        .map(|value| value.revision)
}

fn code(error: &JobError) -> String {
    error.to_coded_error().code.to_string()
}

/// A job whose last step (of `steps`) waits for a person, driven until it does.
async fn waiting(t: &TestEngine, steps: Vec<StepSpec>, cx: &RequestCtx) -> JobId {
    let id = t.engine.submit(spec(steps), cx).await.expect("submit");
    let job = t.engine.drive_once(id).await.expect("drive");
    assert_eq!(job.state, JobState::Waiting);
    id
}

fn final_manual(timeout: Option<Duration>) -> Vec<StepSpec> {
    vec![manual("jobs.test.silence", None, timeout)]
}

/// The jobs of a committed set.
fn committed(outcome: SetOutcome) -> Vec<Job> {
    match outcome {
        SetOutcome::Committed(jobs) => jobs,
        SetOutcome::AlreadyDone(_) => panic!("the set was already done"),
    }
}

/// An engine with the reserved silence step registered: a task for a person, whose undo
/// message makes a rollback ask a person too.
fn silence_engine(mut t: TestEngine) -> TestEngine {
    let task = ManualTask {
        instruction: MessageKey::from_static("jobs.test.silence"),
        args: BTreeMap::new(),
        undo: Some(MessageKey::from_static("jobs.test.unsilence")),
    };
    let silence = Scripted::new(SILENCE).outcomes(vec![Ok(StepOutcome::Manual(task))]);
    assert_eq!(silence.kind(), TAKEOVER_SILENCE);
    t.register(Arc::new(silence));
    t
}

/// A waiting job whose one step is the reserved silence step.
async fn silent(t: &TestEngine) -> JobId {
    waiting(t, vec![step(&TAKEOVER_SILENCE)], &t.ctx()).await
}

type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A store that lets another writer in just before a proposal: once (`arm`), or a rewrite
/// of one job's record before every proposal (`touch`).
#[derive(Default)]
struct Racing {
    inner: MemStore,
    once: Mutex<Option<Hook>>,
    touch: Mutex<Option<JobId>>,
}

impl Racing {
    fn arm(&self, hook: impl Future<Output = ()> + Send + 'static) {
        *self.once.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::pin(hook));
    }

    fn touch(&self, job: Option<JobId>) {
        *self.touch.lock().unwrap_or_else(PoisonError::into_inner) = job;
    }

    /// Writes the job's record again unchanged: only its revision moves.
    async fn rewrite(&self, id: JobId) {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        let key = JOBS.key(&id);
        let record = view.get(JOBS.name(), &key).expect("read").expect("job");
        let mut batch = WriteBatch::new(
            Principal::system(SystemComponent::Jobs),
            tenko_core::Timestamp::UNIX_EPOCH,
        );
        batch.put(JOBS.name().clone(), key, record.value);
        self.inner.propose(batch).await.expect("rewrite");
    }
}

#[async_trait::async_trait]
impl Store for Racing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let hook = self
            .once
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook.await;
        }
        let touch = *self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(id) = touch {
            self.rewrite(id).await;
        }
        self.inner.propose(batch).await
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

/// A test engine whose writes go through a [`Racing`] store, with the silence step.
fn racing(config: EngineConfig) -> (TestEngine, Arc<Racing>) {
    let racing = Arc::new(Racing::default());
    let clock = MockClock::default();
    let engine = JobEngine::with_clock(racing.clone(), config, Arc::new(clock.clone()));
    let t = TestEngine {
        engine,
        store: racing.inner.clone(),
        clock,
    };
    (silence_engine(t), racing)
}

fn delegated(t: &TestEngine, run: DelegationId) -> RequestCtx {
    let mut cx = t.ctx();
    if let Principal::User { delegation, .. } = &mut cx.principal {
        *delegation = Some(run);
    }
    cx
}

#[tokio::test]
async fn the_set_commits_every_job_and_the_writes_in_one_batch() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let b = waiting(&t, final_manual(None), &t.ctx()).await;
    let before = t.revision();
    let jobs = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            Some("silent".to_owned()),
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .map(committed)
        .expect("set");
    assert_eq!(
        t.revision(),
        Revision(before.0 + 1),
        "one batch: no crash point between jobs"
    );
    assert_eq!(row(&t, b"scope").await, Some(t.revision()));
    for id in [a, b] {
        let job = t.engine.job(id).await.expect("job");
        assert_eq!(job.state, JobState::Succeeded);
        assert_eq!(job.revision, t.revision());
    }
    assert!(jobs.iter().all(|job| job.state == JobState::Succeeded));
    let completes = t
        .audit()
        .await
        .into_iter()
        .filter(|record| record.revision == t.revision())
        .filter(|record| record.draft.action.as_str() == "jobs.job.complete")
        .count();
    assert_eq!(completes, 2, "one audit record per job in the batch");
    let notes: Vec<_> = t
        .transitions(a)
        .await
        .into_iter()
        .filter_map(|row| row.note)
        .collect();
    assert_eq!(notes, ["silent"]);
}

#[tokio::test]
async fn a_repeated_set_of_reserved_steps_is_already_done_and_writes_nothing() {
    let t = silence_engine(TestEngine::new());
    let a = silent(&t).await;
    let set = [(a, 0)];
    let first = t
        .engine
        .complete_final_manual_set(&set, None, &t.ctx(), row_write(&t, b"first", None))
        .await
        .expect("first");
    assert!(matches!(first, SetOutcome::Committed(_)));
    let after = t.revision();
    let again = t
        .engine
        .complete_final_manual_set(&set, None, &t.ctx(), row_write(&t, b"again", None))
        .await
        .expect("again");
    let SetOutcome::AlreadyDone(jobs) = again else {
        panic!("a repeated set is already done");
    };
    assert_eq!(jobs[0].state, JobState::Succeeded);
    assert_eq!(t.revision(), after, "nothing written the second time");
    assert_eq!(
        row(&t, b"again").await,
        None,
        "the second call's writes are dropped"
    );
}

#[tokio::test]
async fn a_job_finished_another_way_is_not_already_done() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    t.engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect("generic");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Succeeded);
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("not through the set");
    assert_eq!(code(&error), "jobs.step.not_waiting");
}

#[tokio::test]
async fn of_two_racing_sets_the_second_is_already_done_and_its_writes_are_absent() {
    let (t, store) = racing(EngineConfig::default());
    let a = silent(&t).await;
    let b = silent(&t).await;
    let (engine, cx, first) = (t.engine.clone(), t.ctx(), row_write(&t, b"first", None));
    store.arm(async move {
        let outcome = engine
            .complete_final_manual_set(&[(a, 0), (b, 0)], None, &cx, first)
            .await
            .expect("the first set");
        assert!(matches!(outcome, SetOutcome::Committed(_)));
    });
    let second = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"second", None),
        )
        .await
        .expect("the second set");
    assert!(matches!(second, SetOutcome::AlreadyDone(_)));
    assert!(row(&t, b"first").await.is_some());
    assert_eq!(row(&t, b"second").await, None);
}

#[tokio::test]
async fn a_cancel_landing_before_the_sets_write_refuses_it_on_the_retry() {
    let (t, store) = racing(EngineConfig::default());
    let a = silent(&t).await;
    let b = silent(&t).await;
    let (engine, cx) = (t.engine.clone(), t.ctx());
    store.arm(async move { engine.cancel(b, &cx).await.expect("cancel") });
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .expect_err("canceled");
    assert_eq!(code(&error), "jobs.canceled");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    assert_eq!(row(&t, b"scope").await, None);
}

#[tokio::test]
async fn a_rollback_landing_before_the_sets_write_refuses_it_on_the_retry() {
    let (t, store) = racing(EngineConfig::default());
    let a = silent(&t).await;
    let b = silent(&t).await;
    let deadline = t
        .clock
        .now()
        .checked_add(Duration::from_secs(60))
        .expect("time");
    t.engine
        .set_manual_deadline(b, 0, deadline, None, &t.ctx())
        .await
        .expect("deadline");
    let (engine, clock) = (t.engine.clone(), t.clock.clone());
    store.arm(async move {
        // Past b's own task deadline only: a stays open, b is rolled back.
        clock.advance(Duration::from_secs(60));
        let job = engine.drive_once(b).await.expect("drive");
        assert_ne!(job.state, JobState::Waiting);
    });
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .expect_err("rolled back");
    assert_eq!(code(&error), "jobs.step.not_waiting");
    assert_eq!(row(&t, b"scope").await, None);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn a_job_that_changes_before_every_write_ends_in_the_store_timeout() {
    let (t, store) = racing(EngineConfig {
        write_retries: 1,
        ..EngineConfig::default()
    });
    let a = silent(&t).await;
    store.touch(Some(a));
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), row_write(&t, b"scope", None))
        .await
        .expect_err("no write lands");
    assert!(matches!(error, JobError::Store(StoreError::Timeout)));
    store.touch(None);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    assert_eq!(row(&t, b"scope").await, None);
}

#[tokio::test]
async fn one_job_not_waiting_at_its_last_step_refuses_the_whole_set() {
    let first = Scripted::new("jobs.test.first");
    let mut t = TestEngine::new();
    t.register(Arc::new(first.clone()));
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let not_last = waiting(
        &t,
        vec![manual("jobs.test.first", None, None), step(&first.kind())],
        &t.ctx(),
    )
    .await;
    let queued = t
        .engine
        .submit(spec(final_manual(None)), &t.ctx())
        .await
        .expect("submit");
    let before = t.revision();
    for other in [not_last, queued] {
        let error = t
            .engine
            .complete_final_manual_set(
                &[(a, 0), (other, 0)],
                None,
                &t.ctx(),
                row_write(&t, b"scope", None),
            )
            .await
            .expect_err("refused");
        assert_eq!(code(&error), "jobs.step.not_waiting");
        assert_eq!(error.http_status(), 409);
    }
    assert_eq!(t.revision(), before, "no partial write");
    assert_eq!(row(&t, b"scope").await, None);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn a_committed_cancel_request_refuses_the_set() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let b = waiting(&t, final_manual(None), &t.ctx()).await;
    t.engine.cancel(b, &t.ctx()).await.expect("cancel");
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .expect_err("refused");
    assert_eq!(code(&error), "jobs.canceled");
    assert_eq!(t.revision(), before);
    assert_eq!(row(&t, b"scope").await, None, "nothing staged is written");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn after_the_set_commits_a_cancel_finds_the_jobs_final_and_nothing_rolls_back() {
    let adopt = Scripted::new("jobs.test.adopt");
    let mut t = TestEngine::new();
    t.register(Arc::new(adopt.clone()));
    let mut steps = vec![step(&adopt.kind())];
    steps.extend(final_manual(None));
    let a = waiting(&t, steps, &t.ctx()).await;
    t.engine
        .complete_final_manual_set(&[(a, 1)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("set");
    let error = t.engine.cancel(a, &t.ctx()).await.expect_err("final");
    assert_eq!(code(&error), "jobs.invalid_transition");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Succeeded);
    assert_eq!(adopt.compensated(), 0, "nothing left to roll back");
}

#[tokio::test]
async fn the_set_closes_at_the_manual_deadline_not_the_job_deadline() {
    let t = TestEngine::new();
    let timeout = Some(Duration::from_secs(300));
    let early = waiting(&t, final_manual(timeout), &t.ctx()).await;
    let late = waiting(&t, final_manual(timeout), &t.ctx()).await;
    t.clock.advance(Duration::from_secs(299));
    t.engine
        .complete_final_manual_set(&[(early, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("before the step deadline");
    t.clock.advance(Duration::from_secs(1));
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(&[(late, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("at the step deadline, long before the job deadline");
    assert_eq!(code(&error), "jobs.step.deadline_passed");
    assert_eq!(t.revision(), before);
}

#[tokio::test]
async fn the_set_closes_at_a_deadline_set_on_the_waiting_task() {
    let t = TestEngine::new();
    let early = waiting(&t, final_manual(None), &t.ctx()).await;
    let late = waiting(&t, final_manual(None), &t.ctx()).await;
    let deadline = t
        .clock
        .now()
        .checked_add(Duration::from_secs(60))
        .expect("time");
    for id in [early, late] {
        t.engine
            .set_manual_deadline(id, 0, deadline, None, &t.ctx())
            .await
            .expect("deadline");
    }
    t.clock.advance(Duration::from_secs(59));
    t.engine
        .complete_final_manual_set(&[(early, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("one second before");
    t.clock.advance(Duration::from_secs(1));
    let error = t
        .engine
        .complete_final_manual_set(&[(late, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("at the deadline");
    assert_eq!(code(&error), "jobs.step.deadline_passed");
    assert_eq!(error.http_status(), 409);
}

#[tokio::test]
async fn the_set_closes_at_the_job_deadline_with_its_code() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    t.clock.advance(Duration::from_secs(3600));
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("past the job deadline");
    assert_eq!(code(&error), "jobs.timeout");
    assert_eq!(error.http_status(), 409);
}

#[tokio::test]
async fn the_set_is_refused_while_the_clock_is_not_trusted() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let held = hold_jump(7_200_000, t.clock.now());
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("untrusted");
    assert_eq!(code(&error), HELD, "the job still waits: not a deadline");
    assert_eq!(error.http_status(), 503);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    drop(held);
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("trusted again");
}

#[tokio::test]
async fn a_failed_precondition_of_the_writes_commits_nothing() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", Some(Revision(999))),
        )
        .await
        .expect_err("precondition");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
    assert_eq!(t.revision(), before);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn an_empty_or_repeated_list_and_a_missing_job_are_refused() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    for items in [vec![], vec![(a, 0), (a, 0)]] {
        let error = t
            .engine
            .complete_final_manual_set(&items, None, &t.ctx(), StagedWrite::default())
            .await
            .expect_err("invalid");
        assert_eq!(code(&error), "jobs.set.invalid");
    }
    let missing = JobId::generate();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (missing, 0)],
            None,
            &t.ctx(),
            StagedWrite::default(),
        )
        .await
        .expect_err("missing");
    assert_eq!(code(&error), "jobs.not_found");
}

#[tokio::test]
async fn a_reserved_step_is_refused_by_the_generic_completion_only() {
    let task = ManualTask {
        instruction: MessageKey::from_static("jobs.test.silence"),
        args: BTreeMap::new(),
        undo: None,
    };
    let silence = Scripted::new(SILENCE).outcomes(vec![Ok(StepOutcome::Manual(task))]);
    let mut t = TestEngine::new();
    t.register(Arc::new(silence.clone()));
    let a = waiting(&t, vec![step(&silence.kind())], &t.ctx()).await;
    let error = t
        .engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect_err("reserved");
    assert_eq!(code(&error), "jobs.step.reserved");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("the dedicated route");
}

#[tokio::test]
async fn an_undo_task_of_a_reserved_step_is_completed_generically() {
    let t = silence_engine(TestEngine::new());
    let a = silent(&t).await;
    t.engine.cancel(a, &t.ctx()).await.expect("cancel");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::RollingBack, "the undo task waits");
    let before = t.revision();
    t.engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect("an undo task is open to the generic completion");
    assert_eq!(
        t.revision(),
        Revision(before.0 + 1),
        "the job's own write only"
    );
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("not waiting");
    assert_eq!(code(&error), "jobs.step.not_waiting");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Canceled);
}

/// An engine with the reserved parent step of a key rollover registered: a task whose undo
/// message makes a rollback ask a person too.
fn parent_engine() -> TestEngine {
    let task = ManualTask {
        instruction: MessageKey::from_static("dns.dnssec.parent_ds"),
        args: BTreeMap::new(),
        undo: Some(MessageKey::from_static("dns.dnssec.parent_ds_undo")),
    };
    let parent = Scripted::new("dns.dnssec.parent").outcomes(vec![Ok(StepOutcome::Manual(task))]);
    assert_eq!(parent.kind(), DNSSEC_PARENT);
    let mut t = TestEngine::new();
    t.register(Arc::new(parent));
    t
}

/// The DS at the parent is confirmed only through the reserved completion, which the jobs
/// route calls for a caller with `dns.keys`: the generic completion refuses the waiting step
/// and leaves the job as it was; the reserved completion of its own kind completes it.
#[tokio::test]
async fn the_parent_step_is_refused_by_the_generic_completion() {
    let t = parent_engine();
    let a = waiting(&t, vec![step(&DNSSEC_PARENT)], &t.ctx()).await;
    let before = t.revision();
    let error = t
        .engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect_err("reserved");
    assert_eq!(code(&error), "jobs.step.reserved");
    assert_eq!(t.revision(), before, "nothing written");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    let error = t
        .engine
        .complete_reserved(a, 0, Some(&TAKEOVER_SILENCE), None, &t.ctx())
        .await
        .expect_err("another kind");
    assert_eq!(code(&error), "jobs.invalid_transition");
    t.engine
        .complete_reserved(
            a,
            0,
            Some(&DNSSEC_PARENT),
            Some("DS seen".to_owned()),
            &t.ctx(),
        )
        .await
        .expect("the reserved completion");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Succeeded);
}

/// Unlike the takeover's commit, the parent step's undo task is reserved too: the generic
/// completion refuses it, the reserved completion completes it and the rollback ends.
#[tokio::test]
async fn the_parent_steps_undo_task_is_reserved_too() {
    let t = parent_engine();
    let a = waiting(&t, vec![step(&DNSSEC_PARENT)], &t.ctx()).await;
    t.engine.cancel(a, &t.ctx()).await.expect("cancel");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::RollingBack, "the undo task waits");
    let before = t.revision();
    let error = t
        .engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect_err("reserved");
    assert_eq!(code(&error), "jobs.step.reserved");
    assert_eq!(t.revision(), before, "nothing written");
    t.engine
        .complete_reserved(a, 0, Some(&DNSSEC_PARENT), None, &t.ctx())
        .await
        .expect("the reserved completion");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Canceled);
}

#[tokio::test]
async fn every_audit_record_of_a_delegated_job_carries_its_run() {
    let t = TestEngine::new();
    let run = DelegationId::generate();
    let a = waiting(&t, final_manual(None), &delegated(&t, run)).await;
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &delegated(&t, run), StagedWrite::default())
        .await
        .expect("set");
    let mine: Vec<_> = t
        .audit()
        .await
        .into_iter()
        .filter(|record| record.draft.objects.contains(&ObjectRef::from(a)))
        .collect();
    assert!(mine.len() >= 3, "submit, wait, complete: {mine:?}");
    for record in &mine {
        assert_eq!(
            record.draft.details.context.get("run"),
            Some(&run.to_string()),
            "{}",
            record.draft.action.as_str()
        );
    }
    let other = waiting(&t, final_manual(None), &t.ctx()).await;
    assert!(t.audit().await.iter().all(|record| {
        !record.draft.objects.contains(&ObjectRef::from(other))
            || !record.draft.details.context.contains_key("run")
    }));
}

#[tokio::test]
async fn job_in_run_holds_only_for_the_runs_jobs_of_the_given_kinds() {
    // The kinds the takeover's crate will pass.
    let kinds = [
        JobKind::from_static("migrate.takeover"),
        JobKind::from_static("migrate.takeover.revert"),
    ];
    let t = TestEngine::new();
    let run = DelegationId::generate();
    let cx = delegated(&t, run);
    let with_kind = |kind: &JobKind| {
        let mut job = spec(final_manual(None));
        job.kind = kind.clone();
        job
    };
    let takeover = t
        .engine
        .submit(with_kind(&kinds[0]), &cx)
        .await
        .expect("submit");
    let revert = t
        .engine
        .submit(with_kind(&kinds[1]), &cx)
        .await
        .expect("submit");
    let test_kind = t
        .engine
        .submit(spec(final_manual(None)), &cx)
        .await
        .expect("submit");
    let by_person = t
        .engine
        .submit(with_kind(&kinds[0]), &t.ctx())
        .await
        .expect("submit");
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let in_run = |job, run| job_in_run(view.as_ref(), job, run, &kinds).expect("read");
    assert!(in_run(takeover, run));
    assert!(in_run(revert, run));
    assert!(!in_run(takeover, DelegationId::generate()), "another run");
    assert!(!in_run(test_kind, run), "another kind");
    assert!(!in_run(by_person, run), "not created by the run");
    assert!(!in_run(JobId::generate(), run), "no such job");
}

#[tokio::test]
async fn submit_with_commits_the_job_and_the_writes_or_neither() {
    let t = TestEngine::new();
    let before = t.revision();
    let error = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(Revision(999))),
        )
        .await
        .expect_err("precondition");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
    assert_eq!(t.revision(), before);
    let page = t.engine.list(&JobQuery::default()).await.expect("list");
    assert!(page.items.is_empty(), "no job without its writes");

    // The run row: the start expects it and bumps it, so a close that read it before fails.
    let mut seed = WriteBatch::new(t.ctx().principal, t.clock.now());
    seed.put(ROWS, b"run".to_vec(), vec![0xF6]);
    let seeded = t.store.propose(seed).await.expect("seed").revision;
    let id = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(seeded)),
        )
        .await
        .expect("start");
    let started = row(&t, b"run").await.expect("row");
    assert_eq!(started, t.revision(), "job and row in one batch");
    assert_eq!(t.engine.job(id).await.expect("job").revision, started);
    let mut close = WriteBatch::new(t.ctx().principal, t.clock.now());
    close.expect_version(ROWS, b"run".to_vec(), Some(seeded));
    close.put(ROWS, b"run".to_vec(), vec![0xF5]);
    assert!(matches!(
        t.store.propose(close).await,
        Err(StoreError::PreconditionFailed(_))
    ));

    // And the other way: a close that commits first makes the start fail.
    let mut close = WriteBatch::new(t.ctx().principal, t.clock.now());
    close.put(ROWS, b"run".to_vec(), vec![0xF5]);
    t.store.propose(close).await.expect("close");
    let error = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(started)),
        )
        .await
        .expect_err("closed");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
}

/// Each waiting manual step's deadline, by job.
async fn deadlines(t: &TestEngine, ids: &[JobId]) -> Vec<Option<tenko_core::Timestamp>> {
    let mut out = Vec::new();
    for id in ids {
        let job = t.engine.job(*id).await.expect("job");
        out.push(match job.steps[0].state {
            tenko_jobs::StepState::WaitingForManual { deadline, .. } => deadline,
            _ => None,
        });
    }
    out
}

#[tokio::test]
async fn the_deadlines_of_a_set_commit_with_the_writes_in_one_batch() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let b = waiting(&t, final_manual(None), &t.ctx()).await;
    let at = t
        .clock
        .now()
        .checked_add(Duration::from_secs(600))
        .expect("time");
    let before = t.revision();
    t.engine
        .set_manual_deadlines(&[(a, 0), (b, 0)], at, &t.ctx(), row_write(&t, b"row", None))
        .await
        .expect("set");
    assert_eq!(t.revision(), Revision(before.0 + 1), "one batch");
    assert_eq!(row(&t, b"row").await, Some(t.revision()));
    assert_eq!(deadlines(&t, &[a, b]).await, [Some(at); 2]);

    // Set already: nothing is written.
    let after = t.revision();
    t.engine
        .set_manual_deadlines(&[(a, 0), (b, 0)], at, &t.ctx(), StagedWrite::default())
        .await
        .expect("again");
    assert_eq!(t.revision(), after);

    // A job not waiting for a person refuses the set, and nothing is written.
    let c = waiting(&t, final_manual(None), &t.ctx()).await;
    t.engine.cancel(c, &t.ctx()).await.expect("cancel");
    t.engine.drive_once(c).await.expect("rolled back");
    let refused = t.revision();
    let later = at.checked_add(Duration::from_secs(1)).expect("time");
    let error = t
        .engine
        .set_manual_deadlines(
            &[(a, 0), (c, 0)],
            later,
            &t.ctx(),
            row_write(&t, b"no", None),
        )
        .await
        .expect_err("refused");
    assert!(
        matches!(error, JobError::InvalidTransition { .. }),
        "{error:?}"
    );
    assert_eq!(t.revision(), refused, "nothing written");
    assert_eq!(deadlines(&t, &[a]).await, [Some(at)]);
}

/// The deadlines of a set are refused for a job with a cancel requested, as the set commit
/// refuses it, and nothing is written: the cancel committed before the call, or landing
/// between the call's read and its write (seen on the retry after the job's revision moved).
#[tokio::test]
async fn the_deadlines_of_a_set_are_refused_for_a_canceled_job() {
    for landing in [false, true] {
        let (t, store) = racing(EngineConfig::default());
        let a = silent(&t).await;
        let b = silent(&t).await;
        if landing {
            let (engine, cx) = (t.engine.clone(), t.ctx());
            store.arm(async move { engine.cancel(b, &cx).await.expect("cancel") });
        } else {
            t.engine.cancel(b, &t.ctx()).await.expect("cancel");
        }
        let at = t
            .clock
            .now()
            .checked_add(Duration::from_secs(600))
            .expect("time");
        let before = if landing { None } else { Some(t.revision()) };
        let error = t
            .engine
            .set_manual_deadlines(&[(a, 0), (b, 0)], at, &t.ctx(), row_write(&t, b"row", None))
            .await
            .expect_err("canceled");
        assert_eq!(code(&error), "jobs.canceled", "landing {landing}");
        if let Some(before) = before {
            assert_eq!(t.revision(), before, "nothing written");
        }
        assert_eq!(row(&t, b"row").await, None, "landing {landing}");
        assert_eq!(deadlines(&t, &[a, b]).await, [None; 2], "landing {landing}");
    }
}

// --- `open_jobs` (rows P1-2 to P1-5) -----------------------------------------------------

const K1: JobKind = JobKind::from_static("migrate.test.k1");
const K2: JobKind = JobKind::from_static("migrate.test.k2");

/// A queued job of `kind`.
async fn submitted(t: &TestEngine, kind: &JobKind) -> JobId {
    let mut job = spec(final_manual(None));
    job.kind = kind.clone();
    t.engine.submit(job, &t.ctx()).await.expect("submit")
}

/// Puts a job in `state` directly: its record and its `jobs.by_state` row, as a transition
/// leaves them.
async fn put_state(t: &TestEngine, id: JobId, state: JobState) {
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let (mut job, _) = view.get_typed(&JOBS, &id).expect("read").expect("the job");
    let mut batch = WriteBatch::new(t.ctx().principal, t.clock.now());
    batch.delete_typed(&BY_STATE, &(job.state, id));
    job.state = state;
    batch.put_typed(&JOBS, &id, &job).expect("encode");
    batch
        .put_typed(&BY_STATE, &(state, id), &())
        .expect("encode");
    t.store.propose(batch).await.expect("the state");
}

/// Two jobs of each kind K1 and K2 in each of the eight states, submitted in the reverse
/// order of `JobState::ALL`, so that id order and state order disagree.
async fn every_state(t: &TestEngine) -> Vec<(JobId, JobKind, JobState)> {
    let mut jobs = Vec::new();
    for state in JobState::ALL.into_iter().rev() {
        for kind in [K1, K2] {
            for _ in 0..2 {
                let id = submitted(t, &kind).await;
                put_state(t, id, state).await;
                jobs.push((id, kind.clone(), state));
            }
        }
    }
    jobs
}

async fn open_of(t: &TestEngine, kinds: &[JobKind]) -> Vec<JobId> {
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    open_jobs(view.as_ref(), kinds)
        .expect("open jobs")
        .into_iter()
        .map(|job| job.id)
        .collect()
}

/// P1-2: exactly the jobs of the asked kind that are not final.
#[tokio::test]
async fn open_jobs_holds_exactly_the_kinds_jobs_not_final() {
    let t = TestEngine::new();
    let jobs = every_state(&t).await;
    let mut expected: Vec<JobId> = jobs
        .iter()
        .filter(|(_, kind, state)| *kind == K1 && !state.is_terminal())
        .map(|(id, _, _)| *id)
        .collect();
    expected.sort();
    let mut open = open_of(&t, &[K1]).await;
    open.sort();
    assert_eq!(open, expected);
}

/// P1-3: in the order of `JobState::ALL` among the states not final, then by id, as
/// `jobs.by_state` holds them.
#[tokio::test]
async fn open_jobs_are_in_state_order_then_id_order() {
    let t = TestEngine::new();
    let jobs = every_state(&t).await;
    let rank = |state: JobState| JobState::ALL.iter().position(|s| *s == state);
    let mut expected: Vec<(JobState, JobId)> = jobs
        .iter()
        .filter(|(_, kind, state)| *kind == K1 && !state.is_terminal())
        .map(|(id, _, state)| (*state, *id))
        .collect();
    expected.sort_by_key(|(state, id)| (rank(*state), *id));
    let expected: Vec<JobId> = expected.into_iter().map(|(_, id)| id).collect();
    assert_eq!(open_of(&t, &[K1]).await, expected);
}

/// P1-4: a `jobs.by_state` row whose job record is gone is skipped, without an error.
#[tokio::test]
async fn open_jobs_skips_a_state_row_without_its_job() {
    let t = TestEngine::new();
    let open = submitted(&t, &K1).await;
    let done = submitted(&t, &K1).await;
    put_state(&t, done, JobState::Succeeded).await;
    submitted(&t, &K2).await;
    let mut orphan = WriteBatch::new(t.ctx().principal, t.clock.now());
    orphan
        .put_typed(&BY_STATE, &(JobState::Queued, JobId::generate()), &())
        .expect("encode");
    orphan
        .put_typed(&BY_STATE, &(JobState::Waiting, JobId::generate()), &())
        .expect("encode");
    t.store.propose(orphan).await.expect("the orphan rows");
    assert_eq!(open_of(&t, &[K1]).await, vec![open]);
}

/// A view that counts the scans made through it.
struct Scans<'a> {
    inner: &'a dyn ReadView,
    count: std::sync::atomic::AtomicUsize,
}

impl ReadView for Scans<'_> {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }

    fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError> {
        self.inner.get(table, key)
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(bytes::Bytes, Versioned)>, StoreError> {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.scan(table, range, limit, reverse)
    }

    fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError> {
        self.inner.counter(counter)
    }
}

/// P1-5: no kinds, no jobs, and no scan.
#[tokio::test]
async fn open_jobs_of_no_kind_is_empty_without_a_scan() {
    let t = TestEngine::new();
    submitted(&t, &K1).await;
    submitted(&t, &K2).await;
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let scans = Scans {
        inner: view.as_ref(),
        count: std::sync::atomic::AtomicUsize::new(0),
    };
    let open = open_jobs(&scans, &[]).expect("open jobs");
    let scanned = scans.count.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!((open.len(), scanned), (0, 0), "jobs and scans");
}

// --- `submit_with_id` (rows P1-7 to P1-10b) ----------------------------------------------

fn keyed(t: &TestEngine, key: &str) -> RequestCtx {
    t.ctx()
        .with_idempotency(tenko_core::IdempotencyKey::new(key).expect("key"))
}

fn is_precondition(result: &Result<JobId, JobError>) -> bool {
    matches!(
        result,
        Err(JobError::Store(StoreError::PreconditionFailed(_)))
    )
}

/// P1-7: the job with the caller's id, its preview and index rows and the caller's writes,
/// in one batch.
#[tokio::test]
async fn submit_with_id_writes_the_job_under_the_given_id_in_one_batch() {
    let t = TestEngine::new();
    let id = JobId::generate();
    let job = spec(final_manual(None));
    let before = t.revision();
    let result = t
        .engine
        .submit_with_id(job.clone(), &t.ctx(), row_write(&t, b"run", None), id)
        .await;
    assert_eq!(result.ok(), Some(id), "the given id");
    assert_eq!(t.revision(), Revision(before.0 + 1), "one batch");
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let (stored, revision) = view.get_typed(&JOBS, &id).expect("read").expect("job");
    assert_eq!(stored.spec, job);
    assert_eq!(stored.state, JobState::Queued);
    assert_eq!(revision, t.revision());
    assert!(
        view.get_typed(&PREVIEWS, &id).expect("read").is_some(),
        "preview"
    );
    assert!(
        (view
            .get_typed(&BY_STATE, &(JobState::Queued, id))
            .expect("read"))
        .is_some(),
        "state row"
    );
    for target in &job.targets {
        assert!(
            (view.get_typed(&BY_TARGET, &(*target, id)).expect("read")).is_some(),
            "target row"
        );
    }
    assert_eq!(row(&t, b"run").await, Some(revision), "the caller's write");
}

/// P1-8: an id that names a job already is refused, and nothing is written.
#[tokio::test]
async fn submit_with_id_of_an_existing_job_writes_nothing() {
    let t = TestEngine::new();
    let id = t
        .engine
        .submit(spec(final_manual(None)), &t.ctx())
        .await
        .expect("submit");
    let job = t.engine.job(id).await.expect("job");
    let before = t.revision();
    let result = t
        .engine
        .submit_with_id(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", None),
            id,
        )
        .await;
    assert!(is_precondition(&result), "{result:?}");
    assert_eq!(t.revision(), before, "nothing written");
    assert_eq!(row(&t, b"run").await, None);
    assert_eq!(t.engine.job(id).await.expect("job"), job);
}

/// P1-9: a failed precondition of the caller's writes: no job, no write.
#[tokio::test]
async fn submit_with_id_with_a_failed_precondition_writes_nothing() {
    let t = TestEngine::new();
    let id = JobId::generate();
    let before = t.revision();
    let result = t
        .engine
        .submit_with_id(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(Revision(999))),
            id,
        )
        .await;
    assert!(is_precondition(&result), "{result:?}");
    assert_eq!(t.revision(), before, "nothing written");
    assert!(
        matches!(t.engine.job(id).await, Err(JobError::NotFound(_))),
        "no job"
    );
}

/// P1-10: an idempotency key is refused as an invalid request (`jobs.spec.invalid`, 400),
/// recorded or not: a replay would answer another job than the one the writes name.
#[tokio::test]
async fn submit_with_id_refuses_an_idempotency_key() {
    let t = TestEngine::new();
    let cx = keyed(&t, "start-1");
    for recorded in [false, true] {
        if recorded {
            t.engine
                .submit(spec(final_manual(None)), &cx)
                .await
                .expect("submit");
        }
        let id = JobId::generate();
        let before = t.revision();
        let result = t
            .engine
            .submit_with_id(
                spec(final_manual(None)),
                &cx,
                row_write(&t, b"run", None),
                id,
            )
            .await;
        let refusal = result
            .as_ref()
            .err()
            .map(|error| (code(error), error.http_status()));
        assert_eq!(
            refusal,
            Some(("jobs.spec.invalid".to_owned(), 400)),
            "recorded {recorded}: {result:?}"
        );
        assert_eq!(t.revision(), before, "recorded {recorded}: nothing written");
        assert!(
            matches!(t.engine.job(id).await, Err(JobError::NotFound(_))),
            "recorded {recorded}: no job"
        );
    }
}

/// P1-10b: `submit_with` keeps its replay: the same subject and key answer the first job,
/// and the second call's writes are not written.
#[tokio::test]
async fn submit_with_replays_a_recorded_key_and_writes_nothing() {
    let t = TestEngine::new();
    let cx = keyed(&t, "start-2");
    let first = t
        .engine
        .submit_with(spec(final_manual(None)), &cx, row_write(&t, b"first", None))
        .await
        .expect("submit");
    let before = t.revision();
    let again = t
        .engine
        .submit_with(spec(final_manual(None)), &cx, row_write(&t, b"again", None))
        .await
        .expect("replay");
    assert_eq!(again, first);
    assert_eq!(t.revision(), before, "nothing written");
    assert_eq!(row(&t, b"again").await, None);
}

/// P1-10 for the spec's own key: refused the same way as the request's, recorded or not.
#[tokio::test]
async fn submit_with_id_refuses_a_key_in_the_spec() {
    let t = TestEngine::new();
    let mut keyed = spec(final_manual(None));
    keyed.idempotency = Some(tenko_core::IdempotencyKey::new("start-3").expect("key"));
    for recorded in [false, true] {
        if recorded {
            t.engine
                .submit(keyed.clone(), &t.ctx())
                .await
                .expect("submit");
        }
        let id = JobId::generate();
        let before = t.revision();
        let result = t
            .engine
            .submit_with_id(keyed.clone(), &t.ctx(), row_write(&t, b"run", None), id)
            .await;
        let refusal = result
            .as_ref()
            .err()
            .map(|error| (code(error), error.http_status()));
        assert_eq!(
            refusal,
            Some(("jobs.spec.invalid".to_owned(), 400)),
            "recorded {recorded}: {result:?}"
        );
        assert_eq!(t.revision(), before, "recorded {recorded}: nothing written");
        assert!(
            matches!(t.engine.job(id).await, Err(JobError::NotFound(_))),
            "recorded {recorded}: no job"
        );
    }
}
