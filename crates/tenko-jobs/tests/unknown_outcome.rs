//! A step whose write answers with an unknown outcome (the store's `Timeout`, after which the
//! batch still applies) on a one-node Raft store: the step runs again or is undone, and a
//! job commit answered so is not proposed a second time.
//!
//! The store's test hook `HOLD_APPLY` holds every apply while its file exists. [`Holding`]
//! creates the file around the next batches that write the table `ROWS`, so the batch is in
//! the log but not applied when the store's `write_timeout` of one second answers `Timeout`;
//! it removes the file as soon as that answer is back, and the batch applies.

use std::{
    collections::BTreeMap,
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    JobId, MessageKey, Revision, SystemComponent,
    audit::{AuditAction, AuditDraft},
    testing::wait_until_async,
};
use tenko_jobs::{
    EngineConfig, Job, JobEngine, JobError, JobState, RunnerHandle, StagedWrite, StepContext,
    StepError, StepHandler, StepKind, StepOutcome, StepPreview, StepState,
    testing::{Scripted, spec, step},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Mutation, ReadConsistency, ReadView,
    ReadViewExt, Store, StoreError, StoreStatus, TableName, WatchFilter, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
    tables::AUDIT,
    test_hooks::HOLD_APPLY,
};

const ROWS: TableName = TableName::from_static("ipam.test_rows");
const KEY: &[u8] = b"r";
const STAGED: AuditAction = AuditAction::from_static("jobs.test.staged");

/// The Raft store, holding the apply of the next `holds` batches that write [`ROWS`] until
/// their answer is back.
struct Holding {
    inner: RaftStore,
    holds: Mutex<u32>,
    /// Told when an apply is held.
    held: tokio::sync::Notify,
}

impl Holding {
    async fn open(holds: u32) -> Arc<Self> {
        let mut config = RaftStoreConfig::new("unused");
        config.fsync_probe_samples = 0;
        // test-lint: allow deadline the store's answer bound is the mechanism that makes the outcome unknown; the held apply passes it whatever the speed
        config.write_timeout = Duration::from_secs(1);
        let inner = RaftStore::open_temp(config).await.expect("open");
        Arc::new(Self {
            inner,
            holds: Mutex::new(holds),
            held: tokio::sync::Notify::new(),
        })
    }

    async fn row(&self) -> Option<Revision> {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        view.get(&ROWS, KEY).expect("read").map(|row| row.revision)
    }

    async fn sealed(&self, action: &AuditAction) -> usize {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
            .expect("audit")
            .iter()
            .filter(|(_, record, _)| record.draft.action == *action)
            .count()
    }
}

#[async_trait::async_trait]
impl Store for Holding {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let writes = batch.mutations.iter().any(|mutation| {
            matches!(mutation, Mutation::Put { table, .. } | Mutation::Delete { table, .. } if *table == ROWS)
        });
        let held = writes && {
            let mut holds = self.holds.lock().expect("holds");
            let left = holds.checked_sub(1);
            *holds = left.unwrap_or(0);
            left.is_some()
        };
        if !held {
            return self.inner.propose(batch).await;
        }
        let file = self.inner.config().data_dir.join(HOLD_APPLY);
        fs::write(&file, b"").expect("hold the applies");
        self.held.notify_one();
        let answer = self.inner.propose(batch).await;
        fs::remove_file(&file).expect("release the applies");
        assert!(
            matches!(answer, Err(StoreError::Timeout)),
            "a held apply answers Timeout: {answer:?}"
        );
        answer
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

/// A step that writes the row itself; the idempotent one reads first and writes only when
/// the row is missing, unless `always`. Its compensation deletes the row.
#[derive(Debug, Clone)]
struct Writer {
    kind: &'static str,
    idempotent: bool,
    always: bool,
}

impl Writer {
    async fn write(cx: &StepContext, delete: bool) -> Result<(), StepError> {
        let mut batch = WriteBatch::for_request(&cx.request);
        if delete {
            batch.delete(ROWS, Bytes::from_static(KEY));
        } else {
            batch.put(ROWS, Bytes::from_static(KEY), Bytes::from_static(b"v"));
        }
        cx.store.propose(batch).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl StepHandler for Writer {
    fn kind(&self) -> StepKind {
        StepKind::from_static(self.kind)
    }

    fn idempotent(&self) -> bool {
        self.idempotent
    }

    async fn preview(&self, _: &[u8], _: &dyn ReadView) -> Result<StepPreview, StepError> {
        Ok(StepPreview {
            summary: MessageKey::from_static("jobs.test.preview"),
            args: BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let view = cx.store.read(ReadConsistency::Local).await?;
        let present = view.get(&ROWS, KEY)?.is_some();
        drop(view);
        if self.always || !(self.idempotent && present) {
            Self::write(cx, false).await?;
        }
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        _: &[u8],
        _: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        Self::write(cx, true).await
    }
}

/// Starts a job of one step per handler, in order.
async fn start(
    store: &Arc<Holding>,
    handlers: Vec<Arc<dyn StepHandler>>,
) -> (JobEngine, JobId, RunnerHandle) {
    let mut engine = JobEngine::new(
        Arc::clone(store) as Arc<dyn Store>,
        EngineConfig {
            node: store.inner.node_id(),
            ..EngineConfig::default()
        },
    );
    let steps = handlers
        .iter()
        .map(|handler| step(&handler.kind()))
        .collect();
    for handler in handlers {
        engine.register(handler);
    }
    let runner = engine.start().expect("runner");
    let id: JobId = engine
        .submit(
            spec(steps),
            &tenko_core::RequestCtx::system(SystemComponent::Jobs),
        )
        .await
        .expect("submit");
    (engine, id, runner)
}

async fn ended(engine: &JobEngine, id: JobId) -> Job {
    wait_until_async("the job ends", async || {
        let job = engine.job(id).await.expect("job");
        job.state.is_terminal().then_some(job)
    })
    .await
}

/// Runs a job of one step per handler, in order, to its end.
async fn run(store: &Arc<Holding>, handlers: Vec<Arc<dyn StepHandler>>) -> (Job, RunnerHandle) {
    let (engine, id, runner) = start(store, handlers).await;
    (ended(&engine, id).await, runner)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idempotent_step_whose_write_landed_after_a_timeout_runs_again_and_succeeds() {
    let store = Holding::open(1).await;
    let writer = Writer {
        kind: "jobs.test.write_once",
        idempotent: true,
        always: false,
    };
    let (job, runner) = run(&store, vec![Arc::new(writer)]).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 2);
    assert!(store.row().await.is_some(), "the landed write stays");
    runner.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_while_the_write_is_held_undoes_the_step_that_would_run_again() {
    let store = Holding::open(1).await;
    let writer = Writer {
        kind: "jobs.test.write_once",
        idempotent: true,
        always: false,
    };
    let (engine, id, runner) = start(&store, vec![Arc::new(writer)]).await;
    store.held.notified().await;
    // The cancel's own write waits behind the held apply: it may answer Timeout and land.
    let cancel = engine
        .cancel(id, &tenko_core::RequestCtx::system(SystemComponent::Jobs))
        .await;
    assert!(
        cancel.is_ok() || matches!(&cancel, Err(JobError::Store(error)) if error.outcome_unknown()),
        "{cancel:?}"
    );
    let job = ended(&engine, id).await;
    assert_eq!(job.state, JobState::Canceled, "{job:#?}");
    assert_eq!(job.steps[0].state, StepState::Compensated, "{job:#?}");
    assert!(
        store.row().await.is_none(),
        "the compensation removed the landed write"
    );
    // The log tells this compensation from one of a step that never wrote.
    let detail = engine.detail(id, None).await.expect("detail");
    assert!(
        detail.transitions.iter().any(|row| row.step == Some(0)
            && row.step_state == Some(StepState::Pending)
            && row
                .note
                .as_deref()
                .is_some_and(|note| note.contains(StoreError::TIMEOUT))),
        "{:#?}",
        detail.transitions
    );
    runner.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_that_is_not_idempotent_is_undone_after_its_write_timed_out() {
    let store = Holding::open(1).await;
    let writer = Writer {
        kind: "jobs.test.write_blind",
        idempotent: false,
        always: true,
    };
    let (job, runner) = run(&store, vec![Arc::new(writer)]).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert_eq!(job.steps[0].attempts, 1);
    assert!(
        store.row().await.is_none(),
        "the compensation removed the landed write"
    );
    runner.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reruns_end_after_the_stage_retries_and_the_step_is_undone() {
    // The first attempt and three reruns time out, every write lands.
    let store = Holding::open(4).await;
    let writer = Writer {
        kind: "jobs.test.write_always",
        idempotent: true,
        always: true,
    };
    let (job, runner) = run(&store, vec![Arc::new(writer)]).await;
    assert_eq!(job.state, JobState::RolledBack, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 4);
    assert_eq!(job.steps[0].state, StepState::Compensated);
    assert!(
        store.row().await.is_none(),
        "the compensation read the store and removed the row"
    );
    runner.stop().await;
}

fn staged_row(cx: &StepContext) -> StagedWrite {
    let mut batch = WriteBatch::for_request(&cx.request);
    batch
        .put(ROWS, Bytes::from_static(KEY), Bytes::from_static(b"v"))
        .audit(AuditDraft::success(STAGED, vec![]));
    batch.into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_commit_that_landed_after_a_timeout_seals_its_staged_audit_once() {
    let store = Holding::open(1).await;
    // The next step reruns once its runner finds it running after the commit it lost.
    let stager = Scripted::new("jobs.test.stage").staging(staged_row);
    let next = Scripted::new("jobs.test.next").idempotent(true);
    let (job, runner) = run(&store, vec![Arc::new(stager), Arc::new(next)]).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert!(store.row().await.is_some());
    assert_eq!(
        store.sealed(&STAGED).await,
        1,
        "the staged draft is sealed once"
    );
    runner.stop().await;
}
