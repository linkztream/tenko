//! The sweep of `migrate.takeover_images` (WP14.2 T4f-b, rows S1 to S11) on an in-memory
//! store: job records in each state, before-images of every kind, and a store in front of
//! the sweeper that records each proposed batch, refuses a chosen one, lets another writer
//! in before one, or holds one until the test lets it go. Row S8, the timer of the server,
//! is not tested here. A test's name starts with the row it checks.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    JobId, Principal, Revision, SystemComponent, TableName, Timestamp,
    codec::encode_key,
    ipam::Stamp,
    migrate::{ImageKind, TakeoverImage, tables::TAKEOVER_IMAGES},
    serde_util::HexBytes,
};
use tenko_jobs::{Job, JobState, tables::JOBS, testing};
use tenko_migrate::takeover::sweep::{Sweeper, Tick};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, FailedPrecondition, KeyRange, Leadership, MemStore,
    Mutation, Precondition, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError,
    StoreStatus, WatchFilter, WriteBatch, tables::AUDIT,
};

/// Batches per tick and deletes per batch (the contract's bounds).
const BATCHES: usize = 16;
const DELETES: usize = 256;
const BUDGET: usize = BATCHES * DELETES;

type Hook = Box<dyn FnOnce(&MemStore) -> WriteBatch + Send>;

/// Before proposal `.0` the probe says so on `.1` and waits for `.2`.
type Pause = (
    usize,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// The sweeper's store: records every proposed batch, refuses the proposals with given
/// numbers (from 1), lets another writer in before the next ones, and holds one.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    batches: Mutex<Vec<WriteBatch>>,
    refuse: Mutex<BTreeMap<usize, StoreError>>,
    before: Mutex<Vec<Hook>>,
    pause: Mutex<Option<Pause>>,
    failed_reads: Mutex<usize>,
    faults: Arc<Faults>,
}

/// Failures inside the views the probe hands out: the next `jobs` gets of a job record and
/// the next `scans` scans fail with a storage error.
#[derive(Default)]
struct Faults {
    jobs: Mutex<usize>,
    scans: Mutex<usize>,
}

impl Faults {
    fn take(count: &Mutex<usize>) -> Result<(), StoreError> {
        let mut count = count.lock().unwrap_or_else(PoisonError::into_inner);
        if *count > 0 {
            *count -= 1;
            return Err(StoreError::Storage("injected".to_owned()));
        }
        Ok(())
    }
}

/// A view of the memory store that fails as [`Faults`] say.
struct Flaky {
    inner: Arc<dyn ReadView>,
    faults: Arc<Faults>,
}

impl ReadView for Flaky {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }

    fn get(
        &self,
        table: &TableName,
        key: &[u8],
    ) -> Result<Option<tenko_store::Versioned>, StoreError> {
        if table == JOBS.name() {
            Faults::take(&self.faults.jobs)?;
        }
        self.inner.get(table, key)
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(Bytes, tenko_store::Versioned)>, StoreError> {
        Faults::take(&self.faults.scans)?;
        self.inner.scan(table, range, limit, reverse)
    }

    fn counter(&self, counter: &tenko_store::CounterKey) -> Result<u64, StoreError> {
        self.inner.counter(counter)
    }
}

impl Probe {
    /// The next `count` reads fail without a quorum.
    fn fail_reads(&self, count: usize) {
        *self
            .failed_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = count;
    }

    fn batches(&self) -> Vec<WriteBatch> {
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn refuse(&self, proposal: usize, error: StoreError) {
        self.refuse
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(proposal, error);
    }

    fn pause(&self, pause: Pause) {
        *self.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    /// Before each of the next proposals, one hook's batch lands first.
    fn interfere(&self, hooks: Vec<Hook>) {
        *self.before.lock().unwrap_or_else(PoisonError::into_inner) = hooks;
    }
}

/// A batch that writes the stored value of `key` in `table` again: only its revision moves.
fn rewrite(store: &MemStore, table: &TableName, key: &Bytes) -> WriteBatch {
    let view = futures_lite(store.read(ReadConsistency::Local)).expect("view");
    let row = view.get(table, key).expect("read").expect("a row");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    batch.put(table.clone(), key.clone(), row.value);
    batch
}

/// A read of a memory store is ready at once.
fn futures_lite<T>(future: impl std::future::Future<Output = T>) -> T {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("a memory store read waited"),
    }
}

#[async_trait::async_trait]
impl Store for Probe {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let number = {
            let mut batches = self.batches.lock().unwrap_or_else(PoisonError::into_inner);
            batches.push(batch.clone());
            batches.len()
        };
        let pause = {
            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);
            pause
                .take_if(|(at, ..)| *at == number)
                .map(|(_, reached, go)| (reached, go))
        };
        if let Some((reached, go)) = pause {
            reached.send(()).expect("the test waits");
            go.await.expect("the test lets it go");
        }
        let refused = (self.refuse.lock().unwrap_or_else(PoisonError::into_inner)).remove(&number);
        if let Some(error) = refused {
            return Err(error);
        }
        let hook = {
            let mut hooks = self.before.lock().unwrap_or_else(PoisonError::into_inner);
            (!hooks.is_empty()).then(|| hooks.remove(0))
        };
        if let Some(hook) = hook {
            self.inner
                .propose(hook(&self.inner))
                .await
                .expect("the other writer");
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        {
            let mut failed = self
                .failed_reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *failed > 0 {
                *failed -= 1;
                return Err(StoreError::NoQuorum);
            }
        }
        let inner = self.inner.read(consistency).await?;
        Ok(Arc::new(Flaky {
            inner,
            faults: Arc::clone(&self.faults),
        }))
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

/// The three refusals of row S4: a version precondition, no quorum, and the leader fence.
fn precondition() -> StoreError {
    StoreError::PreconditionFailed(vec![FailedPrecondition::Version {
        table: TAKEOVER_IMAGES.name().clone(),
        key: Bytes::from_static(b"moved"),
        expected: None,
        actual: None,
    }])
}

fn fenced() -> StoreError {
    let error = StoreError::PreconditionFailed(vec![FailedPrecondition::Counter {
        counter: tenko_core::cluster::LEADER_EPOCH,
        expected: 1,
        actual: 2,
    }]);
    assert!(tenko_store::fenced_out(&error), "setup: a fence refusal");
    error
}

/// A memory store, the probe in front of it and a sweeper on the probe.
struct Lab {
    store: MemStore,
    probe: Arc<Probe>,
    sweeper: Arc<Sweeper>,
    now: Timestamp,
}

impl Lab {
    fn new() -> Self {
        let store = MemStore::default();
        let probe = Arc::new(Probe {
            inner: store.clone(),
            ..Probe::default()
        });
        let sweeper = Arc::new(Sweeper::new(Arc::clone(&probe) as Arc<dyn Store>));
        Self {
            store,
            probe,
            sweeper,
            now: "2026-12-15T12:00:00Z".parse().expect("time"),
        }
    }

    fn at(&self, secs: u64) -> Timestamp {
        self.now
            .checked_add(Duration::from_secs(secs))
            .expect("time")
    }

    async fn write(&self, fill: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Jobs), self.now);
        fill(&mut batch);
        self.store.propose(batch).await.expect("setup write");
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store
            .read(ReadConsistency::Linearizable)
            .await
            .expect("view")
    }

    /// A new job with a record in `state`, or with no record.
    async fn job(&self, state: Option<JobState>) -> JobId {
        let id = JobId::generate();
        if let Some(state) = state {
            self.record(id, state).await;
        }
        id
    }

    /// Writes `id`'s job record in `state`.
    async fn record(&self, id: JobId, state: JobState) {
        let job = Job {
            id,
            spec: testing::spec(Vec::new()),
            state,
            steps: Vec::new(),
            created: Stamp::new(self.now, Principal::system(SystemComponent::Jobs)),
            started: None,
            runner: None,
            revision: Revision::default(),
            cancel_requested: None,
            error: None,
            finished: None,
        };
        self.write(|batch| {
            batch.put_typed(&JOBS, &id, &job).expect("job");
        })
        .await;
    }

    /// `count` jobs without a record, one image each, in key order.
    async fn orphans(&self, count: usize) -> Vec<JobId> {
        let mut jobs: Vec<JobId> = (0..count).map(|_| JobId::generate()).collect();
        jobs.sort_by_key(|job| encode_key(&(*job,)));
        for part in jobs.chunks(1_000) {
            self.write(|batch| {
                for job in part {
                    let key = (*job, ImageKind::Lease, vec![0]);
                    let image = TakeoverImage {
                        before: None,
                        after_hash: TakeoverImage::row_hash(Some(&[4, 5, 6])),
                        push_seq: 7,
                    };
                    batch
                        .put_typed(&TAKEOVER_IMAGES, &key, &image)
                        .expect("image");
                }
            })
            .await;
        }
        jobs
    }

    /// `count` images of `job`, of every kind in turn.
    async fn images(&self, job: JobId, count: usize) {
        let kinds = [ImageKind::Lease, ImageKind::RrSet, ImageKind::Owner];
        let keys: Vec<_> = (0..count)
            .map(|i| {
                let row = u32::try_from(i).expect("count").to_be_bytes().to_vec();
                (job, kinds[i % kinds.len()], row)
            })
            .collect();
        for part in keys.chunks(1_000) {
            self.write(|batch| {
                for key in part {
                    let image = TakeoverImage {
                        before: Some(HexBytes(vec![1, 2, 3])),
                        after_hash: TakeoverImage::row_hash(Some(&[4, 5, 6])),
                        push_seq: 7,
                    };
                    batch
                        .put_typed(&TAKEOVER_IMAGES, key, &image)
                        .expect("image");
                }
            })
            .await;
        }
    }

    /// A job in `state` (none: no record) with `count` images.
    async fn job_with(&self, state: Option<JobState>, count: usize) -> JobId {
        let job = self.job(state).await;
        self.images(job, count).await;
        job
    }

    /// The keys and revisions of `job`'s images now.
    async fn stored(&self, job: JobId) -> BTreeMap<Bytes, Revision> {
        let view = self.view().await;
        let range = KeyRange::prefix(encode_key(&(job,)));
        (view.scan(TAKEOVER_IMAGES.name(), range, usize::MAX, false))
            .expect("scan")
            .into_iter()
            .map(|(key, row)| (key, row.revision))
            .collect()
    }

    async fn left(&self, job: JobId) -> usize {
        self.stored(job).await.len()
    }

    async fn tick(&self) -> Tick {
        self.sweeper.tick(self.now).await
    }
}

/// The deleted image keys of `batch`; panics on any other mutation.
fn deletes(batch: &WriteBatch) -> Vec<Bytes> {
    (batch.mutations.iter())
        .map(|mutation| match mutation {
            Mutation::Delete { table, key } if table == TAKEOVER_IMAGES.name() => key.clone(),
            other => panic!("the sweep writes only deletes of images: {other:?}"),
        })
        .collect()
}

/// Every batch deletes only images and none more than [`DELETES`].
fn assert_image_deletes_only(batches: &[WriteBatch]) {
    for batch in batches {
        let keys = deletes(batch);
        assert!(
            keys.len() <= DELETES,
            "a batch deletes {} images",
            keys.len()
        );
    }
}

/// S1: one tick deletes every image of a succeeded job (fewer than the tick's budget).
#[tokio::test]
async fn s1_succeeded_job_images_are_deleted_in_one_tick() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 600).await;
    let tick = lab.tick().await;
    assert_eq!(
        lab.left(job).await,
        0,
        "S1: no image of the succeeded job is left"
    );
    assert_eq!(tick.deleted, 600, "S1: the tick counts its deletes");
    assert!(!tick.dropped, "S1: nothing was refused");
    let batches = lab.probe.batches();
    assert_image_deletes_only(&batches);
    let total: usize = batches.iter().map(|batch| deletes(batch).len()).sum();
    assert_eq!(total, 600, "S1: each image is deleted once");
}

/// S1: one tick writes at most 16 batches of at most 256 deletes.
#[tokio::test]
async fn s1_a_tick_writes_at_most_16_batches_of_at_most_256_deletes() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), BUDGET + 900).await;
    let tick = lab.tick().await;
    let batches = lab.probe.batches();
    assert!(!batches.is_empty(), "S1: the tick wrote a batch");
    assert!(
        batches.len() <= BATCHES,
        "S1: {} batches in one tick",
        batches.len()
    );
    assert_image_deletes_only(&batches);
    let total: usize = batches.iter().map(|batch| deletes(batch).len()).sum();
    assert_eq!(tick.deleted, total, "S1: the tick counts its deletes");
    assert_eq!(
        lab.left(job).await,
        BUDGET + 900 - total,
        "S1: what the batches deleted is gone"
    );
}

/// S1: each delete expects the image's revision as read in the tick's view.
#[tokio::test]
async fn s1_each_delete_expects_the_revision_read() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 300).await;
    // Rewritten after the images: these revisions differ from the first ones.
    let rewritten: Vec<Bytes> = lab.stored(job).await.into_keys().step_by(7).collect();
    let store = lab.store.clone();
    for key in &rewritten {
        store
            .propose(rewrite(&store, TAKEOVER_IMAGES.name(), key))
            .await
            .expect("rewrite");
    }
    let read = lab.stored(job).await;
    lab.tick().await;
    let batches = lab.probe.batches();
    assert!(!batches.is_empty(), "S1: the tick wrote a batch");
    for batch in &batches {
        for key in deletes(batch) {
            let expected = batch
                .preconditions
                .iter()
                .find_map(|precondition| match precondition {
                    Precondition::Version {
                        table,
                        key: at,
                        expect,
                    } if table == TAKEOVER_IMAGES.name() && *at == key => Some(*expect),
                    _ => None,
                });
            assert_eq!(
                expected,
                Some(Some(read[&key])),
                "S1: the delete of {key:?} expects the revision read"
            );
        }
    }
}

/// S1: an image rewritten between the tick's read and its proposal fails the batch, which
/// deletes nothing; the next tick deletes the images.
#[tokio::test]
async fn s1_an_image_moved_after_the_read_fails_its_batch() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 100).await;
    let image = lab.stored(job).await.into_keys().nth(42).expect("an image");
    lab.probe.interfere(vec![Box::new(move |store: &MemStore| {
        rewrite(store, TAKEOVER_IMAGES.name(), &image)
    })]);
    let tick = lab.tick().await;
    assert!(tick.dropped, "S1: the batch expected the old revision");
    assert_eq!(tick.deleted, 0, "S1: the refused batch deleted nothing");
    assert_eq!(lab.left(job).await, 100, "S1: a refused batch is atomic");
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, tick.dropped),
        (100, false),
        "S1: the next tick deletes them"
    );
    assert_eq!(lab.left(job).await, 0);
}

/// S2: the images of a job in `state` (none: no record), between two succeeded jobs, stay
/// through several ticks.
async fn s2_never_swept(state: Option<JobState>) {
    let lab = Lab::new();
    let before = lab.job_with(Some(JobState::Succeeded), 20).await;
    let kept = lab.job_with(state, 300).await;
    let after = lab.job_with(Some(JobState::Succeeded), 20).await;
    let (low, high) = (encode_key(&(before,)), encode_key(&(after,)));
    let mid = encode_key(&(kept,));
    assert!(
        low < mid && mid < high,
        "setup: the job sorts between its neighbors"
    );
    let stored = lab.stored(kept).await;
    for _ in 0..3 {
        lab.tick().await;
    }
    assert_eq!(
        lab.stored(kept).await,
        stored,
        "S2: the images of a job in {state:?} are never deleted"
    );
    for batch in lab.probe.batches() {
        for key in deletes(&batch) {
            assert!(
                !stored.contains_key(&key),
                "S2: a batch deleted {key:?} of a job in {state:?}"
            );
        }
    }
}

#[tokio::test]
async fn s2_queued_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::Queued)).await;
}

#[tokio::test]
async fn s2_running_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::Running)).await;
}

#[tokio::test]
async fn s2_waiting_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::Waiting)).await;
}

#[tokio::test]
async fn s2_rolling_back_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::RollingBack)).await;
}

#[tokio::test]
async fn s2_failed_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::Failed)).await;
}

#[tokio::test]
async fn s2_rolled_back_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::RolledBack)).await;
}

#[tokio::test]
async fn s2_canceled_job_images_are_never_deleted() {
    s2_never_swept(Some(JobState::Canceled)).await;
}

#[tokio::test]
async fn s2_images_without_a_job_record_are_never_deleted() {
    s2_never_swept(None).await;
}

/// S3: every batch is written by the jobs' system principal and carries no audit; no audit
/// record is sealed.
#[tokio::test]
async fn s3_batches_are_the_jobs_system_principal_without_audit() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 600).await;
    lab.tick().await;
    let batches = lab.probe.batches();
    assert!(!batches.is_empty(), "S3: the tick wrote a batch");
    for batch in &batches {
        assert_eq!(
            batch.principal,
            Principal::system(SystemComponent::Jobs),
            "S3: the batch's principal"
        );
        assert!(batch.audit.is_empty(), "S3: the batch carries no audit");
    }
    let view = lab.view().await;
    let sealed = view
        .scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
        .expect("audit");
    assert!(sealed.is_empty(), "S3: no audit record: {sealed:?}");
    assert_eq!(lab.left(job).await, 0, "S3: the batches landed");
}

/// S4: the second batch of a tick refused with `error`: it is dropped, nothing else is
/// written in the tick, and the next tick deletes the rest.
async fn s4_refused_second_batch(error: StoreError) {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 900).await;
    lab.probe.refuse(2, error.clone());
    let tick = lab.tick().await;
    let batches = lab.probe.batches();
    assert_eq!(
        batches.len(),
        2,
        "S4: after the refusal of {error:?} the tick writes nothing else"
    );
    let landed = deletes(&batches[0]).len();
    assert!(landed > 0, "S4: the first batch deleted images");
    assert!(tick.dropped, "S4: the refused batch is dropped");
    assert_eq!(tick.deleted, landed, "S4: only the first batch counts");
    assert_eq!(
        lab.left(job).await,
        900 - landed,
        "S4: the refused batch deleted nothing"
    );
    // Another writer moves one refused image: only a new view reads its new revision.
    let refused = deletes(&batches[1]);
    let moved = refused[refused.len() / 2].clone();
    let store = lab.store.clone();
    store
        .propose(rewrite(&store, TAKEOVER_IMAGES.name(), &moved))
        .await
        .expect("rewrite");
    let revision = lab.stored(job).await[&moved];
    let tick = lab.tick().await;
    assert!(
        !tick.dropped,
        "S4: the next tick reads the moved image anew"
    );
    let next = lab.probe.batches();
    let first = deletes(&next[2]);
    assert!(
        refused.iter().all(|key| first.contains(key)),
        "S4: the next tick's first batch covers the refused batch's keys"
    );
    let expected = next[2].preconditions.iter().any(|precondition| {
        matches!(precondition, Precondition::Version { table, key, expect }
            if table == TAKEOVER_IMAGES.name() && *key == moved && *expect == Some(revision))
    });
    assert!(
        expected,
        "S4: the moved image is expected at its new revision"
    );
    assert_eq!(lab.left(job).await, 0, "S4: the next tick deletes the rest");
}

#[tokio::test]
async fn s4_a_batch_refused_on_a_precondition_is_dropped() {
    s4_refused_second_batch(precondition()).await;
}

#[tokio::test]
async fn s4_a_batch_refused_without_quorum_is_dropped() {
    s4_refused_second_batch(StoreError::NoQuorum).await;
}

#[tokio::test]
async fn s4_a_fenced_batch_is_dropped() {
    s4_refused_second_batch(fenced()).await;
}

/// S4: a tick whose first batch is refused deletes nothing; the next tick rescans from the
/// start: its first batch deletes the same images.
#[tokio::test]
async fn s4_the_next_tick_rescans_from_the_start() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 900).await;
    lab.probe.refuse(1, StoreError::NoQuorum);
    let tick = lab.tick().await;
    assert!(tick.dropped, "S4: the first batch was refused");
    assert_eq!(tick.deleted, 0);
    assert_eq!(lab.probe.batches().len(), 1, "S4: nothing else is written");
    assert_eq!(lab.left(job).await, 900);
    let tick = lab.tick().await;
    assert_eq!((tick.deleted, tick.dropped), (900, false));
    let batches = lab.probe.batches();
    assert_eq!(
        deletes(&batches[0]),
        deletes(&batches[1]),
        "S4: the next tick starts where the refused one did"
    );
}

/// S4: the warn line of a refused batch comes at most once per 60 s.
#[tokio::test]
async fn s4_the_warn_line_comes_at_most_once_per_60_s() {
    let lab = Lab::new();
    lab.job_with(Some(JobState::Succeeded), 10).await;
    let times = [0, 10, 20, 30, 40, 50, 70, 80];
    for proposal in 1..=times.len() {
        lab.probe.refuse(proposal, StoreError::NoQuorum);
    }
    let mut warned = Vec::new();
    for secs in times {
        let tick = lab.sweeper.tick(lab.at(secs)).await;
        assert!(tick.dropped, "S4: the tick at {secs} s was refused");
        warned.push(tick.warned);
    }
    assert_eq!(
        warned,
        [true, false, false, false, false, false, true, false],
        "S4: one warn line, then none for 60 s"
    );
    let tick = lab.sweeper.tick(lab.at(200)).await;
    assert_eq!(
        (tick.dropped, tick.warned, tick.deleted),
        (false, false, 10),
        "S4: a tick that lands warns of nothing"
    );
}

/// S5: two sweepers on one store (two nodes); the first is held between its read and its
/// proposal while the second runs a whole tick.
#[tokio::test]
async fn s5_two_sweepers_interleaved_drop_one_batch() {
    let lab = Lab::new();
    let kept = lab.job_with(Some(JobState::Running), 100).await;
    let swept = lab.job_with(Some(JobState::Succeeded), 100).await;
    let orphan = lab.job_with(None, 50).await;
    let (kept_before, orphan_before) = (lab.stored(kept).await, lab.stored(orphan).await);
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (go, go_rx) = tokio::sync::oneshot::channel();
    lab.probe.pause((1, reached, go_rx));
    let first = Arc::clone(&lab.sweeper);
    let now = lab.now;
    let mut held = tokio::spawn(async move { first.tick(now).await });
    let proposed = tokio::select! {
        result = reached_rx => result.is_ok(),
        _ = &mut held => false,
    };
    assert!(proposed, "S5: the first sweeper reached a proposal");
    let other = Sweeper::new(Arc::new(lab.store.clone()));
    let tick = other.tick(now).await;
    assert_eq!(
        (tick.deleted, tick.dropped),
        (100, false),
        "S5: the second tick lands"
    );
    go.send(()).expect("the first sweeper waits");
    let tick = held.await.expect("the first tick");
    assert!(tick.dropped, "S5: the first batch fails its precondition");
    assert_eq!(tick.deleted, 0, "S5: the dropped batch deleted nothing");
    lab.tick().await;
    assert_eq!(
        lab.left(swept).await,
        0,
        "S5: no image of the succeeded job is left"
    );
    assert_eq!(
        lab.stored(kept).await,
        kept_before,
        "S5: no other image is gone"
    );
    assert_eq!(
        lab.stored(orphan).await,
        orphan_before,
        "S5: no other image is gone"
    );
}

/// S6: images of jobs that are not succeeded, more than a tick's budget, sort before those
/// of a succeeded job: one tick still deletes all of the succeeded job's images.
#[tokio::test]
async fn s6_skipped_job_prefixes_do_not_use_the_delete_budget() {
    let lab = Lab::new();
    let failed = lab.job_with(Some(JobState::Failed), BUDGET + 10).await;
    let orphan = lab.job_with(None, BUDGET + 10).await;
    let swept = lab.job_with(Some(JobState::Succeeded), 300).await;
    let keys = [failed, orphan, swept].map(|job| encode_key(&(job,)));
    assert!(keys.is_sorted(), "setup: the skipped jobs sort first");
    let tick = lab.tick().await;
    assert_eq!(
        lab.left(swept).await,
        0,
        "S6: the succeeded job's images are gone"
    );
    assert_eq!(tick.deleted, 300, "S6: only its images were deleted");
    assert_eq!(lab.left(failed).await, BUDGET + 10);
    assert_eq!(lab.left(orphan).await, BUDGET + 10);
}

/// S7: more images than a tick's budget: each tick deletes at least 4 096 while that many
/// remain, and the last tick the rest.
#[tokio::test]
async fn s7_each_tick_deletes_its_budget_while_that_many_remain() {
    let lab = Lab::new();
    let total = 2 * BUDGET + 100;
    let job = lab.job_with(Some(JobState::Succeeded), total).await;
    let mut left = total;
    for round in 1..=2 {
        let tick = lab.tick().await;
        assert!(
            tick.deleted >= BUDGET,
            "S7: tick {round} deleted {} of {left}",
            tick.deleted
        );
        left -= tick.deleted;
        assert_eq!(lab.left(job).await, left, "S7: tick {round}");
    }
    let tick = lab.tick().await;
    assert_eq!(tick.deleted, left, "S7: the last tick deletes the rest");
    assert_eq!(lab.left(job).await, 0);
}

/// S7: no cursor is stored (every batch only deletes images), and a new sweeper (a restart)
/// scans from the start and goes on.
#[tokio::test]
async fn s7_a_restart_rescans_and_no_cursor_is_stored() {
    let lab = Lab::new();
    let total = BUDGET + 500;
    let job = lab.job_with(Some(JobState::Succeeded), total).await;
    let first = lab.tick().await;
    assert!(
        first.deleted >= BUDGET,
        "S7: the first tick deleted {}",
        first.deleted
    );
    let restarted = Sweeper::new(Arc::clone(&lab.probe) as Arc<dyn Store>);
    let tick = restarted.tick(lab.now).await;
    assert_eq!(
        tick.deleted,
        total - first.deleted,
        "S7: after a restart the rest is deleted"
    );
    assert_eq!(lab.left(job).await, 0);
    let batches = lab.probe.batches();
    assert!(!batches.is_empty(), "S7: the ticks wrote batches");
    assert_image_deletes_only(&batches);
}

/// S7: a restart begins at the table's start. A job that succeeded behind the first
/// sweeper's key is swept by a new sweeper's first tick, before the old one could reach it.
#[tokio::test]
async fn s7_a_restart_begins_at_the_table_start() {
    let lab = Lab::new();
    let behind = lab.job_with(Some(JobState::Running), 50).await;
    let ahead = lab
        .job_with(Some(JobState::Succeeded), 2 * BUDGET + 100)
        .await;
    let first = lab.tick().await;
    assert_eq!(
        lab.left(behind).await,
        50,
        "S7: the running job was skipped"
    );
    assert!(
        first.deleted >= BUDGET,
        "S7: the first tick deleted {}",
        first.deleted
    );
    lab.record(behind, JobState::Succeeded).await;
    let restarted = Sweeper::new(Arc::clone(&lab.probe) as Arc<dyn Store>);
    restarted.tick(lab.now).await;
    assert_eq!(
        lab.left(behind).await,
        0,
        "S7: the restarted sweeper began at the table's start"
    );
    assert!(
        lab.left(ahead).await > 0,
        "setup: the old key was not passed"
    );
}

/// S7, S9: a job that succeeds behind the resume key is not swept until the scan wraps,
/// then it is; nothing that is kept is lost.
#[tokio::test]
async fn s9_a_job_succeeded_behind_the_key_is_swept_after_the_wrap() {
    let lab = Lab::new();
    let kept = lab.job_with(Some(JobState::Waiting), 30).await;
    let behind = lab.job_with(Some(JobState::Running), 50).await;
    let orphan = lab.job_with(None, 20).await;
    let ahead = lab
        .job_with(Some(JobState::Succeeded), 2 * BUDGET + 100)
        .await;
    let keys = [kept, behind, orphan, ahead].map(|job| encode_key(&(job,)));
    assert!(keys.is_sorted(), "setup: the jobs sort in creation order");
    let (kept_before, orphan_before) = (lab.stored(kept).await, lab.stored(orphan).await);
    let tick = lab.tick().await;
    assert!(
        tick.deleted >= BUDGET,
        "S7: tick 1 deleted {}",
        tick.deleted
    );
    lab.record(behind, JobState::Succeeded).await;
    let tick = lab.tick().await;
    assert!(
        tick.deleted >= BUDGET,
        "S7: tick 2 deleted {}",
        tick.deleted
    );
    assert_eq!(
        lab.left(behind).await,
        50,
        "S7: tick 2 starts at the resume key, past the job behind it"
    );
    for _ in 0..2 {
        lab.tick().await;
    }
    assert_eq!(lab.left(ahead).await, 0, "S7: the job ahead is swept");
    assert_eq!(
        lab.left(behind).await,
        0,
        "S9: the job behind the key is swept after the wrap"
    );
    assert_eq!(
        lab.stored(kept).await,
        kept_before,
        "S2: nothing kept is lost"
    );
    assert_eq!(
        lab.stored(orphan).await,
        orphan_before,
        "S2: nothing kept is lost"
    );
}

/// S9, S6: 4 097 job prefixes that are never deleted (no record) sort before a succeeded
/// job. A tick reads at most 4 096 prefixes, so the first tick does not reach it; it keeps
/// its position, and the job's images are gone within ceil(4 097 / 4 096) + 1 = 3 ticks.
#[tokio::test]
async fn s9_a_succeeded_job_behind_4097_kept_prefixes_is_swept_within_3_ticks() {
    let lab = Lab::new();
    let kept = lab.orphans(BUDGET + 1).await;
    let swept = lab.job_with(Some(JobState::Succeeded), 10).await;
    let last = encode_key(&(*kept.last().expect("a job"),));
    assert!(
        last < encode_key(&(swept,)),
        "setup: the kept prefixes sort first"
    );
    let first = lab.tick().await;
    assert_eq!(
        (first.deleted, lab.left(swept).await),
        (0, 10),
        "S6: the first tick stops after 4 096 prefixes"
    );
    let mut ticks = 1;
    while lab.left(swept).await > 0 && ticks < 3 {
        lab.tick().await;
        ticks += 1;
    }
    assert_eq!(
        lab.left(swept).await,
        0,
        "S9: the succeeded job is swept within 3 ticks"
    );
    let view = lab.view().await;
    let left = view
        .scan(TAKEOVER_IMAGES.name(), KeyRange::all(), usize::MAX, false)
        .expect("scan")
        .len();
    assert_eq!(left, kept.len(), "S2: every kept image stays");
}

/// S6: a tick reads exactly 4 096 job prefixes: a succeeded job as prefix 4 096 is swept in
/// the first tick, one as prefix 4 097 is not (it is in the next).
#[tokio::test]
async fn s6_a_tick_reads_exactly_4096_job_prefixes() {
    let lab = Lab::new();
    let kept = lab.orphans(BUDGET - 1).await;
    let last = lab.job_with(Some(JobState::Succeeded), 10).await;
    let beyond = lab.job_with(Some(JobState::Succeeded), 10).await;
    let keys = [*kept.last().expect("a job"), last, beyond].map(|job| encode_key(&(job,)));
    assert!(keys.is_sorted(), "setup: the kept prefixes sort first");
    lab.tick().await;
    assert_eq!(
        lab.left(last).await,
        0,
        "S6: prefix 4 096 is read in the first tick"
    );
    assert_eq!(lab.left(beyond).await, 10, "S6: prefix 4 097 is not");
    lab.tick().await;
    assert_eq!(
        lab.left(beyond).await,
        0,
        "S6: the next tick goes on from there"
    );
}

/// S4: with 4 096 kept prefixes before a succeeded job, a refusal in the middle of a tick
/// leaves the key at the refused batch's first key, not at the table's start: from the
/// start the next tick would read the kept prefixes and stop before the job.
#[tokio::test]
async fn s4_a_refused_batch_keeps_the_key_at_its_first_key() {
    let lab = Lab::new();
    let kept = lab.orphans(BUDGET).await;
    let job = lab.job_with(Some(JobState::Succeeded), 900).await;
    let last = encode_key(&(*kept.last().expect("a job"),));
    assert!(
        last < encode_key(&(job,)),
        "setup: the kept prefixes sort first"
    );
    let tick = lab.tick().await;
    assert_eq!(
        tick.deleted, 0,
        "S6: the first tick stops after the kept prefixes"
    );
    lab.probe.refuse(2, StoreError::NoQuorum);
    let tick = lab.tick().await;
    assert!(tick.dropped, "S4: the second batch was refused");
    let batches = lab.probe.batches();
    assert_eq!(batches.len(), 2, "S4: nothing else is written");
    let refused = deletes(&batches[1]);
    let landed = deletes(&batches[0]).len();
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, tick.dropped),
        (900 - landed, false),
        "S4: the next tick starts at the refused batch's first key"
    );
    let next = lab.probe.batches();
    let first = deletes(&next[2]);
    assert!(
        refused.iter().all(|key| first.contains(key)),
        "S4: the next tick's first batch covers the refused batch's keys"
    );
    assert_eq!(lab.left(job).await, 0);
    assert_eq!(
        lab.view()
            .await
            .scan(TAKEOVER_IMAGES.name(), KeyRange::all(), usize::MAX, false)
            .expect("scan")
            .len(),
        kept.len(),
        "S2: every kept image stays"
    );
}

/// S11: after a warn line, a refusal at an earlier `now` (the clock stepped back) is due a
/// warn line again.
#[tokio::test]
async fn s11_a_clock_stepped_back_makes_the_warn_line_due() {
    let lab = Lab::new();
    lab.job_with(Some(JobState::Succeeded), 10).await;
    lab.probe.refuse(1, StoreError::NoQuorum);
    lab.probe.refuse(2, StoreError::NoQuorum);
    let tick = lab.sweeper.tick(lab.at(100)).await;
    assert_eq!(
        (tick.dropped, tick.warned),
        (true, true),
        "S4: the first warn line"
    );
    let tick = lab.sweeper.tick(lab.at(50)).await;
    assert!(tick.dropped, "S11: the second tick was refused");
    assert!(tick.warned, "S11: a now before the last warn counts as due");
}

/// S10: a failed store read ends the tick with nothing written and the key unchanged: the
/// next tick's first batch goes on where the tick before stopped, not at the table's start.
#[tokio::test]
async fn s10_a_failed_read_keeps_the_key_and_writes_nothing() {
    let lab = Lab::new();
    let behind = lab.job_with(Some(JobState::Running), 50).await;
    let job = lab.job_with(Some(JobState::Succeeded), BUDGET + 600).await;
    let tick = lab.tick().await;
    assert_eq!(
        tick.deleted, BUDGET,
        "setup: the first tick deletes its budget"
    );
    lab.record(behind, JobState::Succeeded).await;
    let rest: Vec<Bytes> = lab.stored(job).await.into_keys().collect();
    let written = lab.probe.batches().len();
    lab.probe.fail_reads(1);
    let tick = lab.tick().await;
    assert_eq!(tick.deleted, 0, "S10: the failed read deleted nothing");
    assert_eq!(lab.probe.batches().len(), written, "S10: nothing written");
    assert_eq!(lab.left(behind).await, 50);
    lab.tick().await;
    let batches = lab.probe.batches();
    assert!(batches.len() > written, "S10: the next tick wrote a batch");
    let first = deletes(&batches[written]);
    assert_eq!(
        first,
        rest[..first.len()],
        "S10: the next tick goes on at the key of the tick before"
    );
    assert_eq!(lab.left(job).await, 0);
}

/// The bytes of a valid image, for rows whose key is bad.
fn image_bytes() -> Bytes {
    let image = TakeoverImage {
        before: None,
        after_hash: TakeoverImage::row_hash(Some(&[4, 5, 6])),
        push_seq: 7,
    };
    TAKEOVER_IMAGES.encode(&image).expect("image")
}

/// S10: `bad` (rows already written that do not decode, or whose job record does not)
/// sorts before a succeeded job: that job is swept, the bad rows are kept, no tick is
/// refused, and a job that succeeds after the first tick is swept by a later one.
async fn s10_passes(lab: &Lab, bad: Vec<Bytes>) {
    let job = lab.job_with(Some(JobState::Succeeded), 300).await;
    assert!(
        bad.iter().all(|key| key[..] < encode_key(&(job,))[..]),
        "setup: the bad rows sort first"
    );
    let tick = lab.tick().await;
    assert!(!tick.dropped, "S10: a bad row is not a refused batch");
    assert_eq!(
        lab.left(job).await,
        0,
        "S10: the succeeded job after it is swept"
    );
    let later = lab.job_with(Some(JobState::Succeeded), 20).await;
    for _ in 0..2 {
        let tick = lab.tick().await;
        assert!(!tick.dropped, "S10: no tick is refused for ever");
    }
    assert_eq!(lab.left(later).await, 0, "S10: later jobs are still swept");
    let view = lab.view().await;
    for key in &bad {
        let row = view.get(TAKEOVER_IMAGES.name(), key).expect("read");
        assert!(row.is_some(), "S10: the bad row {key:?} is kept");
    }
}

/// S10: an image key whose kind byte is unknown.
#[tokio::test]
async fn s10_an_unknown_image_kind_is_kept_and_passed() {
    let lab = Lab::new();
    let job = lab.job(None).await;
    let mut key = encode_key(&(job,)).to_vec();
    key.push(3);
    key.extend_from_slice(&[7, 0, 1]);
    let key = Bytes::from(key);
    let value = image_bytes();
    lab.write(|batch| {
        batch.put(TAKEOVER_IMAGES.name().clone(), key.clone(), value);
    })
    .await;
    s10_passes(&lab, vec![key]).await;
}

/// S10: an image key with a valid job id and kind and garbage after them (a bad escape).
#[tokio::test]
async fn s10_garbage_after_a_job_id_is_kept_and_passed() {
    let lab = Lab::new();
    let job = lab.job(None).await;
    let mut key = encode_key(&(job,)).to_vec();
    key.extend_from_slice(&[0, 9, 0, 5]);
    let key = Bytes::from(key);
    let value = image_bytes();
    lab.write(|batch| {
        batch.put(TAKEOVER_IMAGES.name().clone(), key.clone(), value);
    })
    .await;
    s10_passes(&lab, vec![key]).await;
}

/// S10: an image key too short to hold a job id: that one key is passed.
#[tokio::test]
async fn s10_a_key_without_a_job_id_is_kept_and_passed() {
    let lab = Lab::new();
    let key = Bytes::from_static(&[0]);
    let value = image_bytes();
    lab.write(|batch| {
        batch.put(TAKEOVER_IMAGES.name().clone(), key.clone(), value);
    })
    .await;
    s10_passes(&lab, vec![key]).await;
}

/// S10: a job record that does not decode: its images are kept.
#[tokio::test]
async fn s10_a_job_record_that_does_not_decode_keeps_its_images() {
    let lab = Lab::new();
    let job = lab.job_with(None, 40).await;
    lab.write(|batch| {
        batch.put(
            JOBS.name().clone(),
            JOBS.key(&job),
            Bytes::from_static(b"not a job"),
        );
    })
    .await;
    let bad: Vec<Bytes> = lab.stored(job).await.into_keys().collect();
    s10_passes(&lab, bad).await;
}

/// S10: a key with bad bytes after a valid job id is judged by its job: under a succeeded
/// job it is deleted with the job's other images in one tick, without a warn line.
#[tokio::test]
async fn s10_a_bad_key_of_a_succeeded_job_is_deleted_with_its_images() {
    let lab = Lab::new();
    let job = lab.job_with(Some(JobState::Succeeded), 50).await;
    let bad = s10_bad_keys(&lab, job).await;
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, tick.dropped, tick.warned),
        (50 + bad.len(), false, false),
        "S10: the bad keys go with the succeeded job's images, with no warn line"
    );
    assert_eq!(lab.left(job).await, 0, "S10: nothing of the job is left");
}

/// S10: the same keys under a job that is not succeeded are kept with its prefix, without a
/// warn line.
#[tokio::test]
async fn s10_a_bad_key_of_a_running_job_is_kept_with_its_prefix() {
    let lab = Lab::new();
    let kept = lab.job_with(Some(JobState::Running), 50).await;
    s10_bad_keys(&lab, kept).await;
    let stored = lab.stored(kept).await;
    let swept = lab.job_with(Some(JobState::Succeeded), 20).await;
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, tick.dropped, tick.warned),
        (20, false, false),
        "S10: the running job's prefix is skipped, with no warn line"
    );
    assert_eq!(lab.left(swept).await, 0);
    assert_eq!(lab.stored(kept).await, stored, "S10: the bad keys are kept");
}

/// Writes two keys under `job` that do not decode after its id: an unknown kind, and a
/// known kind followed by a bad escape.
async fn s10_bad_keys(lab: &Lab, job: JobId) -> Vec<Bytes> {
    let mut unknown = encode_key(&(job,)).to_vec();
    unknown.extend_from_slice(&[3, 7, 0, 1]);
    let mut escape = encode_key(&(job,)).to_vec();
    escape.extend_from_slice(&[0, 9, 0, 5]);
    let keys = vec![Bytes::from(unknown), Bytes::from(escape)];
    let value = image_bytes();
    lab.write(|batch| {
        for key in &keys {
            batch.put(TAKEOVER_IMAGES.name().clone(), key.clone(), value.clone());
        }
    })
    .await;
    keys
}

/// S10: a read that fails inside the view (`what` arms the fault) ends the tick with
/// nothing written and the key unchanged: the next tick's first batch takes the next keys
/// of the job it stopped in, not the job that succeeded behind the key, and not the keys
/// after that job (as a failed read taken for a bad row would).
async fn s10_failed_view_read(what: fn(&Faults)) {
    let lab = Lab::new();
    let behind = lab.job_with(Some(JobState::Running), 50).await;
    let job = lab.job_with(Some(JobState::Succeeded), BUDGET + 600).await;
    let after = lab.job_with(Some(JobState::Succeeded), 30).await;
    let tick = lab.tick().await;
    assert_eq!(
        tick.deleted, BUDGET,
        "setup: the first tick deletes its budget"
    );
    lab.record(behind, JobState::Succeeded).await;
    let rest: Vec<Bytes> = lab.stored(job).await.into_keys().collect();
    let written = lab.probe.batches().len();
    what(&lab.probe.faults);
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, lab.probe.batches().len()),
        (0, written),
        "S10: a failed read writes nothing"
    );
    assert_eq!(lab.left(job).await, 600);
    lab.tick().await;
    let batches = lab.probe.batches();
    assert!(batches.len() > written, "S10: the next tick wrote a batch");
    let first = deletes(&batches[written]);
    assert_eq!(
        first,
        rest[..first.len()],
        "S10: the next tick goes on at the key of the failed tick"
    );
    assert_eq!(lab.left(job).await, 0);
    assert_eq!(lab.left(after).await, 0);
}

#[tokio::test]
async fn s10_a_failed_job_record_read_keeps_the_key() {
    s10_failed_view_read(|faults| {
        *faults.jobs.lock().unwrap_or_else(PoisonError::into_inner) = 1;
    })
    .await;
}

#[tokio::test]
async fn s10_a_failed_scan_keeps_the_key() {
    s10_failed_view_read(|faults| {
        *faults.scans.lock().unwrap_or_else(PoisonError::into_inner) = 1;
    })
    .await;
}

/// S10, S6: passed bad rows count toward the 4 096 prefixes of a tick: 4 096 keys too
/// short for a job id before a succeeded job keep it for the second tick.
#[tokio::test]
async fn s10_passed_bad_rows_count_toward_the_prefix_bound() {
    let lab = Lab::new();
    let bad: Vec<Bytes> = (0..u16::try_from(BUDGET).expect("budget"))
        .map(|i| {
            let [high, low] = i.to_be_bytes();
            Bytes::from(vec![0, high, low])
        })
        .collect();
    let value = image_bytes();
    for part in bad.chunks(1_000) {
        lab.write(|batch| {
            for key in part {
                batch.put(TAKEOVER_IMAGES.name().clone(), key.clone(), value.clone());
            }
        })
        .await;
    }
    let job = lab.job_with(Some(JobState::Succeeded), 10).await;
    assert!(
        bad.last().expect("a key")[..] < encode_key(&(job,))[..],
        "setup: the bad keys sort first"
    );
    let tick = lab.tick().await;
    assert_eq!(
        (tick.deleted, lab.left(job).await),
        (0, 10),
        "S10: 4 096 passed bad rows end the first tick"
    );
    lab.tick().await;
    assert_eq!(
        lab.left(job).await,
        0,
        "S10: the second tick sweeps the job"
    );
}

/// S10: each warn text has its own 60 s limit. A bad row's warn line at 0 s does not hide
/// the warn line of a refusal that first comes at 10 s.
#[tokio::test]
async fn s10_a_bad_row_warn_does_not_hide_a_refusal_warn() {
    let lab = Lab::new();
    let bad = Bytes::from_static(&[0]);
    let value = image_bytes();
    lab.write(|batch| {
        batch.put(TAKEOVER_IMAGES.name().clone(), bad.clone(), value);
    })
    .await;
    let tick = lab.sweeper.tick(lab.at(0)).await;
    assert_eq!(
        (tick.dropped, tick.warned),
        (false, true),
        "setup: the bad row's warn line at 0 s"
    );
    lab.job_with(Some(JobState::Succeeded), 10).await;
    for proposal in 1..=2 {
        lab.probe.refuse(proposal, StoreError::NoQuorum);
    }
    let tick = lab.sweeper.tick(lab.at(10)).await;
    assert!(tick.dropped, "S4: the tick at 10 s was refused");
    assert!(
        tick.warned,
        "S10: the refusal's warn line is due although the bad row's was 10 s ago"
    );
    let tick = lab.sweeper.tick(lab.at(20)).await;
    assert_eq!(
        (tick.dropped, tick.warned),
        (true, false),
        "S4: neither warn line is due again at 20 s"
    );
}
