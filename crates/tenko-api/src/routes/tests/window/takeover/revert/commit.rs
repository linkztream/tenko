//! The close of a revert and its job's end are one: at every revision the store holds, a row
//! is `reverted` only under a revert job that has succeeded, and no revert job ends canceled
//! or rolled back with a row `reverted`. A cancel, the job's deadline or the process's death
//! cuts the job at one moment around the close's commit: after the close started and before it
//! answered, after it answered and before the commit, with the commit's outcome unknown (landed
//! or not), after the commit. Written from the contract and the public shape, not from the
//! revert's code.

use super::*;

/// When the job is cut, around the close's commit.
#[derive(Debug, Clone, Copy)]
enum Moment {
    /// The close has started and not answered: at the first read after its start.
    Running,
    /// The close's batch is about to be proposed.
    Answered,
    /// The close's batch is answered `Timeout`, after it landed or without landing.
    Unknown { land: bool },
    /// The job has ended after the close's batch landed and was answered.
    After,
}

/// What cuts it.
#[derive(Debug, Clone, Copy)]
enum By {
    Cancel,
    Deadline,
    /// The process dies there; a new engine finishes the job.
    Death,
    /// The runner stops gracefully while the close runs (a shutdown, a leader handover); with
    /// no runner, a cancel (`cancel`) or the passed deadline is stored, and the job is driven
    /// again.
    Stop {
        cancel: bool,
    },
}

/// What one batch left in the store: the rows' states and the revert job's.
#[derive(Debug)]
struct Seen {
    revision: Revision,
    rows: Vec<TakeoverState>,
    job: Option<JobState>,
}

/// The store of the test's engine: one batch at a time, each followed by a note of what the
/// store then holds; the cut armed at a moment.
struct Watched {
    inner: Arc<dyn Store>,
    rows: Vec<TakeoverId>,
    order: tokio::sync::Mutex<()>,
    seen: Mutex<Vec<Seen>>,
    moment: Mutex<Option<Moment>>,
    by: By,
    /// The cancel or the deadline, run once at the armed moment.
    act: Mutex<Option<BoxFuture<'static, ()>>>,
    died: tokio::sync::Notify,
    /// A stop's cut: the close has reached its first read, which waits for `resume`.
    reached: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

impl Watched {
    fn rows(&self, view: &dyn ReadView) -> Vec<TakeoverState> {
        (self.rows.iter())
            .map(|id| {
                let (row, _) = (view.get_typed(&TAKEOVERS, id).expect("read")).expect("the row");
                row.state
            })
            .collect()
    }

    fn revert_job(view: &dyn ReadView) -> Option<tenko_jobs::Job> {
        let jobs = view.scan_typed(&JOBS, KeyRange::all(), 100, false);
        let mut reverts = (jobs.expect("the jobs").into_iter())
            .map(|(_, job, _)| job)
            .filter(|job| job.spec.kind.as_str() == REVERT);
        let job = reverts.next();
        assert!(reverts.next().is_none(), "one revert job");
        job
    }

    async fn land(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let _one_at_a_time = self.order.lock().await;
        let committed = self.inner.propose(batch).await?;
        let view = self.inner.read(ReadConsistency::Local).await?;
        let seen = Seen {
            revision: committed.revision,
            rows: self.rows(view.as_ref()),
            job: Self::revert_job(view.as_ref()).map(|job| job.state),
        };
        (self.seen.lock().unwrap_or_else(PoisonError::into_inner)).push(seen);
        Ok(committed)
    }

    /// The armed moment, taken when it is `at`.
    fn take(&self, at: fn(Moment) -> bool) -> Option<Moment> {
        let mut moment = self.moment.lock().unwrap_or_else(PoisonError::into_inner);
        moment.filter(|m| at(*m)).and_then(|_| moment.take())
    }

    fn act(&self) -> BoxFuture<'static, ()> {
        let act = (self.act.lock().unwrap_or_else(PoisonError::into_inner)).take();
        act.unwrap_or_else(|| Box::pin(async {}))
    }

    async fn die(&self) -> ! {
        self.died.notify_one();
        std::future::pending().await
    }

    async fn propose_close(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let at_commit = |m| matches!(m, Moment::Answered | Moment::Unknown { .. });
        match (self.take(at_commit), self.by) {
            (None, _) => self.land(batch).await,
            (Some(Moment::Answered), By::Death) => self.die().await,
            (Some(Moment::Answered), _) => {
                self.act().await;
                self.land(batch).await
            }
            (Some(Moment::Unknown { land }), by) => {
                if land {
                    self.land(batch).await.expect("setup: the close lands");
                }
                if matches!(by, By::Death) {
                    self.die().await;
                }
                self.act().await;
                Err(StoreError::Timeout)
            }
            (Some(other), _) => unreachable!("{other:?}"),
        }
    }

    /// At the first read after the close started, the armed cut of [`Moment::Running`].
    async fn before_read(&self) {
        if !matches!(
            *self.moment.lock().unwrap_or_else(PoisonError::into_inner),
            Some(Moment::Running)
        ) {
            return;
        }
        let view = self
            .inner
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let started = Self::revert_job(view.as_ref())
            .is_some_and(|job| matches!(job.steps[2].state, StepState::Running));
        if !started || self.take(|m| matches!(m, Moment::Running)).is_none() {
            return;
        }
        match self.by {
            By::Death => self.die().await,
            By::Stop { .. } => {
                self.reached.notify_one();
                self.resume.notified().await;
            }
            By::Cancel | By::Deadline => self.act().await,
        }
    }

    /// At every revision: a row `reverted` only under a succeeded revert job, every row
    /// `reverted` under one, and the rows never split.
    fn assert_reverted_if_and_only_if_succeeded(&self) {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        for at in seen.iter() {
            let reverted = (at.rows.iter())
                .filter(|state| **state == TakeoverState::Reverted)
                .count();
            assert!(
                reverted == 0 || reverted == at.rows.len(),
                "at revision {}: the rows split: {at:?}",
                at.revision.0
            );
            assert_eq!(
                reverted > 0,
                at.job == Some(JobState::Succeeded),
                "at revision {}: {at:?}; all: {seen:#?}",
                at.revision.0
            );
        }
    }
}

impl Store for Watched {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let close = batch.mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { table, .. } if *table == rows_table())
            });
            if close {
                self.propose_close(batch).await
            } else {
                self.land(batch).await
            }
        })
    }

    fn read<'life0, 'async_trait>(
        &'life0 self,
        consistency: ReadConsistency,
    ) -> Boxed<'async_trait, Result<Arc<dyn ReadView>, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.before_read().await;
            self.inner.read(consistency).await
        })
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

    fn max_batch_bytes(&self) -> usize {
        self.inner.max_batch_bytes()
    }
}

/// How the revert ended.
struct Ended {
    window: Window,
    job: tenko_jobs::Job,
    store: Arc<Watched>,
    canceled: Option<Result<(), tenko_jobs::JobError>>,
}

/// A committed window's revert, cut at `moment` by `by`, driven to its end.
async fn cut(moment: Moment, by: By) -> Ended {
    let window = committed().await;
    let lab = &window.lab;
    let store = Arc::new(Watched {
        inner: lab.run.env.store.clone(),
        rows: window
            .jobs
            .iter()
            .map(|job| TakeoverId::for_job(*job))
            .collect(),
        order: tokio::sync::Mutex::new(()),
        seen: Mutex::new(Vec::new()),
        moment: Mutex::new(None),
        by,
        act: Mutex::new(None),
        died: tokio::sync::Notify::new(),
        reached: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let engine = engine_over(lab, Arc::clone(&store) as Arc<dyn Store>, None);
    let id = window.submit(&engine).await;
    let canceled = Arc::new(Mutex::new(None));
    let act: BoxFuture<'static, ()> = {
        let (engine, clock, canceled) = (engine.clone(), lab.clock.clone(), Arc::clone(&canceled));
        let person = lab.person_ctx().await;
        Box::pin(async move {
            match by {
                By::Cancel | By::Stop { cancel: true } => {
                    let result = engine.cancel(id, &person).await;
                    *canceled.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
                }
                By::Deadline | By::Stop { cancel: false } => {
                    let job = engine.job(id).await.expect("the job");
                    clock.advance(job.spec.timeout + Duration::from_secs(1));
                }
                By::Death => {}
            }
        })
    };
    *store.act.lock().unwrap_or_else(PoisonError::into_inner) = Some(act);
    let job = if let Moment::After = moment {
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::Succeeded, "setup: {:?}", job.error);
        let engine = if matches!(by, By::Death) {
            drop(engine);
            engine_over(lab, Arc::clone(&store) as Arc<dyn Store>, None)
        } else {
            store.act().await;
            engine
        };
        window.finish(&engine, id).await
    } else {
        *store.moment.lock().unwrap_or_else(PoisonError::into_inner) = Some(moment);
        if let By::Stop { .. } = by {
            assert!(
                matches!(moment, Moment::Running),
                "a stop cuts a running close"
            );
            let runner = engine.start().expect("a runner");
            let reached = tokio::time::timeout(Duration::from_secs(30), store.reached.notified());
            reached.await.expect("the close runs");
            let mut stopping = Box::pin(runner.stop());
            // The first poll raises the stop; the stop then waits for the close in flight.
            assert!(
                futures::poll!(stopping.as_mut()).is_pending(),
                "the close runs"
            );
            store.resume.notify_one();
            let stopped = tokio::time::timeout(Duration::from_secs(30), stopping).await;
            stopped.expect("the runner stops");
            store.act().await;
            window.finish(&engine, id).await
        } else if matches!(by, By::Death) {
            tokio::select! {
                driven = engine.drive_once(id) => panic!("the job ended before the cut: {driven:?}"),
                () = store.died.notified() => {}
            }
            drop(engine);
            let restarted = engine_over(lab, Arc::clone(&store) as Arc<dyn Store>, None);
            window.finish(&restarted, id).await
        } else {
            window.finish(&engine, id).await
        }
    };
    let canceled = canceled
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    Ended {
        window,
        job,
        store,
        canceled,
    }
}

impl Ended {
    /// Ended `state`: every row `reverted` and every scope off if it succeeded, else every row
    /// `done`; at every revision before, a row `reverted` only under a succeeded job.
    async fn assert_ended(&self, state: JobState, case: &str) {
        assert_eq!(self.job.state, state, "{case}: {:?}", self.job.error);
        if state == JobState::Succeeded {
            self.window.assert_reverted().await;
        } else {
            assert_eq!(
                self.window.states().await,
                [TakeoverState::Done; 2],
                "{case}: never reverted"
            );
        }
        self.window.assert_never_both().await;
        self.store.assert_reverted_if_and_only_if_succeeded();
    }
}

/// A cancel after the close started, after it answered, or while a close that did not land is
/// answered `Timeout`: the job ends `canceled` with every row `done`, never `reverted`.
#[tokio::test]
async fn a_cancel_before_the_close_lands_ends_the_revert_canceled_with_every_row_done() {
    for moment in [
        Moment::Running,
        Moment::Answered,
        Moment::Unknown { land: false },
    ] {
        let ended = cut(moment, By::Cancel).await;
        ended
            .assert_ended(JobState::Canceled, &format!("{moment:?}"))
            .await;
    }
}

/// A cancel after the close landed, answered `Timeout` or answered, is refused: the revert has
/// succeeded with every row `reverted`.
#[tokio::test]
async fn a_cancel_after_the_close_landed_is_refused_and_the_revert_stays_done() {
    for moment in [Moment::Unknown { land: true }, Moment::After] {
        let case = format!("{moment:?}");
        let ended = cut(moment, By::Cancel).await;
        ended.assert_ended(JobState::Succeeded, &case).await;
        assert!(
            matches!(
                ended.canceled,
                Some(Err(tenko_jobs::JobError::InvalidTransition {
                    from: JobState::Succeeded,
                    ..
                }))
            ),
            "{case}: {:?}",
            ended.canceled
        );
    }
}

/// The job's deadline passed after the close started, or while a close that did not land is
/// answered `Timeout`: the job rolls back with every row `done`.
#[tokio::test]
async fn a_deadline_passed_before_the_close_lands_rolls_the_revert_back_with_every_row_done() {
    for moment in [Moment::Running, Moment::Unknown { land: false }] {
        let ended = cut(moment, By::Deadline).await;
        ended
            .assert_ended(JobState::RolledBack, &format!("{moment:?}"))
            .await;
    }
}

/// The deadline passes as the close's batch is proposed: the engine decided before it, so
/// either end is allowed, never a row `reverted` under a job that has not succeeded.
#[tokio::test]
async fn a_deadline_passing_as_the_close_is_proposed_never_splits_the_rows_from_the_job() {
    let ended = cut(Moment::Answered, By::Deadline).await;
    let state = ended.job.state;
    assert!(
        matches!(state, JobState::Succeeded | JobState::RolledBack),
        "{state:?}"
    );
    ended.assert_ended(state, "answered").await;
}

/// The deadline passes after the close landed, answered `Timeout` or answered: the revert
/// stays done.
#[tokio::test]
async fn a_deadline_after_the_close_landed_leaves_the_revert_done() {
    for moment in [Moment::Unknown { land: true }, Moment::After] {
        let ended = cut(moment, By::Deadline).await;
        ended
            .assert_ended(JobState::Succeeded, &format!("{moment:?}"))
            .await;
    }
}

/// The runner stops while the close runs and the close answers done; then, with no runner, a
/// cancel is stored or the job's deadline passes. The close was never committed: the revert
/// ends canceled or rolled back with every row `done`, never `reverted` at any revision.
#[tokio::test]
async fn a_runner_stopping_as_the_close_answers_leaves_every_row_done_under_a_later_cancel() {
    for (cancel, state) in [(true, JobState::Canceled), (false, JobState::RolledBack)] {
        let ended = cut(Moment::Running, By::Stop { cancel }).await;
        let case = if cancel { "cancel" } else { "deadline" };
        ended.assert_ended(state, case).await;
    }
}

/// The process dies at any moment around the close's commit: after the restart the revert
/// ends done, and at no revision is a row `reverted` under a job that has not succeeded.
#[tokio::test]
async fn a_revert_whose_process_dies_around_the_close_ends_done_without_a_split() {
    for moment in [
        Moment::Running,
        Moment::Answered,
        Moment::Unknown { land: false },
        Moment::Unknown { land: true },
        Moment::After,
    ] {
        let ended = cut(moment, By::Death).await;
        ended
            .assert_ended(JobState::Succeeded, &format!("{moment:?}"))
            .await;
    }
}
