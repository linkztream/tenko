//! Lists of jobs: each source a list reads from gives the page that a scan of every job
//! gives, and a list of the jobs not yet final does not read the finished ones.

use std::sync::atomic::{AtomicUsize, Ordering};

use tenko_core::{CounterKey, HostId, JobId, ObjectRef, Revision, TableName, ipam::Stamp};
use tenko_jobs::{
    Clock, GroupKey, Job, JobKind, JobPage, JobQuery, JobState, JobSummary,
    query::{DEFAULT_LIMIT, JobFilter, list_filtered},
    tables::{BY_STATE, BY_TARGET, JOBS},
    testing::{TestEngine, spec},
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt, Store, StoreError, Versioned, WriteBatch,
};

const KINDS: [JobKind; 2] = [
    JobKind::from_static("jobs.test.a"),
    JobKind::from_static("jobs.test.b"),
];
const OPEN: [JobState; 4] = [
    JobState::Queued,
    JobState::Running,
    JobState::Waiting,
    JobState::RollingBack,
];

/// The id of job number `n`: a higher number is a newer job.
fn id(n: usize) -> JobId {
    (format!("018f0000-0000-7000-8000-{n:012x}").parse()).expect("a job id")
}

fn target(n: usize) -> ObjectRef {
    let host: HostId = (format!("018f0000-0000-7000-9000-{n:012x}").parse()).expect("a host id");
    host.into()
}

fn group(n: usize) -> GroupKey {
    GroupKey::new(format!("jobs.test:{n}")).expect("a group")
}

/// Stores one job per entry of `states`, the oldest first, with its index rows. Kind, group
/// and target repeat every 2, 3 and 5 jobs.
async fn store(states: &[JobState]) -> TestEngine {
    let t = TestEngine::new();
    for (chunk, states) in states.chunks(250).enumerate() {
        let mut batch = WriteBatch::new(t.ctx().principal, t.clock.now());
        for (n, state) in states.iter().enumerate() {
            let n = chunk * 250 + n;
            let mut spec = spec(Vec::new());
            spec.kind = KINDS[n % 2].clone();
            spec.group = Some(group(n % 3));
            spec.targets = vec![target(n % 5)];
            let job = Job {
                id: id(n),
                spec,
                state: *state,
                steps: Vec::new(),
                created: Stamp {
                    at: t.clock.now(),
                    by: t.ctx().principal,
                },
                started: None,
                runner: None,
                revision: Revision(0),
                cancel_requested: None,
                error: None,
                finished: None,
            };
            batch.put_typed(&JOBS, &job.id, &job).expect("job");
            (batch.put_typed(&BY_STATE, &(*state, job.id), &())).expect("state row");
            (batch.put_typed(&BY_TARGET, &(target(n % 5), job.id), &())).expect("target row");
        }
        t.store.propose(batch).await.expect("the jobs");
    }
    t
}

/// 1,200 jobs: all states but `rolling_back` mixed, then a run of 300 queued jobs (more than
/// one page of a scan), then finished jobs with a waiting one among them now and then.
fn mixed() -> Vec<JobState> {
    (0..1_200)
        .map(|n| match n {
            0..400 => match JobState::ALL[n % 8] {
                JobState::RollingBack => JobState::Succeeded,
                state => state,
            },
            400..700 => JobState::Queued,
            _ if n % 50 == 0 => JobState::Waiting,
            _ => JobState::Failed,
        })
        .collect()
}

/// The page `query` and `filter` ask for, cut from every stored job, the newest first.
fn wanted(all: &[Job], revision: Revision, query: &JobQuery, filter: &JobFilter<'_>) -> JobPage {
    let mut left = all.iter().filter(|job| {
        query.cursor.is_none_or(|cursor| job.id < cursor)
            && (query.states.is_empty() || query.states.contains(&job.state))
            && (query.kinds.is_empty() || query.kinds.contains(&job.spec.kind))
            && (query.target).is_none_or(|target| job.spec.targets.contains(&target))
            && (filter.group.is_none() || job.spec.group == filter.group)
            && filter.keep.is_none_or(|keep| keep(job))
    });
    let limit = match query.limit {
        0 => DEFAULT_LIMIT,
        limit => limit,
    };
    let items: Vec<JobSummary> = left.by_ref().take(limit).map(JobSummary::from).collect();
    let next_cursor = left.next().and(items.last()).map(|item| item.id);
    JobPage {
        items,
        next_cursor,
        revision,
    }
}

fn ids(page: &JobPage) -> Vec<JobId> {
    page.items.iter().map(|item| item.id).collect()
}

/// Every page of every query is the page a scan of every job gives: open states together in
/// any order, one of them without jobs, a repeated state, a final state among them, no state,
/// each with every filter and with pages of three sizes, followed by their cursors.
#[tokio::test]
async fn every_page_is_the_page_of_a_scan_of_every_job() {
    use JobState::{Queued, RollingBack, Running, Succeeded, Waiting};
    let t = store(&mixed()).await;
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let all: Vec<Job> = view
        .scan_typed(&JOBS, KeyRange::all(), usize::MAX, true)
        .expect("jobs")
        .into_iter()
        .map(|(_, job, revision)| Job { revision, ..job })
        .collect();
    let scope = |job: &Job| !job.spec.targets.contains(&target(1));
    for states in [
        OPEN.to_vec(),
        vec![Waiting, Queued],
        vec![RollingBack, Running],
        vec![RollingBack],
        vec![Queued, Queued],
        vec![Queued, Succeeded],
        vec![],
    ] {
        for (kind, on, in_group, scoped) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (true, false, true, true),
        ] {
            let filter = JobFilter {
                group: in_group.then(|| group(2)),
                keep: if scoped { Some(&scope) } else { None },
            };
            for limit in [0, 97, 1_000] {
                let mut query = JobQuery {
                    states: states.clone(),
                    kinds: if kind { vec![KINDS[1].clone()] } else { vec![] },
                    target: on.then(|| target(3)),
                    limit,
                    ..JobQuery::default()
                };
                loop {
                    let page = list_filtered(view.as_ref(), &query, &filter).expect("page");
                    let wanted = wanted(&all, view.revision(), &query, &filter);
                    assert!(
                        page == wanted,
                        "{query:?} {filter:?}\n got {:?} next {:?}\nwant {:?} next {:?}",
                        ids(&page),
                        page.next_cursor,
                        ids(&wanted),
                        wanted.next_cursor,
                    );
                    match page.next_cursor {
                        Some(next) => query.cursor = Some(next),
                        None => break,
                    }
                }
            }
        }
    }
}

/// A cursor inside the run of queued jobs (400 to 699), one on a finished job, and one on the
/// oldest job: the page starts at the next older open job, whatever its state.
#[tokio::test]
async fn a_cursor_continues_at_the_next_older_open_job() {
    let t = store(&mixed()).await;
    for (cursor, wanted, next) in [
        (402, vec![401, 400, 394], Some(394)),
        (749, vec![700, 699, 698], Some(698)),
        (0, vec![], None),
    ] {
        let page = (t.engine)
            .list(&JobQuery {
                states: OPEN.to_vec(),
                limit: 3,
                cursor: Some(id(cursor)),
                ..JobQuery::default()
            })
            .await
            .expect("page");
        let wanted: Vec<JobId> = wanted.into_iter().map(id).collect();
        assert_eq!((ids(&page), page.next_cursor), (wanted, next.map(id)));
    }
}

/// A view that counts the rows it gives out of `jobs.jobs` and of `jobs.by_state`.
struct Rows<'a> {
    inner: &'a dyn ReadView,
    jobs: AtomicUsize,
    states: AtomicUsize,
}

impl Rows<'_> {
    fn count(&self, table: &TableName, rows: usize) {
        if table == JOBS.name() {
            self.jobs.fetch_add(rows, Ordering::SeqCst);
        } else if table == BY_STATE.name() {
            self.states.fetch_add(rows, Ordering::SeqCst);
        }
    }
}

impl ReadView for Rows<'_> {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }

    fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError> {
        let row = self.inner.get(table, key)?;
        self.count(table, usize::from(row.is_some()));
        Ok(row)
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(bytes::Bytes, Versioned)>, StoreError> {
        let rows = self.inner.scan(table, range, limit, reverse)?;
        self.count(table, rows.len());
        Ok(rows)
    }

    fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError> {
        self.inner.counter(counter)
    }
}

/// The ids a list of the open states gives, and the rows it read of `jobs.jobs` and
/// `jobs.by_state`.
async fn read_rows(t: &TestEngine, limit: usize) -> (Vec<JobId>, usize, usize) {
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let rows = Rows {
        inner: view.as_ref(),
        jobs: AtomicUsize::new(0),
        states: AtomicUsize::new(0),
    };
    let query = JobQuery {
        states: OPEN.to_vec(),
        limit,
        ..JobQuery::default()
    };
    let page = list_filtered(&rows, &query, &JobFilter::default()).expect("page");
    (ids(&page), rows.jobs.into_inner(), rows.states.into_inner())
}

/// Three open jobs behind 2,000 finished ones: only the three are read, in both tables.
#[tokio::test]
async fn a_list_of_the_open_states_reads_no_finished_job() {
    let mut states = vec![JobState::Queued, JobState::Waiting, JobState::Queued];
    states.extend((0..2_000).map(|n| JobState::ALL[4 + n % 4]));
    assert!(states[3..].iter().all(|state| state.is_terminal()));
    let t = store(&states).await;
    assert_eq!(read_rows(&t, 0).await, (vec![id(2), id(1), id(0)], 3, 3));
}

/// Many open jobs: a page reads the records it shows and the one that proves a next page,
/// not every open job.
#[tokio::test]
async fn a_page_of_open_jobs_does_not_read_the_open_jobs_after_it() {
    let t = store(&[JobState::Queued; 1_000]).await;
    let (ids, jobs, states) = read_rows(&t, 10).await;
    assert_eq!((ids.len(), jobs), (10, 11));
    assert!(states < 1_000, "{states} rows of jobs.by_state");
}
