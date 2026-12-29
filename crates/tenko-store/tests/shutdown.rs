//! The promise of `RaftStore::shutdown`: when it returns and the caller has dropped its own
//! handles, the directory can be opened again, whatever the store's own tasks were doing; and
//! a stop that could not reach that says so.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use futures::poll;
use tenko_core::testing::{TempDir, wait_until_async_within};
use tenko_store::{
    Store, StoreError, WatchFilter,
    raft::{RaftStore, RaftStoreConfig},
    test_hooks::FREE_BYTES,
};
use tracing_subscriber::util::SubscriberInitExt as _;

fn data(dir: &TempDir) -> PathBuf {
    dir.path().join("store")
}

async fn open(dir: &Path) -> Result<RaftStore, StoreError> {
    let mut config = RaftStoreConfig::new(dir);
    config.fsync_probe_samples = 0;
    RaftStore::open(config).await
}

/// A log that holds the thread which writes a line with `text`, inside the task that logs
/// it, until the sender of `held` is dropped.
#[derive(Clone)]
struct HoldingLog {
    text: &'static str,
    reached: Arc<AtomicBool>,
    held: Arc<Mutex<mpsc::Receiver<()>>>,
}

impl HoldingLog {
    fn new(text: &'static str) -> (Self, mpsc::Sender<()>) {
        let (release, held) = mpsc::channel();
        let log = Self {
            text,
            reached: Arc::default(),
            held: Arc::new(Mutex::new(held)),
        };
        (log, release)
    }

    /// Runs `test` on a runtime whose own threads log here: a test beside it in the same
    /// process has a log of its own.
    fn run(&self, test: impl Future<Output = ()>) {
        let log = self.clone();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .on_thread_start(move || {
                let log = log.clone();
                let subscriber = tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .finish();
                // For as long as the thread lives.
                std::mem::forget(subscriber.set_default());
            })
            .build()
            .expect("a runtime")
            .block_on(test);
    }

    /// Opens a store in `dir` whose disk is short of room, and waits until one of its own
    /// tasks is held here.
    async fn hold_a_task(&self, dir: &TempDir) -> RaftStore {
        let store = open(&data(dir)).await.expect("open");
        let margin = store.safety().expect("safety").reserve_bytes / 2 * 3;
        fs::write(data(dir).join(FREE_BYTES), margin.to_string()).expect("the free space");
        // A compaction follows ten seconds of a short disk.
        wait_until_async_within("the task logs", Duration::from_secs(60), async || {
            self.reached.load(Ordering::SeqCst)
        })
        .await;
        store
    }
}

impl io::Write for HoldingLog {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        if String::from_utf8_lossy(line).contains(self.text) {
            self.reached.store(true, Ordering::SeqCst);
            // Ends with an error once the sender is gone. A blocking section hands the worker on:
            // this one may drive the timers, and then none fires while its thread is held.
            let _ = tokio::task::block_in_place(|| self.held.lock().expect("the hold").recv());
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the maintenance task logs in the middle of a round.
const MAINTENANCE: &str = "the store's disk is short of room";
/// What the compaction task logs at its end.
const COMPACTION: &str = "was compacted under disk pressure";

/// Stops a store while the task of its own that logs `text` is in the middle of its work,
/// drops the store and opens the directory again. With `cut_off`, the caller of a first stop
/// gave up while that stop waited for the task.
fn reopens_after_a_stop_during(text: &'static str, cut_off: bool) {
    let (log, release) = HoldingLog::new(text);
    log.run(async {
        let dir = TempDir::new("shutdown-task");
        let store = log.hold_a_task(&dir).await;
        if cut_off {
            // test-lint: allow deadline the stop waits for the held task however long this is
            tokio::time::timeout(Duration::from_secs(2), store.shutdown())
                .await
                .expect_err("the first stop waits for the task");
        }
        let mut stop = {
            let store = store.clone();
            tokio::spawn(async move { store.shutdown().await })
        };
        // test-lint: allow deadline a stop that waits for the task passes on any machine; only one that returns without it fails
        let early = tokio::time::timeout(Duration::from_secs(2), &mut stop).await;
        let mut release = Some(release);
        let stopped = match early {
            Ok(stopped) => stopped,
            Err(_waits_for_the_task) => {
                release = None;
                stop.await
            }
        };
        drop(store);
        let again = open(&data(&dir)).await;
        // Before the assertions: a runtime waits for its threads, also in a failed test.
        drop(release);
        stopped.expect("the stop").expect("a clean stop");
        let again = again.expect("the directory opens again");
        again.shutdown().await.expect("shutdown");
    });
}

#[test]
fn a_stop_during_a_maintenance_round_releases_the_directory() {
    reopens_after_a_stop_during(MAINTENANCE, false);
}

#[test]
fn a_stop_during_a_compaction_releases_the_directory() {
    reopens_after_a_stop_during(COMPACTION, false);
}

/// The next stop waits for the task the cut one waited for.
#[test]
fn a_stop_that_was_cut_off_at_a_task_is_finished_by_the_next() {
    reopens_after_a_stop_during(MAINTENANCE, true);
}

/// A task that does not end (a hung disk) does not hold the stop for good: the
/// stop ends and says so, first when it goes on without the task: a service manager may end
/// the process before the error.
#[test]
fn a_stop_that_waits_for_a_task_in_vain_says_so() {
    let (log, release) = HoldingLog::new(MAINTENANCE);
    log.run(async {
        let dir = TempDir::new("shutdown-hung-task");
        let store = log.hold_a_task(&dir).await;
        // The stop runs on this thread, which is none of the runtime's own.
        let said = dir.path().join("stop.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(fs::File::create(&said).expect("the log of the stop"))
            .finish();
        let guard = subscriber.set_default();
        let stopped = tokio::time::timeout(Duration::from_secs(60), store.shutdown()).await;
        drop(guard);
        // Before the assertions: a runtime waits for its threads, also in a failed test.
        drop(release);
        let said = fs::read_to_string(said).expect("the log of the stop");
        let (before, _) = said
            .split_once("the store's files were not released")
            .expect("the error");
        assert!(
            before.contains("a task of the store has not ended"),
            "{said}"
        );
        assert!(
            matches!(
                &stopped,
                Ok(Err(StoreError::Storage(message))) if message.contains("tasks: 1")
            ),
            "{stopped:?}"
        );
    });
}

/// On one thread nothing of the first stop has run when the second begins.
#[tokio::test]
async fn a_second_stop_waits_for_the_first() {
    let dir = TempDir::new("shutdown-second");
    let store = open(&data(&dir)).await.expect("open");
    {
        let mut first = std::pin::pin!(store.shutdown());
        assert!(poll!(&mut first).is_pending(), "the first stop has begun");
        let mut second = std::pin::pin!(store.shutdown());
        assert!(
            poll!(&mut second).is_pending(),
            "the second stop returned while the store was still open"
        );
        let (first, second) = tokio::join!(first, second);
        first.expect("the first stop");
        second.expect("the second stop");
    }
    drop(store);
    let again = open(&data(&dir)).await.expect("the directory opens again");
    again.shutdown().await.expect("shutdown");
}

/// A stop whose caller gave up (a timeout around it) is finished by the next one.
#[tokio::test]
async fn a_stop_that_was_cut_off_at_its_start_is_finished_by_the_next() {
    let dir = TempDir::new("shutdown-cut-off");
    let store = open(&data(&dir)).await.expect("open");
    {
        let mut first = std::pin::pin!(store.shutdown());
        assert!(poll!(&mut first).is_pending(), "the first stop has begun");
    }
    store.shutdown().await.expect("the next stop");
    drop(store);
    let again = open(&data(&dir)).await.expect("the directory opens again");
    again.shutdown().await.expect("shutdown");
}

/// A change stream the caller keeps holds the state file; the stop says so at the end of
/// its wait instead of answering that all is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_cannot_release_the_files_says_so() {
    let dir = TempDir::new("shutdown-held");
    let store = open(&data(&dir)).await.expect("open");
    let changes = store.watch(None, WatchFilter::all()).expect("a watch");
    let stopped = store.shutdown().await;
    assert!(
        matches!(&stopped, Err(StoreError::Storage(message)) if message.contains("still held")),
        "{stopped:?}"
    );
    drop(changes);
    drop(store);
    let again = open(&data(&dir)).await.expect("the directory opens again");
    again.shutdown().await.expect("shutdown");
}
