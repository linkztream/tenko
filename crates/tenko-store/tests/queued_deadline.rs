//! A queued batch's deadline on one Raft store: one deadline from the start of `propose`
//! covers the entry into the queue and the answer; a batch the coalescer has not claimed
//! when its deadline passes is withdrawn (`Timeout`, never applied); a claimed one is
//! waited for at most a settle time; and the close of the store hands over what is queued
//! and answers what it claimed.
//!
//! The store's test hooks act through files in its data directory
//! (`tenko_store::test_hooks`): `HOLD_APPLY` holds its applies, `STALL_LOG` holds its log
//! writes. With one entry in flight, a held entry keeps every later batch unclaimed. The
//! waits are on states (an entry appended or proposed, the queue depth, an answer); time is
//! only an upper bound, except where a row is about the deadline itself: there the test
//! sleeps past the deadline and says so.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures::FutureExt as _;
use tenko_core::{
    Principal, SystemComponent, TableName, Timestamp,
    codec::encode_key,
    testing::{TempDir, wait_until_async},
};
use tenko_store::{
    Committed, ReadConsistency, Store, StoreError, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
    test_hooks::{HOLD_APPLY, STALL_LOG},
};
use tokio::task::JoinHandle;

const ROWS: TableName = TableName::from_static("ipam.deadline_rows");
/// The settle time a waiter gives a claimed batch past its deadline (the contract's
/// proposal of 2 s).
const SETTLE: Duration = Duration::from_secs(2);
/// A guard against a hang only, far above every wait of these tests.
const WAIT: Duration = Duration::from_secs(30);
/// The store's write timeout in most rows: a value of the product under test, not a wait.
const SHORT: Duration = Duration::from_secs(1);
/// The store's write timeout where a row needs room between two of its deadlines.
const ROOMY: Duration = Duration::from_secs(4);
/// The channel between the proposers and the coalescer holds this many batches.
const CHANNEL: usize = 4_096;

fn put(n: u64) -> WriteBatch {
    let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Ipam), at);
    batch.put(ROWS, encode_key(&n), Bytes::from_static(b"v"));
    batch
}

/// One voter with `write_timeout` and one entry in flight, so that a held entry keeps
/// every later batch unclaimed.
fn config(data_dir: PathBuf, write_timeout: Duration) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(data_dir);
    config.fsync_probe_samples = 0;
    config.write_timeout = write_timeout;
    config.coalescer.max_inflight_entries = 1;
    config
}

async fn temp(write_timeout: Duration) -> RaftStore {
    RaftStore::open_temp(config(PathBuf::from("unused"), write_timeout))
        .await
        .expect("open")
}

fn data(dir: &Path) -> PathBuf {
    dir.join("data")
}

/// A test hook's file, removed when dropped: also when a test fails, since a held apply
/// would keep the runtime from closing.
struct Hook(PathBuf);

impl Hook {
    fn set(store: &RaftStore, name: &str) -> Self {
        let path = store.config().data_dir.join(name);
        fs::write(&path, b"").expect("set the hook");
        Self(path)
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

type Proposal = JoinHandle<Result<Committed, StoreError>>;

fn propose(store: &RaftStore, n: u64) -> Proposal {
    let store = store.clone();
    tokio::spawn(async move { store.propose(put(n)).await })
}

fn propose_background(store: &RaftStore, n: u64) -> Proposal {
    let store = store.clone();
    tokio::spawn(async move { store.propose_background(put(n)).await })
}

fn last_log_index(store: &RaftStore) -> u64 {
    store.raft().metrics().borrow().last_log_index.unwrap_or(0)
}

fn last_applied(store: &RaftStore) -> u64 {
    store
        .raft()
        .metrics()
        .borrow()
        .last_applied
        .map_or(0, |id| id.index)
}

/// Proposes batch `n` once the coalescer has handed it to Raft as an entry of its own
/// (claimed), and its entry is in the log unless the log writes are stalled.
async fn claimed(store: &RaftStore, n: u64, logged: bool) -> Proposal {
    let entries = store.engine_stats().entries_proposed;
    let index = last_log_index(store);
    let task = propose(store, n);
    wait_until_async("the batch is claimed", async || {
        store.engine_stats().entries_proposed > entries
            && (!logged || last_log_index(store) > index)
    })
    .await;
    task
}

/// Waits until at least `depth` batches wait unclaimed for the coalescer.
async fn queued(store: &RaftStore, depth: usize) {
    wait_until_async("the batches are queued", async || {
        store.coalescer_queue_depth() >= depth
    })
    .await;
}

async fn answer(task: Proposal, limit: Duration) -> Result<Committed, StoreError> {
    tokio::time::timeout(limit, task)
        .await
        .expect("an answer within the limit")
        .expect("the proposing task")
}

async fn present(store: &RaftStore, n: u64) -> bool {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    view.get(&ROWS, &encode_key(&n)).expect("get").is_some()
}

/// Waits until this store has applied every entry in its log.
async fn settled(store: &RaftStore) {
    wait_until_async("every entry is applied", async || {
        last_applied(store) >= last_log_index(store)
    })
    .await;
}

/// The store has begun its close: a new proposal is refused at once. A probe made before
/// the close may stay queued (its row is never looked at).
async fn closing(store: &RaftStore) {
    wait_until_async("the close has begun", async || {
        matches!(
            store.propose(put(u64::MAX)).now_or_never(),
            Some(Err(StoreError::ShuttingDown))
        )
    })
    .await;
}

/// Opens the store in `dir` again once the previous process's handles are gone.
async fn reopen(dir: &Path, write_timeout: Duration) -> RaftStore {
    wait_until_async("the store opens again", async || {
        RaftStore::open(config(data(dir), write_timeout)).await
    })
    .await
}

/// A batch that cannot enter the queue by its deadline is answered `Timeout`: today
/// the send into a full channel waits without a limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_that_cannot_enter_the_queue_by_its_deadline_times_out() {
    let write_timeout = SHORT;
    let store = temp(write_timeout).await;
    let held = Hook::set(&store, HOLD_APPLY);
    let first = claimed(&store, 0, true).await;
    // One batch waits in the coalescer for the entry in flight, the rest fill the channel.
    let fillers: Vec<Proposal> = (1..=CHANNEL as u64 + 1)
        .map(|n| propose(&store, n))
        .collect();
    queued(&store, CHANNEL).await;
    let probe = propose(&store, u64::MAX - 1);
    // The contract bounds the answer at 100 ms past the deadline; a loaded machine cannot
    // hold that, so this test asks for an answer at all, well past the deadline.
    let outcome = answer(probe, write_timeout + Duration::from_secs(10)).await;
    assert!(matches!(outcome, Err(StoreError::Timeout)), "{outcome:?}");
    drop(held);
    for task in fillers.into_iter().chain([first]) {
        let _ = answer(task, WAIT).await;
    }
    store.shutdown().await.expect("shutdown");
}

/// A batch still unclaimed at its deadline is withdrawn: after its `Timeout` and a later
/// `Ok`, it was never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unclaimed_batch_past_its_deadline_is_never_written() {
    let write_timeout = SHORT;
    let store = temp(write_timeout).await;
    let stalled = Hook::set(&store, STALL_LOG);
    let first = claimed(&store, 1, false).await;
    let late = propose(&store, 2);
    let outcome = answer(late, WAIT).await;
    assert!(matches!(outcome, Err(StoreError::Timeout)), "{outcome:?}");
    drop(stalled);
    let _ = answer(first, WAIT).await;
    answer(propose(&store, 3), WAIT)
        .await
        .expect("a later batch commits");
    settled(&store).await;
    assert!(
        !present(&store, 2).await,
        "a batch answered Timeout while unclaimed is never applied"
    );
    store.shutdown().await.expect("shutdown");
}

/// A claimed batch whose apply is released within the settle time after its deadline
/// is answered `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_batch_applied_within_the_settle_time_is_answered_ok() {
    let write_timeout = SHORT;
    let margin = Duration::from_millis(200);
    let store = temp(write_timeout).await;
    // The batch's deadline lies between its propose and its claim. A round whose claim or
    // release came too late to fall inside the settle time proves nothing (`Timeout` is
    // then allowed) and is tried again.
    for n in 1..=5 {
        let held = Hook::set(&store, HOLD_APPLY);
        let proposed = Instant::now();
        let task = claimed(&store, n, true).await;
        // This row is about the deadline: the apply is released past it, inside the settle
        // time. test-lint: allow sleep the row releases the apply past the batch's own deadline
        tokio::time::sleep_until((Instant::now() + write_timeout + margin).into()).await;
        drop(held);
        let inside = Instant::now() + margin < proposed + write_timeout + SETTLE;
        let outcome = answer(task, WAIT).await;
        if inside {
            assert!(outcome.is_ok(), "batch {n}: {outcome:?}");
            store.shutdown().await.expect("shutdown");
            return;
        }
    }
    panic!("no round released the apply inside the settle time: the machine is too slow");
}

/// A claimed batch whose apply stays held is answered `Timeout` by its deadline plus the
/// settle time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_batch_held_past_the_settle_time_is_answered_timeout() {
    let write_timeout = SHORT;
    let store = temp(write_timeout).await;
    let held = Hook::set(&store, HOLD_APPLY);
    let task = claimed(&store, 1, true).await;
    // The contract bounds it at deadline + settle + 100 ms; the limit here only proves
    // that the answer does not wait for the apply.
    let outcome = answer(task, write_timeout + SETTLE + Duration::from_secs(10)).await;
    assert!(matches!(outcome, Err(StoreError::Timeout)), "{outcome:?}");
    drop(held);
    store.shutdown().await.expect("shutdown");
}

/// The close hands over the batches queued and not claimed, foreground and background:
/// each is applied and its waiter gets `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_close_hands_over_the_queued_batches_and_answers_them_ok() {
    let dir = TempDir::new("deadline-close-queued");
    let write_timeout = Duration::from_secs(10);
    let store = RaftStore::open(config(data(dir.path()), write_timeout))
        .await
        .expect("open");
    let held = Hook::set(&store, HOLD_APPLY);
    let _first = claimed(&store, 1, true).await;
    let queued_batches = vec![
        (2, propose(&store, 2)),
        (3, propose_background(&store, 3)),
        (4, propose(&store, 4)),
    ];
    // One of them waits in the coalescer, the others in the channel.
    queued(&store, 2).await;
    let shutdown = {
        let store = store.clone();
        tokio::spawn(async move { store.shutdown().await })
    };
    closing(&store).await;
    drop(held);
    for (n, task) in queued_batches {
        let outcome = answer(task, WAIT).await;
        assert!(outcome.is_ok(), "batch {n}: {outcome:?}");
    }
    let _ = answer_shutdown(shutdown).await;
    drop(store);
    let store = reopen(dir.path(), write_timeout).await;
    for n in 2..=4 {
        assert!(present(&store, n).await, "batch {n} is applied");
    }
    store.shutdown().await.expect("shutdown");
}

async fn answer_shutdown(task: JoinHandle<Result<(), StoreError>>) -> Result<(), StoreError> {
    tokio::time::timeout(WAIT, task)
        .await
        .expect("the close ends")
        .expect("the closing task")
}

/// The close lets a claimed batch whose apply is under way finish: its waiter gets `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_close_answers_a_claimed_batch_that_applies_ok() {
    let store = temp(Duration::from_secs(10)).await;
    let held = Hook::set(&store, HOLD_APPLY);
    let task = claimed(&store, 1, true).await;
    let shutdown = {
        let store = store.clone();
        tokio::spawn(async move { store.shutdown().await })
    };
    closing(&store).await;
    drop(held);
    let outcome = answer(task, WAIT).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    let _ = answer_shutdown(shutdown).await;
}

/// With the apply held the close still ends, and the waiter of the claimed batch gets
/// `ShuttingDown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_close_with_the_apply_held_ends_and_answers_shutting_down() {
    let write_timeout = Duration::from_secs(10);
    let store = temp(write_timeout).await;
    let held = Hook::set(&store, HOLD_APPLY);
    let task = claimed(&store, 1, true).await;
    // Nothing is queued: the close waits for the claimed batch's answer at most 5 s (less
    // than `write_timeout`), then stops Raft, which answers the waiter, then waits up to
    // 10 s for the engine's tasks. The margins are for a loaded machine; the waiter's is
    // below the 5 s that a wait of the whole `write_timeout` would add.
    let started = Instant::now();
    let shutdown = {
        let store = store.clone();
        tokio::spawn(async move { store.shutdown().await })
    };
    let outcome = answer(task, WAIT).await;
    let answered = started.elapsed();
    let closed = tokio::time::timeout(WAIT, shutdown).await;
    let ended = started.elapsed();
    drop(held);
    assert!(
        matches!(outcome, Err(StoreError::ShuttingDown)),
        "{outcome:?}"
    );
    assert!(
        answered < Duration::from_secs(5 + 3),
        "the waiter is answered {answered:?} after the close began"
    );
    assert!(closed.is_ok(), "the close ends while the apply is held");
    assert!(
        ended < Duration::from_secs(5 + 10 + 5),
        "the close took {ended:?}"
    );
}

/// A queued batch whose own deadline passes during the close, with the
/// apply released within the close wait, is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_whose_deadline_passes_during_the_close_is_applied() {
    let dir = TempDir::new("deadline-close-passes");
    let write_timeout = ROOMY;
    let store = RaftStore::open(config(data(dir.path()), write_timeout))
        .await
        .expect("open");
    let held = Hook::set(&store, HOLD_APPLY);
    let first = claimed(&store, 1, true).await;
    let waiting = [propose(&store, 2), propose(&store, 3)];
    queued(&store, 1).await;
    // Both queued batches started before this instant: their deadlines lie before
    // `queued_at + write_timeout`. The close begins well before they pass.
    let queued_at = Instant::now();
    // test-lint: allow sleep the close must begin well before the queued batches' deadlines pass
    tokio::time::sleep_until((queued_at + Duration::from_secs(2)).into()).await;
    let shutdown = {
        let store = store.clone();
        tokio::spawn(async move { store.shutdown().await })
    };
    closing(&store).await;
    // Past the queued batches' deadlines, inside the close wait (it ends at the close's
    // start + write_timeout). test-lint: allow sleep the row releases the apply past the batches' own deadlines
    tokio::time::sleep_until((queued_at + write_timeout + Duration::from_millis(300)).into()).await;
    drop(held);
    let _ = answer_shutdown(shutdown).await;
    for task in waiting.into_iter().chain([first]) {
        let _ = answer(task, WAIT).await;
    }
    drop(store);
    let store = reopen(dir.path(), write_timeout).await;
    assert!(present(&store, 2).await, "batch 2 is applied");
    assert!(present(&store, 3).await, "batch 3 is applied");
    store.shutdown().await.expect("shutdown");
}

/// With the apply held past the close wait, the batches still unclaimed
/// are answered `ShuttingDown` and are not applied after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unclaimed_batches_at_the_end_of_the_close_wait_are_never_applied() {
    let dir = TempDir::new("deadline-close-held");
    let write_timeout = SHORT;
    let store = RaftStore::open(config(data(dir.path()), write_timeout))
        .await
        .expect("open");
    let held = Hook::set(&store, HOLD_APPLY);
    let first = claimed(&store, 1, true).await;
    let waiting = [(2, propose(&store, 2)), (3, propose(&store, 3))];
    queued(&store, 1).await;
    let closed = tokio::time::timeout(WAIT, store.shutdown()).await;
    let mut outcomes = Vec::new();
    for (n, task) in waiting {
        outcomes.push((n, answer(task, WAIT).await));
    }
    drop(held);
    let _ = answer(first, WAIT).await;
    assert!(closed.is_ok(), "the close ends while the apply is held");
    for (n, outcome) in &outcomes {
        assert!(
            matches!(outcome, Err(StoreError::ShuttingDown)),
            "batch {n}: {outcome:?}"
        );
    }
    drop(store);
    let store = reopen(dir.path(), write_timeout).await;
    settled(&store).await;
    assert!(!present(&store, 2).await, "batch 2 is never applied");
    assert!(!present(&store, 3).await, "batch 3 is never applied");
    store.shutdown().await.expect("shutdown");
}

/// The deadline against the pack, 10 000 rounds: no batch answered `Timeout` before its
/// deadline plus the settle time (so not claimed) is ever applied. Four proposers keep the
/// single entry in flight busy, so that deadlines fall before, at and after the pack. A
/// `Timeout` that came later is a claimed batch whose entry took longer than the settle
/// time; its outcome is unknown, so it may be applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_batch_answered_timeout_is_ever_applied() {
    const PROPOSERS: usize = 4;
    const ROUNDS: u64 = 10_000;
    // test-lint: allow deadline the store's write timeout under test, not a wait
    let write_timeout = Duration::from_millis(2);
    let store = temp(write_timeout).await;
    let proposers: Vec<JoinHandle<Vec<u64>>> = (0..PROPOSERS as u64)
        .map(|proposer| {
            let store = store.clone();
            tokio::spawn(async move {
                let mut timed_out = Vec::new();
                for n in (proposer..ROUNDS).step_by(PROPOSERS) {
                    let started = Instant::now();
                    match store.propose(put(n)).await {
                        Err(StoreError::Timeout) if started.elapsed() < write_timeout + SETTLE => {
                            timed_out.push(n);
                        }
                        Err(StoreError::Timeout) | Ok(_) => {}
                        Err(error) => panic!("batch {n}: {error}"),
                    }
                }
                timed_out
            })
        })
        .collect();
    let mut timed_out = Vec::new();
    for proposer in proposers {
        timed_out.extend(
            tokio::time::timeout(Duration::from_secs(300), proposer)
                .await
                .expect("the rounds end")
                .expect("a proposer"),
        );
    }
    // Nothing stays queued to be packed later, and every entry is applied.
    wait_until_async("the queue is empty", async || {
        store.coalescer_queue_depth() == 0
    })
    .await;
    settled(&store).await;
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let applied: Vec<u64> = timed_out
        .iter()
        .copied()
        .filter(|n| view.get(&ROWS, &encode_key(n)).expect("get").is_some())
        .collect();
    drop(view);
    assert!(
        !timed_out.is_empty(),
        "no batch was withdrawn at its deadline"
    );
    assert!(
        applied.is_empty(),
        "{} of {} batches answered Timeout were applied, first {:?}",
        applied.len(),
        timed_out.len(),
        applied.first()
    );
    store.shutdown().await.expect("shutdown");
}
