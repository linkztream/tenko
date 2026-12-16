//! The mark of the write that disables an account, from the side of whoever holds the store's
//! public interface and tries to write with it below the reserve: a marked batch passes down
//! to the floor only while it holds at most 4 KiB, no delete and one audit draft of at most
//! 1 KiB; anything else is refused with 507 and writes nothing. A follower does not pass the
//! mark on, so a marked batch sent to it below the margin is refused too.
//!
//! The free space comes from the test hook `FREE_BYTES`, so no disk is filled.

use std::fs;

use bytes::Bytes;
use tenko_core::{
    Principal, SystemComponent, TableName, Timestamp,
    audit::{AuditAction, AuditDraft},
    codec::{encode_key, to_cbor},
    testing::wait_until_async,
};
use tenko_store::{
    KeyRange, Pressure, ReadConsistency, SignIn, Store, StoreError, WriteBatch,
    api::DISK_FLOOR_BYTES,
    raft::{RaftStore, RaftStoreConfig, fixture::InProcessCluster, network::ForwardError},
    test_hooks::FREE_BYTES,
    testing::ConformanceConfig,
};

const ROWS: TableName = TableName::from_static("auth.disable_mark_rows");
const DISABLE: AuditAction = AuditAction::from_static("auth.user.update");
/// The payload line of a marked batch.
const LINE: usize = 4096;
/// The line of its one audit draft.
const DRAFT_LINE: usize = 1024;

fn at() -> Timestamp {
    Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp")
}

fn plain() -> WriteBatch {
    WriteBatch::new(Principal::system(SystemComponent::Auth), at())
}

/// A draft whose CBOR form takes `bytes`.
fn draft(bytes: usize) -> AuditDraft {
    let mut draft = AuditDraft::success(DISABLE, Vec::new());
    draft
        .details
        .context
        .insert("pad".to_owned(), String::new());
    let base = to_cbor(&draft).expect("encoded").len();
    let mut pad = bytes.saturating_sub(base);
    loop {
        draft
            .details
            .context
            .insert("pad".to_owned(), "x".repeat(pad));
        let size = to_cbor(&draft).expect("encoded").len();
        match size.cmp(&bytes) {
            std::cmp::Ordering::Equal => return draft,
            std::cmp::Ordering::Greater => pad -= 1,
            std::cmp::Ordering::Less => pad += 1,
        }
    }
}

/// A marked batch with one row and the drafts, padded to `payload` bytes.
#[allow(
    clippy::disallowed_methods,
    reason = "a caller that tries the mark of the disable from outside"
)]
fn marked(key: u64, drafts: Vec<AuditDraft>, payload: usize) -> WriteBatch {
    let mut batch = plain();
    for draft in drafts {
        batch.audit(draft);
    }
    batch.put(ROWS, encode_key(&key), Bytes::new());
    let pad = payload - batch.payload_size();
    batch.mutations.clear();
    batch.put(ROWS, encode_key(&key), vec![0_u8; pad]);
    batch.mark_access_removal();
    assert_eq!(batch.payload_size(), payload);
    assert_eq!(batch.sign_in(), Some(SignIn::Removal));
    batch
}

async fn single() -> RaftStore {
    let mut config = RaftStoreConfig::new("unused");
    config.fsync_probe_samples = 0;
    RaftStore::open_temp(config).await.expect("open")
}

async fn free_space(store: &RaftStore, free: u64, pressure: Pressure) {
    let file = store.config().data_dir.join(FREE_BYTES);
    fs::write(file, free.to_string()).expect("the free space");
    wait_until_async("the store reads its free space", async || {
        let safety = store.safety().expect("safety");
        safety.free_bytes == free && safety.pressure == pressure
    })
    .await;
}

async fn stored(store: &RaftStore) -> usize {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.scan(&ROWS, KeyRange::all(), 10_000, false)
        .expect("rows")
        .len()
}

fn refused(result: Result<tenko_store::Committed, StoreError>, what: &str) -> u64 {
    match result {
        Err(StoreError::DiskReserve { needed, .. }) => needed,
        other => panic!("{what}: expected 507, got {other:?}"),
    }
}

/// Below the reserve, the mark lets through exactly the small, delete-free, one-draft batch
/// it was made for. Every way to stretch it is refused whole: one byte over 4 KiB, a delete,
/// a second draft, a draft one byte over 1 KiB, a free space under the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_reserve_the_mark_passes_only_the_small_batch_it_was_made_for() {
    let store = single().await;
    store
        .propose({
            let mut batch = plain();
            batch.put(ROWS, encode_key(&0_u64), Bytes::from_static(b"to delete"));
            batch
        })
        .await
        .expect("a row with room");
    free_space(&store, DISK_FLOOR_BYTES + 1024 * 1024, Pressure::Reserve).await;
    let before = stored(&store).await;

    let over = store.propose(marked(1, vec![draft(400)], LINE + 1)).await;
    refused(over, "4 KiB and one byte");
    let mut with_delete = marked(2, vec![draft(400)], LINE - 64);
    with_delete.delete(ROWS, encode_key(&0_u64));
    refused(store.propose(with_delete).await, "a delete");
    refused(
        store
            .propose(marked(3, vec![draft(300), draft(300)], 2048))
            .await,
        "two drafts",
    );
    refused(
        store
            .propose(marked(4, vec![draft(DRAFT_LINE + 1)], 2048))
            .await,
        "a draft of 1 KiB and one byte",
    );
    assert_eq!(stored(&store).await, before, "nothing refused was written");

    store
        .propose(marked(6, vec![draft(DRAFT_LINE)], LINE))
        .await
        .expect("4 KiB exactly with a 1 KiB draft passes below the reserve");
    assert_eq!(stored(&store).await, before + 1);

    free_space(&store, DISK_FLOOR_BYTES - 1, Pressure::Reserve).await;
    let needed = refused(
        store.propose(marked(7, vec![draft(400)], 1024)).await,
        "under the floor",
    );
    assert_eq!(needed, DISK_FLOOR_BYTES, "507 names the floor");
    assert_eq!(stored(&store).await, before + 1);
    store.shutdown().await.expect("shutdown");
}

/// The mark is not a way past the guard from another member: a marked batch proposed on a
/// follower below the margin answers 507, and a leader that is handed the mark beside a
/// forwarded batch ignores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_marked_batch_sent_to_a_follower_below_the_margin_is_refused() {
    let cluster = InProcessCluster::start_with(3, &ConformanceConfig::default(), |config| {
        config.fsync_probe_samples = 0;
    })
    .await;
    let leader = cluster.wait_for_leader().await;
    let follower = cluster.a_follower().await;
    for member in [&leader, &follower] {
        let margin = member.safety().expect("safety").reserve_bytes / 2 * 3;
        free_space(member, margin, Pressure::Margin).await;
    }
    let small = || marked(10, vec![draft(400)], 1024);
    let on_the_leader = leader.propose(small()).await;
    assert!(on_the_leader.is_ok(), "the leader's own: {on_the_leader:?}");

    refused(follower.propose(small()).await, "forwarded from a follower");
    let handed = leader
        .accept_forwarded(
            to_cbor(&small()).expect("encoded"),
            Some(SignIn::Removal),
            &[],
        )
        .await
        .expect_err("a mark from a peer");
    assert!(
        matches!(handed, ForwardError::Store(StoreError::DiskReserve { .. })),
        "{handed:?}"
    );
    cluster.shutdown().await;
}
