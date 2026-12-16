//! A write whose apply is held past the write timeout answers `Timeout`, and that answer
//! names an unknown outcome (`StoreError::outcome_unknown`).
//!
//! This file needs the predicate; it compiles once it exists.

use std::{fs, path::PathBuf, time::Duration};

use bytes::Bytes;
use tenko_core::{Principal, SystemComponent, TableName, Timestamp};
use tenko_store::{
    Store, StoreError, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
    test_hooks::HOLD_APPLY,
};

/// With the apply held and a write timeout of 1 s, `propose` answers `Timeout` and
/// `outcome_unknown` is true.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_write_answers_timeout_with_an_unknown_outcome() {
    let mut config = RaftStoreConfig::new(PathBuf::from("unused"));
    config.fsync_probe_samples = 0;
    // test-lint: allow deadline the store's write timeout under test, not a wait of the test
    config.write_timeout = Duration::from_secs(1);
    let store = RaftStore::open_temp(config).await.expect("open");
    let hold = store.config().data_dir.join(HOLD_APPLY);
    fs::write(&hold, b"").expect("hold the applies");
    let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Ipam), at);
    batch.put(
        TableName::from_static("ipam.held_rows"),
        b"r".to_vec(),
        Bytes::from_static(b"v"),
    );
    let outcome = tokio::time::timeout(Duration::from_secs(30), store.propose(batch)).await;
    let _ = fs::remove_file(&hold);
    let error = outcome
        .expect("an answer")
        .expect_err("held past the timeout");
    assert!(matches!(error, StoreError::Timeout), "{error:?}");
    assert!(error.outcome_unknown());
    store.shutdown().await.expect("shutdown");
}
