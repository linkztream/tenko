use std::sync::Arc;

use sha2::Digest as _;
use tenko_api::dto::backup::{BackupOutcome, BackupReason, BackupSettingsUpdate};
use tenko_core::{NodeId, RequestCtx, SystemComponent, Timestamp};
use tenko_jobs::{EngineConfig, JobEngine};
use tenko_store::{
    ReadConsistency,
    raft::{RaftStore, RaftStoreConfig},
};
use tenko_vault::{KekProtection, KekProvider, KekRing, StoreVault, kek::LocalKek};
use zeroize::Zeroizing;

use super::*;
use crate::backup::keys::BackupKey;

struct Fixture {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    store: RaftStore,
    service: Arc<BackupService>,
}

async fn fixture() -> Fixture {
    fixture_with(|store| store).await
}

/// As [`fixture`], with the job engine writing through `engine_store` over the store.
async fn fixture_with(engine_store: impl FnOnce(Arc<dyn Store>) -> Arc<dyn Store>) -> Fixture {
    let dir = tempfile::tempdir().expect("dir");
    let data_dir = dir.path().join("data");
    let mut config = RaftStoreConfig::new(data_dir.join("store"));
    config.fsync_probe_samples = 0;
    let store = RaftStore::open(config).await.expect("store");
    let kek: Arc<dyn KekProvider> = Arc::new(
        LocalKek::new(
            "mem-00000001",
            KekProtection::Memory,
            &Zeroizing::new([3; 32]),
        )
        .expect("kek"),
    );
    let ring = KekRing::from_generations([kek]).expect("ring");
    let shared: Arc<dyn Store> = Arc::new(store.clone());
    let vault = Arc::new(
        StoreVault::open(Arc::clone(&shared), ring)
            .await
            .expect("vault"),
    );
    let engine = JobEngine::new(engine_store(shared), EngineConfig::default());
    let service = BackupService::new(
        store.clone(),
        vault,
        &engine,
        Config {
            node: NodeId(1),
            data_dir: data_dir.clone(),
            host_target: data_dir.join("backups"),
            tls: None,
            config_file: None,
            kdf: KdfParams {
                memory_kib: 19_456,
                passes: 1,
                lanes: 1,
            },
        },
    );
    Fixture {
        _dir: dir,
        data_dir,
        store,
        service,
    }
}

fn ctx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Backup)
}

fn update(enabled: bool, recipient: Option<String>) -> BackupSettingsUpdate {
    BackupSettingsUpdate {
        enabled,
        interval_hours: 24,
        keep: 1,
        target_dir: None,
        recipient,
        include_config: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_are_validated_stored_and_audited() {
    let fixture = fixture().await;
    let status = fixture.service.status_view().await.expect("status");
    assert!(!status.settings.enabled);
    assert_eq!(status.settings.revision, None);
    assert_eq!(status.recent.len(), 0);
    assert!(status.settings.effective_target_dir.ends_with("backups"));

    let refused = fixture
        .service
        .store_settings(&ctx(), update(true, None), None)
        .await
        .expect_err("a schedule without a recipient");
    assert_eq!(refused.code, "backup.key.missing");
    for bad in [
        BackupSettingsUpdate {
            interval_hours: 0,
            ..update(false, None)
        },
        BackupSettingsUpdate {
            keep: 366,
            ..update(false, None)
        },
        BackupSettingsUpdate {
            target_dir: Some("relative/dir".to_owned()),
            ..update(false, None)
        },
    ] {
        let error = fixture
            .service
            .store_settings(&ctx(), bad, None)
            .await
            .expect_err("invalid");
        assert_eq!(error.code, "backup.settings.invalid");
    }
    let invalid = fixture
        .service
        .store_settings(&ctx(), update(false, Some("tkbr1:nope".to_owned())), None)
        .await
        .expect_err("recipient");
    assert_eq!(invalid.code, "backup.key.invalid");

    let key = BackupKey::generate().expect("key");
    let stored = fixture
        .service
        .store_settings(
            &ctx(),
            update(true, Some(key.recipient().to_string())),
            None,
        )
        .await
        .expect("stored");
    let revision = stored.revision.expect("revision");
    let stale = fixture
        .service
        .store_settings(
            &ctx(),
            update(false, None),
            Some(tenko_core::Revision(revision.0 - 1)),
        )
        .await
        .expect_err("stale");
    assert_eq!(stale.code, "sys.store.precondition_failed");
    let view = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let audited = view
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            100,
            true,
        )
        .expect("audit")
        .into_iter()
        .any(|(_, record, _)| record.draft.action == actions::SETTINGS);
    assert!(audited);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_through_the_api_is_written_recorded_and_listed() {
    let fixture = fixture().await;
    let none = fixture
        .service
        .run(&ctx(), RunReason::Manual, None, None, None)
        .await
        .expect_err("no key");
    assert_eq!(none.code, "backup.key.missing");
    let weak = fixture
        .service
        .run(
            &ctx(),
            RunReason::Manual,
            None,
            Some(Zeroizing::new("short".to_owned())),
            None,
        )
        .await
        .expect_err("weak");
    assert_eq!(weak.code, "backup.passphrase.weak");

    let run = fixture
        .service
        .run(
            &ctx(),
            RunReason::Manual,
            None,
            Some(Zeroizing::new("a long backup passphrase".to_owned())),
            None,
        )
        .await
        .expect("backup");
    assert_eq!(run.outcome, BackupOutcome::Succeeded);
    assert_eq!(run.reason, BackupReason::Manual);
    assert_eq!(run.slots, ["passphrase"]);
    assert!(run.job.is_some());
    let file = fixture
        .data_dir
        .join("backups")
        .join(run.file.as_deref().expect("file"));
    assert!(file.is_file());

    let status = fixture.service.status_view().await.expect("status");
    let last = status.last_good.expect("last good");
    assert_eq!(last.id, run.id);
    assert_eq!(last.job, run.job);
    assert!(status.last_failed.is_none());
    assert!(status.age_seconds.is_some());
    let (summary, warnings) = fixture.service.summary_view().await;
    assert!(summary.expect("summary").last_good_at.is_some());
    assert_eq!(warnings.len(), 0, "{warnings:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_before_an_update_is_recorded_with_its_version() {
    use crate::upgrade::updates::Backups as _;

    let fixture = fixture().await;
    let before = fixture.service.readiness().await.expect("readiness");
    assert_eq!(before.age_seconds, None);
    assert!(!before.recipient);
    let version: ReleaseVersion = "0.8.0".parse().expect("version");
    let none = fixture
        .service
        .run_before_update(&ctx(), &version)
        .await
        .expect_err("no recipient");
    assert_eq!(none.code, "backup.key.missing");

    let key = BackupKey::generate().expect("key");
    fixture
        .service
        .store_settings(
            &ctx(),
            update(false, Some(key.recipient().to_string())),
            None,
        )
        .await
        .expect("settings");
    let run = fixture
        .service
        .run_before_update(&ctx(), &version)
        .await
        .expect("backup");
    assert_eq!(run.reason, BackupReason::BeforeUpdate);
    assert_eq!(run.before_update, Some(version));
    assert_eq!(run.slots, ["recipient"]);
    let after = fixture.service.readiness().await.expect("readiness");
    assert!(after.recipient);
    assert!(after.age_seconds.is_some_and(|age| age < 60));

    let view = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let audited = view
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            100,
            true,
        )
        .expect("audit")
        .into_iter()
        .find(|(_, record, _)| record.draft.action == actions::CREATE)
        .expect("the backup's audit record");
    let context = &audited.1.draft.details.context;
    assert_eq!(
        context.get("reason").map(String::as_str),
        Some("before_update")
    );
    assert_eq!(
        context.get("before_update").map(String::as_str),
        Some("0.8.0")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_has_no_age_for_an_update_while_the_clock_may_not_issue() {
    use crate::upgrade::updates::Backups as _;
    use tenko_core::clock::{Held, Reason, Release, testing};

    let fixture = fixture().await;
    let key = BackupKey::generate().expect("key");
    fixture
        .service
        .store_settings(
            &ctx(),
            update(false, Some(key.recipient().to_string())),
            None,
        )
        .await
        .expect("settings");
    let version: ReleaseVersion = "0.8.0".parse().expect("version");
    fixture
        .service
        .run_before_update(&ctx(), &version)
        .await
        .expect("backup");
    let back = || Held {
        reason: Reason::Jump,
        jump_ms: -43_200_000,
        since: Timestamp::UNIX_EPOCH,
        release: Release::Person,
        until: None,
    };
    // Held, and after a step back whose wait ended but whose issuing is still held.
    let holds: [fn(Held) -> testing::Override; 2] = [testing::hold, testing::hold_issuing];
    for start in holds {
        let held = start(back());
        let readiness = fixture.service.readiness().await.expect("readiness");
        assert_eq!(readiness.age_seconds, None);
        drop(held);
    }
    let readiness = fixture.service.readiness().await.expect("readiness");
    assert!(readiness.age_seconds.is_some());
}

/// The store beneath, answering every write with `Timeout` without proposing it while
/// `refuse` holds: an outcome the caller cannot know.
struct TimingOut {
    inner: Arc<dyn Store>,
    refuse: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl Store for TimingOut {
    async fn propose(
        &self,
        batch: tenko_store::WriteBatch,
    ) -> Result<tenko_store::Committed, StoreError> {
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Timeout);
        }
        self.inner.propose(batch).await
    }

    async fn read(
        &self,
        consistency: ReadConsistency,
    ) -> Result<Arc<dyn tenko_store::ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<tenko_core::Revision>,
        filter: tenko_store::WatchFilter,
    ) -> Result<tenko_store::ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn tenko_store::DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> tenko_store::StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_whose_record_write_timed_out_keeps_its_file() {
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fixture = fixture_with(|inner| {
        Arc::new(TimingOut {
            inner,
            refuse: Arc::clone(&refuse),
        })
    })
    .await;
    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = fixture
        .service
        .run(
            &ctx(),
            RunReason::Manual,
            None,
            Some(Zeroizing::new("a long backup passphrase".to_owned())),
            None,
        )
        .await
        .expect_err("the record timed out");
    assert_eq!(error.code, StoreError::TIMEOUT, "{error:?}");
    // The record may still land: the file it would name stays, and the answer names it.
    let files: Vec<String> = std::fs::read_dir(fixture.data_dir.join("backups"))
        .expect("backups")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(error.detail.contains(&files[0]), "{error:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_backup_is_recorded_and_warned_about() {
    let fixture = fixture().await;
    // The target directory is a file.
    let blocker = fixture.data_dir.join("not-a-dir");
    std::fs::write(&blocker, b"x").expect("file");
    let key = BackupKey::generate().expect("key");
    let mut settings = update(false, Some(key.recipient().to_string()));
    settings.target_dir = Some(blocker.display().to_string());
    fixture
        .service
        .store_settings(&ctx(), settings, None)
        .await
        .expect("settings");
    let error = fixture
        .service
        .run(&ctx(), RunReason::Manual, None, None, None)
        .await
        .expect_err("fails");
    assert_eq!(error.code, "backup.io");
    let status = fixture.service.status_view().await.expect("status");
    let failed = status.last_failed.expect("failed");
    assert_eq!(failed.outcome, BackupOutcome::Failed);
    assert_eq!(failed.error.expect("error").code, "backup.io");
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.code == "backup.failed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_schedule_writes_when_due_and_keeps_the_newest_files() {
    let fixture = fixture().await;
    let key = BackupKey::generate().expect("key");
    fixture
        .service
        .tick(1)
        .await
        .expect("nothing to do without settings");
    fixture
        .service
        .store_settings(
            &ctx(),
            update(true, Some(key.recipient().to_string())),
            None,
        )
        .await
        .expect("settings");
    let epoch = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view")
        .counter(&LEADER_EPOCH)
        .expect("epoch");
    fixture.service.tick(epoch).await.expect("tick");
    let status = fixture.service.status_view().await.expect("status");
    let first = status.last_good.expect("scheduled backup");
    assert_eq!(first.reason, BackupReason::Scheduled);
    assert_eq!(first.slots, ["recipient"]);
    assert!(status.next_due_at.expect("due") > Timestamp::now());
    fixture.service.tick(epoch).await.expect("tick");
    assert_eq!(
        fixture
            .service
            .status_view()
            .await
            .expect("status")
            .recent
            .len(),
        1,
        "not due again"
    );

    // A deposed leader's record is refused by the fence, and its file removed.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let stale = fixture
        .service
        .run(&ctx(), RunReason::Scheduled, None, None, Some(epoch + 1))
        .await;
    assert!(stale.is_err());
    assert_eq!(
        std::fs::read_dir(fixture.data_dir.join("backups"))
            .expect("dir")
            .count(),
        1
    );

    // The keep count (1) removes the older file after the next scheduled backup.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let written = fixture
        .service
        .run(&ctx(), RunReason::Manual, None, None, None)
        .await
        .expect("manual")
        .file
        .expect("file");
    let dir = fixture.data_dir.join("backups");
    let removed = BackupService::prune(&dir, 1, &written);
    assert_eq!(removed.len(), 1);
    assert!(create::is_backup_name(&removed[0]), "{removed:?}");
    fixture.service.record_prune(&dir, 1, &removed, 0).await;
    let left: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|entry| create::is_backup_name(&entry.file_name().to_string_lossy()))
        .collect();
    assert_eq!(left.len(), 1);
}

fn notice() -> restore::Notice {
    restore::Notice {
        restored_at: Timestamp::now(),
        backup_created_at: Timestamp::now(),
        file: "tenko-backup-20261011T080000Z-n1.tkbk".to_owned(),
        archive_id: "0f".repeat(16),
        sha256: "ab".repeat(32),
        source_node: 2,
        source_voters: vec![1, 2, 3],
        revision: 41,
        tenko_version: "0.0.1".to_owned(),
    }
}

/// The newest audit record of `action` with its context.
async fn last_audit(
    store: &RaftStore,
    action: &str,
) -> Option<std::collections::BTreeMap<String, String>> {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let records = view
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            1_000,
            true,
        )
        .expect("scan");
    records.into_iter().find_map(|(_, record, _)| {
        (record.draft.action.as_str() == action).then(|| record.draft.details.context.clone())
    })
}

/// The notice file of a recorded restore that could not be removed (it comes back here) is
/// the same restore: it is not recorded a second time, and the file goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notice_file_left_after_the_record_does_not_record_the_restore_twice() {
    let fixture = fixture().await;
    let path = fixture.data_dir.join(restore::NOTICE_FILE);
    let bytes = serde_json::to_vec(&notice()).expect("json");
    std::fs::write(&path, &bytes).expect("notice");
    fixture
        .service
        .record_restore()
        .await
        .expect("record")
        .expect("some");
    std::fs::write(&path, &bytes).expect("the file that stayed");
    let again = fixture.service.record_restore().await.expect("again");
    assert_eq!(again, None);
    assert!(!path.exists());
    let restores = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view")
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            1_000,
            true,
        )
        .expect("scan")
        .into_iter()
        .filter(|(_, record, _)| record.draft.action.as_str() == "sys.backup.restore")
        .count();
    assert_eq!(restores, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_is_recorded_once_and_shown_until_the_next_backup() {
    let fixture = fixture().await;
    let notice = notice();
    std::fs::write(
        fixture.data_dir.join(restore::NOTICE_FILE),
        serde_json::to_vec(&notice).expect("json"),
    )
    .expect("notice");
    let record = fixture
        .service
        .record_restore()
        .await
        .expect("record")
        .expect("some");
    assert_eq!(record.source_node, 2);
    assert!(!fixture.data_dir.join(restore::NOTICE_FILE).exists());
    let context = last_audit(&fixture.store, "sys.backup.restore")
        .await
        .expect("audited");
    assert_eq!(context.get("archive_id"), Some(&notice.archive_id));
    assert_eq!(context.get("sha256"), Some(&notice.sha256));
    assert_eq!(context.get("notice").map(String::as_str), Some("file_only"));
    assert!(
        fixture
            .service
            .record_restore()
            .await
            .expect("again")
            .is_none()
    );
    let status = fixture.service.status_view().await.expect("status");
    assert_eq!(status.restored.expect("restored").revision.0, 41);
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.code == "backup.restored")
    );

    fixture
        .service
        .run(
            &ctx(),
            RunReason::Manual,
            None,
            Some(Zeroizing::new("a long backup passphrase".to_owned())),
            None,
        )
        .await
        .expect("backup");
    let status = fixture.service.status_view().await.expect("status");
    assert!(status.restored.is_none());
}

#[test]
fn standard_and_hardened_warn_after_seven_days() {
    let now = Timestamp::now();
    let old = Timestamp(now.0 - time::Duration::days(8));
    let recent = Timestamp(now.0 - time::Duration::days(2));
    let run = |at: Timestamp| BackupRun {
        reason: RunReason::Scheduled,
        before_update: None,
        node: 1,
        target_dir: "/srv/backup".to_owned(),
        file: Some("tenko-backup-x.tkbk".to_owned()),
        bytes: Some(1),
        revision: Some(1),
        slots: vec!["recipient".to_owned()],
        started_at: at,
        finished_at: at,
        by: "system".to_owned(),
        job: None,
        error: None,
    };
    let codes = |profile, setup, good: Option<&BackupRun>| {
        warnings(profile, setup, good, None, None, now)
            .into_iter()
            .map(|warning| warning.code)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        codes(Some(Profile::Standard), Some(old), None),
        ["backup.stale"]
    );
    assert_eq!(
        codes(Some(Profile::Hardened), None, Some(&run(old))),
        ["backup.stale"]
    );
    assert_eq!(codes(Some(Profile::Home), Some(old), None).len(), 0);
    assert_eq!(codes(Some(Profile::Standard), Some(recent), None).len(), 0);
    assert_eq!(
        codes(Some(Profile::Standard), Some(old), Some(&run(recent))).len(),
        0
    );
}

#[test]
fn a_failed_scheduled_backup_is_retried_after_an_hour() {
    let now = Timestamp::now();
    let mut failed = BackupRun {
        reason: RunReason::Scheduled,
        before_update: None,
        node: 1,
        target_dir: "/srv/backup".to_owned(),
        file: None,
        bytes: None,
        revision: None,
        slots: Vec::new(),
        started_at: now,
        finished_at: Timestamp(now.0 - time::Duration::minutes(10)),
        by: "system".to_owned(),
        job: None,
        error: Some(RunError {
            code: "backup.io".to_owned(),
            detail: "disk full".to_owned(),
        }),
    };
    let due = next_due(&[(Uuid::now_v7(), failed.clone())], 24, now);
    assert_eq!(due, add_hours(failed.finished_at, 1));
    failed.finished_at = Timestamp(now.0 - time::Duration::hours(2));
    assert_eq!(next_due(&[(Uuid::now_v7(), failed)], 24, now), now);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_step_back_one_scheduled_backup_runs_and_the_schedule_follows_it() {
    use crate::upgrade::updates::Backups as _;
    use tenko_store::Store as _;

    let fixture = fixture().await;
    let key = BackupKey::generate().expect("key");
    fixture
        .service
        .store_settings(
            &ctx(),
            update(true, Some(key.recipient().to_string())),
            None,
        )
        .await
        .expect("settings");
    // A good scheduled backup recorded a day ahead: before the clock stepped back a day.
    let ahead = add_hours(Timestamp::now(), 24);
    let before_the_step = BackupRun {
        reason: RunReason::Scheduled,
        before_update: None,
        node: 1,
        target_dir: "/srv/backup".to_owned(),
        file: Some("tenko-backup-20261013T080000Z-n1.tkbk".to_owned()),
        bytes: None,
        revision: None,
        slots: Vec::new(),
        started_at: ahead,
        finished_at: ahead,
        by: "system".to_owned(),
        job: None,
        error: None,
    };
    let mut batch = WriteBatch::for_request(&ctx());
    batch
        .put_typed(&tables::RUNS, &Uuid::now_v7(), &before_the_step)
        .expect("put");
    fixture.store.propose(batch).await.expect("write");
    let readiness = fixture.service.readiness().await.expect("readiness");
    assert_eq!(readiness.age_seconds, None, "no age from before the step");

    let epoch = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view")
        .counter(&LEADER_EPOCH)
        .expect("epoch");
    fixture.service.tick(epoch).await.expect("tick");
    let first = fixture.service.status_view().await.expect("status");
    assert_eq!(first.recent.len(), 2, "one backup ran at once");
    fixture.service.tick(epoch).await.expect("tick");
    let second = fixture.service.status_view().await.expect("status");
    assert_eq!(second.recent.len(), 2, "and the next one is not due");
    assert_eq!(
        first.next_due_at, second.next_due_at,
        "stable between looks"
    );
}

#[tokio::test]
async fn run_records_are_read_and_pruned_in_the_order_written_whatever_their_ids() {
    use tenko_store::{ReadViewExt as _, Store as _};
    let store = tenko_store::MemStore::default();
    let run = BackupRun {
        reason: RunReason::Scheduled,
        before_update: None,
        node: 1,
        target_dir: "/srv/backup".to_owned(),
        file: Some("tenko-backup-20261013T080000Z-n1.tkbk".to_owned()),
        bytes: None,
        revision: None,
        slots: Vec::new(),
        started_at: Timestamp::UNIX_EPOCH,
        finished_at: Timestamp::UNIX_EPOCH,
        by: "system".to_owned(),
        job: None,
        error: None,
    };
    // Written across steps of the clock: the first and the last written sort neither first
    // nor last by id.
    let count = u128::try_from(crate::backup::model::KEEP_RUNS).expect("count");
    let ids: Vec<Uuid> = [500, 1_000]
        .into_iter()
        .chain(1..count - 1)
        .map(Uuid::from_u128)
        .collect();
    for id in &ids {
        let mut batch = WriteBatch::for_request(&ctx());
        batch.put_typed(&tables::RUNS, id, &run).expect("put");
        store.propose(batch).await.expect("write");
    }
    let recent = recent_runs(
        store
            .read(ReadConsistency::Local)
            .await
            .expect("view")
            .as_ref(),
    )
    .expect("recent");
    assert_eq!(recent.first().map(|(id, _)| *id), ids.last().copied());
    let mut batch = WriteBatch::for_request(&ctx());
    purge_runs(
        store
            .read(ReadConsistency::Local)
            .await
            .expect("view")
            .as_ref(),
        &mut batch,
    );
    store.propose(batch).await.expect("purge");
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let kept = |id: &Uuid| view.get_typed(&tables::RUNS, id).expect("read").is_some();
    assert!(!kept(&ids[0]), "the first written goes");
    assert!(ids[1..].iter().all(kept), "the later ones stay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_notice_file_is_recorded_from_the_store() {
    let fixture = fixture().await;
    let notice = notice();
    // The row the restore writes into the store, and no file: the file was removed.
    let mut batch = WriteBatch::for_request(&ctx());
    batch
        .put_typed(&restore::PENDING, &(), &notice)
        .expect("encode");
    fixture.store.propose(batch).await.expect("row");
    let record = fixture
        .service
        .record_restore()
        .await
        .expect("record")
        .expect("some");
    assert_eq!(record.revision, 41);
    let context = last_audit(&fixture.store, "sys.backup.restore")
        .await
        .expect("audited");
    assert_eq!(context.get("notice").map(String::as_str), Some("missing"));
    assert_eq!(context.get("archive_id"), Some(&notice.archive_id));
    // The row is gone with the record, so the next start records nothing.
    let view = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    assert!(
        view.get_typed(&restore::PENDING, &())
            .expect("read")
            .is_none()
    );
    drop(view);
    assert!(
        fixture
            .service
            .record_restore()
            .await
            .expect("again")
            .is_none()
    );

    // Both the file and the row: recorded once, as `file`.
    let mut batch = WriteBatch::for_request(&ctx());
    batch
        .put_typed(&restore::PENDING, &(), &notice)
        .expect("encode");
    fixture.store.propose(batch).await.expect("row");
    std::fs::write(
        fixture.data_dir.join(restore::NOTICE_FILE),
        serde_json::to_vec(&notice).expect("json"),
    )
    .expect("notice");
    fixture
        .service
        .record_restore()
        .await
        .expect("record")
        .expect("some");
    let context = last_audit(&fixture.store, "sys.backup.restore")
        .await
        .expect("audited");
    assert_eq!(context.get("notice").map(String::as_str), Some("file"));
    assert!(!fixture.data_dir.join(restore::NOTICE_FILE).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_written_backup_is_audited_with_its_archive_id_and_hash() {
    let fixture = fixture().await;
    let run = fixture
        .service
        .run(
            &ctx(),
            RunReason::Manual,
            None,
            Some(Zeroizing::new("a long backup passphrase".to_owned())),
            None,
        )
        .await
        .expect("backup");
    let file = fixture
        .data_dir
        .join("backups")
        .join(run.file.as_deref().expect("file"));
    let context = last_audit(&fixture.store, "sys.backup.create")
        .await
        .expect("audited");
    let archive_id = context.get("archive_id").expect("archive id");
    let sha256 = context.get("sha256").expect("sha256");
    // The hash is the file's, the id the header's (after the magic and the flags byte).
    let bytes = std::fs::read(&file).expect("read");
    assert_eq!(
        *sha256,
        tenko_auth::encoding::hex_encode(&sha2::Sha256::digest(&bytes))
    );
    assert_eq!(*archive_id, tenko_auth::encoding::hex_encode(&bytes[6..22]));
    assert_eq!(context.get("file"), run.file.as_ref());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruned_files_are_audited() {
    let fixture = fixture().await;
    let dir = fixture.data_dir.join("backups");
    std::fs::create_dir_all(&dir).expect("dir");
    let names = [
        "tenko-backup-20261011T080000Z-n1.tkbk",
        "tenko-backup-20261012T080000Z-n1.tkbk",
        "tenko-backup-20261013T080000Z-n1.tkbk",
    ];
    for name in names {
        std::fs::write(dir.join(name), b"x").expect("file");
    }
    std::fs::write(dir.join("notes.txt"), b"kept").expect("file");
    let removed = BackupService::prune(&dir, 1, names[2]);
    assert_eq!(removed, names[..2]);
    fixture.service.record_prune(&dir, 1, &removed, 0).await;
    let context = last_audit(&fixture.store, "sys.backup.prune")
        .await
        .expect("audited");
    assert_eq!(context.get("removed").map(String::as_str), Some("2"));
    assert_eq!(context.get("keep").map(String::as_str), Some("1"));
    assert_eq!(
        context.get("files").map(String::as_str),
        Some(names[..2].join(",").as_str())
    );
    assert!(dir.join(names[2]).exists());
    assert!(dir.join("notes.txt").exists());
}

#[test]
fn a_new_backup_that_sorts_first_prunes_only_older_names() {
    // Written after the clock went back: its name sorts before the newest one there.
    let dir = tempfile::tempdir().expect("dir");
    let names = [
        "tenko-backup-20261011T080000Z-n1.tkbk",
        "tenko-backup-20261012T080000Z-n1.tkbk",
        "tenko-backup-20261013T080000Z-n1.tkbk",
    ];
    for name in names {
        std::fs::write(dir.path().join(name), b"x").expect("file");
    }
    assert_eq!(BackupService::prune(dir.path(), 1, names[1]), names[..1]);
    assert!(dir.path().join(names[1]).exists());
    assert!(dir.path().join(names[2]).exists());
}
