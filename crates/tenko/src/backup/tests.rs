//! Backups end to end: a populated store is backed up, checked and restored, also from a
//! member of a three-controller cluster and from a stopped store.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use sha2::Digest as _;
use tenko_cluster::ca::{CaPolicy, InternalCa};
use tenko_core::{
    Coded as _, NodeId, RequestCtx, TableName, codec::key::encode_key, principal::SystemComponent,
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadViewExt as _, Store, WriteBatch,
    raft::{RaftStore, RaftStoreConfig, fixture::InProcessCluster},
    testing::ConformanceConfig,
};
use tenko_vault::{
    KekConfig, KekInit, KekOptions, KekProtection, KekProvider, KekRing, SecretBytes,
    SecretPurpose, SecretRef, SecretSpec, StoreVault, Vault as _, VaultError, VaultStart,
    kek::LocalKek, tables::SECRETS,
};
use zeroize::Zeroizing;

use super::{
    BackupError,
    archive::{self, KdfParams, Lock, OriginRecord, Unlock},
    cli,
    create::{self, Extras, KeyLock, Request, Target},
    keys::BackupKey,
    restore,
};
use crate::exit;

const PASSPHRASE: &str = "correct horse battery staple";
const ROWS: TableName = TableName::from_static("ipam.backup_test_rows");

/// The key generation `mem-0000000<n>`.
fn kek(n: u8) -> Arc<dyn KekProvider> {
    let id = format!("mem-{n:08}");
    Arc::new(LocalKek::new(id, KekProtection::Memory, &Zeroizing::new([n; 32])).expect("kek"))
}

/// Two generations, the second one active.
fn ring() -> KekRing {
    KekRing::from_generations([kek(1), kek(2)]).expect("ring")
}

fn ctx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Backup)
}

fn request(target: Target) -> Request {
    Request {
        locks: vec![KeyLock::Passphrase(Zeroizing::new(PASSPHRASE.to_owned()))],
        kdf: KdfParams {
            memory_kib: 19_456,
            passes: 1,
            lanes: 1,
        },
        origin: OriginRecord {
            reason: "manual".to_owned(),
            by: "system".to_owned(),
        },
        extras: Extras::default(),
        target,
    }
}

/// Rows, secrets and the internal CA; returns the secrets with their values.
async fn populate(store: Arc<dyn Store>, ring: &KekRing) -> Vec<(SecretRef, Vec<u8>)> {
    let mut batch = WriteBatch::for_request(&ctx());
    for index in 0..200u32 {
        batch.put(
            ROWS,
            format!("row-{index:04}").into_bytes(),
            format!("value {index} under 192.0.2.0/24").into_bytes(),
        );
    }
    store.propose(batch).await.expect("rows");
    let vault = StoreVault::open(Arc::clone(&store), ring.clone())
        .await
        .expect("vault");
    let mut secrets = Vec::new();
    for index in 0..5u8 {
        let value = format!("secret value {index}").into_bytes();
        let secret = vault
            .put_operator(
                &ctx(),
                SecretSpec::new(SecretPurpose::from_static("connect.backup_test"))
                    .labeled(format!("secret {index}")),
                SecretBytes::new(value.clone()),
            )
            .await
            .expect("secret");
        secrets.push((secret, value));
    }
    InternalCa::load_or_init(store.as_ref(), &vault, &ctx(), CaPolicy::default())
        .await
        .expect("ca");
    secrets
}

fn store_config(dir: &Path, node: u64) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(dir);
    config.node_id = NodeId(node);
    config.fsync_probe_samples = 0;
    config
}

fn plain_kek(data_dir: &Path) -> (KekConfig, KekOptions) {
    // The platform's default provider without any setup (tests only): on Windows DPAPI, on
    // Linux `systemd-creds` without the binary, so generations are plain files with mode 0600.
    let dir = data_dir.join("kek");
    let config: KekConfig = if cfg!(windows) {
        serde_json::from_value(serde_json::json!({ "provider": "dpapi", "dir": dir }))
    } else {
        serde_json::from_value(serde_json::json!({
            "provider": "systemd_creds",
            "dir": dir,
            "tool": data_dir.join("no-such-tool"),
        }))
    }
    .expect("kek config");
    (config, KekOptions::default())
}

fn target(data_dir: &Path, node: u64) -> restore::Target {
    let (kek, kek_options) = plain_kek(data_dir);
    restore::Target {
        data_dir: data_dir.to_path_buf(),
        store_dir: data_dir.join("store"),
        node: NodeId(node),
        address: String::new(),
        kek,
        kek_options,
    }
}

async fn rows(store: &RaftStore) -> usize {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.scan(&ROWS, KeyRange::all(), 10_000, false)
        .expect("scan")
        .len()
}

/// Opens a restored data directory as `tenko serve` would and reveals every secret.
async fn open_restored(data_dir: &Path, node: u64, secrets: &[(SecretRef, Vec<u8>)]) -> RaftStore {
    let store = RaftStore::open(store_config(&data_dir.join("store"), node))
        .await
        .expect("restored store opens");
    let (kek, options) = plain_kek(data_dir);
    let ring = kek
        .load_with(tenko_vault::KekInit::Require, &options)
        .expect("sealed generations load");
    let vault = StoreVault::open(Arc::new(store.clone()), ring)
        .await
        .expect("vault opens");
    for (secret, value) in secrets {
        let revealed = vault.get_system(&ctx(), *secret).await.expect("secret");
        assert_eq!(revealed.expose(), value.as_slice());
    }
    store
}

/// The identity a backup reports is the SHA-256 of its bytes and the archive id of its
/// header (after the magic and the flags byte).
fn assert_identity(created: &create::Created) {
    let bytes = std::fs::read(&created.path).expect("read");
    assert_eq!(
        created.sha256,
        tenko_auth::encoding::hex_encode(&sha2::Sha256::digest(&bytes))
    );
    assert_eq!(
        created.archive_id,
        tenko_auth::encoding::hex_encode(&bytes[6..22])
    );
}

/// The scratch directories of a check left under `dir`.
fn scratch_dirs(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".tenko-backup-check-")
        })
        .count()
}

/// What a restore created is the account's alone: the directories 0700, the notice 0600.
fn assert_private_modes(data_dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for (path, expected) in [
            (data_dir.to_path_buf(), 0o700),
            (data_dir.join("store"), 0o700),
            (data_dir.join(restore::NOTICE_FILE), 0o600),
        ] {
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, expected, "{}", path.display());
        }
    }
    #[cfg(not(unix))]
    let _ = data_dir;
}

/// The restore left the same notice in the store, for the first start.
async fn assert_pending_notice(store: &RaftStore, notice: &restore::Notice) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (pending, _) = view
        .get_typed(&restore::PENDING, &())
        .expect("read")
        .expect("the pending notice");
    assert_eq!(pending, *notice);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_restores_with_its_secrets_ca_and_chain() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    let secrets = populate(Arc::new(source.clone()), &ring).await;
    let created = create::from_live(
        &source,
        &ring,
        request(Target::Dir(root.path().join("backups"))),
    )
    .await
    .expect("backup");
    assert!(create::is_backup_name(&created.file_name()));
    assert_eq!(created.manifest.kek.active, "mem-00000002");
    assert!(created.manifest.ca_fingerprint.is_some());
    assert_identity(&created);
    let leftovers: Vec<PathBuf> = std::fs::read_dir(root.path().join("backups"))
        .expect("dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(
        leftovers,
        std::slice::from_ref(&created.path),
        "no work files stay behind"
    );
    // Writes after the copy are not in the backup.
    let mut later = WriteBatch::for_request(&ctx());
    later.put(ROWS, b"row-later".to_vec(), b"after the backup".to_vec());
    source.propose(later).await.expect("later");
    source.shutdown().await.expect("shutdown");

    let checked = restore::check(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        root.path(),
        NodeId(1),
    )
    .await
    .expect("check");
    assert!(checked.digest_matches);
    assert!(checked.envelopes >= 5, "{}", checked.envelopes);
    assert_eq!(checked.ca_fingerprint, created.manifest.ca_fingerprint);
    assert_eq!(checked.archive_id, created.archive_id);
    assert_eq!(checked.sha256, created.sha256);
    assert_eq!(
        scratch_dirs(root.path()),
        0,
        "the check removes its scratch directory"
    );

    let data_dir = root.path().join("restored");
    let dry = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        true,
    )
    .await
    .expect("dry run");
    assert!(dry.dry_run);
    assert!(!data_dir.join("store").exists(), "a dry run writes nothing");

    let report = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect("restore");
    assert!(!report.dry_run);
    assert!(data_dir.join(restore::NOTICE_FILE).exists());
    let notice = restore::take_notice(&data_dir)
        .expect("notice")
        .expect("some");
    assert_eq!(notice.revision, created.manifest.revision);
    assert_eq!(notice.archive_id, created.archive_id);
    assert_eq!(notice.sha256, created.sha256);
    assert_private_modes(&data_dir);

    let store = open_restored(&data_dir, 1, &secrets).await;
    assert_eq!(rows(&store).await, 200, "the later write is not restored");
    assert_pending_notice(&store, &notice).await;
    let mut write = WriteBatch::for_request(&ctx());
    write.put(ROWS, b"row-new".to_vec(), b"after the restore".to_vec());
    store
        .propose(write)
        .await
        .expect("the restored store takes writes");
    store.shutdown().await.expect("shutdown");

    let again = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a second restore into the same directory");
    assert!(matches!(again, BackupError::TargetNotEmpty(_)), "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_files_and_wrong_secrets_leave_nothing_behind() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    populate(Arc::new(source.clone()), &ring).await;
    let key = BackupKey::generate().expect("key");
    let mut backup = request(Target::File(root.path().join("one.tkbk")));
    backup.locks = vec![KeyLock::Recipient(key.recipient())];
    let created = create::from_live(&source, &ring, backup)
        .await
        .expect("backup");
    source.shutdown().await.expect("shutdown");

    let data_dir = root.path().join("restored");
    let error = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a passphrase does not open a recipient backup");
    assert!(error.is_key_refused());
    assert!(!data_dir.join("store").exists());

    let mut bytes = std::fs::read(&created.path).expect("read");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x40;
    let damaged = root.path().join("damaged.tkbk");
    std::fs::write(&damaged, &bytes).expect("write");
    let error = restore::restore(&damaged, Unlock::Key(&key), &target(&data_dir, 1), false)
        .await
        .expect_err("damaged");
    assert!(matches!(error, BackupError::Corrupt(_)), "{error}");
    assert!(!data_dir.join("store").exists());
    assert!(!data_dir.join(restore::NOTICE_FILE).exists());
    let leftovers = std::fs::read_dir(&data_dir)
        .expect("dir")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name.to_string_lossy().starts_with(".restore-"))
        .count();
    assert_eq!(leftovers, 0);

    restore::check(&created.path, Unlock::Key(&key), root.path(), NodeId(1))
        .await
        .expect("the undamaged file checks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cluster_member_restores_as_a_single_controller() {
    let cluster = InProcessCluster::start(3, &ConformanceConfig::default()).await;
    let leader = cluster.wait_for_leader().await;
    let ring = ring();
    let secrets = populate(Arc::new(leader.clone()), &ring).await;
    let follower = cluster.a_follower().await;
    let root = tempfile::tempdir().expect("dir");
    // A follower answers once it has applied the leader's writes.
    let revision = leader.status().revision;
    follower
        .digest(Some(revision))
        .await
        .expect("the follower catches up");
    let created = create::from_live(
        &follower,
        &ring,
        request(Target::Dir(root.path().join("backups"))),
    )
    .await
    .expect("backup of a follower");
    assert_eq!(created.manifest.voters, [1, 2, 3]);
    cluster.shutdown().await;

    let data_dir = root.path().join("restored");
    let report = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 7),
        false,
    )
    .await
    .expect("restore");
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("cluster of 3"))
    );
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("restored as node 7"))
    );
    let store = open_restored(&data_dir, 7, &secrets).await;
    let membership = store.membership();
    assert_eq!(
        membership.voters.into_iter().collect::<Vec<_>>(),
        [NodeId(7)]
    );
    assert_eq!(rows(&store).await, 200);
    let mut write = WriteBatch::for_request(&ctx());
    write.put(ROWS, b"row-new".to_vec(), b"after the restore".to_vec());
    store
        .propose(write)
        .await
        .expect("a cluster of one takes writes");
    store.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_store_is_backed_up_offline_and_a_running_one_is_refused() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let store_dir = root.path().join("source");
    let source = RaftStore::open(store_config(&store_dir, 1))
        .await
        .expect("source");
    let secrets = populate(Arc::new(source.clone()), &ring).await;
    let busy = create::from_closed(
        &store_dir,
        NodeId(1),
        &ring,
        request(Target::Dir(root.path().join("backups"))),
    )
    .await
    .expect_err("the store is open");
    assert!(matches!(busy, BackupError::InUse(_)), "{busy}");
    source.shutdown().await.expect("shutdown");
    drop(source);

    let config = root.path().join("tenko.toml");
    std::fs::write(&config, "data_dir = \"/srv/tenko\"\n").expect("config");
    let mut offline = request(Target::Dir(root.path().join("backups")));
    offline.extras.config = Some(config);
    let created = create::from_closed(&store_dir, NodeId(1), &ring, offline)
        .await
        .expect("offline backup");
    assert!(created.manifest.part(super::archive::PART_CONFIG).is_some());

    let data_dir = root.path().join("restored");
    let report = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect("restore");
    let restored_config = data_dir
        .join(restore::EXTRAS_DIR)
        .join(restore::CONFIG_FILE);
    assert!(report.written.contains(&restored_config));
    assert_eq!(
        std::fs::read_to_string(&restored_config).expect("config"),
        "data_dir = \"/srv/tenko\"\n"
    );
    let store = open_restored(&data_dir, 1, &secrets).await;
    store.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_file_key_is_refused_first_and_backups_are_private() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    populate(Arc::new(source.clone()), &ring).await;
    let created = create::from_live(
        &source,
        &ring,
        request(Target::Dir(root.path().join("backups"))),
    )
    .await
    .expect("backup");
    source.shutdown().await.expect("shutdown");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&created.path)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let data_dir = root.path().join("restored");
    let mut target = target(&data_dir, 1);
    target.kek = KekConfig::File {
        path: root.path().join("missing.key"),
        retired: Vec::new(),
    };
    for dry_run in [true, false] {
        let error = restore::restore(
            &created.path,
            Unlock::Passphrase(PASSPHRASE),
            &target,
            dry_run,
        )
        .await
        .expect_err("no key file");
        assert!(matches!(error, BackupError::InvalidKey(_)), "{error}");
    }
    assert!(!data_dir.exists());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_follows_no_link_planted_in_the_data_directory() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    populate(Arc::new(source.clone()), &ring).await;
    let config = root.path().join("tenko.toml");
    std::fs::write(&config, "data_dir = \"/srv/tenko\"\n").expect("config");
    let mut with_config = request(Target::Dir(root.path().join("backups")));
    with_config.extras.config = Some(config);
    let created = create::from_live(&source, &ring, with_config)
        .await
        .expect("backup");
    source.shutdown().await.expect("shutdown");

    // Somewhere the restore must never write into.
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("elsewhere");

    // `store` as a link to an empty directory elsewhere: the restore refuses it.
    let data_dir = root.path().join("linked-store");
    std::fs::create_dir(&data_dir).expect("data dir");
    std::os::unix::fs::symlink(&elsewhere, data_dir.join("store")).expect("link");
    let error = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a linked store directory");
    assert!(matches!(error, BackupError::Io { .. }), "{error}");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(std::fs::read_dir(&elsewhere).expect("dir").count(), 0);
    assert!(!data_dir.join(restore::NOTICE_FILE).exists());

    // `restored` as a link: the store is complete when the extras are written, so the
    // restore fails at the link, removes the store and writes nothing through it.
    let data_dir = root.path().join("linked-extras");
    std::fs::create_dir(&data_dir).expect("data dir");
    std::os::unix::fs::symlink(&elsewhere, data_dir.join(restore::EXTRAS_DIR)).expect("link");
    let error = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a linked extras directory");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(std::fs::read_dir(&elsewhere).expect("dir").count(), 0);
    assert!(!data_dir.join("store").exists());
    assert!(!data_dir.join(restore::NOTICE_FILE).exists());

    // `restored.json` as a link to a file elsewhere: never written through.
    let data_dir = root.path().join("linked-notice");
    std::fs::create_dir(&data_dir).expect("data dir");
    let decoy = elsewhere.join("decoy");
    std::fs::write(&decoy, b"untouched").expect("decoy");
    std::os::unix::fs::symlink(&decoy, data_dir.join(restore::NOTICE_FILE)).expect("link");
    let error = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a linked notice");
    assert!(matches!(error, BackupError::Io { .. }), "{error}");
    assert_eq!(std::fs::read(&decoy).expect("decoy"), b"untouched");
    assert!(
        !data_dir.join("store").exists(),
        "the failed restore removed its store"
    );

    // Without links the same backup restores into a fresh directory.
    let data_dir = root.path().join("clean");
    restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect("restore");
}

/// The notice of an earlier restore that never started is refused before anything is
/// written, so no restored key or configuration stays behind, and once it is moved away
/// the same restore passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leftover_notice_is_refused_before_anything_is_written() {
    let root = tempfile::tempdir().expect("dir");
    let ring = ring();
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    populate(Arc::new(source.clone()), &ring).await;
    let config = root.path().join("tenko.toml");
    std::fs::write(&config, "data_dir = \"/srv/tenko\"\n").expect("config");
    let mut with_config = request(Target::Dir(root.path().join("backups")));
    with_config.extras.config = Some(config);
    let created = create::from_live(&source, &ring, with_config)
        .await
        .expect("backup");
    source.shutdown().await.expect("shutdown");

    let data_dir = root.path().join("restored");
    std::fs::create_dir(&data_dir).expect("data dir");
    let leftover = data_dir.join(restore::NOTICE_FILE);
    std::fs::write(&leftover, b"{}").expect("leftover notice");
    let error = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect_err("a leftover notice");
    assert!(
        matches!(&error, BackupError::Io { path, .. } if *path == leftover),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("have the service account move it away"),
        "{error}"
    );
    assert!(!data_dir.join("store").exists());
    assert!(!data_dir.join(restore::EXTRAS_DIR).exists());

    std::fs::remove_file(&leftover).expect("moved away");
    let report = restore::restore(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        &target(&data_dir, 1),
        false,
    )
    .await
    .expect("the retry restores");
    assert!(
        report.written.contains(
            &data_dir
                .join(restore::EXTRAS_DIR)
                .join(restore::CONFIG_FILE)
        )
    );
}

/// Opens the vault as a start of the server does, which records the active key.
async fn try_start_vault(store: &RaftStore, ring: KekRing) -> Result<StoreVault, VaultError> {
    let start = VaultStart {
        node: NodeId(1),
        provider: "memory".to_owned(),
    };
    StoreVault::start(Arc::new(store.clone()), ring, &start).await
}

async fn start_vault(store: &RaftStore, ring: KekRing) -> StoreVault {
    try_start_vault(store, ring)
        .await
        .expect("the vault starts")
}

/// The backup was refused because `key` is missing, which other key settings mend.
fn assert_refused(result: Result<create::Created, BackupError>, key: &str, dir: &Path) {
    let text = refusal(result, dir);
    assert!(text.contains(key), "the refusal names {key}: {text}");
    assert!(text.contains("key settings"), "and what helps: {text}");
}

/// The text of a refused backup, of which `dir` holds no file, no part of one and no work
/// directory.
fn refusal(result: Result<create::Created, BackupError>, dir: &Path) -> String {
    let error = result.expect_err("the keys do not open the secrets");
    assert_eq!(error.code(), "backup.check_failed", "{error}");
    let left: Vec<_> = std::fs::read_dir(dir)
        .expect("dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert!(left.is_empty(), "nothing is left behind: {left:?}");
    error.to_string()
}

/// Checks a finished backup as `tenko backup verify` does; returns the secrets it opened.
async fn verified(created: &create::Created, work: &Path) -> u64 {
    restore::check(
        &created.path,
        Unlock::Passphrase(PASSPHRASE),
        work,
        NodeId(1),
    )
    .await
    .expect("the backup verifies")
    .envelopes
}

/// The second generation is active and wraps the secrets, and the loaded ring holds the first
/// one alone. Neither a running nor a stopped node writes a file then, the store stays as it
/// is, and with both keys both write one that verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_without_the_active_key_is_refused_and_leaves_nothing_behind() {
    let root = tempfile::tempdir().expect("dir");
    let backups = root.path().join("backups");
    let store_dir = root.path().join("source");
    let source = RaftStore::open(store_config(&store_dir, 1))
        .await
        .expect("source");
    drop(start_vault(&source, ring()).await);
    populate(Arc::new(source.clone()), &ring()).await;
    let first_alone = KekRing::new(kek(1));
    let before = source.digest(None).await.expect("digest");

    let refused =
        create::from_live(&source, &first_alone, request(Target::Dir(backups.clone()))).await;
    assert_refused(refused, "mem-00000002", &backups);
    let created = create::from_live(&source, &ring(), request(Target::Dir(backups.clone())))
        .await
        .expect("both keys are loaded");
    assert!(verified(&created, root.path()).await >= 5);
    let after = source.digest(None).await.expect("digest");
    assert_eq!(
        (after.revision, after.sha256),
        (before.revision, before.sha256),
        "a backup, refused or written, changes nothing in the store"
    );
    source.shutdown().await.expect("shutdown");
    drop(source);

    let offline = root.path().join("offline");
    let refused = create::from_closed(
        &store_dir,
        NodeId(1),
        &first_alone,
        request(Target::Dir(offline.clone())),
    )
    .await;
    assert_refused(refused, "mem-00000002", &offline);
    let created = create::from_closed(
        &store_dir,
        NodeId(1),
        &ring(),
        request(Target::Dir(offline)),
    )
    .await
    .expect("both keys are loaded");
    assert!(verified(&created, root.path()).await >= 5);
}

/// A node without a single secret gets its backup, also when it holds a newer key that is not
/// active yet. Without the active key it is refused although no secret names that key: a
/// node restored from such a file would not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_a_secret_gets_a_backup_with_its_active_key() {
    let root = tempfile::tempdir().expect("dir");
    let backups = root.path().join("backups");
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    drop(start_vault(&source, ring()).await);

    let refused = create::from_live(
        &source,
        &KekRing::new(kek(1)),
        request(Target::Dir(backups.clone())),
    )
    .await;
    assert_refused(refused, "mem-00000002", &backups);
    for healthy in [ring(), ring().with_newer(kek(3))] {
        let created = create::from_live(&source, &healthy, request(Target::Dir(backups.clone())))
            .await
            .expect("the active key is loaded");
        assert_eq!(verified(&created, root.path()).await, 0);
    }
    source.shutdown().await.expect("shutdown");
}

/// A cluster member that has not fetched the newest key yet writes no backup; once it holds
/// the key it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cluster_member_writes_a_backup_once_it_holds_the_newest_key() {
    let cluster = InProcessCluster::start(3, &ConformanceConfig::default()).await;
    let leader = cluster.wait_for_leader().await;
    populate(Arc::new(leader.clone()), &ring()).await;
    let vault = start_vault(&leader, ring()).await;
    vault.rotate_kek(&ctx(), kek(3)).await.expect("rotated");
    let follower = cluster.a_follower().await;
    follower
        .digest(Some(leader.status().revision))
        .await
        .expect("the follower catches up");
    let root = tempfile::tempdir().expect("dir");
    let backups = root.path().join("backups");

    let refused =
        create::from_live(&follower, &ring(), request(Target::Dir(backups.clone()))).await;
    assert_refused(refused, "mem-00000003", &backups);
    let created = create::from_live(
        &follower,
        &ring().with_newer(kek(3)),
        request(Target::Dir(backups)),
    )
    .await
    .expect("the key has arrived");
    assert!(verified(&created, root.path()).await >= 5);
    cluster.shutdown().await;
}

/// Every secret is opened, not one for each key: a single one that does not open (here the
/// envelope of another row) stops the restore, so it stops the backup. The refusal names that
/// secret and not the key settings, and what it says to do is what the vault allows: a new
/// value is refused, a deletion is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_secret_that_does_not_open_refuses_the_backup() {
    let root = tempfile::tempdir().expect("dir");
    let backups = root.path().join("backups");
    let source = RaftStore::open(store_config(&root.path().join("source"), 1))
        .await
        .expect("source");
    let secrets = populate(Arc::new(source.clone()), &ring()).await;
    let view = source.read(ReadConsistency::Local).await.expect("view");
    let rows = view
        .scan(&SECRETS, KeyRange::all(), 10, false)
        .expect("scan");
    let (damaged, _) = *secrets.last().expect("a last secret");
    let key = encode_key(&damaged.secret);
    assert_ne!(
        rows[0].0, key,
        "another secret under the same key opens first"
    );
    let mut batch = WriteBatch::for_request(&ctx());
    batch.put(SECRETS, key, rows[0].1.value.clone());
    source.propose(batch).await.expect("moved");

    let refused = create::from_live(&source, &ring(), request(Target::Dir(backups.clone()))).await;
    let text = refusal(refused, &backups);
    let id = damaged.secret.to_string();
    assert!(text.contains(&id), "the refusal names {id}: {text}");
    assert!(!text.contains("key settings"), "every key is there: {text}");
    assert!(text.contains("delete it"), "and what helps: {text}");

    let vault = StoreVault::open(Arc::new(source.clone()), ring())
        .await
        .expect("vault");
    let value = SecretBytes::new(b"a new value".to_vec());
    let replaced = vault.replace(&ctx(), damaged, value).await;
    assert_eq!(replaced, Err(VaultError::Integrity));
    vault.delete(&ctx(), damaged).await.expect("deleted");
    let created = create::from_live(&source, &ring(), request(Target::Dir(backups)))
        .await
        .expect("every secret opens again");
    assert!(verified(&created, root.path()).await >= 4);
    source.shutdown().await.expect("shutdown");
}

/// Writes the backup again without the key `id`, as a build that did not check the keys could
/// write it.
fn without_key(created: &create::Created, id: &str) -> PathBuf {
    let input = std::fs::File::open(&created.path).expect("open");
    let mut reader = archive::Reader::open(input, Unlock::Passphrase(PASSPHRASE)).expect("reader");
    let mut manifest = reader.manifest().clone();
    manifest.kek.generations.retain(|known| known != id);
    manifest.kek.active = manifest.kek.generations.last().expect("a key").clone();
    let mut parts = Vec::new();
    for entry in &mut manifest.parts {
        let mut bytes = Vec::new();
        reader.next_part(&mut bytes).expect("part");
        if entry.name == archive::PART_KEKS {
            let mut keys = archive::decode_keks(&bytes).expect("keys");
            keys.retain(|key| key.id != id);
            bytes = archive::encode_keks(&keys).expect("keys").to_vec();
            *entry = archive::entry_of(archive::PART_KEKS, &bytes);
        }
        parts.push(bytes);
    }
    let sources = manifest
        .parts
        .iter()
        .cloned()
        .zip(&parts)
        .map(|(entry, bytes)| archive::PartSource {
            entry,
            reader: Box::new(bytes.as_slice()),
        })
        .collect();
    let path = created.path.with_file_name(format!("without-{id}.tkbk"));
    let out = std::fs::File::create(&path).expect("create");
    let lock = Lock::Passphrase(PASSPHRASE, KdfParams::TEST);
    archive::write(out, &[lock], &manifest, sources).expect("write");
    path
}

/// The settings of the `file` provider with the key file of `active` and those of `retired`.
fn key_files(root: &Path, active: u8, retired: &[u8]) -> KekConfig {
    let file = |n: u8| {
        let path = root.join(format!("key-{n}"));
        std::fs::write(&path, [n; 32]).expect("key file");
        path
    };
    KekConfig::File {
        path: file(active),
        retired: retired.iter().copied().map(file).collect(),
    }
}

/// A backup of a node whose second key file took over at a start while every secret stayed
/// under the first one.
struct TwoKeys {
    created: create::Created,
    secrets: Vec<(SecretRef, Vec<u8>)>,
    first: String,
    active: String,
}

async fn backup_with_two_keys(root: &Path) -> TwoKeys {
    let load = |kek: KekConfig| kek.load(KekInit::Require).expect("keys");
    let source = RaftStore::open(store_config(&root.join("source"), 1))
        .await
        .expect("source");
    let first = load(key_files(root, 1, &[]));
    drop(start_vault(&source, first.clone()).await);
    let secrets = populate(Arc::new(source.clone()), &first).await;
    let both = load(key_files(root, 2, &[1]));
    drop(start_vault(&source, both.clone()).await);
    let created = create::from_live(&source, &both, request(Target::Dir(root.join("backups"))))
        .await
        .expect("backup");
    source.shutdown().await.expect("shutdown");
    TwoKeys {
        created,
        secrets,
        first: first.active().id().to_owned(),
        active: both.active().id().to_owned(),
    }
}

/// Whether `text` says that the backup lacks `active` and what helps.
fn says_what_helps(text: &str, active: &str) -> bool {
    text.contains(active) && text.contains("does not start") && text.contains("kek.retired")
}

/// `tenko backup verify` of a file whose keys open every secret but that lacks the
/// installation's active key fails and says why. One whose keys do not open the secrets is
/// refused by verify and by restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_refuses_a_file_without_the_active_key() {
    let root = tempfile::tempdir().expect("dir");
    let two = backup_with_two_keys(root.path()).await;
    assert!(verified(&two.created, root.path()).await >= 5);

    let passphrase_file = root.path().join("passphrase");
    std::fs::write(&passphrase_file, PASSPHRASE).expect("passphrase");
    let args = cli::VerifyArgs {
        file: without_key(&two.created, &two.active),
        unlock: cli::UnlockArgs {
            key_file: None,
            passphrase: cli::PassphraseArgs {
                passphrase_stdin: false,
                passphrase_file: Some(passphrase_file),
            },
        },
        work_dir: Some(root.path().to_path_buf()),
        json: false,
    };
    let failure = tokio::task::spawn_blocking(move || cli::verify(&args))
        .await
        .expect("joined")
        .expect_err("a node restored from the file does not start");
    let message = &failure.message;
    assert_eq!(failure.status, exit::INTEGRITY, "{message}");
    assert!(message.contains("[backup.check_failed]"), "{message}");
    assert!(says_what_helps(message, &two.active), "{message}");
    assert_eq!(scratch_dirs(root.path()), 0);

    let file = without_key(&two.created, &two.first);
    let target = target(&root.path().join("refused"), 1);
    let unlock = Unlock::Passphrase(PASSPHRASE);
    for result in [
        restore::check(&file, unlock, root.path(), NodeId(1)).await,
        restore::restore(&file, unlock, &target, false).await,
    ] {
        let error = result.expect_err("the secrets do not open");
        assert_eq!(error.code(), "backup.check_failed", "{error}");
        assert!(error.to_string().contains(&two.first), "{error}");
    }
    assert!(!target.store_dir.exists(), "nothing restored stays");
}

/// The dry run then works in the temporary directory; the real restore never writes there.
#[test]
fn a_dry_run_goes_elsewhere_where_nobody_may_write() {
    let read_only = if cfg!(windows) { 19 } else { 30 };
    for (error, elsewhere) in [
        (std::io::Error::from_raw_os_error(read_only), true),
        (std::io::ErrorKind::PermissionDenied.into(), true),
        (std::io::ErrorKind::StorageFull.into(), false),
    ] {
        assert_eq!(restore::not_writable(&error), elsewhere, "{error}");
    }
}

/// A file without the installation's active key may be the last copy: a restore takes it and
/// says in a note what it lacks. The node restored from it does not start as it is, and it
/// starts with either of the key settings that the note names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_without_the_active_key_is_restored_with_a_note() {
    let root = tempfile::tempdir().expect("dir");
    let two = backup_with_two_keys(root.path()).await;
    let file = without_key(&two.created, &two.active);
    for (name, active, retired, starts) in [
        ("the-old-key-alone", 1, &[][..], false),
        ("a-new-key-alone", 3, &[][..], false),
        ("a-new-key-with-the-old-one-retired", 3, &[1][..], true),
        ("the-missing-key", 2, &[][..], true),
    ] {
        let data_dir = root.path().join(name);
        let mut target = target(&data_dir, 1);
        target.kek = key_files(root.path(), active, retired);
        target.kek_options.file_dir = Some(data_dir.join("kek"));
        for dry_run in [true, false] {
            let report = restore::restore(&file, Unlock::Passphrase(PASSPHRASE), &target, dry_run)
                .await
                .expect("the file may be the last copy");
            let notes = report.notes.join("\n");
            assert!(says_what_helps(&notes, &two.active), "{name}: {notes}");
        }
        let store = RaftStore::open(store_config(&target.store_dir, 1))
            .await
            .expect("the restored store opens");
        let ring = target
            .kek
            .load_with(KekInit::Require, &target.kek_options)
            .expect("keys");
        match try_start_vault(&store, ring).await {
            Ok(vault) => {
                assert!(starts, "{name} starts");
                for (secret, value) in &two.secrets {
                    let revealed = vault.get_system(&ctx(), *secret).await.expect("secret");
                    assert_eq!(revealed.expose(), value.as_slice());
                }
            }
            Err(error) => assert!(
                !starts && matches!(error, VaultError::KekUnavailable { .. }),
                "{name}: {error}"
            ),
        }
        store.shutdown().await.expect("shutdown");
    }
}
