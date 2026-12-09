//! The Raft state machine: apply, snapshots, derived indexes, durability and the state file.
//!
//! # Apply
//!
//! openraft hands committed entries to [`RaftStateMachine::apply`]. All entries of one call
//! apply in ONE redb write transaction (see `apply` for the batch semantics) together with
//! the [`SmMeta`] row (last applied log id, membership, revision, audit head, journal
//! bounds, data size), so the state and its position in the log can never disagree. After
//! the commit the registered derived indexes receive the change sets with exact views
//! (`index`), and only then does openraft answer the proposer: an index is current before
//! `propose` returns.
//!
//! # Durability
//!
//! The Raft log is always fsynced before an entry commits. The state machine either fsyncs
//! every apply ([`SmOptions::durable_apply`]) or commits without fsync and makes the state
//! durable at checkpoints: periodically, before every snapshot and at shutdown. After a
//! crash, redb returns to the last durable commit and openraft re-applies the committed
//! entries after it from the log (`save_committed` and the first election), so no
//! committed write is lost and no batch is half applied. A snapshot always starts with a
//! checkpoint, so the log is never purged beyond the durable state.
//!
//! # The state file
//!
//! The state lives in one redb file in the data directory: `sm.redb` until the first
//! snapshot install, then the file the pointer file `sm.current` names (`sm-<id>.redb`).
//! Installing a snapshot never rewrites the live file. It writes the new state into a new
//! file in one durable transaction, compacts that file while nothing else uses it (redb
//! grows a file by doubling, so a freshly written file is up to half free space; ADR 0002
//! M6), and then switches: the pointer file is replaced atomically (written aside, synced,
//! renamed), the store moves to the new database, and the old file is removed once its last
//! reader is gone (at the latest at the next start). A crash before the rename leaves the old
//! state and pointer untouched; a crash after it finds the new state. The same path rewrites
//! a node's own state into a fresh file ([`StateMachine::rewrite_in_place`]), which is how a
//! single node re-seeds itself.
//!
//! # Snapshots
//!
//! A snapshot streams a redb read transaction to a file (`snapshot`) while applies
//! continue. After an install every registered index is built aside from the new state and
//! installed atomically: a reader of an index sees the old image until the new one is
//! complete, never an empty one (ADR 0002 condition).

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use openraft::{EntryPayload, RaftSnapshotBuilder, storage::RaftStateMachine};
use redb::{
    Database, Durability, ReadTransaction, ReadableTable, TableDefinition, TableHandle,
    WriteTransaction,
};
use tenko_core::{
    AuditSeq, Revision, TableName,
    audit::{AuditRecord, ChainVerifier},
};
use tokio::sync::watch;

use super::{
    apply::{Applier, TxnTables},
    index::{Capture, Registered, Registry, replay},
    log::{Stage, Tracker},
    snapshot::{
        FORMAT, Record, SnapshotHeader, SnapshotReader, read_header, records_bound, write_snapshot,
    },
    stored::{
        META, META_STATE, SmMeta, data_table, is_store_table, sm_write, snapshot_write, storage,
    },
    types::{
        ApplyResponse, Entry, LogId, Snapshot, SnapshotFile, SnapshotMeta, StorageError,
        StoredMembership, TypeConfig,
    },
    view::RedbView,
};
use crate::api::{
    APPLY_STOPPED, ApplyStopped, DerivedIndex, IndexStatus, KeyRange, ReadView, SNAPSHOT_FAILED,
    StoreError, tables,
};
use crate::layout::{self, POINTER_PART, is_state_file, sync_dir};

/// State machine settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SmOptions {
    /// redb page cache of the state file.
    pub(crate) cache_bytes: usize,
    /// Fsync every apply instead of at checkpoints.
    pub(crate) durable_apply: bool,
    /// Verify the whole audit chain at start-up instead of its head.
    pub(crate) verify_full_chain: bool,
}

/// Counters of the snapshot machinery (read by status and the benchmarks).
#[derive(Debug, Default)]
pub(crate) struct SmStats {
    pub(crate) snapshots_built: AtomicU64,
    pub(crate) snapshots_installed: AtomicU64,
    pub(crate) last_build_micros: AtomicU64,
    pub(crate) last_snapshot_bytes: AtomicU64,
    pub(crate) last_install_micros: AtomicU64,
    pub(crate) last_index_rebuild_micros: AtomicU64,
    pub(crate) last_compact_micros: AtomicU64,
    pub(crate) checkpoints: AtomicU64,
    pub(crate) rewrites: AtomicU64,
    // WP9.6: how long the maintenance task held the next build back (ADR 0030).
    /// Milliseconds the trigger of the build in progress was deferred while the commit
    /// queue was deep (0: built when due); read and cleared by the build's log line.
    pub(crate) deferred_ms: AtomicU64,
    /// A snapshot is being built.
    pub(crate) snapshotting: AtomicBool,
    /// The last build could not write its snapshot file.
    pub(crate) snapshot_failed: AtomicBool,
}

/// The result of rewriting the state into a fresh file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rewritten {
    pub(crate) bytes_before: u64,
    pub(crate) bytes_after: u64,
    pub(crate) micros: u64,
}

struct Shared {
    dir: PathBuf,
    /// The active state database; replaced when a fresh state file takes over.
    db: RwLock<Arc<Database>>,
    /// The active state file.
    file: Mutex<PathBuf>,
    /// Replaced state files that could not be removed yet (a reader still had them open).
    retired: Mutex<Vec<PathBuf>>,
    options: SmOptions,
    /// The committed metadata.
    state: Mutex<SmMeta>,
    /// Indexes and the registration capture; held across every apply transaction and every
    /// switch of the state file.
    registry: Mutex<Registry>,
    /// One registration at a time.
    registration: Mutex<()>,
    /// Index statuses for `status()`, updated after each apply.
    index_status: Mutex<Vec<IndexStatus>>,
    /// The last applied revision.
    applied: watch::Sender<Revision>,
    /// Commits since the last durable one.
    dirty: AtomicBool,
    snapshot_dir: PathBuf,
    /// The current snapshot and the one before it (kept while it may still be streamed).
    snapshots: Mutex<SnapshotFiles>,
    stats: SmStats,
    /// Where the state machine stopped applying, once it did.
    stopped: Mutex<Option<ApplyStopped>>,
    /// The log store's entries of this node's coalescer, whose apply is timed here.
    tracker: OnceLock<Arc<Tracker>>,
}

#[derive(Default)]
struct SnapshotFiles {
    current: Option<(SnapshotMeta, PathBuf)>,
    previous: Option<PathBuf>,
}

/// The state machine. Cloning shares it.
#[derive(Clone)]
pub(crate) struct StateMachine {
    shared: Arc<Shared>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn micros_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// A file-name-safe snapshot id.
fn file_safe(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos:x}-{}", COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// The active state file of `dir` ([`layout::active_file`]).
fn active_file(dir: &Path) -> Result<String, StoreError> {
    layout::active_file(dir).map_err(|error| {
        StoreError::Storage(format!("{}: {error}", layout::pointer(dir).display()))
    })
}

/// Points `sm.current` at `name`: written aside, synced and renamed over the old pointer, so
/// a crash leaves either the old or the new pointer.
fn write_pointer(dir: &Path, name: &str) -> Result<(), StoreError> {
    let part = dir.join(POINTER_PART);
    {
        let mut file = fs::File::create(&part).map_err(storage)?;
        file.write_all(name.as_bytes()).map_err(storage)?;
        file.sync_all().map_err(storage)?;
    }
    fs::rename(&part, layout::pointer(dir)).map_err(storage)?;
    sync_dir(dir);
    Ok(())
}

/// Removes state files other than the active one (left by an install that stopped before
/// switching, or replaced while a reader still had them open) and a partial pointer.
fn remove_stale_files(dir: &Path, active: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if (is_state_file(&name) && name != active) || name == POINTER_PART {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn open_database(path: &Path, cache_bytes: usize) -> Result<Database, StoreError> {
    Database::builder()
        .set_cache_size(cache_bytes)
        .create(path)
        .map_err(storage)
}

/// Compacts a database nobody else uses until redb reports nothing left to do.
fn compact(database: &mut Database) -> Result<(), StoreError> {
    for _ in 0..16 {
        if !database.compact().map_err(storage)? {
            break;
        }
    }
    Ok(())
}

/// Copies every store table of `source` into `target`, in key order.
fn copy_tables(source: &ReadTransaction, target: &WriteTransaction) -> Result<(), StoreError> {
    let names: Vec<String> = source
        .list_tables()
        .map_err(storage)?
        .map(|handle| handle.name().to_owned())
        .filter(|name| is_store_table(name))
        .collect();
    for name in &names {
        let definition = TableDefinition::<&[u8], &[u8]>::new(name);
        let from = source.open_table(definition).map_err(storage)?;
        let mut to = target.open_table(definition).map_err(storage)?;
        for item in from.iter().map_err(storage)? {
            let (key, value) = item.map_err(storage)?;
            to.insert(key.value(), value.value()).map_err(storage)?;
        }
    }
    Ok(())
}

/// The SHA-256 over every non-empty store table of a read transaction, in table name order
/// and key order: per table `0x01 | u16 BE name length | name`, per row
/// `0x02 | u32 BE key length | key | u32 BE value length | stored value` (the revision that
/// wrote it, then the value). Empty tables are left out, because a replica that applied the
/// log keeps a table that was emptied while one that installed a snapshot may not.
fn digest_tables(source: &ReadTransaction) -> Result<([u8; 32], u64, u64), StoreError> {
    use sha2::{Digest as _, Sha256};

    let mut names: Vec<String> = source
        .list_tables()
        .map_err(storage)?
        .map(|handle| handle.name().to_owned())
        .filter(|name| is_store_table(name))
        .collect();
    names.sort();
    let mut hasher = Sha256::new();
    let (mut tables, mut entries) = (0_u64, 0_u64);
    for name in &names {
        let definition = TableDefinition::<&[u8], &[u8]>::new(name);
        let table = source.open_table(definition).map_err(storage)?;
        let mut rows = table.iter().map_err(storage)?.peekable();
        if rows.peek().is_none() {
            continue;
        }
        tables += 1;
        hasher.update([0x01]);
        hasher.update(u16::try_from(name.len()).unwrap_or(u16::MAX).to_be_bytes());
        hasher.update(name.as_bytes());
        for item in rows {
            let (key, value) = item.map_err(storage)?;
            let (key, value) = (key.value(), value.value());
            hasher.update([0x02]);
            hasher.update(u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes());
            hasher.update(key);
            hasher.update(u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
            hasher.update(value);
            entries += 1;
        }
    }
    Ok((hasher.finalize().into(), tables, entries))
}

/// Writes every record of a snapshot file into `target`.
fn copy_snapshot(reader: &mut SnapshotReader, target: &WriteTransaction) -> Result<(), StoreError> {
    let mut table = None;
    while let Some(record) = reader.next_record()? {
        match record {
            Record::Table(name) => {
                drop(table.take());
                let name = TableName::new(name.to_owned()).map_err(storage)?;
                table = Some(target.open_table(data_table(&name)).map_err(storage)?);
            }
            Record::Row(key, value) => {
                let Some(table) = table.as_mut() else {
                    return Err(StoreError::Storage(
                        "snapshot row before any table".to_owned(),
                    ));
                };
                table.insert(key, value).map_err(storage)?;
            }
        }
    }
    Ok(())
}

impl StateMachine {
    /// Opens or creates the state file and the snapshot directory under `dir`, removes
    /// state files left behind, verifies the audit chain and finds the current snapshot.
    pub(crate) fn open(dir: &Path, options: SmOptions) -> Result<Self, StoreError> {
        let snapshot_dir = dir.join(layout::SNAPSHOTS);
        fs::create_dir_all(&snapshot_dir).map_err(storage)?;
        let active = active_file(dir)?;
        remove_stale_files(dir, &active);
        let file = dir.join(&active);
        let db = open_database(&file, options.cache_bytes)?;
        {
            let txn = db.begin_write().map_err(storage)?;
            txn.open_table(META).map_err(storage)?;
            txn.commit().map_err(storage)?;
        }
        let db = Arc::new(db);
        let view = RedbView::open(&db)?;
        let meta = view.meta().clone();
        verify_audit(&view, options.verify_full_chain, "at start-up")?;
        drop(view);
        let snapshots = scan_snapshots(&snapshot_dir)?;
        let (applied, _) = watch::channel(meta.revision);
        Ok(Self {
            shared: Arc::new(Shared {
                dir: dir.to_path_buf(),
                db: RwLock::new(db),
                file: Mutex::new(file),
                retired: Mutex::new(Vec::new()),
                options,
                state: Mutex::new(meta),
                registry: Mutex::new(Registry::new()),
                registration: Mutex::new(()),
                index_status: Mutex::new(Vec::new()),
                applied,
                dirty: AtomicBool::new(false),
                snapshot_dir,
                snapshots: Mutex::new(snapshots),
                stats: SmStats::default(),
                stopped: Mutex::new(None),
                tracker: OnceLock::new(),
            }),
        })
    }

    /// The active state database.
    fn db(&self) -> Arc<Database> {
        Arc::clone(
            &self
                .shared
                .db
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// The active state file.
    pub(crate) fn file_path(&self) -> PathBuf {
        lock(&self.shared.file).clone()
    }

    /// The committed metadata.
    pub(crate) fn meta(&self) -> SmMeta {
        lock(&self.shared.state).clone()
    }

    /// A read view at the committed state.
    pub(crate) fn view(&self) -> Result<RedbView, StoreError> {
        RedbView::open(&self.db())
    }

    /// The digest of the committed state ([`super::RaftStore::digest`]); blocking.
    pub(crate) fn digest(&self) -> Result<super::StateDigest, StoreError> {
        let view = self.view()?;
        let (sha256, tables, entries) = digest_tables(view.txn())?;
        Ok(super::StateDigest {
            revision: view.meta().revision,
            sha256,
            tables,
            entries,
        })
    }

    /// Notifications of the applied revision.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Revision> {
        self.shared.applied.subscribe()
    }

    /// Wakes every waiter without changing the revision (used at shutdown).
    pub(crate) fn wake_all(&self) {
        self.shared.applied.send_modify(|_| {});
    }

    /// Live handles of the state machine (the database closes when the last one drops).
    pub(crate) fn handles(&self) -> usize {
        Arc::strong_count(&self.shared)
    }

    /// Index statuses.
    pub(crate) fn index_statuses(&self) -> Vec<IndexStatus> {
        lock(&self.shared.index_status).clone()
    }

    /// Snapshot counters.
    pub(crate) fn stats(&self) -> &SmStats {
        &self.shared.stats
    }

    /// The current snapshot, if any.
    pub(crate) fn current_snapshot(&self) -> Option<(SnapshotMeta, PathBuf)> {
        lock(&self.shared.snapshots).current.clone()
    }

    /// The snapshot directory.
    pub(crate) fn snapshot_dir(&self) -> &Path {
        &self.shared.snapshot_dir
    }

    /// Makes every commit so far durable (no-op when nothing changed since the last one),
    /// and removes replaced state files whose readers are gone.
    pub(crate) fn checkpoint(&self) -> Result<(), StoreError> {
        self.remove_retired();
        if !self.shared.dirty.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let result = (|| {
            #[cfg(feature = "test-hooks")]
            if fs::remove_file(self.shared.dir.join(crate::test_hooks::FAIL_CHECKPOINT)).is_ok() {
                return Err(StoreError::Storage(
                    crate::test_hooks::full_disk().to_string(),
                ));
            }
            // An empty durable commit persists every earlier non-durable one.
            let txn = self.db().begin_write().map_err(storage)?;
            txn.commit().map_err(storage)
        })();
        if result.is_err() {
            self.shared.dirty.store(true, Ordering::SeqCst);
        } else {
            self.shared
                .stats
                .checkpoints
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn remove_retired(&self) {
        lock(&self.shared.retired).retain(|path| fs::remove_file(path).is_err() && path.exists());
    }

    /// Times the applies of the entries `tracker` follows (once; the Raft store's open).
    pub(crate) fn track(&self, tracker: Arc<Tracker>) {
        let _ = self.shared.tracker.set(tracker);
    }

    /// Applies committed entries in one transaction (blocking).
    pub(crate) fn apply_entries(
        &self,
        entries: Vec<Entry>,
    ) -> Result<Vec<ApplyResponse>, StoreError> {
        let shared = &*self.shared;
        #[cfg(feature = "test-hooks")]
        crate::test_hooks::hold_while(&shared.dir, crate::test_hooks::HOLD_APPLY);
        let indexes = (entries.first().zip(entries.last()))
            .map(|(first, last)| first.log_id.index..=last.log_id.index);
        let mut registry = lock(&shared.registry);
        // The state file only switches under the registry lock, so `db` stays the active one.
        let db = self.db();
        let mut meta = lock(&shared.state).clone();
        let mut txn = db.begin_write().map_err(storage)?;
        let durability = if shared.options.durable_apply {
            Durability::Immediate
        } else {
            Durability::None
        };
        txn.set_durability(durability).map_err(storage)?;
        let mut responses = Vec::with_capacity(entries.len());
        let applied = {
            let mut applier =
                Applier::new(TxnTables::new(&txn), &mut meta, registry.wants_writes());
            for entry in entries {
                applier.meta().last_applied = Some(entry.log_id);
                match entry.payload {
                    EntryPayload::Blank => responses.push(ApplyResponse::default()),
                    EntryPayload::Membership(membership) => {
                        applier.meta().membership =
                            StoredMembership::new(Some(entry.log_id), membership);
                        responses.push(ApplyResponse::default());
                    }
                    EntryPayload::Normal(proposal) => {
                        let mut outcomes = Vec::with_capacity(proposal.batches.len());
                        for batch in &proposal.batches {
                            let outcome = applier.apply(
                                batch,
                                proposal.journal_retention,
                                proposal.journal_max_bytes,
                            );
                            #[cfg(feature = "test-hooks")]
                            let outcome = if shared.dir.join(crate::test_hooks::FAIL_STATE).exists()
                            {
                                Err(StoreError::Storage(redb::Error::PreviousIo.to_string()))
                            } else {
                                outcome
                            };
                            outcomes.push(outcome.map_err(|error| {
                                self.stop_if_deterministic(Some(&entry.log_id), error)
                            })?);
                        }
                        responses.push(ApplyResponse { outcomes });
                    }
                }
            }
            applier.finish()
        };
        write_meta(&txn, &meta)?;
        txn.commit().map_err(storage)?;
        if !shared.options.durable_apply {
            shared.dirty.store(true, Ordering::SeqCst);
        }
        let revision = meta.revision;
        if !applied.is_empty() {
            let base = RedbView::open(&db).map_err(storage)?;
            registry.absorb(&base, applied);
            *lock(&shared.index_status) = registry.statuses();
        }
        // Published once the indexes are current: a status or waiter that sees the revision
        // also finds it in every index.
        *lock(&shared.state) = meta;
        drop(registry);
        shared.applied.send_if_modified(|current| {
            let changed = *current != revision;
            *current = revision;
            changed
        });
        if let (Some(tracker), Some(indexes)) = (shared.tracker.get(), indexes) {
            tracker.advance(Stage::Apply, Stage::Wake, indexes);
        }
        Ok(responses)
    }

    /// Builds, installs and from then on maintains a derived index (blocking).
    pub(crate) fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        let shared = &*self.shared;
        let _one_at_a_time = lock(&shared.registration);
        let filter = index.filter();
        for _attempt in 0..3 {
            // Pin a view and start capturing under the registry lock: every batch applied
            // after the view is captured.
            let view = {
                let mut registry = lock(&shared.registry);
                registry.capture = Capture::Capturing(Vec::new(), 0);
                self.view()
            };
            let view = match view {
                Ok(view) => view,
                Err(error) => {
                    lock(&shared.registry).capture = Capture::Idle;
                    return Err(error);
                }
            };
            let built_at = view.revision();
            // Build aside; writers keep going.
            let built = index.build(&view);
            drop(view);

            let mut registry = lock(&shared.registry);
            let captured = std::mem::replace(&mut registry.capture, Capture::Idle);
            let image = built?;
            let Capture::Capturing(captured, _) = captured else {
                // A snapshot replaced the state during the build, or the capture outgrew
                // its limit.
                continue;
            };
            let base = self.view()?;
            let memory_bytes = image.memory_bytes();
            index.install(image);
            let mut registered = vec![Registered {
                index,
                filter,
                revision: built_at,
                memory_bytes,
            }];
            replay(&base, &captured, &mut registered);
            registry.indexes.append(&mut registered);
            *lock(&shared.index_status) = registry.statuses();
            return Ok(());
        }

        // Snapshots kept replacing the state, or writes kept outgrowing the capture: build
        // while holding the registry lock (applies wait; nothing needs capturing).
        let mut registry = lock(&shared.registry);
        let view = self.view()?;
        let image = index.build(&view)?;
        let memory_bytes = image.memory_bytes();
        index.install(image);
        registry.indexes.push(Registered {
            index,
            filter,
            revision: view.revision(),
            memory_bytes,
        });
        *lock(&shared.index_status) = registry.statuses();
        Ok(())
    }

    /// Builds a snapshot of the current state (blocking). The outer error is the state's (a
    /// failed checkpoint poisons the state file: redb refuses every later transaction); the
    /// inner one is the snapshot file's, after which the state is as it was.
    ///
    /// The build holds its read view across the whole write of the file: a snapshot is one
    /// consistent view, so the pages written meanwhile stay pinned for as long as the file
    /// takes to write.
    pub(crate) fn build_snapshot(&self) -> Result<Result<Snapshot, StoreError>, StoreError> {
        let shared = &*self.shared;
        let started = Instant::now();
        // The log is purged up to the snapshot, so the state it covers must be durable.
        self.checkpoint().map_err(|error| {
            StoreError::Storage(format!("the checkpoint before a snapshot failed: {error}"))
        })?;
        let view = self.view().map_err(storage)?;
        let state = view.meta().clone();
        let index = state.last_applied.as_ref().map_or(0, |log_id| log_id.index);
        let snapshot_id = format!("{index}-{}", unique_suffix());
        let meta = SnapshotMeta {
            last_log_id: state.last_applied,
            last_membership: state.membership.clone(),
            snapshot_id: snapshot_id.clone(),
        };
        let header = SnapshotHeader {
            format: FORMAT,
            meta: meta.clone(),
            state,
        };
        let part = shared.snapshot_dir.join(format!("snap-{snapshot_id}.part"));
        let path = shared.snapshot_dir.join(format!("snap-{snapshot_id}.tnks"));
        let written = match write_snapshot(view.txn(), &header, &part) {
            Ok(written) => written,
            Err(error) => {
                let _ = fs::remove_file(&part);
                return Ok(Err(error));
            }
        };
        drop(view);
        if written.records > records_bound(written.bytes) {
            tracing::warn!(
                snapshot = %snapshot_id,
                bytes = written.bytes,
                records = written.records,
                bound = records_bound(written.bytes),
                "no member can install this snapshot: its records expand beyond the bound of \
                 its file's size; the log keeps the entries it covers until a snapshot can be \
                 installed"
            );
        }
        if let Err(error) = fs::rename(&part, &path) {
            let _ = fs::remove_file(&part);
            return Ok(Err(storage(error)));
        }
        // Durable before `set_current` removes an older snapshot.
        sync_dir(&shared.snapshot_dir);
        self.set_current(meta.clone(), path.clone());
        let counters = &shared.stats;
        counters.snapshots_built.fetch_add(1, Ordering::Relaxed);
        counters
            .last_build_micros
            .store(micros_since(started), Ordering::Relaxed);
        counters
            .last_snapshot_bytes
            .store(written.bytes, Ordering::Relaxed);
        let deferred_ms = counters.deferred_ms.swap(0, Ordering::Relaxed);
        tracing::info!(
            snapshot = %snapshot_id,
            bytes = written.bytes,
            rows = written.rows,
            duration_ms = started.elapsed().as_millis(),
            deferred = deferred_ms > 0,
            deferred_ms,
            "store snapshot built"
        );

        Ok(Ok(Snapshot {
            meta,
            snapshot: Box::new(SnapshotFile { path }),
        }))
    }

    /// Writes a complete state into a new state file in one durable transaction and
    /// compacts it while nothing else uses it. `fill` copies the store tables and returns
    /// the metadata to store with them. Returns the file's name, path and database; on
    /// failure the file is removed.
    fn write_fresh(
        &self,
        fill: impl FnOnce(&WriteTransaction) -> Result<SmMeta, StoreError>,
    ) -> Result<(String, PathBuf, Database), StoreError> {
        let name = format!("sm-{}.redb", unique_suffix());
        let path = self.shared.dir.join(&name);
        let written = (|| {
            let mut database = open_database(&path, self.shared.options.cache_bytes)?;
            let txn = database.begin_write().map_err(storage)?;
            let state = fill(&txn)?;
            write_meta(&txn, &state)?;
            txn.commit().map_err(storage)?;
            let started = Instant::now();
            compact(&mut database)?;
            self.shared
                .stats
                .last_compact_micros
                .store(micros_since(started), Ordering::Relaxed);
            Ok(database)
        })();
        match written {
            Ok(database) => Ok((name, path, database)),
            Err(error) => {
                let _ = fs::remove_file(&path);
                Err(error)
            }
        }
    }

    /// Makes a fresh state file the active one: pointer first, then the database handle;
    /// the replaced file goes once its readers are gone. Called with the registry lock held.
    fn switch_to(
        &self,
        name: &str,
        path: PathBuf,
        database: Arc<Database>,
    ) -> Result<(), StoreError> {
        if let Err(error) = write_pointer(&self.shared.dir, name) {
            drop(database);
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        let old_path = std::mem::replace(&mut *lock(&self.shared.file), path);
        let old = std::mem::replace(
            &mut *self
                .shared
                .db
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            database,
        );
        // The new file is durable, so nothing of the old one needs a checkpoint any more.
        self.shared.dirty.store(false, Ordering::SeqCst);
        drop(old);
        lock(&self.shared.retired).push(old_path);
        self.remove_retired();
        Ok(())
    }

    /// Installs a complete snapshot file (blocking): writes it into a fresh, compacted state
    /// file, switches to that file, then rebuilds every index aside and swaps it in.
    pub(crate) fn install(&self, meta: &SnapshotMeta, path: &Path) -> Result<(), StoreError> {
        let shared = &*self.shared;
        let started = Instant::now();
        let mut registry = lock(&shared.registry);
        let mut reader = SnapshotReader::open(path).map_err(storage)?;
        if reader.header().meta.last_log_id != meta.last_log_id {
            return Err(StoreError::Storage(format!(
                "snapshot file covers {:?}, the install asks for {:?}",
                reader.header().meta.last_log_id,
                meta.last_log_id
            )));
        }
        let mut state = reader.header().state.clone();
        state.last_applied = meta.last_log_id;
        state.membership = meta.last_membership.clone();

        // The trailing hash is checked before the transaction commits.
        let (name, file, database) = self.write_fresh(|txn| {
            copy_snapshot(&mut reader, txn)?;
            Ok(state.clone())
        })?;
        // The header's audit head is checked against the records it names before the new
        // state is used, as at start-up: a snapshot whose chain does not verify is refused
        // and the old state stays.
        let database = Arc::new(database);
        let verified = RedbView::open(&database).and_then(|view| {
            verify_audit(
                &view,
                shared.options.verify_full_chain,
                "in the snapshot to install",
            )
        });
        if let Err(error) = verified {
            drop(database);
            let _ = fs::remove_file(&file);
            return Err(error);
        }
        self.switch_to(&name, file, database)?;
        let revision = state.revision;
        if matches!(registry.capture, Capture::Capturing(..)) {
            registry.capture = Capture::Invalidated;
        }

        // Build every index aside from the new state, then swap; readers keep the old image.
        let rebuild_started = Instant::now();
        if !registry.indexes.is_empty() {
            let view = self.view().map_err(storage)?;
            for registered in &mut registry.indexes {
                let image = registered.index.build(&view).map_err(storage)?;
                registered.memory_bytes = image.memory_bytes();
                registered.index.install(image);
                registered.revision = revision;
            }
            *lock(&shared.index_status) = registry.statuses();
        }
        let rebuild_micros = micros_since(rebuild_started);
        *lock(&shared.state) = state;
        drop(registry);

        let final_path = shared
            .snapshot_dir
            .join(format!("snap-{}.tnks", file_safe(&meta.snapshot_id)));
        if path != final_path {
            fs::rename(path, &final_path).map_err(storage)?;
            sync_dir(&shared.snapshot_dir);
        }
        self.set_current(meta.clone(), final_path);
        shared.applied.send_if_modified(|current| {
            let changed = *current != revision;
            *current = revision;
            changed
        });
        let counters = &shared.stats;
        counters.snapshots_installed.fetch_add(1, Ordering::Relaxed);
        counters
            .last_install_micros
            .store(micros_since(started), Ordering::Relaxed);
        counters
            .last_index_rebuild_micros
            .store(rebuild_micros, Ordering::Relaxed);
        tracing::info!(
            snapshot = %meta.snapshot_id,
            revision = revision.get(),
            "store snapshot installed"
        );
        Ok(())
    }

    /// Rewrites the current state into a fresh, compacted state file and switches to it: a
    /// re-seed of the node from its own state (blocking). Applies wait until it is done;
    /// reads continue. The state does not change, so indexes keep their images.
    pub(crate) fn rewrite_in_place(&self) -> Result<Rewritten, StoreError> {
        let started = Instant::now();
        let registry = lock(&self.shared.registry);
        let bytes_before = fs::metadata(self.file_path()).map_or(0, |m| m.len());
        let view = self.view()?;
        let state = view.meta().clone();
        let (name, file, database) = self.write_fresh(|txn| {
            copy_tables(view.txn(), txn)?;
            Ok(state)
        })?;
        drop(view);
        self.switch_to(&name, file.clone(), Arc::new(database))?;
        drop(registry);
        self.shared.stats.rewrites.fetch_add(1, Ordering::Relaxed);
        let bytes_after = fs::metadata(&file).map_or(0, |m| m.len());
        tracing::info!(bytes_before, bytes_after, "store state file rewritten");
        Ok(Rewritten {
            bytes_before,
            bytes_after,
            micros: micros_since(started),
        })
    }

    /// Writes the current state into the new state file `target` from one read transaction,
    /// so the copy is consistent at the revision of that view, and returns the revision
    /// (blocking). Applies continue meanwhile. A directory whose `sm.redb` is this file and
    /// which has no log opens as a store at that state: openraft purges the empty log up to
    /// the applied id. The caller makes sure `target` does not exist.
    pub(crate) fn export_state(&self, target: &Path) -> Result<Revision, StoreError> {
        let view = self.view()?;
        let state = view.meta().clone();
        let written = (|| {
            let database = open_database(target, self.shared.options.cache_bytes)?;
            let txn = database.begin_write().map_err(storage)?;
            copy_tables(view.txn(), &txn)?;
            write_meta(&txn, &state)?;
            txn.commit().map_err(storage)?;
            Ok(database)
        })();
        // The copy is complete: the compaction needs no view of the live state.
        drop(view);
        let written = written.and_then(|mut database| compact(&mut database));
        if written.is_err() {
            let _ = fs::remove_file(target);
        }
        written.map(|()| state.revision)
    }

    /// A fresh file in the snapshot directory to receive a snapshot into.
    pub(crate) fn receive_path(&self) -> PathBuf {
        self.shared
            .snapshot_dir
            .join(format!("recv-{}.part", unique_suffix()))
    }

    /// Where the state machine stopped applying, once it did.
    pub(crate) fn stopped(&self) -> Option<ApplyStopped> {
        lock(&self.shared.stopped).clone()
    }

    /// The error that stops the state machine at a committed entry it cannot apply, or at a
    /// snapshot it cannot install (`log_id` is the last entry the snapshot covers): logged
    /// with [`APPLY_STOPPED`], the entry and the reason, kept for the status, and carried
    /// into openraft's fatal error, which stops the node (its role becomes `Shutdown`, so
    /// readiness fails). Nothing of the entry's transaction commits and a refused snapshot
    /// leaves the old state, so after a restart the entry applies again.
    /// [`StateMachine::stopped_at`] for an error that would come back at every attempt (a
    /// batch or a snapshot this binary cannot read, an audit chain that does not verify);
    /// any other error, such as a write the disk refused, is returned as it is: the Raft core
    /// stops on it, and a start retries the entry.
    fn stop_if_deterministic(&self, log_id: Option<&LogId>, error: StoreError) -> StoreError {
        if deterministic(&error) {
            self.stopped_at(log_id, error.to_string())
        } else {
            error
        }
    }

    fn stopped_at(&self, log_id: Option<&LogId>, reason: String) -> StoreError {
        let stop = ApplyStopped {
            index: log_id.map_or(0, |log_id| log_id.index),
            term: log_id.map_or(0, |log_id| log_id.leader_id.term),
            reason,
        };
        tracing::error!(
            code = APPLY_STOPPED,
            index = stop.index,
            term = stop.term,
            reason = %stop.reason,
            "the state machine stopped at an entry it cannot apply"
        );
        let stopped = StoreError::Storage(format!(
            "{APPLY_STOPPED}: the state machine stopped at log entry {} of term {}: {}",
            stop.index, stop.term, stop.reason
        ));
        *lock(&self.shared.stopped) = Some(stop);
        stopped
    }

    fn set_current(&self, meta: SnapshotMeta, path: PathBuf) {
        let mut files = lock(&self.shared.snapshots);
        let Some((_, old)) = files.current.replace((meta, path)) else {
            return;
        };
        let current = files.current.as_ref().map(|(_, path)| path.clone());
        if current.as_ref() == Some(&old) {
            return;
        }
        if let Some(oldest) = files.previous.replace(old)
            && current.as_ref() != Some(&oldest)
        {
            let _ = fs::remove_file(oldest);
        }
    }
}

fn write_meta(txn: &WriteTransaction, meta: &SmMeta) -> Result<(), StoreError> {
    let encoded = meta.encode()?;
    let mut table = txn.open_table(META).map_err(storage)?;
    table.insert(META_STATE, &encoded[..]).map_err(storage)?;
    Ok(())
}

/// The start of the error of an audit chain that does not verify.
const AUDIT_UNVERIFIED: &str = "the audit chain does not verify";

/// Whether `error` comes back at every attempt: data this binary cannot read or encode, or
/// an audit chain that does not verify. A storage error from the disk does not.
fn deterministic(error: &StoreError) -> bool {
    match error {
        StoreError::Codec(_) => true,
        StoreError::Storage(detail) => detail.starts_with(AUDIT_UNVERIFIED),
        _ => false,
    }
}

/// Verifies the audit chain against the committed head: the head record recomputes to the
/// stored hash and links to its predecessor, and nothing follows it. With `full`, every
/// record from 1 is verified. `when` names the check in the error.
fn verify_audit(view: &RedbView, full: bool, when: &str) -> Result<(), StoreError> {
    let head = view.meta().audit_head;
    let fail = |detail: String| StoreError::Storage(format!("{AUDIT_UNVERIFIED} {when}: {detail}"));
    if full {
        let mut verifier = ChainVerifier::new();
        let mut range = KeyRange::all();
        loop {
            let page = view.scan(tables::AUDIT.name(), range.clone(), 1_024, false)?;
            let Some((last, _)) = page.last() else {
                break;
            };
            range = KeyRange::all().after(last.clone());
            for (_, versioned) in page {
                let record = tables::AUDIT.decode(&versioned.value)?;
                verifier
                    .push(&record)
                    .map_err(|error| fail(error.to_string()))?;
            }
        }
        if verifier.head() != head {
            return Err(fail(format!(
                "the chain ends at record {}, the store head is record {}",
                verifier.head().seq,
                head.seq
            )));
        }
        return Ok(());
    }
    let record = |seq: AuditSeq| -> Result<Option<AuditRecord>, StoreError> {
        view.get(tables::AUDIT.name(), &tables::AUDIT.key(&seq))?
            .map(|versioned| {
                tables::AUDIT
                    .decode(&versioned.value)
                    .map_err(StoreError::from)
            })
            .transpose()
    };
    if record(head.seq.next())?.is_some() {
        return Err(fail(format!("a record follows the head {}", head.seq)));
    }
    if head.seq == AuditSeq::NONE {
        return Ok(());
    }
    let Some(last) = record(head.seq)? else {
        return Err(fail(format!("head record {} is missing", head.seq)));
    };
    if last.seq != head.seq || last.hash != head.hash || last.compute_hash()? != last.hash {
        return Err(fail(format!("head record {} has been altered", head.seq)));
    }
    if head.seq.get() > 1 {
        let Some(previous) = record(AuditSeq(head.seq.get() - 1))? else {
            return Err(fail(format!("record {} is missing", head.seq.get() - 1)));
        };
        if previous.compute_hash()? != previous.hash || previous.hash != last.prev {
            return Err(fail(format!(
                "record {} does not link to its predecessor",
                head.seq
            )));
        }
    }
    Ok(())
}

/// The suffix of a snapshot this binary cannot read, moved aside at start.
const UNREADABLE: &str = "unreadable";

/// Removes partial files and all but the two newest snapshots; returns those two. A
/// snapshot this binary cannot read (one a newer release wrote, read by an older one) is
/// moved aside as `<name>.unreadable`, never removed: the release that wrote it may still
/// need it, and an operator can put it back.
fn scan_snapshots(dir: &Path) -> Result<SnapshotFiles, StoreError> {
    let mut complete = Vec::new();
    for entry in fs::read_dir(dir).map_err(storage)? {
        let path = entry.map_err(storage)?.path();
        let is_snapshot = path
            .extension()
            .is_some_and(|extension| extension == "tnks");
        if !is_snapshot {
            if path
                .extension()
                .is_some_and(|extension| extension == "part")
            {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        match read_header(&path) {
            Ok(header) => complete.push((header.meta, path)),
            Err(error) => {
                let mut aside = path.clone().into_os_string();
                aside.push(".");
                aside.push(UNREADABLE);
                let moved = fs::rename(&path, &aside);
                tracing::warn!(
                    path = %path.display(),
                    aside = %Path::new(&aside).display(),
                    moved = moved.is_ok(),
                    %error,
                    "a snapshot this binary cannot read is moved aside and kept"
                );
            }
        }
    }
    complete.sort_by_key(|(meta, _)| meta.last_log_id);
    let current = complete.pop();
    let previous = complete.pop().map(|(_, path)| path);
    for (_, path) in complete {
        let _ = fs::remove_file(path);
    }
    Ok(SnapshotFiles { current, previous })
}

/// Total size of the files in a directory (not recursive).
pub(crate) fn dir_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.metadata().ok())
            .filter(fs::Metadata::is_file)
            .map(|metadata| metadata.len())
            .sum()
    })
}

/// Builds snapshots for openraft.
pub(crate) struct SnapshotBuilder {
    sm: StateMachine,
}

impl RaftSnapshotBuilder<TypeConfig> for SnapshotBuilder {
    /// A failed snapshot file answers the current snapshot: openraft ignores a snapshot
    /// that is not newer than the current one, so it purges nothing, the log keeps the
    /// entries and the next trigger builds again. Any other error ends the Raft core.
    async fn build_snapshot(&mut self) -> Result<Snapshot, StorageError> {
        let stats = &self.sm.shared.stats;
        stats.snapshotting.store(true, Ordering::Relaxed);
        let sm = self.sm.clone();
        let built = tokio::task::spawn_blocking(move || sm.build_snapshot()).await;
        stats.snapshotting.store(false, Ordering::Relaxed);
        match built.map_err(snapshot_write)?.map_err(snapshot_write)? {
            Ok(snapshot) => {
                stats.snapshot_failed.store(false, Ordering::Relaxed);
                Ok(snapshot)
            }
            Err(error) => {
                tracing::error!(
                    code = SNAPSHOT_FAILED,
                    %error,
                    "the snapshot file could not be written; the log keeps its entries and the \
                     snapshot is built again once one fits"
                );
                stats.snapshot_failed.store(true, Ordering::Relaxed);
                let (meta, path) = self.sm.current_snapshot().unwrap_or_default();
                Ok(Snapshot {
                    meta,
                    snapshot: Box::new(SnapshotFile { path }),
                })
            }
        }
    }
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "openraft declares these methods async; the bodies are short and synchronous"
)]
impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotBuilder = SnapshotBuilder;

    async fn applied_state(&mut self) -> Result<(Option<LogId>, StoredMembership), StorageError> {
        let meta = lock(&self.shared.state);
        Ok((meta.last_applied, meta.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<ApplyResponse>, StorageError>
    where
        I: IntoIterator<Item = Entry> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<Entry> = entries.into_iter().collect();
        let sm = self.clone();
        tokio::task::spawn_blocking(move || sm.apply_entries(entries))
            .await
            .map_err(sm_write)?
            .map_err(sm_write)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        SnapshotBuilder { sm: self.clone() }
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<SnapshotFile>, StorageError> {
        let path = self.receive_path();
        fs::File::create(&path).map_err(snapshot_write)?;
        Ok(Box::new(SnapshotFile { path }))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta,
        snapshot: Box<SnapshotFile>,
    ) -> Result<(), StorageError> {
        let sm = self.clone();
        let meta = meta.clone();
        tokio::task::spawn_blocking(move || {
            sm.install(&meta, &snapshot.path).map_err(|error| {
                let failed = StoreError::Storage(format!(
                    "the snapshot {} cannot be installed: {error}",
                    meta.snapshot_id
                ));
                if deterministic(&error) {
                    sm.stopped_at(meta.last_log_id.as_ref(), failed.to_string())
                } else {
                    failed
                }
            })
        })
        .await
        .map_err(snapshot_write)?
        .map_err(snapshot_write)
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot>, StorageError> {
        Ok(self.current_snapshot().map(|(meta, path)| Snapshot {
            meta,
            snapshot: Box::new(SnapshotFile { path }),
        }))
    }
}

#[cfg(test)]
mod golden_tests;

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tenko_core::{
        Principal, SystemComponent, Timestamp,
        audit::{AuditAction, AuditDraft},
        codec::to_cbor,
    };

    use super::*;
    use crate::{
        WriteBatch,
        layout::INITIAL_FILE,
        raft::types::{Proposal, ProposedBatch},
    };

    const OPTIONS: SmOptions = SmOptions {
        cache_bytes: 1 << 20,
        durable_apply: false,
        verify_full_chain: false,
    };

    /// An entry at `index` of term 1 whose one batch writes the row `n` and audits it.
    fn audited_entry(index: u64, n: u8) -> Entry {
        let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Store), at);
        batch
            .put(
                TableName::from_static("ipam.sm_test_rows"),
                Bytes::from(vec![n]),
                Bytes::from_static(b"value"),
            )
            .audit(AuditDraft::success(
                AuditAction::from_static("ipam.sm_test.write"),
                Vec::new(),
            ));
        Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
            payload: EntryPayload::Normal(Proposal {
                journal_retention: 100,
                journal_max_bytes: 0,
                batches: vec![ProposedBatch {
                    batch: to_cbor(&batch).expect("encode"),
                    fingerprint: None,
                }],
                seq: 0,
            }),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tenko-sm-test-{name}-{}-{}",
            std::process::id(),
            unique_suffix()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn pointer_selects_the_active_file_and_stale_files_go() {
        let dir = temp_dir("pointer");
        assert_eq!(active_file(&dir).expect("default"), INITIAL_FILE);
        fs::write(dir.join("sm.redb"), b"old").expect("write");
        fs::write(dir.join("sm-1.redb"), b"new").expect("write");
        fs::write(dir.join("sm-2.redb"), b"abandoned install").expect("write");
        fs::write(dir.join(POINTER_PART), b"sm-2.redb").expect("write");
        fs::write(dir.join("log.redb"), b"log").expect("write");
        write_pointer(&dir, "sm-1.redb").expect("pointer");
        let active = active_file(&dir).expect("active");
        assert_eq!(active, "sm-1.redb");
        remove_stale_files(&dir, &active);
        let mut left: Vec<String> = fs::read_dir(&dir)
            .expect("list")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, vec!["log.redb", "sm-1.redb", "sm.current"]);
        fs::remove_file(dir.join("sm-1.redb")).expect("remove");
        assert!(
            active_file(&dir).is_err(),
            "a pointer to a missing file is an error, never an empty store"
        );
        fs::remove_dir_all(&dir).expect("clean up");
    }

    /// The rows of `ipam.sm_test_rows` as a count. Each build tells the test it started
    /// (`true`) and waits until the test lets it go on.
    struct GatedRows {
        started: std::sync::mpsc::Sender<bool>,
        go: Mutex<std::sync::mpsc::Receiver<()>>,
        rows: Mutex<usize>,
    }

    struct RowCount(Revision, usize);

    impl crate::api::IndexImage for RowCount {
        fn revision(&self) -> Revision {
            self.0
        }
    }

    fn count_rows(view: &dyn ReadView) -> Result<usize, StoreError> {
        let rows = TableName::from_static("ipam.sm_test_rows");
        Ok(view.scan(&rows, KeyRange::all(), usize::MAX, false)?.len())
    }

    impl DerivedIndex for GatedRows {
        fn build(
            &self,
            view: &dyn ReadView,
        ) -> Result<Box<dyn crate::api::IndexImage>, StoreError> {
            self.started.send(true).expect("the test listens");
            lock(&self.go)
                .recv()
                .expect("the test lets the build go on");
            Ok(Box::new(RowCount(view.revision(), count_rows(view)?)))
        }

        fn install(&self, image: Box<dyn crate::api::IndexImage>) {
            let image = crate::api::downcast_image::<RowCount>(image).expect("a row count");
            *lock(&self.rows) = image.1;
        }

        fn apply(&self, _changes: &crate::api::ChangeSet, view: &dyn ReadView) {
            *lock(&self.rows) = count_rows(view).expect("count");
        }
    }

    // A registration whose build is overtaken starts over: by a snapshot install, then by
    // writes that outgrow the capture, until it builds while holding the lock the apply
    // path takes. The index it installs is exact either way.
    #[test]
    fn an_overtaken_registration_starts_over_and_finally_builds_under_the_lock() {
        let source_dir = temp_dir("register-source");
        let source = StateMachine::open(&source_dir, OPTIONS).expect("open");
        source
            .apply_entries(vec![audited_entry(1, 1), audited_entry(2, 2)])
            .expect("apply");
        let snapshot = source
            .build_snapshot()
            .expect("snapshot")
            .expect("snapshot file");

        let dir = temp_dir("register");
        let sm = StateMachine::open(&dir, OPTIONS).expect("open");
        sm.apply_entries(vec![audited_entry(1, 1)]).expect("apply");
        lock(&sm.shared.registry).capture_limit = 1;
        let (started, builds) = std::sync::mpsc::channel();
        let (go, gate) = std::sync::mpsc::channel();
        let index = Arc::new(GatedRows {
            started,
            go: Mutex::new(gate),
            rows: Mutex::new(0),
        });
        // The registration reports its end on the same channel (`false`), so a registration
        // that ends before the test expects fails here instead of leaving the test waiting.
        let registering = {
            let (sm, index, ended) = (sm.clone(), Arc::clone(&index), index.started.clone());
            std::thread::spawn(move || {
                let registered = sm.register_index(index);
                ended.send(false).expect("the test listens");
                registered
            })
        };
        let build_starts = |attempt: &str| {
            let started = builds.recv().expect("the registration reports");
            assert!(started, "the registration ended before the {attempt}");
        };
        // Each attempt is overtaken while it builds.
        build_starts("first attempt");
        sm.install(&snapshot.meta, &snapshot.snapshot.path)
            .expect("install");
        go.send(()).expect("go");
        for entry in [3, 4] {
            build_starts("next attempt");
            sm.apply_entries(vec![audited_entry(
                entry,
                u8::try_from(entry).expect("row"),
            )])
            .expect("apply");
            go.send(()).expect("go");
        }
        // The last build runs while it holds the lock the apply path takes.
        build_starts("build under the lock");
        go.send(()).expect("go");
        assert!(!builds.recv().expect("the end"), "no further build");
        registering
            .join()
            .expect("the registration returns")
            .expect("registered");
        assert_eq!(*lock(&index.rows), 4);
        sm.apply_entries(vec![audited_entry(5, 5)]).expect("apply");
        assert_eq!(*lock(&index.rows), 5);
        assert_eq!(sm.index_statuses()[0].revision, sm.meta().revision);
        drop((source, sm));
        fs::remove_dir_all(&source_dir).expect("clean up");
        fs::remove_dir_all(&dir).expect("clean up");
    }

    /// A batch with every map a batch can hold: the batch, a precondition, a mutation, an
    /// audit draft, its details and a field change.
    fn full_batch(principal: Principal) -> WriteBatch {
        use tenko_core::{
            CounterKey, IdempotencyKey, NodeId, ObjectRef, RequestId,
            audit::{AuditDetails, AuditOutcome, FieldChange},
        };
        let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
        let rows = TableName::from_static("ipam.sm_test_rows");
        let counter = CounterKey::new("ipam.sm_test_counter");
        let mut batch = WriteBatch::new(principal, at);
        batch.request = Some(RequestId::generate());
        batch.idempotency = Some(IdempotencyKey::new("exact-1").expect("key"));
        let mut failed =
            AuditDraft::success(AuditAction::from_static("ipam.sm_test.refuse"), Vec::new());
        failed.outcome = AuditOutcome::failed(&StoreError::Timeout);
        failed.source_ip = Some("2001:db8::7".parse().expect("address"));
        let mut changed = AuditDraft::success(
            AuditAction::from_static("ipam.sm_test.write"),
            vec![ObjectRef::node(NodeId(7))],
        );
        changed.source_ip = Some("192.0.2.7".parse().expect("address"));
        changed.details = AuditDetails {
            changes: vec![
                FieldChange {
                    object: Some(ObjectRef::node(NodeId(7))),
                    field: "status".to_owned(),
                    old: None,
                    new: Some("active".to_owned()),
                },
                FieldChange {
                    object: None,
                    field: "TGL-02".to_owned(),
                    old: Some("off".to_owned()),
                    new: None,
                },
            ],
            context: [("attempted".to_owned(), "admin".to_owned())].into(),
        };
        batch
            .expect_version(rows.clone(), Bytes::from_static(b"r"), Some(Revision(1)))
            .expect_counter(counter.clone(), 0)
            .put(
                rows.clone(),
                Bytes::from_static(b"r"),
                Bytes::from_static(b"v"),
            )
            .delete(rows, Bytes::from_static(b"gone"))
            .bump(counter)
            .audit(changed)
            .audit(failed);
        batch
    }

    // The exact decode accepts every batch this version writes, whatever its encoder leaves
    // out (empty lists, absent options, defaults) and in whatever order its maps arrive: a
    // false refusal would stop a healthy cluster.
    #[test]
    fn every_batch_this_version_writes_decodes_exactly() {
        use tenko_core::{
            ApiTokenId, AuthStrength, SessionId, UserId,
            codec::{from_cbor_exact, to_canonical_cbor},
        };
        let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
        let principals = [
            Principal::system(SystemComponent::Store),
            Principal::System {
                component: SystemComponent::Ipam,
                on_behalf_of: Some(UserId::generate()),
            },
            Principal::User {
                id: UserId::generate(),
                session: SessionId::generate(),
                strength: AuthStrength::Passkey,
                delegation: None,
            },
            Principal::Token {
                id: ApiTokenId::generate(),
                owner: UserId::generate(),
            },
        ];
        let mut batches = vec![WriteBatch::new(
            Principal::system(SystemComponent::Store),
            at,
        )];
        batches.extend(principals.into_iter().map(full_batch));
        if let EntryPayload::Normal(proposal) = audited_entry(1, 1).payload {
            batches.push(from_cbor_exact(&proposal.batches[0].batch).expect("the entry's batch"));
        }
        assert_eq!(batches.len(), 6);
        for batch in batches {
            for encoded in [
                to_cbor(&batch).expect("encode").to_vec(),
                to_canonical_cbor(&batch).expect("canonical"),
            ] {
                assert_eq!(
                    from_cbor_exact::<WriteBatch>(&encoded).expect("decodes exactly"),
                    batch
                );
            }
        }
    }

    /// `bytes` with the entry `"future": 1` (a field of a newer release) added to the map
    /// at `at`, or to the first map after the first occurrence of `after` (past one array
    /// header).
    fn with_unknown_field(bytes: &[u8], after: &[u8]) -> Vec<u8> {
        let mut at = if after.is_empty() {
            0
        } else {
            bytes
                .windows(after.len())
                .position(|window| window == after)
                .expect("the place is encoded")
                + after.len()
        };
        if (0x80..0x98).contains(&bytes[at]) {
            at += 1;
        }
        assert!(
            (0xA0..0xB7).contains(&bytes[at]),
            "a short map header at {at}"
        );
        let mut out = bytes.to_vec();
        out[at] += 1;
        let field = [0x66, b'f', b'u', b't', b'u', b'r', b'e', 0x01];
        out.splice(at + 1..=at, field);
        out
    }

    /// The CBOR text string `text`.
    fn cbor_text(text: &str) -> Vec<u8> {
        let mut out = vec![0x60 + u8::try_from(text.len()).expect("short")];
        out.extend_from_slice(text.as_bytes());
        out
    }

    // A field this binary does not know, in any part of a replicated batch, stops the state
    // machine at the entry instead of being ignored; the same bytes without it apply. The
    // two parts of the entry around the batches refuse it already when the entry is read.
    // Stored records keep their tolerant reads: a job's batch or an audit record with a
    // field of a newer release still reads.
    #[test]
    fn a_batch_with_an_unknown_field_stops_the_member_and_stored_records_still_read() {
        use tenko_core::codec::from_cbor;
        let batch = full_batch(Principal::system(SystemComponent::Store));
        let plain = to_cbor(&batch).expect("encode").to_vec();
        let entry = |bytes: Vec<u8>| Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: EntryPayload::Normal(Proposal {
                journal_retention: 100,
                journal_max_bytes: 0,
                batches: vec![ProposedBatch {
                    batch: Bytes::from(bytes),
                    fingerprint: None,
                }],
                seq: 0,
            }),
        };
        for (place, after) in [
            ("batch", Vec::new()),
            ("precondition", cbor_text("Version")),
            ("mutation", cbor_text("Put")),
            ("audit draft", cbor_text("audit")),
            ("audit details", cbor_text("details")),
            ("field change", cbor_text("changes")),
        ] {
            let unknown = with_unknown_field(&plain, &after);
            assert_eq!(
                from_cbor::<WriteBatch>(&unknown).expect("a job's batch reads tolerantly"),
                batch,
                "{place}"
            );
            let dir = temp_dir("unknown-field");
            let sm = StateMachine::open(&dir, OPTIONS).expect("open");
            let error = sm
                .apply_entries(vec![entry(unknown)])
                .expect_err("an unknown field stops the member");
            assert!(
                error.to_string().contains(APPLY_STOPPED)
                    && error.to_string().contains("log entry 1 ")
                    && error.to_string().contains("unknown field `"),
                "{place}: {error}"
            );
            assert_eq!(sm.stopped().map(|stop| stop.index), Some(1), "{place}");
            assert_eq!(sm.meta().revision, Revision::ZERO, "{place}");
            let responses = sm
                .apply_entries(vec![entry(plain.clone())])
                .expect("the batch without the field applies");
            assert!(
                matches!(
                    responses[0].outcomes[..],
                    [crate::raft::types::BatchOutcome::PreconditionFailed(_)]
                ),
                "{place}: {responses:?}"
            );
            drop(sm);
            fs::remove_dir_all(&dir).expect("clean up");
        }

        let encoded = to_cbor(&entry(plain.clone())).expect("entry").to_vec();
        assert_eq!(
            from_cbor::<Entry>(&encoded).expect("the entry"),
            entry(plain.clone())
        );
        for after in [cbor_text("Normal"), cbor_text("batches")] {
            let unknown = with_unknown_field(&encoded, &after);
            let Err(error) = from_cbor::<Entry>(&unknown) else {
                panic!("an entry with an unknown field after {after:?} must not read");
            };
            assert!(error.to_string().contains("future"), "{error}");
        }

        let at = Timestamp::from_unix_nanos(1_791_547_200_000_000_000).expect("timestamp");
        let record = AuditRecord::seal(
            AuditSeq(1),
            Revision(1),
            at,
            Principal::system(SystemComponent::Store),
            None,
            batch.audit[0].clone(),
            tenko_core::audit::ChainHead::default().hash,
        )
        .expect("seal");
        let stored = tables::AUDIT.encode(&record).expect("encode").to_vec();
        for after in [
            cbor_text("draft"),
            cbor_text("details"),
            cbor_text("changes"),
        ] {
            let newer = with_unknown_field(&stored, &after);
            assert_eq!(
                tables::AUDIT
                    .decode(&newer)
                    .expect("a stored audit record reads tolerantly"),
                record
            );
        }
    }

    // A snapshot whose header names an audit head its records do not end at is refused at
    // install, before the store switches to it: the state stays as it was.
    #[test]
    fn a_snapshot_whose_audit_head_does_not_verify_is_not_installed() {
        let source_dir = temp_dir("audit-source");
        let source = StateMachine::open(&source_dir, OPTIONS).expect("open");
        source
            .apply_entries(vec![audited_entry(1, 1), audited_entry(2, 2)])
            .expect("apply");
        let honest = source
            .build_snapshot()
            .expect("snapshot")
            .expect("snapshot file");
        let forged = source_dir.join("forged.tnks");
        {
            let view = source.view().expect("view");
            let mut state = view.meta().clone();
            assert_eq!(state.audit_head.seq, AuditSeq(2));
            state.audit_head.seq = AuditSeq(1);
            let header = SnapshotHeader {
                format: FORMAT,
                meta: honest.meta.clone(),
                state,
            };
            write_snapshot(view.txn(), &header, &forged).expect("write");
        }

        let target_dir = temp_dir("audit-target");
        let target = StateMachine::open(&target_dir, OPTIONS).expect("open");
        let file = target.file_path();
        // Through openraft's entry, which stops the member and records why.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let refused = runtime.block_on(RaftStateMachine::install_snapshot(
            &mut target.clone(),
            &honest.meta,
            Box::new(SnapshotFile { path: forged }),
        ));
        let Err(error) = refused else {
            panic!("a head the records do not end at must not install");
        };
        let stop = target.stopped().expect("the stop is recorded");
        assert_eq!(Some(stop.index), honest.meta.last_log_id.map(|id| id.index));
        for text in [error.to_string(), stop.reason] {
            assert!(
                text.contains("cannot be installed")
                    && text.contains(
                        "does not verify in the snapshot to install: a record follows the head 1"
                    ),
                "{text}"
            );
        }
        assert_eq!(target.meta().revision, Revision::ZERO);
        assert_eq!(target.file_path(), file, "the store did not switch");
        target
            .install(&honest.meta, &honest.snapshot.path)
            .expect("the honest snapshot installs");
        assert_eq!(target.meta().revision, source.meta().revision);
        drop((source, target));
        fs::remove_dir_all(&source_dir).expect("clean up");
        fs::remove_dir_all(&target_dir).expect("clean up");
    }

    // A snapshot this binary cannot read, as a newer release's snapshot read by an older
    // one, is kept beside the others under another name; the readable ones stay in use.
    #[test]
    fn an_unreadable_snapshot_is_moved_aside_not_removed() {
        let dir = temp_dir("unreadable");
        let newer = b"TNKSNAP1 a header of a format this binary does not know";
        fs::write(dir.join("snap-9-newer.tnks"), newer).expect("write");
        let files = scan_snapshots(&dir).expect("scan");
        assert!(files.current.is_none() && files.previous.is_none());
        assert!(!dir.join("snap-9-newer.tnks").exists());
        assert_eq!(
            fs::read(dir.join("snap-9-newer.tnks.unreadable")).expect("kept aside"),
            newer
        );
        let again = scan_snapshots(&dir).expect("a second start");
        assert!(again.current.is_none());
        assert!(dir.join("snap-9-newer.tnks.unreadable").exists());
        fs::remove_dir_all(&dir).expect("clean up");
    }
}
