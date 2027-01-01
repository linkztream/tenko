//! The Raft store (WP1.1): [`RaftStore`] implements [`Store`] with openraft 0.9 over redb
//! (ADR 0002, ADR 0011), with the exact semantics of `MemStore` and the same conformance
//! suite.
//!
//! # Data directory
//!
//! | Path | Content |
//! |---|---|
//! | `log.redb` | The Raft log, vote and committed id (`log`), fsynced by group commit |
//! | `sm.redb` | The state machine: one redb table per store table plus `_meta` (`stored`), until the first snapshot install |
//! | `sm-<id>.redb` | The state machine after a snapshot install or an in-place re-seed: a fresh, compacted file |
//! | `sm.current` | Names the active state file once it is not `sm.redb` (replaced atomically) |
//! | `snapshots/` | The current snapshot file and the one before it (`snapshot`) |
//!
//! The directory must be on SSD or `NVMe` storage (ADR 0002 condition 7); [`RaftStore::open`]
//! measures durable commits there first and warns through `tracing` when the median is
//! above 10 ms (OPS-19, [`fsync`]); [`StoreStatus::fsync_p50_micros`] reports it.
//!
//! # Writes
//!
//! [`Store::propose`] validates the batch ([`WriteBatch::validate`]), encodes it once and
//! queues it to the coalescer (`coalescer`), which packs queued batches into Raft entries
//! within [`CoalescerConfig`]. The state machine (`sm`, `apply`) applies the batches of an
//! entry in order, each against its own preconditions, in one redb transaction with the
//! journal, audit chain and idempotency records, then updates the derived indexes with a
//! view at each change set's revision; only then does `propose` return.
//!
//! # Reads and watches
//!
//! Reads are redb read transactions (`view`): `Local` at once, `AtLeast` after waiting for
//! the applied revision, `Linearizable` after openraft confirms leadership and the state
//! machine has caught up. Watches replay `sys.journal` and follow the applied revision
//! (`watch`). A view pins the pages of its revision until it is dropped, so hold views
//! briefly: one kept for hours under writes makes `sm.redb` grow.
//!
//! # Snapshots, purge and recovery
//!
//! A maintenance task builds a snapshot when [`SnapshotPolicy::every_entries`] entries
//! have been applied since the last one, or [`SnapshotPolicy::every_log_bytes`] bytes of log
//! as a sanity bound; openraft then purges the log behind it, keeping
//! [`SnapshotPolicy::keep_entries`] (snapshot-and-purge, ADR 0002 condition 4). The build
//! streams a redb read transaction (an MVCC view) to a file on a blocking task beside the
//! apply path, and the trigger waits while the commit queue is deep, at most
//! [`SNAPSHOT_MAX_DEFERRAL`] ([`snapshot_decision`], ADR 0030). On a single node the
//! snapshot serves only the log's compaction. Opening replays the log into the state
//! machine before it returns, verifies the head of the audit chain (or all of it,
//! [`RaftStoreConfig::verify_full_audit_chain`]) and, should the durable state ever lag
//! behind the purged log, reinstalls the current snapshot first.
//!
//! # Disk usage and re-seeding
//!
//! redb never repacks a file in place: under incremental writes the state file keeps free
//! pages, and below 4 GiB it grows by doubling. A snapshot install therefore never writes
//! into the live file: it writes the state into a fresh file in one transaction, compacts it
//! and switches to it atomically (`sm`). The journal is bounded by
//! [`RaftStoreConfig::journal_max_bytes`] as well as by its change-set count, because the
//! change set of a bulk batch lists every key it wrote.
//!
//! **Re-seed rule (ADR 0002), for the server's maintenance task:** re-seed a node when its
//! state file passes about twice the live data. Apply the rule to the size at start-up,
//! [`DiskUsage::state_ratio_at_open`]: a clean shutdown leaves the file holding only the
//! pages in use (redb trims the rest when it closes). While the store runs, redb keeps up to
//! as much free space again as it has pages in use (it grows a file below 4 GiB by
//! doubling), so the running ratio ([`StoreStatus::sm_file_ratio`], [`DiskUsage::state_ratio`])
//! can read up to about twice the figure at rest: in M6 a freshly re-seeded file read 2.53x
//! after its first write and 1.26x at rest. A running ratio above about 4 corresponds to the
//! 2x rule. All these figures are cached; reading them costs nothing. A member of a cluster
//! can be re-seeded by rejoining with an empty data directory (it catches up by snapshot);
//! any node, a single voter included, can call [`RaftStore::reseed_in_place`], which rewrites
//! its own state into a fresh, compacted file. Writes wait while that runs (it copies the
//! whole state: about 4 s for 1,000,000 records in M6); reads continue. The measured effect is
//! in `bench/phase1-store/results/2026-10-09-windows.md` (M6).
//!
//! # Clusters
//!
//! A store with `bootstrap` set initializes a single-voter cluster on first start and
//! waits for its own leadership at every start while it is the only voter. A member of a
//! cluster of several voters opens without waiting: its leader is elected once the peer
//! transport is up ([`RaftStore::set_transport`]), which `tenko serve` does in its cluster
//! step. A store directory that `tenko cluster join` prepared carries the marker
//! [`JOINING_MARKER`] until the join completed, and is never initialized as a cluster of
//! its own. The directory remembers its node id ([`NODE_ID_FILE`]) and refuses to open
//! under another one, so two members can never share a Raft id. A directory with that file
//! whose Raft log is lost does not open as a member of several voters: the vote the log held
//! is lost with it.
//!
//! Membership changes ([`RaftStore::add_learner`], [`RaftStore::change_membership`]) go
//! through the leader. A follower forwards its writes to the leader over the transport's
//! leader link ([`network::LeaderLink`]) and returns once it has applied the commit
//! itself, so a write is readable on the member that served it at once (read-your-writes);
//! a forward goes to another leader only when the answer proves that nothing was queued. A
//! linearizable read on a follower asks the leader for a read index and waits until it has
//! applied that far. [`StoreStatus::quorum`] reports whether this member is in contact with
//! a quorum, and [`RaftStore::digest`] hashes the whole state to compare members.

#[cfg(feature = "testing")]
pub mod fixture;
pub mod fsync;
pub mod log;
pub mod network;
pub mod types;
// The cluster recovery: a closed store read and replayed for a forced step.
pub mod recover;

mod apply;
// WP9.6: what goes to disk is compressed (ADR 0030).
mod coalescer;
mod compress;
mod confirm;
mod disk;
mod guard;
mod index;
mod leadership;
mod sm;
mod snapshot;
mod stored;
mod view;
mod watch;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use openraft::{BasicNode, ServerState, error::Fatal, storage::RaftLogStorage as _};
use tenko_core::{
    NodeId, Revision, TableName,
    audit::Digest,
    codec::{from_cbor_exact, to_cbor},
};
use tokio::{
    io::AsyncWriteExt as _,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tracing::{Instrument as _, field::Empty};

use self::{
    coalescer::{Claim, CoalescerStats, Hold, Queued, Refused},
    confirm::{Confirmation, Confirmer},
    fsync::FsyncProbe,
    leadership::LeadershipState,
    log::LogStore,
    network::{
        ContactBook, ForwardError, LeaderLink as _, NetworkFactory, NoPeers, PeerTransport,
        ReadIndex, SwitchTransport,
    },
    sm::{SmOptions, StateMachine},
    types::{LogId, ProposedBatch, Raft, RaftNodeId, Snapshot, SnapshotFile, SnapshotMeta, Vote},
};
use crate::api::{
    ChangeStream, CoalescerConfig, Committed, DerivedIndex, FenceReason, Leadership, Mutation,
    Pressure, QuorumState, ReadConsistency, ReadView, SignIn, Store, StoreError, StoreRole,
    StoreSafety, StoreStatus, WatchFilter, WriteBatch,
};

/// openraft 0.9 as the store uses it: a peer transport (`tenko-cluster`) takes the wire
/// types from here, so both sides always agree on the version.
pub use openraft;

/// The file in a store directory that marks a pending `tenko cluster join`: such a
/// directory is never initialized as a cluster of its own.
pub const JOINING_MARKER: &str = "joining";
/// The file in a store directory that holds the node id the directory belongs to.
pub const NODE_ID_FILE: &str = "node-id";

/// Bucket bounds of [`COMMIT_DURATION`], in microseconds: 100 µs to 10 s.
const COMMIT_BOUNDS: [u64; 16] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 2_500_000, 5_000_000, 10_000_000,
];

/// `tenko_store_commit_duration_seconds`: the time from a write's proposal on this member to
/// its commit (on the leader the coalescer's queue and the Raft commit, on another member the
/// forward to the leader and this member's apply). Observed once per committed proposal; the
/// server registers the family with its metrics registry.
pub static COMMIT_DURATION: tenko_core::metrics::Histogram =
    tenko_core::metrics::Histogram::new(tenko_core::metrics::Desc::histogram(
        "tenko_store_commit_duration_seconds",
        "Time from a write's proposal on this controller to its commit.",
        &COMMIT_BOUNDS,
        1_000_000,
    ));

/// `tenko_store_commit_stage_duration_seconds{stage}`: where the time of a commit goes on the
/// member whose coalescer proposed the entry (usually the leader; a former leader whose
/// entry commits after it stepped down observes `commit`, `apply` and `wake` too). `queue`:
/// from a batch's enqueue to the hand-over of its entry to Raft (the wait for an in-flight
/// permit, a hand-over of leadership and the packing of the entry), once per batch;
/// `append`: to the flush of the entry's log record; `commit`: to the Raft commit (at once
/// on one voter, else the quorum's answer); `apply`: to the end of the apply; `wake`: to
/// the answer the proposers get. [`COMMIT_DURATION`] keeps timing the whole.
pub static COMMIT_STAGES: tenko_core::metrics::HistogramVec =
    tenko_core::metrics::HistogramVec::fixed(
        tenko_core::metrics::Desc::histogram(
            "tenko_store_commit_stage_duration_seconds",
            "Time of each stage of a commit on the leader.",
            &COMMIT_BOUNDS,
            1_000_000,
        )
        .labels(&["stage"]),
        &[&["queue"], &["append"], &["commit"], &["apply"], &["wake"]],
    );

/// Marks `dir` (a store directory) as joining a cluster; creates the directory.
///
/// # Errors
///
/// The I/O error.
pub fn mark_joining(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    crate::fs::write_private(&dir.join(JOINING_MARKER), b"tenko cluster join\n")
        .map_err(io::Error::other)
}

/// Removes the join marker of `dir` (the join completed).
///
/// # Errors
///
/// The I/O error, except for a marker that is not there.
pub fn clear_joining(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(JOINING_MARKER)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether `dir` (a store directory) carries the join marker.
pub fn is_joining(dir: &Path) -> bool {
    dir.join(JOINING_MARKER).exists()
}

/// A SHA-256 over every store table at one revision ([`RaftStore::digest`]): equal on two
/// members exactly when their states are equal at that revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateDigest {
    /// The revision the digest covers.
    pub revision: Revision,
    /// The SHA-256.
    pub sha256: [u8; 32],
    /// Non-empty tables in the digest.
    pub tables: u64,
    /// Rows in the digest.
    pub entries: u64,
}

/// The members of the Raft group as this node knows them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    /// The voters.
    pub voters: BTreeSet<NodeId>,
    /// The learners (replicating, not voting).
    pub learners: BTreeSet<NodeId>,
    /// Whether a membership change is in progress (joint consensus).
    pub changing: bool,
}

/// When `sm.redb` makes its commits durable. The Raft log is fsynced before an entry
/// commits in either case, so a crash never loses a committed write: the entries after the
/// last durable state-machine commit are re-applied from the log on the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmDurability {
    /// Every apply transaction is fsynced (two fsyncs per write path).
    Immediate,
    /// Applies commit without fsync; the state is made durable every `checkpoint_interval`,
    /// before every snapshot and at shutdown. Halves the fsyncs of the write path.
    Deferred {
        /// Longest time between durable checkpoints.
        checkpoint_interval: Duration,
    },
}

/// When snapshots are built and how much log stays behind them (snapshot-and-purge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPolicy {
    /// Build a snapshot after this many applied entries since the last one.
    pub every_entries: u64,
    /// Build a snapshot after this many bytes of appended log since the last one: a
    /// sanity bound above `every_entries` entries of the bounded entry size (ADR 0030).
    pub every_log_bytes: u64,

    /// Log entries kept behind the snapshot when the log is purged (a lagging follower
    /// within this distance catches up from the log instead of a snapshot).
    pub keep_entries: u64,
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self {
            every_entries: 10_000,
            // WP9.6 (ADR 0030): a sanity bound sized to the entry. 64 MiB fired every 600
            // entries when a lease commit's entry had grown to 82 KB; 10,000 entries of the
            // bounded 64 KiB entry are 640 MiB.
            every_log_bytes: 1024 * 1024 * 1024,
            keep_entries: 1_000,
        }
    }
}

/// Raft timers in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaftTimings {
    /// Leader heartbeat interval.
    pub heartbeat_ms: u64,
    /// Minimum election timeout.
    pub election_min_ms: u64,
    /// Maximum election timeout.
    pub election_max_ms: u64,
}

impl Default for RaftTimings {
    fn default() -> Self {
        Self {
            heartbeat_ms: 100,
            election_min_ms: 500,
            election_max_ms: 1_000,
        }
    }
}

// WP9.6 (ADR 0030): the group commit's bound.
/// The coalescer limits of a Raft store: group commit with a bound (ADR 0030). While an
/// entry is being made durable, the batches that arrive wait and go into the next one, so
/// a lone batch at idle is never delayed and the batches per entry follow the load; the
/// bound keeps one entry at 128 batches and 64 KiB at most (a single larger batch, a bulk
/// import, still travels alone), so no entry's append and apply holds up the commits
/// behind it for long. With four entries in flight the store holds up to 512 batches in
/// flight, the lease committer's own limit. The bound bites only when the batches arrive
/// faster than about 128 per fsync, far above the M26 rates: there the commits queue in
/// the next entries instead of growing one.
pub const ENTRY_BOUND: CoalescerConfig = CoalescerConfig {
    max_batches_per_entry: 128,
    max_entry_bytes: 64 * 1024,
    max_inflight_entries: 4,
    max_batch_bytes: 16 * 1024 * 1024,
};

/// Configuration of a [`RaftStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftStoreConfig {
    /// The data directory (`log.redb`, `sm.redb`, `snapshots/`). SSD or `NVMe` only.
    pub data_dir: PathBuf,
    /// This node's Raft id.
    pub node_id: NodeId,
    /// The address peers reach this node at (empty for a single voter).
    pub address: String,
    /// Initialize a single-voter cluster on first start and wait for leadership and log
    /// replay at every start. Off for a node that joins an existing cluster as a learner.
    pub bootstrap: bool,
    /// Elect a leader when the election timeout passes without one. Off for a copy that is
    /// only read and snapshotted (a backup), so it never appends an entry of its own.
    pub elect: bool,
    /// Write coalescing limits and the batch size limit.
    pub coalescer: CoalescerConfig,
    /// Change sets the journal keeps for `watch` replay (at least 1); the upper bound by
    /// count.
    pub journal_retention: usize,
    /// Bytes of change sets the journal keeps at most (home profile default 32 MiB); the
    /// newest change set always stays. Carried in every Raft entry, so every replica trims
    /// its journal identically.
    pub journal_max_bytes: u64,
    /// Revisions a live watcher may fall behind before its stream ends with `Lagged`.
    pub watch_max_lag: u64,
    /// How long `AtLeast` and `Linearizable` reads wait.
    pub read_wait: Duration,
    /// How long `propose` waits for its entry to apply.
    pub write_timeout: Duration,
    /// How long `propose` and a linearizable read look for a leader that takes them (an
    /// election, an unreachable leader) before they fail with [`StoreError::NoQuorum`].
    pub leader_wait: Duration,
    /// Contact with a quorum may lapse this long before the member counts as isolated
    /// (`[cluster] isolation_after_ms`; see [`StoreStatus::quorum`]).
    pub isolation_after: Duration,
    /// redb page cache of `log.redb` (home profile default 4 MiB, OPS-15).
    pub log_cache_bytes: usize,
    /// redb page cache of `sm.redb` (home profile default 32 MiB, OPS-15).
    pub sm_cache_bytes: usize,
    /// When `sm.redb` commits become durable.
    pub durability: SmDurability,
    /// Snapshot-and-purge policy.
    pub snapshot: SnapshotPolicy,
    /// Raft timers.
    pub timings: RaftTimings,
    /// How often cached sizes (disk usage) are refreshed for `status()`.
    pub status_refresh: Duration,
    /// Durable commits the start-up fsync probe measures (0 disables the probe).
    pub fsync_probe_samples: usize,
    /// Verify every audit record at start-up instead of the chain head.
    pub verify_full_audit_chain: bool,
}

impl RaftStoreConfig {
    /// A single-voter configuration (node 1) with home-profile defaults.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            node_id: NodeId(1),
            address: String::new(),
            bootstrap: true,
            elect: true,
            coalescer: ENTRY_BOUND,
            journal_retention: 100_000,
            journal_max_bytes: 32 * 1024 * 1024,
            watch_max_lag: 10_000,
            read_wait: Duration::from_secs(5),
            write_timeout: Duration::from_secs(60),
            leader_wait: Duration::from_secs(5),
            isolation_after: Duration::from_secs(3),
            log_cache_bytes: 4 * 1024 * 1024,
            sm_cache_bytes: 32 * 1024 * 1024,
            durability: SmDurability::Deferred {
                checkpoint_interval: Duration::from_secs(1),
            },
            snapshot: SnapshotPolicy::default(),
            timings: RaftTimings::default(),
            status_refresh: Duration::from_secs(5),
            fsync_probe_samples: fsync::DEFAULT_PROBE_SAMPLES,
            verify_full_audit_chain: false,
        }
    }

    /// The configuration the conformance suite asks for, in a fresh temporary directory.
    #[cfg(feature = "testing")]
    pub fn for_conformance(config: &crate::testing::ConformanceConfig) -> Self {
        let mut store = Self::new(temp_store_dir());
        store.journal_retention = config.journal_retention;
        store.watch_max_lag = config.watch_max_lag;
        store.read_wait = config.read_wait;
        store.coalescer.max_batch_bytes = config.max_batch_bytes;
        store.fsync_probe_samples = 0;
        store.verify_full_audit_chain = true;
        store
    }
}

/// Counters of the engine, for benchmarks and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineStats {
    /// Raft entries the coalescer proposed.
    pub entries_proposed: u64,
    /// Batches the coalescer proposed.
    pub batches_proposed: u64,
    /// fsynced commits of the log store.
    pub log_commits: u64,
    /// Entries written to the log store.
    pub log_entries: u64,
    /// Encoded bytes appended to the log store.
    pub log_appended_bytes: u64,
    /// Snapshots built.
    pub snapshots_built: u64,
    /// Bytes of the last snapshot built.
    pub last_snapshot_bytes: u64,
    /// Duration of the last snapshot build.
    pub last_snapshot_build_micros: u64,
    /// Snapshots installed.
    pub snapshots_installed: u64,
    /// Duration of the last install, including the index rebuild.
    pub last_install_micros: u64,
    /// Duration of the index rebuild of the last install.
    pub last_index_rebuild_micros: u64,
    /// Duration of the compaction of the last fresh state file (install or re-seed).
    pub last_compact_micros: u64,
    /// In-place re-seeds ([`RaftStore::reseed_in_place`]).
    pub reseeds_in_place: u64,
    /// Durable checkpoints of the state file (deferred durability).
    pub checkpoints: u64,
    /// Leadership confirmation rounds run for linearizable reads; the reads that wait at
    /// the same time share one.
    pub leadership_rounds: u64,
    /// The leadership rounds that a quorum confirmed, apart from the rounds it missed. Each
    /// linearizable read the leader answers is answered by exactly one of them; a confirmed
    /// round may answer none, when every one of its readers timed out or was canceled.
    pub leadership_rounds_confirmed: u64,
}

/// Bytes on disk of a store, from the size cache (refreshed every
/// [`RaftStoreConfig::status_refresh`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskUsage {
    /// `log.redb`.
    pub log_bytes: u64,
    /// The active state file.
    pub state_bytes: u64,
    /// The snapshot directory.
    pub snapshot_bytes: u64,
    /// Live keys and values of all tables (`StoreStatus::data_bytes`).
    pub data_bytes: u64,
    /// `state_bytes / data_bytes` while running; includes redb's growth slack (see the module
    /// documentation).
    pub state_ratio: Option<f64>,
    /// The state file when the store opened (before any write of this run).
    pub state_bytes_at_open: u64,
    /// `state_bytes_at_open` over the live data at open; the figure the re-seed rule (about
    /// 2.0, ADR 0002) applies to after a clean shutdown.
    pub state_ratio_at_open: Option<f64>,
}

/// `numerator / denominator` for byte counts, `None` without data.
fn byte_ratio(numerator: u64, denominator: u64) -> Option<f64> {
    #[allow(
        clippy::cast_precision_loss,
        reason = "a ratio of byte counts; f64 is exact far beyond any disk"
    )]
    let ratio = (denominator > 0).then(|| numerator as f64 / denominator as f64);
    ratio
}

/// The result of [`RaftStore::reseed_in_place`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reseeded {
    /// The state file before.
    pub bytes_before: u64,
    /// The fresh state file.
    pub bytes_after: u64,
    /// How long writes waited.
    pub duration: Duration,
}

/// The openraft-over-redb store. Cloning is cheap and shares the store.
#[derive(Clone)]
pub struct RaftStore {
    inner: Arc<Inner>,
}

/// A weak handle (used by transports so they never keep a store alive).
#[derive(Clone)]
pub struct WeakRaftStore {
    inner: Weak<Inner>,
}

impl WeakRaftStore {
    /// The store, if it is still open somewhere.
    pub fn upgrade(&self) -> Option<RaftStore> {
        self.inner.upgrade().map(|inner| RaftStore { inner })
    }
}

/// The store's own tasks, each until it has ended.
type Tasks = Mutex<Vec<JoinHandle<()>>>;

struct Inner {
    config: RaftStoreConfig,
    raft: Raft,
    /// The peer transport, replaceable while the store runs.
    transport: Arc<SwitchTransport>,
    /// When each peer last answered this node's replication requests.
    contacts: Arc<ContactBook>,
    /// Held by a hand-over of leadership: no entry goes to openraft meanwhile.
    hold: Hold,
    sm: StateMachine,
    log: LogStore,
    queue: Mutex<Option<mpsc::Sender<Queued>>>,
    shutdown: Arc<AtomicBool>,
    closed: AtomicBool,
    /// The one stop of the store and its answer, for every caller of `shutdown`.
    stop: tokio::sync::OnceCell<Result<(), StoreError>>,
    fsync: Option<FsyncProbe>,
    disk_bytes: AtomicU64,
    log_bytes: AtomicU64,
    sm_file_bytes: AtomicU64,
    snapshot_bytes: AtomicU64,
    /// State file bytes and live data bytes when the store opened.
    at_open: (u64, u64),
    coalescer: Arc<CoalescerStats>,
    /// The rounds that confirm this node's leadership for linearizable reads.
    confirmer: Arc<Confirmer>,
    /// Who leads, from the metrics (`Store::leadership`).
    leadership: Arc<LeadershipState>,
    /// The coalescer's task, which a stop lets finish.
    proposer: tokio::sync::Mutex<JoinHandle<()>>,
    /// Every other task, which a stop aborts.
    tasks: Tasks,
    /// The coalescer's permits of entries in flight ([`coalescer::answered`]).
    inflight: Arc<tokio::sync::Semaphore>,
    /// A temporary data directory removed when the store is dropped.
    temp_dir: Option<PathBuf>,
    /// The free space of the data directory against the store's two lines (`disk`).
    disk: disk::Guard,
    /// Why the Raft core stopped, once it did on a failure ([`StoreError::Stopped`]).
    stopped: OnceLock<(String, bool)>,
    /// A full disk the store met outside the Raft core (its own checkpoint), for the cause
    /// of a stop that follows: redb then answers only "Previous I/O error".
    full_disk: Mutex<Option<String>>,
    /// The state file is being compacted.
    compacting: AtomicBool,
    /// When the store opened.
    opened: Instant,
}

impl std::fmt::Debug for RaftStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftStore")
            .field("node", &self.inner.config.node_id)
            .field("data_dir", &self.inner.config.data_dir)
            .field("revision", &self.inner.sm.meta().revision)
            .finish_non_exhaustive()
    }
}

/// Why receiving a snapshot failed.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotInstallError {
    /// Writing the received chunks failed.
    #[error("snapshot transfer failed: {0}")]
    Io(#[from] io::Error),
    /// The Raft node stopped.
    #[error(transparent)]
    Fatal(Box<Fatal<RaftNodeId>>),
}

/// Receives a snapshot in chunks into a file and installs it (the receiving side of
/// [`network::PeerTransport::full_snapshot`]).
pub struct SnapshotReceiver {
    store: RaftStore,
    path: PathBuf,
    file: Option<tokio::io::BufWriter<tokio::fs::File>>,
}

impl std::fmt::Debug for SnapshotReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotReceiver")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl SnapshotReceiver {
    /// Appends the next chunk.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the write.
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(chunk).await,
            None => Err(io::Error::other("snapshot receiver is finished")),
        }
    }

    /// Syncs the received file and installs it with the sender's vote.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the file cannot be synced, or the node's fatal error.
    pub async fn install(
        mut self,
        vote: Vote,
        meta: SnapshotMeta,
    ) -> Result<openraft::raft::SnapshotResponse<RaftNodeId>, SnapshotInstallError> {
        let Some(mut file) = self.file.take() else {
            return Err(io::Error::other("snapshot receiver is finished").into());
        };
        file.flush().await?;
        file.get_ref().sync_all().await?;
        drop(file);
        let positions: Vec<LogId> = meta
            .last_log_id
            .into_iter()
            .chain(*meta.last_membership.log_id())
            .collect();
        if self.store.refuses(&vote, &positions).await {
            let _ = fs::remove_file(&self.path);
            return Err(SnapshotInstallError::Fatal(Box::new(Fatal::Stopped)));
        }
        let snapshot = Snapshot {
            meta,
            snapshot: Box::new(SnapshotFile {
                path: self.path.clone(),
            }),
        };
        let inner = &self.store.inner;
        let result = inner.raft.install_full_snapshot(vote, snapshot).await;
        if result.is_ok() {
            inner.leadership.heard_from_leader();
        }
        // Installed snapshots are renamed; a rejected one is left behind as a `.part` file.
        let _ = fs::remove_file(&self.path);
        result.map_err(|fatal| SnapshotInstallError::Fatal(Box::new(fatal)))
    }
}

impl Drop for SnapshotReceiver {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_error(what: &str, error: impl std::fmt::Display) -> StoreError {
    StoreError::Storage(format!("{what}: {error}"))
}

/// A unique directory for a temporary store.
fn temp_store_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    temp_root().join(format!(
        "store-{}-{nanos:x}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn temp_root() -> PathBuf {
    std::env::temp_dir().join("tenko-store-temp")
}

/// Removes temporary store directories left behind more than an hour ago (a test process
/// that exited before its stores were closed).
fn sweep_temp_dirs() {
    let Ok(entries) = fs::read_dir(temp_root()) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let old = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(3_600));
        if old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn raft_config(config: &RaftStoreConfig) -> Result<openraft::Config, StoreError> {
    let raft = openraft::Config {
        cluster_name: "tenko".to_owned(),
        heartbeat_interval: config.timings.heartbeat_ms,
        election_timeout_min: config.timings.election_min_ms,
        election_timeout_max: config.timings.election_max_ms,
        enable_elect: config.elect,
        // Snapshots are triggered by the maintenance task (entries and log bytes).
        snapshot_policy: openraft::SnapshotPolicy::Never,
        max_in_snapshot_log_to_keep: config.snapshot.keep_entries,
        purge_batch_size: 1,
        // openraft 0.9 abandons an append-entries call after `heartbeat_interval`: a
        // payload that takes longer to send and apply never replicates, so a lagging member
        // would never catch up. Coalesced entries carry many writes each; eight keep a call
        // short (the cluster lab's M4 catch-up stalled with 64).
        max_payload_entries: 8,
        install_snapshot_timeout: 30 * 60 * 1_000,
        ..openraft::Config::default()
    };
    raft.validate()
        .map_err(|error| open_error("invalid Raft configuration", error))
}

impl RaftStore {
    /// Opens (or creates) a single-node store without peers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Storage`] if the data directory cannot be opened, the audit
    /// chain does not verify, or Raft does not start.
    pub async fn open(config: RaftStoreConfig) -> Result<Self, StoreError> {
        Self::open_with(config, Arc::new(NoPeers)).await
    }

    /// Opens a store in a fresh directory under `std::env::temp_dir()`, removed when the
    /// last handle is dropped (tests and benchmarks). `config.data_dir` is replaced.
    ///
    /// # Errors
    ///
    /// As [`RaftStore::open`].
    pub async fn open_temp(mut config: RaftStoreConfig) -> Result<Self, StoreError> {
        sweep_temp_dirs();
        if !config.data_dir.starts_with(temp_root()) {
            config.data_dir = temp_store_dir();
        }
        let dir = config.data_dir.clone();
        let store = Self::open_inner(config, Arc::new(NoPeers), Some(dir.clone())).await;
        if store.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        store
    }

    /// Opens (or creates) a store that reaches its peers through `transport`.
    ///
    /// With `bootstrap`, an empty store initializes a single-voter cluster, and every open
    /// waits until this node leads and has re-applied its log, so the first read sees every
    /// write committed before the restart.
    ///
    /// # Errors
    ///
    /// As [`RaftStore::open`].
    pub async fn open_with(
        config: RaftStoreConfig,
        transport: Arc<dyn PeerTransport>,
    ) -> Result<Self, StoreError> {
        Self::open_inner(config, transport, None).await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the opening sequence reads best as one function"
    )]
    async fn open_inner(
        config: RaftStoreConfig,
        transport: Arc<dyn PeerTransport>,
        temp_dir: Option<PathBuf>,
    ) -> Result<Self, StoreError> {
        let dir = config.data_dir.clone();
        fs::create_dir_all(&dir).map_err(|error| open_error("data directory", error))?;
        // A store this node ran has its node-id file; a state copy has none.
        let copy = !dir.join(NODE_ID_FILE).exists();
        check_node_id(&dir, config.node_id)?;
        let samples = config.fsync_probe_samples;
        let fsync = if samples == 0 {
            None
        } else {
            let probe_dir = dir.clone();
            tokio::task::spawn_blocking(move || fsync::probe_and_report(&probe_dir, samples))
                .await
                .map_err(|error| open_error("fsync probe", error))?
        };

        let log = LogStore::open(&dir.join("log.redb"), config.log_cache_bytes)?;
        let options = SmOptions {
            cache_bytes: config.sm_cache_bytes,
            durable_apply: matches!(config.durability, SmDurability::Immediate),
            verify_full_chain: config.verify_full_audit_chain,
        };
        let sm_dir = dir.clone();
        let sm = tokio::task::spawn_blocking(move || StateMachine::open(&sm_dir, options))
            .await
            .map_err(|error| open_error("state machine", error))??;
        recover_purged_gap(&log, &sm).await?;
        seed_vote(&log, &sm, config.node_id, copy).await?;
        // Before Raft re-applies anything: the size the re-seed rule is judged on.
        let at_open = (
            fs::metadata(sm.file_path()).map_or(0, |metadata| metadata.len()),
            sm.meta().data_bytes,
        );

        let raft_config = Arc::new(raft_config(&config)?);
        let node = config.node_id.0;
        let reaches_peers = transport.reaches_peers();
        let transport = Arc::new(SwitchTransport::new(transport));
        let contacts = Arc::new(ContactBook::default());
        let raft = Raft::new(
            node,
            raft_config,
            NetworkFactory {
                transport: Arc::clone(&transport) as Arc<dyn PeerTransport>,
                contacts: Arc::clone(&contacts),
            },
            log.clone(),
            sm.clone(),
        )
        .await
        .map_err(|error| open_error("Raft start", error))?;

        let member = raft
            .is_initialized()
            .await
            .map_err(|error| open_error("Raft state", error))?
            && !sole_voter(&raft, node);
        if member && !reaches_peers {
            // A member of a cluster without its peer transport yet: an election could only
            // raise the term. `set_transport` turns elections on.
            raft.runtime_config().elect(false);
        }
        if config.bootstrap
            && let Err(error) = bootstrap(&raft, node, &config.address, is_joining(&dir)).await
        {
            release(raft, &log, &sm).await;
            return Err(error);
        }

        let (queue, receiver) = mpsc::channel(4_096);
        let coalescer_stats = Arc::new(CoalescerStats::default());
        let retention = (
            u64::try_from(config.journal_retention.max(1)).unwrap_or(u64::MAX),
            config.journal_max_bytes,
        );
        let hold: Hold = Arc::new(tokio::sync::RwLock::new(()));
        sm.track(log.tracker());
        let (coalescer, inflight) = coalescer::spawn(
            raft.clone(),
            config.coalescer,
            retention,
            receiver,
            Arc::clone(&coalescer_stats),
            Arc::clone(&hold),
            log.tracker(),
        );
        let isolation_after = config.isolation_after;
        let confirmer = Arc::new(Confirmer::of_raft(
            raft.clone(),
            config.read_wait,
            Duration::from_millis(config.timings.heartbeat_ms),
        ));
        let disk = disk::Guard::new();
        let inner = Arc::new(Inner {
            config,
            raft,
            transport,
            contacts,
            hold,
            sm,
            log,
            queue: Mutex::new(Some(queue)),
            shutdown: Arc::new(AtomicBool::new(false)),
            closed: AtomicBool::new(false),
            stop: tokio::sync::OnceCell::new(),
            fsync,
            disk_bytes: AtomicU64::new(0),
            log_bytes: AtomicU64::new(0),
            sm_file_bytes: AtomicU64::new(0),
            snapshot_bytes: AtomicU64::new(0),
            at_open,
            coalescer: coalescer_stats,
            confirmer,
            leadership: Arc::new(LeadershipState::new(isolation_after)),
            proposer: tokio::sync::Mutex::new(coalescer),
            tasks: Tasks::default(),
            inflight,
            temp_dir,
            disk,
            stopped: OnceLock::new(),
            full_disk: Mutex::new(None),
            compacting: AtomicBool::new(false),
            opened: Instant::now(),
        });
        inner.refresh_sizes();
        inner.update_disk();
        let maintenance = tokio::spawn(maintain(Arc::downgrade(&inner)));
        let applied = {
            let sm = inner.sm.clone();
            move || sm.meta().revision
        };
        let leadership = tokio::spawn(leadership::follow(
            inner.raft.metrics(),
            Arc::clone(&inner.leadership),
            Arc::clone(&inner.shutdown),
            applied,
        ));
        lock(&inner.tasks).extend([maintenance, leadership]);
        Ok(Self { inner })
    }

    /// This node's id.
    pub fn node_id(&self) -> NodeId {
        self.inner.config.node_id
    }

    /// The configuration.
    pub fn config(&self) -> &RaftStoreConfig {
        &self.inner.config
    }

    /// The start-up fsync probe of the data directory (`None` if it did not run).
    pub fn fsync_probe(&self) -> Option<FsyncProbe> {
        self.inner.fsync
    }

    /// The openraft handle (membership, metrics; for tooling and tests).
    pub fn raft(&self) -> &Raft {
        &self.inner.raft
    }

    /// A weak handle.
    pub fn downgrade(&self) -> WeakRaftStore {
        WeakRaftStore {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// The current snapshot file and its metadata, if a snapshot exists (backup tooling and
    /// tests; the file stays valid until the snapshot after next replaces it).
    pub fn current_snapshot(&self) -> Option<(SnapshotMeta, PathBuf)> {
        self.inner.sm.current_snapshot()
    }

    /// Copies the current state into `dir` (created; it must not exist or must be empty) as
    /// a new store directory: a compacted `sm.redb` written from one read transaction,
    /// without the Raft log and the snapshots, and returns the revision of the copy. Writes
    /// continue meanwhile. Opening the directory with the same node id gives a store at the
    /// state of the copy (openraft purges the missing log up to the applied entry), so a
    /// running node can hand its state to a dry run (`tenko upgrade check`) or a backup.
    ///
    /// # Errors
    ///
    /// [`StoreError::Storage`] when `dir` is not empty or the copy cannot be written (no
    /// file is left behind), or [`StoreError::ShuttingDown`].
    pub async fn copy_state_to(&self, dir: &std::path::Path) -> Result<Revision, StoreError> {
        self.inner.check_running()?;
        if fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
            return Err(StoreError::Storage(format!(
                "{} exists and is not empty",
                dir.display()
            )));
        }
        fs::create_dir_all(dir).map_err(|error| open_error("copy directory", error))?;
        let sm = self.inner.sm.clone();
        let target = dir.join("sm.redb");
        tokio::task::spawn_blocking(move || sm.export_state(&target))
            .await
            .map_err(|error| StoreError::Storage(error.to_string()))?
    }

    /// Engine counters.
    pub fn engine_stats(&self) -> EngineStats {
        let log = self.inner.log.stats();
        let sm = self.inner.sm.stats();
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        EngineStats {
            entries_proposed: load(&self.inner.coalescer.entries),
            batches_proposed: load(&self.inner.coalescer.batches),
            log_commits: log.commits,
            log_entries: log.entries,
            log_appended_bytes: log.appended_bytes,
            snapshots_built: load(&sm.snapshots_built),
            last_snapshot_bytes: load(&sm.last_snapshot_bytes),
            last_snapshot_build_micros: load(&sm.last_build_micros),
            snapshots_installed: load(&sm.snapshots_installed),
            last_install_micros: load(&sm.last_install_micros),
            last_index_rebuild_micros: load(&sm.last_index_rebuild_micros),
            last_compact_micros: load(&sm.last_compact_micros),
            reseeds_in_place: load(&sm.rewrites),
            checkpoints: load(&sm.checkpoints),
            leadership_rounds: self.inner.confirmer.rounds(),
            leadership_rounds_confirmed: self.inner.confirmer.confirmed_rounds(),
        }
    }

    /// Write batches queued for the coalescer and not taken yet (0 once the store closed),
    /// for the metrics gauge of the queue depth.
    pub fn coalescer_queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }

    /// Bytes on disk and the state file ratio, from the size cache.
    pub fn disk_usage(&self) -> DiskUsage {
        let inner = &self.inner;
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let state_bytes = load(&inner.sm_file_bytes);
        let data_bytes = inner.sm.meta().data_bytes;
        DiskUsage {
            log_bytes: load(&inner.log_bytes),
            state_bytes,
            snapshot_bytes: load(&inner.snapshot_bytes),
            data_bytes,
            state_ratio: byte_ratio(state_bytes, data_bytes),
            state_bytes_at_open: inner.at_open.0,
            state_ratio_at_open: byte_ratio(inner.at_open.0, inner.at_open.1),
        }
    }

    /// Re-seeds this node from its own state: rewrites the state into a fresh, compacted
    /// file and switches to it atomically (see the module documentation for when to do it).
    /// Writes wait until it is done; reads, watches and indexes are not interrupted, and the
    /// state does not change.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ShuttingDown`], or a storage error; the old file then stays in
    /// use unchanged.
    pub async fn reseed_in_place(&self) -> Result<Reseeded, StoreError> {
        let rewritten = self.inner.rewrite().await?;
        Ok(Reseeded {
            bytes_before: rewritten.bytes_before,
            bytes_after: rewritten.bytes_after,
            duration: Duration::from_micros(rewritten.micros),
        })
    }

    /// Builds a snapshot now and waits until it is current (the log behind it is then
    /// purged per the policy).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Timeout`] if the snapshot does not complete within the write
    /// timeout, or [`StoreError::ShuttingDown`].
    pub async fn snapshot_now(&self) -> Result<(), StoreError> {
        self.inner.check_running()?;
        let raft = &self.inner.raft;
        let applied = raft.metrics().borrow().last_applied;
        raft.trigger()
            .snapshot()
            .await
            .map_err(|_| StoreError::ShuttingDown)?;
        raft.wait(Some(self.inner.config.write_timeout))
            .metrics(
                |metrics| metrics.snapshot >= applied,
                "snapshot covers the applied log",
            )
            .await
            .map_err(|_| StoreError::Timeout)?;
        Ok(())
    }

    /// Adds a learner that catches up from the log or a snapshot (Slice 3 grows a cluster
    /// this way). Waits until it has caught up when `blocking`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoQuorum`] if this node is not the leader, or a storage error.
    pub async fn add_learner(
        &self,
        node: NodeId,
        address: impl Into<String>,
        blocking: bool,
    ) -> Result<(), StoreError> {
        self.inner
            .raft
            .add_learner(node.0, BasicNode::new(address.into()), blocking)
            .await
            .map(|_| ())
            .map_err(|error| map_membership_error(&error))
    }

    /// Changes the voters (joint consensus); learners not listed stay learners.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoQuorum`] if this node is not the leader, or a storage error.
    pub async fn change_membership(&self, voters: BTreeSet<NodeId>) -> Result<(), StoreError> {
        let voters: BTreeSet<RaftNodeId> = voters.into_iter().map(|node| node.0).collect();
        self.inner
            .raft
            .change_membership(voters, true)
            .await
            .map(|_| ())
            .map_err(|error| map_membership_error(&error))
    }

    /// Hands the store another peer transport (the cluster step of `tenko serve` replaces
    /// the transport the store was opened with). A member of a cluster starts elections
    /// once the transport reaches peers.
    pub fn set_transport(&self, transport: Arc<dyn PeerTransport>) {
        let reaches = transport.reaches_peers();
        self.inner.transport.set(transport);
        if reaches && self.inner.config.elect {
            self.inner.raft.runtime_config().elect(true);
        }
    }

    /// Changes how long contact with a quorum may lapse before this member counts as
    /// isolated (`[cluster] isolation_after_ms`).
    pub fn set_isolation_after(&self, threshold: Duration) {
        self.inner.leadership.set_isolation_after(threshold);
    }

    /// The quorum state, re-evaluated on every Raft metrics change and every quarter second
    /// (the partition layer and the `cluster` events follow it).
    pub fn quorum(&self) -> tokio::sync::watch::Receiver<QuorumState> {
        self.inner.leadership.subscribe_quorum()
    }

    /// The voters and learners this node knows.
    pub fn membership(&self) -> Membership {
        let metrics = self.inner.raft.metrics();
        let metrics = metrics.borrow();
        let config = metrics.membership_config.membership();
        let voters: BTreeSet<NodeId> = config.voter_ids().map(NodeId).collect();
        let learners = config
            .nodes()
            .map(|(id, _)| NodeId(*id))
            .filter(|id| !voters.contains(id))
            .collect();
        Membership {
            voters,
            learners,
            changing: config.get_joint_config().len() > 1,
        }
    }

    /// The leader this node knows, if any.
    pub fn current_leader(&self) -> Option<NodeId> {
        self.inner.leader().map(NodeId)
    }

    /// The log index this node has applied.
    pub fn applied_index(&self) -> Option<u64> {
        self.inner
            .raft
            .metrics()
            .borrow()
            .last_applied
            .map(|log_id| log_id.index)
    }

    /// Waits until this node has applied the log up to `index`, at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Timeout`] or [`StoreError::ShuttingDown`].
    pub async fn wait_applied_index(
        &self,
        index: Option<u64>,
        timeout: Duration,
    ) -> Result<(), StoreError> {
        self.inner
            .wait_applied_index(index, Instant::now() + timeout)
            .await
    }

    /// Serves a write a follower forwarded (the leader side of
    /// [`network::LeaderLink::forward_propose`]): checks that this node leads, decodes and
    /// validates the batch, and proposes it like a local write. `sign_in` is the mark the
    /// follower sent beside it (`None` from a peer that sends none). A batch that puts or
    /// deletes in a table of `refused` is refused; this node's own proposals are not checked.
    ///
    /// # Errors
    ///
    /// [`ForwardError::NotLeader`] when another node leads (nothing was queued),
    /// [`ForwardError::NoAnswer`] when the entry did not apply in time, or the store's error
    /// for the batch ([`StoreError::ReservedTable`] for a table of `refused`).
    pub async fn accept_forwarded(
        &self,
        batch: Bytes,
        sign_in: Option<SignIn>,
        refused: &[TableName],
    ) -> Result<Committed, ForwardError> {
        let span = propose_span(batch.len());
        let result = self
            .accept_queued(batch, sign_in, refused)
            .instrument(span.clone())
            .await;
        if !matches!(result, Err(ForwardError::NotLeader { .. })) {
            span.record("tenko.store.forwarded", false);
            span.record("tenko.store.leader", self.inner.me());
        }
        let outcome = match &result {
            Ok(committed) => {
                span.record("tenko.store.revision", committed.revision.0);
                "ok"
            }
            Err(ForwardError::Store(error)) => outcome_of(error),
            Err(ForwardError::NoAnswer(_)) => "timeout",
            Err(_) => "refused",
        };
        span.record("tenko.store.outcome", outcome);
        result
    }

    /// [`RaftStore::accept_forwarded`] inside its span.
    async fn accept_queued(
        &self,
        batch: Bytes,
        sign_in: Option<SignIn>,
        refused: &[TableName],
    ) -> Result<Committed, ForwardError> {
        let inner = &self.inner;
        inner.check_running().map_err(ForwardError::Store)?;
        let leader = inner.leader();
        if leader != Some(inner.me()) {
            return Err(ForwardError::NotLeader { leader });
        }
        let mut decoded: WriteBatch =
            from_cbor_exact(&batch).map_err(|error| ForwardError::Store(error.into()))?;
        // The leader takes the peer's word for the mark and the account a failure tried. A
        // controller that marks batches wrongly gains at most the sign-in budgets below this
        // leader's margin, which are the leader's own and shared with its local sign-ins,
        // never a write below its reserve, and nothing a controller could not already do to
        // its own disk.
        // A disable's mark is never taken from a peer: below this leader's margin a forwarded
        // disable is refused.
        decoded.sign_in = sign_in.filter(|mark| *mark != SignIn::Removal);
        decoded
            .validate(inner.config.coalescer.max_batch_bytes)
            .map_err(ForwardError::Store)?;
        if let Some(table) = decoded
            .mutations
            .iter()
            .find_map(|mutation| match mutation {
                Mutation::Put { table, .. } | Mutation::Delete { table, .. } => {
                    refused.contains(table).then(|| table.clone())
                }
                Mutation::Bump { .. } => None,
            })
        {
            return Err(ForwardError::Store(StoreError::ReservedTable { table }));
        }
        let fingerprint = match &decoded.idempotency {
            Some(_) => Some(decoded.fingerprint().map_err(ForwardError::Store)?),
            None => None,
        };
        // A forwarded retry of a committed write is answered as one proposed here.
        if let Some(replayed) = inner
            .replay(&decoded, fingerprint.as_ref())
            .map_err(ForwardError::Store)?
        {
            return replayed.map_err(ForwardError::Store);
        }
        inner.admit(&decoded).map_err(ForwardError::Store)?;
        match inner
            .queue_local(
                ProposedBatch { batch, fingerprint },
                false,
                None,
                Instant::now() + inner.config.write_timeout,
            )
            .await
        {
            Ok(committed) => Ok(committed),
            Err(Refused::NotLeader) => Err(ForwardError::NotLeader {
                leader: inner.leader(),
            }),
            Err(Refused::Store(StoreError::Timeout)) => Err(ForwardError::NoAnswer(
                "the forwarded batch did not apply in time".to_owned(),
            )),
            Err(Refused::Store(error)) => Err(ForwardError::Store(error)),
        }
    }

    /// Confirms this node's leadership with a quorum and returns the log index a
    /// linearizable read must wait for (the leader side of
    /// [`network::LeaderLink::forward_read_index`]).
    ///
    /// # Errors
    ///
    /// [`ForwardError::NotLeader`], or [`StoreError::NoQuorum`], [`StoreError::Timeout`]
    /// or [`StoreError::ShuttingDown`] as [`ForwardError::Store`].
    pub async fn read_index(&self) -> Result<ReadIndex, ForwardError> {
        let inner = &self.inner;
        inner.check_running().map_err(ForwardError::Store)?;
        match inner
            .confirm_leadership(Instant::now() + inner.config.read_wait)
            .await
        {
            Confirmation::Leader { index } => Ok(ReadIndex {
                log_index: index,
                term: inner.raft.metrics().borrow().current_term,
                leader: inner.me(),
            }),
            Confirmation::NotLeader { leader } => Err(ForwardError::NotLeader { leader }),
            Confirmation::NoQuorum => Err(ForwardError::Store(StoreError::NoQuorum)),
            Confirmation::Timeout => Err(ForwardError::Store(StoreError::Timeout)),
            Confirmation::ShuttingDown => Err(ForwardError::Store(StoreError::ShuttingDown)),
        }
    }

    /// A SHA-256 over every store table, after this node has applied `at_least` (waiting up
    /// to the read timeout). The digest covers the revision it reports, which is the newest
    /// one this node has applied: members compare equal digests at equal revisions.
    ///
    /// # Errors
    ///
    /// [`StoreError::Timeout`] when this node does not reach `at_least` in time, or a
    /// storage error.
    pub async fn digest(&self, at_least: Option<Revision>) -> Result<StateDigest, StoreError> {
        let inner = &self.inner;
        inner.check_running()?;
        if let Some(revision) = at_least {
            inner
                .wait_applied(revision, Instant::now() + inner.config.read_wait)
                .await?;
        }
        let sm = inner.sm.clone();
        tokio::task::spawn_blocking(move || sm.digest())
            .await
            .map_err(|error| StoreError::Storage(error.to_string()))?
    }

    /// Replaces the voters in one joint change (a replacement of a dead voter never passes
    /// through an even count). A voter that is not in `voters` stays as a learner with
    /// `keep_as_learners`, else it leaves the cluster.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoQuorum`] if this node is not the leader, or a storage error.
    pub async fn set_voters(
        &self,
        voters: BTreeSet<NodeId>,
        keep_as_learners: bool,
    ) -> Result<(), StoreError> {
        let voters: BTreeSet<RaftNodeId> = voters.into_iter().map(|node| node.0).collect();
        self.inner
            .raft
            .change_membership(
                openraft::ChangeMembers::ReplaceAllVoters(voters),
                keep_as_learners,
            )
            .await
            .map(|_| ())
            .map_err(|error| map_membership_error(&error))
    }

    /// Removes a learner from the cluster.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoQuorum`] if this node is not the leader, or a storage error (a voter
    /// is removed with [`RaftStore::set_voters`]).
    pub async fn remove_learner(&self, node: NodeId) -> Result<(), StoreError> {
        self.inner
            .raft
            .change_membership(
                openraft::ChangeMembers::RemoveNodes(BTreeSet::from([node.0])),
                false,
            )
            .await
            .map(|_| ())
            .map_err(|error| map_membership_error(&error))
    }

    /// Starts an election on this node at once: the target of a hand-over of leadership
    /// ([`RaftStore::step_down`]) campaigns this way.
    ///
    /// # Errors
    ///
    /// [`StoreError::ShuttingDown`].
    pub async fn campaign(&self) -> Result<(), StoreError> {
        self.inner.check_running()?;
        self.inner
            .raft
            .trigger()
            .elect()
            .await
            .map_err(|_| StoreError::ShuttingDown)
    }

    /// Hands leadership to the voter `target` before a planned restart of this leader
    /// (openraft 0.9 has no transfer call). Holds new writes (they wait in the queue and go
    /// to the new leader afterwards), waits until `target` has every entry, stops this
    /// node's heartbeats so the followers' leader leases run out, asks `target` to campaign
    /// through `campaign` (an RPC in a cluster, a direct call in a test), and waits until
    /// another member leads, at most `timeout`. Returns the new leader, which is `target`
    /// unless another caught-up voter won the election first.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoQuorum`] when this node does not lead or `target` is not another
    /// voter, [`StoreError::Timeout`] when leadership did not move in time (this node then
    /// keeps leading), or the error of `campaign`.
    pub async fn step_down<F, Fut>(
        &self,
        target: NodeId,
        campaign: F,
        timeout: Duration,
    ) -> Result<NodeId, StoreError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<(), StoreError>> + Send,
    {
        let inner = &self.inner;
        inner.check_running()?;
        let me = inner.me();
        if inner.leader() != Some(me)
            || target.0 == me
            || !self.membership().voters.contains(&target)
        {
            return Err(StoreError::NoQuorum);
        }
        let deadline = Instant::now() + timeout;
        let paused = Arc::clone(&inner.hold).write_owned().await;
        // The target gets every entry before the leases run out.
        let caught_up = inner
            .raft
            .wait(Some(deadline.saturating_duration_since(Instant::now())))
            .metrics(
                |metrics| {
                    let last = metrics.last_log_index;
                    metrics.replication.as_ref().is_some_and(|replication| {
                        replication
                            .get(&target.0)
                            .is_some_and(|matched| matched.map(|log_id| log_id.index) == last)
                    })
                },
                "the hand-over target has every entry",
            )
            .await;
        if caught_up.is_err() {
            drop(paused);
            return Err(StoreError::Timeout);
        }
        inner.raft.runtime_config().heartbeat(false);
        let moved = async {
            campaign().await?;
            inner
                .raft
                .wait(Some(deadline.saturating_duration_since(Instant::now())))
                .metrics(
                    |metrics| metrics.current_leader.is_some_and(|leader| leader != me),
                    "another member leads",
                )
                .await
                .map(|metrics| metrics.current_leader.map(NodeId))
                .map_err(|_| StoreError::Timeout)
        }
        .await;
        inner.raft.runtime_config().heartbeat(true);
        drop(paused);
        moved?.ok_or(StoreError::Timeout)
    }

    /// Handles a replication request from the leader (receiving side of a transport).
    ///
    /// # Errors
    ///
    /// Returns openraft's error for the sender.
    #[allow(
        clippy::result_large_err,
        reason = "openraft's error, passed through unchanged to the transport"
    )]
    pub async fn handle_append_entries(
        &self,
        rpc: openraft::raft::AppendEntriesRequest<types::TypeConfig>,
    ) -> Result<
        openraft::raft::AppendEntriesResponse<RaftNodeId>,
        openraft::error::RaftError<RaftNodeId>,
    > {
        let mut positions: Vec<LogId> = rpc.prev_log_id.into_iter().collect();
        positions.extend(rpc.entries.iter().map(|entry| entry.log_id));
        if self.refuses(&rpc.vote, &positions).await {
            return Err(openraft::error::RaftError::Fatal(Fatal::Stopped));
        }
        let result = self.inner.raft.append_entries(rpc).await;
        if result.is_ok() {
            self.inner.leadership.heard_from_leader();
        }
        result
    }

    /// Judges a request of a leader before openraft sees it (`guard`): one that contradicts
    /// what this store holds as committed, or another node leading above this store while it
    /// is its own only voter, stops this member for good and is refused.
    async fn refuses(&self, vote: &Vote, positions: &[LogId]) -> bool {
        let inner = &self.inner;
        if inner.leadership.fenced().is_some() {
            return false;
        }
        let committed = inner.log.clone().read_committed().await.ok().flatten();
        let held = guard::Held {
            bound: committed.max(inner.sm.meta().last_applied),
            committed,
            purged: inner.log.last_purged().ok().flatten(),
        };
        let differs = positions
            .iter()
            .map(|position| {
                let local = guard::local(&held, position.index, |at| inner.log.log_id_at(at));
                (*position, local)
            })
            .find(|(position, local)| guard::contradicts(&held, *position, *local));
        let me = inner.me();
        let sole = vote.leader_id().voted_for() != Some(me) && sole_voter(&inner.raft, me);
        if differs.is_none() && !sole {
            return false;
        }
        // Read after `held`: openraft saves a vote before it commits anything under it. A
        // vote that does not read judges nothing: openraft decides by the vote it holds.
        let Ok(stored) = inner.log.clone().read_vote().await else {
            return false;
        };
        let Some(reason) = guard::verdict(me, sole, vote, stored.as_ref(), differs.is_some())
        else {
            return false;
        };
        let shown =
            |id: Option<LogId>, none: &str| id.map_or_else(|| none.to_owned(), |id| id.to_string());
        let sent = differs.map_or_else(String::new, |(position, local)| {
            format!(
                " sent {position} where this controller holds {}",
                shown(local, "no entry to compare")
            )
        });
        let detail = format!(
            "node {} under vote {vote}{sent}; this controller's vote is {}, and it holds as \
             committed up to {}",
            vote.leader_id().node_id,
            stored.map_or_else(|| "none".to_owned(), |stored| stored.to_string()),
            shown(held.bound, "nothing"),
        );
        tracing::error!(code = reason.code(), "{detail}");
        if !inner.transport.keep_fence(reason, detail).await {
            self.fence(reason).await;
        }
        true
    }

    /// Handles a vote request (receiving side of a transport).
    ///
    /// # Errors
    ///
    /// Returns openraft's error for the sender.
    #[allow(
        clippy::result_large_err,
        reason = "openraft's error, passed through unchanged to the transport"
    )]
    pub async fn handle_vote(
        &self,
        rpc: openraft::raft::VoteRequest<RaftNodeId>,
    ) -> Result<openraft::raft::VoteResponse<RaftNodeId>, openraft::error::RaftError<RaftNodeId>>
    {
        self.inner.raft.vote(rpc).await
    }

    /// Starts receiving a snapshot (receiving side of a transport): write the chunks, then
    /// [`SnapshotReceiver::install`].
    ///
    /// # Errors
    ///
    /// Returns the I/O error of creating the file.
    pub fn receive_snapshot(&self) -> io::Result<SnapshotReceiver> {
        let path = self.inner.sm.receive_path();
        let file = std::fs::File::create(&path)?;
        Ok(SnapshotReceiver {
            store: self.clone(),
            path,
            file: Some(tokio::io::BufWriter::with_capacity(
                network::SNAPSHOT_CHUNK,
                tokio::fs::File::from_std(file),
            )),
        })
    }

    /// Stops this member for good, without closing the store (cluster recovery, section 3.7
    /// point 1): the Raft node stops electing and replicating, every write is refused
    /// ([`StoreError::NoQuorum`]; the API answers with the reason's code), leadership ends,
    /// and the quorum state is [`QuorumState::Fenced`]. Reads and watches go on from the
    /// local copy. Nothing lifts it but a new open of the store; the caller keeps the fence
    /// across restarts.
    pub async fn fence(&self, reason: FenceReason) {
        let inner = &self.inner;
        inner.leadership.fence(reason, inner.sm.meta().revision);
        let _ = inner.raft.shutdown().await;
        tracing::error!(
            code = reason.code(),
            "this controller stopped writing for good"
        );
    }

    /// Why this member stopped writing for good, if it did ([`RaftStore::fence`]).
    pub fn fenced(&self) -> Option<FenceReason> {
        self.inner.leadership.fenced()
    }

    /// Stops the store cleanly: refuses new proposals, lets queued entries finish, stops
    /// Raft, makes the state durable and closes both databases once every internal handle
    /// is gone: the directory can be opened again once the caller dropped its own handles.
    /// Read views still held by callers keep `sm.redb` open until they drop. Every call waits
    /// for the one stop and gets its answer.
    ///
    /// The waits have limits of their own, one after the other: the write timeout (60 s by
    /// default) for the queue, at most 5 s for its last answers, 10 s for the store's own
    /// tasks and 10 s for the files. A task that does not end costs 20 s, with a warning in
    /// the log after the first 10; all of them together 85 s. The end of Raft, the final
    /// checkpoint and the end of the log writer come on top and have no limit.
    ///
    /// # Errors
    ///
    /// Returns the storage error of the final checkpoint, or one that says that the files are
    /// still held after 10 s (a change stream the caller keeps, a task that does not end).
    pub async fn shutdown(&self) -> Result<(), StoreError> {
        self.inner.stop.get_or_init(|| self.stop()).await.clone()
    }

    async fn stop(&self) -> Result<(), StoreError> {
        let inner = &self.inner;
        inner.closed.store(true, Ordering::SeqCst);
        // Close the queue: the coalescer proposes what is queued and ends.
        drop(lock(&inner.queue).take());
        // Every handle stays in its place, so a stop that is cut off while it waits loses none.
        let mut coalescer = inner.proposer.lock().await;
        if !coalescer.is_finished()
            && tokio::time::timeout(inner.config.write_timeout, &mut *coalescer)
                .await
                .is_err()
        {
            // Past the close wait nothing more is claimed: what is still queued is
            // answered `ShuttingDown` and never applied.
            coalescer.abort();
            let _ = (&mut *coalescer).await;
        }
        // Then the answers of what it handed over, within a share of the stop's budget.
        coalescer::answered(
            &inner.inflight,
            &inner.config.coalescer,
            inner.answer_wait(),
        )
        .await;
        // Before the leadership ends, which a task may still publish. `released` waits again
        // for one that does not end in time, and says so.
        let deadline = Instant::now() + Duration::from_secs(10);
        while abort_unfinished(&inner.tasks) > 0 {
            if Instant::now() >= deadline {
                tracing::warn!("a task of the store has not ended within 10 s; the stop goes on");
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        inner.shutdown.store(true, Ordering::SeqCst);
        inner.leadership.close();
        let _ = inner.raft.shutdown().await;
        let sm = inner.sm.clone();
        let checkpoint = tokio::task::spawn_blocking(move || sm.checkpoint())
            .await
            .unwrap_or_else(|error| Err(StoreError::Storage(error.to_string())));
        inner.sm.wake_all();
        inner.log.shutdown();
        let released = released(&inner.tasks, &inner.log, &inner.sm).await;
        checkpoint.and(released)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type MembershipError = openraft::error::RaftError<
    RaftNodeId,
    openraft::error::ClientWriteError<RaftNodeId, BasicNode>,
>;

fn map_membership_error(error: &MembershipError) -> StoreError {
    match error {
        openraft::error::RaftError::APIError(
            openraft::error::ClientWriteError::ForwardToLeader(_),
        ) => StoreError::NoQuorum,
        openraft::error::RaftError::Fatal(Fatal::Stopped) => StoreError::ShuttingDown,
        openraft::error::RaftError::Fatal(_) => StoreError::Stopped,
        openraft::error::RaftError::APIError(_) => StoreError::Storage(error.to_string()),
    }
}

/// Stops a Raft node that failed to start and waits until its tasks released both
/// databases, so the directory can be opened again.
async fn release(raft: Raft, log: &LogStore, sm: &StateMachine) {
    let _ = raft.shutdown().await;
    drop(raft);
    log.shutdown();
    // Logged there; the caller answers why the start failed.
    let _ = released(&Tasks::default(), log, sm).await;
}

/// Aborts the tasks that have not ended and counts them: each holds the store, and with it
/// both files, until its next await, and the maintenance task can start a compaction before.
fn abort_unfinished(tasks: &Tasks) -> usize {
    let tasks = lock(tasks);
    let unfinished = tasks.iter().filter(|task| !task.is_finished());
    unfinished.inspect(|task| task.abort()).count()
}

/// Waits until `tasks` have ended and only the caller holds the two databases: openraft's
/// state machine worker and replication tasks release their handles shortly after the core
/// stops.
async fn released(tasks: &Tasks, log: &LogStore, sm: &StateMachine) -> Result<(), StoreError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    // The tasks first: one that has ended takes no new handle.
    while abort_unfinished(tasks) > 0 || sm.handles() > 1 || log.handles() > 1 {
        if Instant::now() >= deadline {
            let error = StoreError::Storage(format!(
                "the store stopped, but its files are still held after 10 s (tasks: {}, state: {}, \
                 log: {}); its directory cannot be opened again until they are released",
                abort_unfinished(tasks),
                sm.handles() - 1,
                log.handles() - 1
            ));
            tracing::error!(%error, "the store's files were not released");
            return Err(error);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

/// Whether `node` is the only voter of the effective membership `raft` knows (possibly not
/// committed yet, as of the last metrics update).
fn sole_voter(raft: &Raft, node: RaftNodeId) -> bool {
    let metrics = raft.metrics();
    let metrics = metrics.borrow();
    let mut voters = metrics.membership_config.membership().voter_ids();
    voters.next() == Some(node) && voters.next().is_none()
}

/// Checks the node id a store directory belongs to, and records it on first use.
fn check_node_id(dir: &Path, node: NodeId) -> Result<(), StoreError> {
    let path = dir.join(NODE_ID_FILE);
    match fs::read_to_string(&path) {
        Ok(text) => match text.trim() {
            recorded if recorded == node.0.to_string() => Ok(()),
            // The footprint of a plain write cut by a power loss. Nothing else in the store
            // names this node (votes and memberships name leaders and voters), so the id is
            // never re-derived: only the operator knows whose directory this is.
            "" => Err(StoreError::Storage(format!(
                "the node id file {} is empty (a write cut by a power loss leaves it \
                 so). If this data directory belongs to this node, have the service account \
                 write its id ({node}, [node] id) into the file (docs/cluster.md, section 12.1) \
                 and start again",
                path.display()
            ))),
            recorded => Err(StoreError::Storage(format!(
                "the store in {} belongs to node {recorded}, but this node is {node} \
                 ([node] id); start it with the configuration that `tenko cluster join` \
                 wrote",
                dir.display()
            ))),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::fs::write_private(&path, format!("{}\n", node.0).as_bytes())
                .map_err(|error| open_error("node id file", error))
        }
        Err(error) => Err(open_error("node id file", error)),
    }
}

/// Initializes an empty single-voter cluster, or speeds up the election of a single voter
/// after a restart, then waits until this node leads and has applied its whole log. A member
/// of a cluster of several voters does not wait: its leader is elected once the peer
/// transport runs. A directory marked as joining is never initialized.
async fn bootstrap(
    raft: &Raft,
    node: RaftNodeId,
    address: &str,
    joining: bool,
) -> Result<(), StoreError> {
    let initialized = raft
        .is_initialized()
        .await
        .map_err(|error| open_error("Raft state", error))?;
    if initialized {
        if !sole_voter(raft, node) {
            return Ok(());
        }
        raft.trigger()
            .elect()
            .await
            .map_err(|error| open_error("Raft election", error))?;
    } else {
        if joining {
            return Err(StoreError::Storage(
                "this data directory is joining a controller cluster and holds no state yet; \
                 finish `tenko cluster join` (run it again) or start over with an empty data \
                 directory"
                    .to_owned(),
            ));
        }
        let members = BTreeMap::from([(node, BasicNode::new(address))]);
        match raft.initialize(members).await {
            Ok(()) | Err(openraft::error::RaftError::APIError(_)) => {}
            Err(error) => return Err(open_error("Raft initialization", error)),
        }
    }
    raft.wait(Some(Duration::from_secs(60)))
        .metrics(
            |metrics| {
                let applied = metrics.last_applied.map(|log_id| log_id.index);
                metrics.current_leader == Some(node)
                    && metrics.state == ServerState::Leader
                    && applied >= metrics.last_log_index
            },
            "leader with the log applied",
        )
        .await
        .map_err(|error| open_error("waiting for leadership", error))?;
    Ok(())
}

/// Makes a saved vote of this node as leader uncommitted, so the node takes office only by a
/// new election: restored as leader, it would append under log ids its peers may hold with
/// other entries. Gives a store whose state applied entries but whose log holds no vote the
/// vote of its last entry's term, so its first election leads the term after it (a lower one
/// breaks openraft's leader invariant). A state copy (`copy` is true: no node-id file) has no
/// log by design. A store this node ran has lost its log: as the only voter it goes on with a
/// warning; as a member of a cluster it is refused, since it may have voted in a later term
/// and could vote twice in one.
async fn seed_vote(
    log: &LogStore,
    sm: &StateMachine,
    node: NodeId,
    copy: bool,
) -> Result<(), StoreError> {
    let mut log = log.clone();
    if let Some(vote) = log
        .read_vote()
        .await
        .map_err(|error| open_error("vote", error))?
    {
        if vote.is_committed() && vote.leader_id().voted_for() == Some(node.0) {
            log.save_vote(&Vote::new(vote.leader_id().term, node.0))
                .await
                .map_err(|error| open_error("vote", error))?;
        }
        return Ok(());
    }
    let meta = sm.meta();
    let Some(applied) = meta.last_applied else {
        return Ok(());
    };
    if !copy {
        let voters: Vec<String> = meta
            .membership
            .membership()
            .voter_ids()
            .map(|voter| voter.to_string())
            .collect();
        if voters != [node.0.to_string()] {
            return Err(StoreError::Storage(format!(
                "the Raft log (log.redb) of this store is lost, and its state is that of a \
                 cluster member (voters {}): it may have voted in a term the lost log held. \
                 Restore this controller from a backup, or join it to the cluster again with an \
                 empty data directory",
                voters.join(", ")
            )));
        }
        tracing::warn!(
            term = applied.leader_id.term,
            "the Raft log (log.redb) of this store is lost; the only voter goes on from its \
             state at the term of its last entry"
        );
    }
    let vote = Vote::new(applied.leader_id.term, applied.leader_id.node_id);
    log.save_vote(&vote)
        .await
        .map_err(|error| open_error("vote", error))
}

/// If the durable state machine is behind the purged log (which the checkpoint before every
/// snapshot prevents), reinstalls the current snapshot so openraft can replay the rest.
async fn recover_purged_gap(log: &LogStore, sm: &StateMachine) -> Result<(), StoreError> {
    let purged = log
        .last_purged()
        .map_err(|error| open_error("log state", error))?;
    let applied = sm.meta().last_applied;
    if purged <= applied {
        return Ok(());
    }
    match sm.current_snapshot() {
        Some((meta, path)) if meta.last_log_id >= purged => {
            tracing::warn!(
                snapshot = %meta.snapshot_id,
                "the state machine is behind the purged log; reinstalling the current snapshot"
            );
            let sm = sm.clone();
            tokio::task::spawn_blocking(move || sm.install(&meta, &path))
                .await
                .map_err(|error| open_error("snapshot recovery", error))?
                .map_err(|error| open_error("snapshot recovery", error))
        }
        _ => Err(StoreError::Storage(
            "the state machine is behind the purged log and no snapshot covers it".to_owned(),
        )),
    }
}

/// Where a proposal went, for the attributes of its span.
#[derive(Debug, Default)]
struct Route {
    /// The last leader the proposal was sent to (this node or another).
    leader: Option<RaftNodeId>,
    /// The forward to the leader failed without an answer of the leader's store.
    forward_failed: bool,
}

/// The span of a proposal (OPS-05): its size now, where it went and how it ended later.
fn propose_span(batch_bytes: usize) -> tracing::Span {
    tracing::info_span!(
        "tenko.store.propose",
        tenko.store.batch_bytes = batch_bytes,
        tenko.store.forwarded = Empty,
        tenko.store.leader = Empty,
        tenko.store.revision = Empty,
        tenko.store.outcome = Empty,
    )
}

/// The `tenko.store.outcome` of a refused proposal.
fn outcome_of(error: &StoreError) -> &'static str {
    match error {
        StoreError::Timeout => "timeout",
        StoreError::NoQuorum => "no_quorum",
        _ => "refused",
    }
}

impl Inner {
    fn me(&self) -> RaftNodeId {
        self.config.node_id.0
    }

    /// Batches queued for the coalescer and not in an entry yet: those in the channel and
    /// those the coalescer took out to choose between the classes (0 once closed).
    fn queue_depth(&self) -> usize {
        lock(&self.queue).as_ref().map_or(0, |queue| {
            queue.max_capacity() - queue.capacity() + self.coalescer.waiting.load(Ordering::Relaxed)
        })
    }

    fn leader(&self) -> Option<RaftNodeId> {
        self.raft.metrics().borrow().current_leader
    }

    /// How long a stop waits for the answers of the entries the coalescer handed over: the
    /// write timeout, at most 5 s, a share of a service manager's stop limit.
    fn answer_wait(&self) -> Duration {
        self.config.write_timeout.min(Duration::from_secs(5))
    }

    /// Queues an encoded batch to this node's coalescer and waits for its answer, in the
    /// span `tenko.store.coalesce` (from the enqueue to the commit notification).
    /// `logged` fires at the entry's Raft commit. One `deadline` covers the entry into the
    /// queue and the answer ([`coalescer::await_answer`]).
    async fn queue_local(
        &self,
        batch: ProposedBatch,
        background: bool,
        logged: Option<oneshot::Sender<()>>,
        deadline: Instant,
    ) -> Result<Committed, Refused> {
        self.queue_and_wait(batch, background, logged, deadline)
            .instrument(tracing::info_span!("tenko.store.coalesce"))
            .await
    }

    async fn queue_and_wait(
        &self,
        batch: ProposedBatch,
        background: bool,
        logged: Option<oneshot::Sender<()>>,
        deadline: Instant,
    ) -> Result<Committed, Refused> {
        let sender = lock(&self.queue)
            .clone()
            .ok_or(Refused::Store(StoreError::ShuttingDown))?;
        let (reply, answer) = oneshot::channel();
        let claim = Claim::default();
        let queued = Queued {
            batch,
            reply,
            background,
            logged,
            at: Instant::now(),
            claim: claim.clone(),
        };
        // A batch that did not enter the channel by its deadline was never queued.
        tokio::time::timeout_at(deadline.into(), sender.send(queued))
            .await
            .map_err(|_| Refused::Store(StoreError::Timeout))?
            .map_err(|_| Refused::Store(StoreError::ShuttingDown))?;
        drop(sender);
        let close_wait = self.config.write_timeout + self.answer_wait();
        coalescer::await_answer(answer, &claim, deadline, &self.closed, close_wait).await
    }

    /// Waits until the leader this node knows differs from `seen`, at most 100 ms and never
    /// past `until`.
    async fn wait_for_leader_change(&self, seen: Option<RaftNodeId>, until: Instant) {
        let mut metrics = self.raft.metrics();
        let changed = async {
            loop {
                if metrics.borrow_and_update().current_leader != seen {
                    return;
                }
                if metrics.changed().await.is_err() {
                    return;
                }
            }
        };
        let pause = until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        let _ = tokio::time::timeout(pause, changed).await;
    }

    /// Waits until this node has applied `revision`, at most until `until`.
    async fn wait_applied(&self, revision: Revision, until: Instant) -> Result<(), StoreError> {
        let mut applied = self.sm.subscribe();
        let reached = async {
            loop {
                if *applied.borrow_and_update() >= revision {
                    return Ok(());
                }
                if applied.changed().await.is_err() {
                    return Err(StoreError::ShuttingDown);
                }
                self.check_running()?;
            }
        };
        tokio::time::timeout(until.saturating_duration_since(Instant::now()), reached)
            .await
            .map_err(|_| StoreError::Timeout)?
    }

    /// Waits until this node has applied the log up to `index`, at most until `until`.
    async fn wait_applied_index(
        &self,
        index: Option<u64>,
        until: Instant,
    ) -> Result<(), StoreError> {
        let Some(index) = index else {
            return Ok(());
        };
        self.raft
            .wait(Some(until.saturating_duration_since(Instant::now())))
            .applied_index_at_least(Some(index), "read index")
            .await
            .map(|_| ())
            .map_err(|error| match error {
                openraft::metrics::WaitError::Timeout(..) => StoreError::Timeout,
                openraft::metrics::WaitError::ShuttingDown => StoreError::ShuttingDown,
            })
    }

    /// Proposes an encoded batch: on the leader through the coalescer, on any other member
    /// by forwarding it to the leader and waiting until this node has applied the commit.
    /// Runs in the span `tenko.store.propose`. `logged` fires at the Raft commit of the
    /// batch's entry on this node, or with the `Ok` of a forwarded batch.
    async fn propose_encoded(
        &self,
        encoded: Bytes,
        fingerprint: Option<Digest>,
        sign_in: Option<SignIn>,
        background: bool,
        logged: Option<oneshot::Sender<()>>,
    ) -> Result<Committed, StoreError> {
        let span = propose_span(encoded.len());
        let mut route = Route::default();
        let result = self
            .propose_routed(
                encoded,
                fingerprint,
                sign_in,
                background,
                logged,
                &mut route,
            )
            .instrument(span.clone())
            .await;
        if let Some(leader) = route.leader {
            span.record("tenko.store.leader", leader);
            span.record("tenko.store.forwarded", leader != self.me());
        }
        let outcome = match &result {
            Ok(committed) => {
                span.record("tenko.store.revision", committed.revision.0);
                "ok"
            }
            Err(_) if route.forward_failed => "forwarded_error",
            Err(error) => outcome_of(error),
        };
        span.record("tenko.store.outcome", outcome);
        result
    }

    /// [`Inner::propose_encoded`] inside its span; `route` learns the leader it went to.
    async fn propose_routed(
        &self,
        encoded: Bytes,
        fingerprint: Option<Digest>,
        sign_in: Option<SignIn>,
        background: bool,
        mut logged: Option<oneshot::Sender<()>>,
        route: &mut Route,
    ) -> Result<Committed, StoreError> {
        let started = Instant::now();
        let deadline = started + self.config.write_timeout;
        let leader_deadline = started + self.config.leader_wait;
        // WP6.2: the test hook that refuses writes on one node.
        #[cfg(feature = "test-hooks")]
        if crate::test_hooks::writes_refused() {
            return Err(StoreError::NoQuorum);
        }
        loop {
            self.check_running()?;
            let leader = self.leader();
            if leader.is_some() {
                route.leader = leader;
            }
            match leader {
                Some(id) if id == self.me() => {
                    let batch = ProposedBatch {
                        batch: encoded.clone(),
                        fingerprint,
                    };
                    match self
                        .queue_local(batch, background, logged.take(), deadline)
                        .await
                    {
                        Ok(committed) => return Ok(committed),
                        Err(Refused::Store(error)) => return Err(error),
                        // openraft refused the entry: nothing was appended.
                        Err(Refused::NotLeader) => {}
                    }
                }
                Some(id) => match self
                    .transport
                    .forward_propose(self.me(), id, encoded.clone(), sign_in)
                    .await
                {
                    Ok(committed) => {
                        self.wait_applied(committed.revision, deadline).await?;
                        if let Some(logged) = logged.take() {
                            let _ = logged.send(());
                        }
                        return Ok(committed);
                    }
                    Err(error) if error.not_queued() => {
                        tracing::debug!(leader = id, %error, "a forwarded write goes to the leader again");
                    }
                    Err(ForwardError::Store(error)) => return Err(error),
                    Err(ForwardError::Wire(detail)) => {
                        tracing::error!(leader = id, code = "cluster.forward.wire", "{detail}");
                        route.forward_failed = true;
                        return Err(StoreError::NoQuorum);
                    }
                    Err(error) => {
                        tracing::warn!(leader = id, %error, "a forwarded write got no answer");
                        route.forward_failed = true;
                        return Err(StoreError::Timeout);
                    }
                },
                None => {}
            }
            if Instant::now() >= leader_deadline {
                return Err(StoreError::NoQuorum);
            }
            self.wait_for_leader_change(leader, leader_deadline).await;
        }
    }

    /// Waits until this node may serve a linearizable read: confirmed leadership on the
    /// leader, a read index from the leader on any other member.
    async fn linearizable(&self) -> Result<(), StoreError> {
        let deadline = Instant::now() + self.config.read_wait;
        let leader_deadline = Instant::now() + self.config.leader_wait.min(self.config.read_wait);
        loop {
            self.check_running()?;
            let leader = self.leader();
            match leader {
                Some(id) if id == self.me() => match self.confirm_leadership(deadline).await {
                    Confirmation::Leader { index } => {
                        return self.wait_applied_index(index, deadline).await;
                    }
                    Confirmation::NotLeader { .. } => {}
                    Confirmation::NoQuorum => return Err(StoreError::NoQuorum),
                    Confirmation::Timeout => return Err(StoreError::Timeout),
                    Confirmation::ShuttingDown => return Err(self.closed()),
                },
                Some(id) => match self.transport.forward_read_index(self.me(), id).await {
                    Ok(index) => return self.wait_applied_index(index.log_index, deadline).await,
                    Err(error) if error.not_queued() => {}
                    Err(ForwardError::Store(error)) => return Err(error),
                    Err(ForwardError::Wire(detail)) => {
                        tracing::error!(leader = id, code = "cluster.forward.wire", "{detail}");
                        return Err(StoreError::NoQuorum);
                    }
                    Err(_) => return Err(StoreError::Timeout),
                },
                None => {}
            }
            if Instant::now() >= leader_deadline {
                return Err(StoreError::NoQuorum);
            }
            self.wait_for_leader_change(leader, leader_deadline).await;
        }
    }

    /// Confirms this node's leadership for a linearizable read in a round shared with the
    /// reads that wait at the same time ([`confirm`]), by `deadline` at most. A round that
    /// a quorum did not answer within the heartbeat interval is not the end while this
    /// leader's replication is acknowledged by a quorum (its quorum state accepts writes):
    /// one late heartbeat answer of a loaded follower is not a lost quorum, so the next
    /// round, one heartbeat interval later and shared by every reader of the missed one,
    /// decides. A leader that has lost its quorum keeps the read waiting until it
    /// counts as isolated (`isolation_after` after its last quorum acknowledgment) or until
    /// the deadline, whichever comes first. The read then fails with `NoQuorum`, or with
    /// `Timeout` when the deadline passes while a round is still running.
    async fn confirm_leadership(&self, deadline: Instant) -> Confirmation {
        self.confirmer
            .confirm_read(
                deadline,
                || self.check_running().is_ok(),
                || self.leadership.subscribe_quorum().borrow().accepts_writes(),
            )
            .await
    }

    fn check_running(&self) -> Result<(), StoreError> {
        if self.shutdown.load(Ordering::SeqCst) || self.closed.load(Ordering::SeqCst) {
            Err(StoreError::ShuttingDown)
        } else if self.stopped.get().is_some() {
            Err(StoreError::Stopped)
        } else {
            Ok(())
        }
    }

    /// The error of a store that no longer answers: stopped on a failure, or shutting down.
    fn closed(&self) -> StoreError {
        self.note_stopped();
        self.check_running()
            .err()
            .unwrap_or(StoreError::ShuttingDown)
    }

    /// Notes a Raft core that ended on a failure (openraft 0.9 cannot restart one in the
    /// process): every call answers [`StoreError::Stopped`] from then on. A state machine
    /// that stopped at an entry it cannot apply (`APPLY_STOPPED`) is not noted: a restart
    /// would stop at the same entry. A stop restarts the process only when a start cures it:
    /// its cause names a full disk. After another failure, such as a disk that fails to
    /// read, a start would fail too and stop the service for good, so the store stays up and
    /// says why.
    fn note_stopped(&self) {
        if self.stopped.get().is_some() || self.sm.stopped().is_some() {
            return;
        }
        if let Err(fatal) = &self.raft.metrics().borrow().running_state
            && !matches!(fatal, Fatal::Stopped)
        {
            let mut cause = fatal.to_string();
            // redb latches the full disk its checkpoint met and names no code after it.
            if cause.contains(PREVIOUS_IO)
                && let Some(full) = lock(&self.full_disk).as_ref()
            {
                cause = format!("{cause}, after a checkpoint failed: {full}");
            }
            let restartable = disk::names_a_full_disk(&cause);
            tracing::error!(
                code = StoreError::STOPPED,
                %cause,
                restartable,
                "the store stopped; after a full disk the process ends with a failure status \
                 once a start fits, and the service manager starts it again"
            );
            let _ = self.stopped.set((cause, restartable));
        }
    }

    /// Reads the free space of the data directory and sets the disk guard's lines from the
    /// live data and the latest snapshot; answers the pressure before and after.
    fn update_disk(&self) -> (Pressure, Pressure) {
        let (before, now) = match disk::free_space(&self.config.data_dir) {
            Ok(free) => {
                self.disk
                    .update(free, self.sm.meta().data_bytes, self.snapshot_bytes_now())
            }
            Err(error) => {
                if !self.disk.free_unknown() {
                    tracing::warn!(
                        %error,
                        "the free space of the data directory cannot be read; the store takes \
                         only writes that free space until it can"
                    );
                }
                self.disk.unknown()
            }
        };
        if before != now {
            let (free, reserve, margin, _) = self.disk.status();
            if now == Pressure::Normal {
                tracing::info!(free, margin, "the store's disk has room again");
            } else {
                tracing::warn!(
                    code = StoreError::DISK_RESERVE,
                    ?now,
                    free,
                    reserve,
                    margin,
                    "the store's disk is short of room: writes that do not free space are refused"
                );
            }
        }
        (before, now)
    }

    /// Short of room (`episode`: since when, and whether it compacted already): writes that
    /// free space (prunes) go first, then one compaction on a task of its own returns the
    /// freed pages to the file system. It runs only when the state file holds at least half
    /// the live data again in free pages, no snapshot is being built and a fresh copy fits.
    fn relieve(self: &Arc<Self>, pressure: Pressure, episode: &mut Option<(Instant, bool)>) {
        if pressure == Pressure::Normal {
            *episode = None;
            return;
        }
        let (since, compacted) = episode.get_or_insert_with(|| (Instant::now(), false));
        let data = self.sm.meta().data_bytes;
        let file = fs::metadata(self.sm.file_path()).map_or(0, |metadata| metadata.len());
        let worth = file >= data.saturating_add(data / 2);
        // `compacting` is taken here, before the spawn, so the snapshot trigger of this tick
        // already sees it.
        if !*compacted
            && worth
            && !self.sm.stats().snapshotting.load(Ordering::Relaxed)
            && self.copy_fits().is_ok()
            && self.disk.prunes_over(*since, Instant::now())
            && !self.compacting.swap(true, Ordering::AcqRel)
        {
            *compacted = true;
            let inner = Arc::clone(self);
            let task = tokio::spawn(async move { inner.compact().await });
            lock(&self.tasks).push(task);
        }
    }

    /// Whether a fresh copy of the live data fits on the disk, with the reserve's base beside
    /// it (the estimate a compacted file has matched so far: its size is near the live data).
    fn copy_fits(&self) -> Result<(), StoreError> {
        let free = self.disk.status().0;
        let needed = self.sm.meta().data_bytes.saturating_add(disk::RESERVE_BASE);
        if free < needed {
            return Err(StoreError::DiskReserve { free, needed });
        }
        Ok(())
    }

    /// The size of the current snapshot file (0 without one).
    fn snapshot_bytes_now(&self) -> u64 {
        self.sm
            .current_snapshot()
            .and_then(|(_, path)| fs::metadata(path).ok())
            .map_or(0, |metadata| metadata.len())
    }

    /// Compacts the state file into a fresh copy under disk pressure, once.
    async fn compact(&self) {
        match self.rewrite_held().await {
            Ok(rewritten) => tracing::info!(
                bytes_before = rewritten.bytes_before,
                bytes_after = rewritten.bytes_after,
                "the store's state file was compacted under disk pressure"
            ),
            Err(error) => {
                tracing::warn!(%error, "the store's state file could not be compacted");
            }
        }
    }

    /// Rewrites the state into a fresh, compacted file (the re-seed in place), once a copy
    /// fits and while no other rewrite runs; `compacting` is set meanwhile.
    async fn rewrite(&self) -> Result<sm::Rewritten, StoreError> {
        self.check_running()?;
        self.copy_fits()?;
        if self.compacting.swap(true, Ordering::AcqRel) {
            return Err(StoreError::Storage(
                "a compaction of the state file runs already".to_owned(),
            ));
        }
        self.rewrite_held().await
    }

    /// [`Self::rewrite`] by a caller that holds `compacting`; releases it.
    async fn rewrite_held(&self) -> Result<sm::Rewritten, StoreError> {
        let sm = self.sm.clone();
        let rewritten = tokio::task::spawn_blocking(move || sm.rewrite_in_place()).await;
        self.compacting.store(false, Ordering::Release);
        self.refresh_sizes();
        self.update_disk();
        rewritten.map_err(|error| StoreError::Storage(error.to_string()))?
    }

    /// The disk guard's answer for `batch` ([`disk`]); below the margin a delete and a put
    /// are judged by the size of the stored value.
    fn admit(&self, batch: &WriteBatch) -> Result<(), StoreError> {
        let mut view = None;
        self.disk.admit(batch, |table, key| {
            let view = match &mut view {
                Some(view) => view,
                None => view.insert(self.sm.view()?),
            };
            Ok(view.get(table, key)?.map(|stored| stored.value.len()))
        })
    }

    /// The answer to a batch whose idempotency key committed already, from its record and as
    /// the apply would give it, without a proposal: a replay writes nothing, at any pressure.
    /// `None` when the key is new here (a member behind its leader proposes it, and the
    /// apply answers).
    fn replay(
        &self,
        batch: &WriteBatch,
        fingerprint: Option<&Digest>,
    ) -> Result<Option<Result<Committed, StoreError>>, StoreError> {
        let (Some(key), Some(fingerprint)) = (&batch.idempotency, fingerprint) else {
            return Ok(None);
        };
        let view = self.sm.view()?;
        let record = apply::idempotency_key(batch, key);
        let Some(stored) = view.get(&crate::api::tables::IDEMPOTENCY, &record)? else {
            return Ok(None);
        };
        Ok(Some(
            apply::replayed(&stored.value, fingerprint)?.into_result(),
        ))
    }

    fn refresh_sizes(&self) {
        let size = |path: &std::path::Path| fs::metadata(path).map_or(0, |m| m.len());
        let log = size(&self.config.data_dir.join("log.redb"));
        let state = size(&self.sm.file_path());
        let snapshots = sm::dir_bytes(self.sm.snapshot_dir());
        self.log_bytes.store(log, Ordering::Relaxed);
        self.sm_file_bytes.store(state, Ordering::Relaxed);
        self.snapshot_bytes.store(snapshots, Ordering::Relaxed);
        self.disk_bytes
            .store(log + state + snapshots, Ordering::Relaxed);
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.sm.wake_all();
        if !self.closed.load(Ordering::SeqCst)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let raft = self.raft.clone();
            runtime.spawn(async move {
                let _ = raft.shutdown().await;
            });
        }
        if let Some(dir) = self.temp_dir.take() {
            // Raft tasks still hold the files; they release them when they stop (at the
            // latest when the runtime drops them). A blocking task retries the removal, and a
            // runtime waits for its blocking tasks when it is dropped.
            let janitor = move || remove_when_released(&dir);
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(janitor)),
                Err(_) => drop(std::thread::spawn(janitor)),
            }
        }
    }
}

/// Removes a temporary store directory once its files are closed (gives up after 30 s; a
/// later `open_temp` sweeps what is left).
fn remove_when_released(dir: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match fs::remove_dir_all(dir) {
            Ok(()) => return,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                tracing::debug!(dir = %dir.display(), %error, "temporary store left behind");
                return;
            }
        }
    }
}

impl RaftStore {
    /// [`Store::propose`] in the foreground or the background class of the coalescer;
    /// `logged` fires at the Raft commit of the batch's entry ([`Store::propose_logged`]).
    async fn propose_class(
        &self,
        batch: WriteBatch,
        background: bool,
        logged: Option<oneshot::Sender<()>>,
    ) -> Result<Committed, StoreError> {
        let started = Instant::now();
        let inner = &self.inner;
        inner.check_running()?;
        if inner.leadership.fenced().is_some() {
            return Err(StoreError::NoQuorum);
        }
        batch.validate(inner.config.coalescer.max_batch_bytes)?;
        let fingerprint = match &batch.idempotency {
            Some(_) => Some(batch.fingerprint()?),
            None => None,
        };
        if let Some(replayed) = inner.replay(&batch, fingerprint.as_ref())? {
            return replayed;
        }
        inner.admit(&batch)?;
        let encoded = to_cbor(&batch)?;
        let committed = inner
            .propose_encoded(encoded, fingerprint, batch.sign_in(), background, logged)
            .await
            .map_err(|error| match error {
                StoreError::ShuttingDown => inner.closed(),
                error => error,
            })?;
        COMMIT_DURATION.observe(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        Ok(committed)
    }
}

/// Periodic work: cached sizes, durable checkpoints and the snapshot trigger.
async fn maintain(inner: Weak<Inner>) {
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_sizes = Instant::now();
    let mut last_checkpoint = Instant::now();
    let mut last_trigger: Option<Instant> = None;
    let mut log_bytes_at_snapshot: Option<u64> = None;
    let mut deferred_since: Option<Instant> = None;
    let mut short_of_room = None;
    loop {
        tick.tick().await;
        let Some(inner) = inner.upgrade() else {
            return;
        };
        if inner.shutdown.load(Ordering::SeqCst) || inner.closed.load(Ordering::SeqCst) {
            return;
        }
        inner.note_stopped();
        let (_, pressure) = inner.update_disk();
        // A stopped store only keeps reading its disk, for the restart (`StoreSafety`).
        if inner.stopped.get().is_some() {
            continue;
        }
        inner.relieve(pressure, &mut short_of_room);
        if last_sizes.elapsed() >= inner.config.status_refresh {
            last_sizes = Instant::now();
            inner.refresh_sizes();
        }
        if let SmDurability::Deferred {
            checkpoint_interval,
        } = inner.config.durability
            && last_checkpoint.elapsed() >= checkpoint_interval
        {
            last_checkpoint = Instant::now();
            let sm = inner.sm.clone();
            if let Ok(Err(error)) = tokio::task::spawn_blocking(move || sm.checkpoint()).await {
                tracing::error!(%error, "store checkpoint failed");
                let error = error.to_string();
                if disk::names_a_full_disk(&error) {
                    *lock(&inner.full_disk) = Some(error);
                }
            }
        }
        // Snapshot-and-purge.
        let (applied, snapshot) = {
            let metrics = inner.raft.metrics();
            let metrics = metrics.borrow();
            (
                metrics.last_applied.map_or(0, |log_id| log_id.index),
                metrics.snapshot.map_or(0, |log_id| log_id.index),
            )
        };
        let log_bytes = inner.log.stats().appended_bytes;
        let since_bytes = log_bytes.saturating_sub(*log_bytes_at_snapshot.get_or_insert(log_bytes));
        let policy = inner.config.snapshot;
        let settled = last_trigger.is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
        // After a snapshot file that could not be written: again once one fits, not at once.
        // Never beside a compaction: both may need the room that is left.
        let settled = settled
            && !inner.compacting.load(Ordering::Relaxed)
            && (!inner.sm.stats().snapshot_failed.load(Ordering::Relaxed)
                || (last_trigger.is_none_or(|at| at.elapsed() >= SNAPSHOT_RETRY)
                    && inner.disk.status().0
                        >= inner
                            .snapshot_bytes_now()
                            .saturating_add(disk::RESERVE_BASE)));
        let queued = inner.queue_depth();
        let decision = snapshot_decision(
            &policy,
            applied.saturating_sub(snapshot),
            since_bytes,
            queued,
            inner.config.coalescer.max_batches_per_entry,
            deferred_since.map(|at| at.elapsed()),
        );
        match decision {
            SnapshotDecision::NotDue => deferred_since = None,
            SnapshotDecision::Defer => {
                deferred_since.get_or_insert_with(Instant::now);
            }
            SnapshotDecision::Build if settled => {
                last_trigger = Some(Instant::now());
                log_bytes_at_snapshot = Some(log_bytes);
                let deferred = deferred_since.take().map_or(0, |at| {
                    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)
                });
                inner
                    .sm
                    .stats()
                    .deferred_ms
                    .store(deferred, Ordering::Relaxed);
                let _ = inner.raft.trigger().snapshot().await;
            }
            SnapshotDecision::Build => {}
        }
    }
}

/// The shortest time between two snapshot builds after one could not write its file.
pub const SNAPSHOT_RETRY: Duration = Duration::from_secs(30);

/// What redb answers for every write after one that failed on the disk (`redb::Error::PreviousIo`).
const PREVIOUS_IO: &str = "Previous I/O error";

// WP9.6 (ADR 0030): the snapshot policy.
/// The longest time a due snapshot waits for the commit queue to drain.
pub const SNAPSHOT_MAX_DEFERRAL: Duration = Duration::from_secs(30);

/// What the maintenance task does about the snapshot at one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotDecision {
    /// Not due.
    NotDue,
    /// Due, held back while the commit queue is deep.
    Defer,
    /// Build now.
    Build,
}

/// The snapshot policy (ADR 0030): a snapshot is due after
/// [`SnapshotPolicy::every_entries`] applied entries, or, as a sanity bound for entries far
/// larger than they should be, after [`SnapshotPolicy::every_log_bytes`] of log. A due
/// snapshot is deferred while more batches wait for the coalescer than one entry takes
/// (`entry_batches`): its build reads an MVCC view on a background task and never sits in
/// the apply or commit path, but it competes for the disk the log's fsyncs need. It is
/// built anyway after [`SNAPSHOT_MAX_DEFERRAL`], or once twice the entries are due, so a
/// store under endless load still compacts its log.
pub fn snapshot_decision(
    policy: &SnapshotPolicy,
    entries_since: u64,
    log_bytes_since: u64,
    queued_batches: usize,
    entry_batches: usize,
    deferred_for: Option<Duration>,
) -> SnapshotDecision {
    let due = entries_since >= policy.every_entries || log_bytes_since >= policy.every_log_bytes;
    if !due {
        return SnapshotDecision::NotDue;
    }
    let deep = queued_batches > entry_batches.max(1);
    let overdue = deferred_for.is_some_and(|waited| waited >= SNAPSHOT_MAX_DEFERRAL)
        || entries_since >= policy.every_entries.saturating_mul(2);
    if deep && !overdue {
        SnapshotDecision::Defer
    } else {
        SnapshotDecision::Build
    }
}

#[async_trait::async_trait]
impl Store for RaftStore {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.propose_class(batch, false, None).await
    }

    async fn propose_logged(
        &self,
        batch: WriteBatch,
        logged: oneshot::Sender<()>,
    ) -> Result<Committed, StoreError> {
        // `validate` refuses what the apply would, except preconditions and idempotency
        // keys: such a batch is signaled with its result.
        if batch.preconditions.is_empty() && batch.idempotency.is_none() {
            return self.propose_class(batch, false, Some(logged)).await;
        }
        let committed = self.propose(batch).await?;
        let _ = logged.send(());
        Ok(committed)
    }

    // WP9.6 (ADR 0030): the background class of the coalescer.
    async fn propose_background(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.propose_class(batch, true, None).await
    }

    fn sole_voter(&self) -> bool {
        sole_voter(&self.inner.raft, self.inner.me())
    }

    fn pressure(&self) -> tokio::sync::watch::Receiver<Pressure> {
        self.inner.disk.subscribe()
    }

    fn safety(&self) -> Option<StoreSafety> {
        let inner = &self.inner;
        let (free_bytes, reserve_bytes, margin_bytes, pressure) = inner.disk.status();
        let stats = inner.sm.stats();
        Some(StoreSafety {
            free_bytes,
            reserve_bytes,
            margin_bytes,
            pressure,
            compacting: inner.compacting.load(Ordering::Relaxed),
            snapshotting: stats.snapshotting.load(Ordering::Relaxed),
            snapshot_failed: stats.snapshot_failed.load(Ordering::Relaxed),
            stopped: inner.stopped.get().map(|(cause, _)| cause.clone()),
            restartable: inner
                .stopped
                .get()
                .is_some_and(|(_, restartable)| *restartable),
            free_unknown: inner.disk.free_unknown(),
            running_secs: inner.opened.elapsed().as_secs(),
        })
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        let inner = &self.inner;
        inner.check_running()?;
        match consistency {
            ReadConsistency::Local => {}
            ReadConsistency::AtLeast(target) => {
                let mut applied = inner.sm.subscribe();
                let reached = async {
                    loop {
                        if *applied.borrow_and_update() >= target {
                            return Ok(());
                        }
                        if applied.changed().await.is_err() {
                            return Err(StoreError::ShuttingDown);
                        }
                        inner.check_running()?;
                    }
                };
                tokio::time::timeout(inner.config.read_wait, reached)
                    .await
                    .map_err(|_| StoreError::Timeout)??;
            }
            ReadConsistency::Linearizable => inner.linearizable().await?,
        }
        Ok(Arc::new(inner.sm.view()?))
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        let inner = &self.inner;
        inner.check_running()?;
        watch::watch(
            &inner.sm,
            Arc::clone(&inner.shutdown),
            inner.config.watch_max_lag,
            from,
            filter,
        )
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.check_running()?;
        self.inner.sm.register_index(index)
    }

    fn max_batch_bytes(&self) -> usize {
        self.inner.config.coalescer.max_batch_bytes
    }

    fn status(&self) -> StoreStatus {
        let inner = &self.inner;
        let meta = inner.sm.meta();
        let (role, leader, lag, quorum, term, members) = {
            let metrics = inner.raft.metrics();
            let metrics = metrics.borrow();
            let role = match metrics.state {
                ServerState::Leader => StoreRole::Leader,
                ServerState::Follower => StoreRole::Follower,
                ServerState::Learner => StoreRole::Learner,
                ServerState::Candidate => StoreRole::Candidate,
                ServerState::Shutdown => StoreRole::Shutdown,
            };
            let applied = metrics.last_applied.map_or(0, |log_id| log_id.index);
            let lag = metrics
                .last_log_index
                .map(|last| last.saturating_sub(applied))
                .or(Some(0));
            (
                role,
                metrics.current_leader.map(NodeId),
                lag,
                inner.leadership.quorum(&metrics, meta.revision),
                metrics.current_term,
                leadership::members(&metrics, &inner.contacts),
            )
        };
        let role = if inner.check_running().is_err() {
            StoreRole::Shutdown
        } else {
            role
        };
        StoreStatus {
            role,
            node: Some(inner.config.node_id),
            leader,
            revision: meta.revision,
            lag,
            audit_head: meta.audit_head.seq,
            journal_oldest: meta.journal_oldest,
            journal_len: meta.journal_len,
            data_bytes: meta.data_bytes,
            disk_bytes: Some(inner.disk_bytes.load(Ordering::Relaxed)),
            sm_file_bytes: Some(inner.sm_file_bytes.load(Ordering::Relaxed)),
            fsync_p50_micros: inner.fsync.map(|probe| probe.p50_micros()),
            indexes: inner.sm.index_statuses(),
            quorum,
            term,
            members,
            stopped: inner.sm.stopped(),
        }
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership.subscribe()
    }
}

/// Entry points for the fuzz target `store_snapshot` (not part of the API).
#[doc(hidden)]
pub mod fuzzing {
    use std::path::Path;

    use tenko_core::codec::to_cbor;

    use super::{
        snapshot::{Record, SnapshotHeader, SnapshotReader},
        stored::SmMeta,
    };
    use crate::api::StoreError;

    /// The start of a snapshot file of `format` up to its records: the magic and the
    /// header of an empty state machine, so that inputs reach the records.
    ///
    /// # Errors
    ///
    /// When the header does not encode.
    pub fn file_start(format: u32) -> Result<Vec<u8>, StoreError> {
        let header = to_cbor(&SnapshotHeader {
            format,
            meta: super::types::SnapshotMeta::default(),
            state: SmMeta::default(),
        })?;
        let len =
            u32::try_from(header.len()).map_err(|_| StoreError::Storage("header".to_owned()))?;
        let mut out = b"TNKSNAP1".to_vec();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&header);
        Ok(out)
    }

    /// Reads a snapshot file to its end as an install does, under the same bound of its
    /// records: the format of its header and the number of tables and rows.
    ///
    /// # Errors
    ///
    /// As the install of a snapshot.
    pub fn read_snapshot(path: &Path) -> Result<(u32, usize, usize), StoreError> {
        let mut reader = SnapshotReader::open(path)?;
        let format = reader.header().format;
        let (mut tables, mut rows) = (0, 0);
        while let Some(record) = reader.next_record()? {
            match record {
                Record::Table(_) => tables += 1,
                Record::Row(..) => rows += 1,
            }
        }
        Ok((format, tables, rows))
    }
}
