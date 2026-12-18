//! The lease fence (WP14.2 T4d-a), judged from its contract and the public interfaces only:
//! the image carries each scope row's own revision (F1, F2), the engine stamps an `Active`
//! change with it (F3), the committer's batch expects that row (F4), refuses a change that
//! names none (F5), and the store refuses the batch once the row changed (F6, also after the
//! wait, F8), while a change that leaves its row not `Active` expects nothing (F7); refusals
//! of one old revision warn (F10); after a disable no row of the scope becomes `Active` (F11);
//! and the role reports that it decides on an image the store has left (F12).
//!
//! Over the in-memory store (a store wrapper records the batches, counts the reads and holds
//! proposals back), the Raft store for a restored copy, and the role. Documentation
//! addresses (RFC 5737) only.

mod engine_world;
mod lease_support;

use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use lease_support::{
    NODE, addr, change, completions, decided_on, from_now, rows, scope_rows, start,
};
use tenko_core::{
    PrefixId, Principal, RangeId, RequestCtx, Revision, SystemComponent, Timestamp, VrfId,
    dhcp::{BindingState, LeaseEventKind, tables},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Range, RangeRole, Stamp, Status},
    testing::wait_until_async,
};
use tenko_dhcp::{
    config::{ConfigService, image::build, load, scopes::NewScope, scopes::ScopeChange},
    feed::{Change, DhcpData, DhcpFeed as _, FeedEvent},
    image::ConfigImage,
    lease::{
        CommitSettings, ExpiryService, ExpirySettings, PendingChange, StoreLeases,
        derived::DerivedSettings,
    },
    role::{DhcpNode as _, Role, RoleSettings},
    server::ServerConfig,
    store::{CommitError, LeaseStore as _, Ticket},
    store_feed,
    v4::{MessageType, engine::Action, engine::Scratch},
    v6::server::Server6Config,
};
use tenko_ipam::tables::{PREFIX_RANGES, PREFIXES, RANGES};
use tenko_store::{
    ChangeSet, ChangeStream, Committed, DerivedIndex, IndexImage, Leadership, MemStore,
    Precondition, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus,
    WatchFilter, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
};

// ---------------------------------------------------------------------------------------
// The world: scopes written as a person writes them.

fn cx() -> RequestCtx {
    RequestCtx::new(Principal::system(SystemComponent::Api))
}

fn meta() -> Meta {
    Meta::new(Stamp::new(
        lease_support::t0(),
        Principal::system(SystemComponent::Api),
    ))
}

/// An IPAM network `cidr` with the DHCP pool `pool`, written straight into the store, and
/// its scope, created through the configuration service.
async fn network(
    store: &Arc<dyn Store>,
    config: &ConfigService,
    vrf: VrfId,
    cidr: &str,
    pool: (&str, &str),
) -> PrefixId {
    let prefix = Prefix {
        id: PrefixId::generate(),
        vrf,
        cidr: cidr.parse().expect("cidr"),
        role: PrefixRole::Network,
        status: Status::Active,
        vlan: None,
        site: None,
        alarm: None,
        alloc: AllocPolicy::Lowest,
        dns_reverse: None,
        meta: meta(),
    };
    let range = Range {
        id: RangeId::generate(),
        prefix: prefix.id,
        first: pool.0.parse().expect("first"),
        last: pool.1.parse().expect("last"),
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: meta(),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch
        .put_typed(&PREFIXES, &prefix.id, &prefix)
        .expect("prefix");
    batch.put_typed(&RANGES, &range.id, &range).expect("range");
    batch
        .put_typed(&PREFIX_RANGES, &(prefix.id, range.id), &())
        .expect("index");
    store.propose(batch).await.expect("IPAM rows");
    create_scope(config, prefix.id).await;
    prefix.id
}

/// Creates the scope of `prefix`; returns the revision of the write.
async fn create_scope(config: &ConfigService, prefix: PrefixId) -> Revision {
    config
        .create_scope(
            &cx(),
            NewScope {
                v6: None,
                prefix,
                enabled: None,
                lease: None,
                authoritative: None,
                server_id: None,
                ddns: None,
                shared_network: None,
                restricted: false,
                classes: Vec::new(),
                description: None,
            },
            true,
        )
        .await
        .expect("scope")
        .1
        .revision
}

/// Changes the description of `scope`; returns the revision of the write.
async fn describe(config: &ConfigService, scope: PrefixId, text: &str) -> Revision {
    let (_, written) = config
        .update_scope(
            &cx(),
            scope,
            ScopeChange {
                description: Some(text.to_owned()),
                ..ScopeChange::default()
            },
            None,
            true,
        )
        .await
        .expect("an edit");
    written.expect("written").revision
}

/// Turns `scope` off; returns the revision of the write (Rd).
async fn disable(config: &ConfigService, scope: PrefixId) -> Revision {
    let (_, written) = config
        .update_scope(
            &cx(),
            scope,
            ScopeChange {
                enabled: Some(false),
                ..ScopeChange::default()
            },
            None,
            true,
        )
        .await
        .expect("a disable");
    written.expect("written").revision
}

/// The revision of the row the store holds for `scope` in `dhcp.scopes`.
async fn stored(store: &dyn Store, scope: PrefixId) -> Option<Revision> {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    view.get_typed(&tables::SCOPES, &scope)
        .expect("the scope row")
        .map(|(_, revision)| revision)
}

/// The image `config::load::data` and `config::image::build` make of the store now.
async fn image_of(store: &dyn Store) -> ConfigImage {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    build(&load::data(view.as_ref(), false).expect("the rows")).image
}

/// F1's observable: every scope of the image carries the revision the store holds for its
/// row.
async fn assert_revisions_held(store: &dyn Store, image: &ConfigImage, scopes: usize) {
    assert_eq!(
        image.scopes().len(),
        scopes,
        "the enabled scopes are in the image"
    );
    for scope in image.scopes() {
        assert_eq!(
            Some(scope.revision),
            stored(store, scope.prefix).await,
            "the image's revision of scope {} is its row's",
            scope.prefix
        );
    }
}

// ---------------------------------------------------------------------------------------
// A store that records the batches, counts the reads and can hold proposals back.

/// A version precondition on `dhcp.scopes`: the key and the revision it expects.
type ScopeExpectation = (Bytes, Option<Revision>);

struct Watched {
    inner: Arc<dyn Store>,
    reads: AtomicUsize,
    /// The `dhcp.scopes` expectations of every proposed batch, in order.
    batches: Mutex<Vec<Vec<ScopeExpectation>>>,
    hold: tokio::sync::watch::Sender<bool>,
    returned: AtomicUsize,
}

impl std::fmt::Debug for Watched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Watched")
    }
}

impl Watched {
    fn new(inner: Arc<dyn Store>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            reads: AtomicUsize::new(0),
            batches: Mutex::new(Vec::new()),
            hold: tokio::sync::watch::channel(false).0,
            returned: AtomicUsize::new(0),
        })
    }

    fn batches(&self) -> Vec<Vec<ScopeExpectation>> {
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn returned(&self) -> usize {
        self.returned.load(Ordering::SeqCst)
    }

    /// Holds every proposal from now on until `release`.
    fn hold(&self) {
        self.hold.send_replace(true);
    }

    fn release(&self) {
        self.hold.send_replace(false);
    }
}

#[async_trait::async_trait]
impl Store for Watched {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let scopes = batch
            .preconditions
            .iter()
            .filter_map(|precondition| match precondition {
                Precondition::Version { table, key, expect } if table == tables::SCOPES.name() => {
                    Some((key.clone(), *expect))
                }
                _ => None,
            })
            .collect();
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(scopes);
        let mut held = self.hold.subscribe();
        held.wait_for(|held| !*held).await.expect("the hold");
        let result = self.inner.propose(batch).await;
        self.returned.fetch_add(1, Ordering::SeqCst);
        result
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(consistency).await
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
}

// ---------------------------------------------------------------------------------------
// A store whose derived indexes can miss change sets and then be rebuilt, as after a
// snapshot install.

struct Gate {
    index: Arc<dyn DerivedIndex>,
    open: Arc<AtomicBool>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

impl DerivedIndex for Gate {
    fn name(&self) -> &'static str {
        store_feed::INDEX
    }

    fn filter(&self) -> WatchFilter {
        self.index.filter()
    }

    fn build(&self, view: &dyn ReadView) -> Result<Box<dyn IndexImage>, StoreError> {
        self.index.build(view)
    }

    fn install(&self, image: Box<dyn IndexImage>) {
        self.index.install(image);
    }

    fn apply(&self, changes: &ChangeSet, view: &dyn ReadView) {
        if self.open.load(Ordering::SeqCst) {
            self.index.apply(changes, view);
        }
    }
}

struct Installing {
    inner: Arc<dyn Store>,
    indexes: Mutex<Vec<Arc<dyn DerivedIndex>>>,
    open: Arc<AtomicBool>,
}

impl std::fmt::Debug for Installing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Installing")
    }
}

impl Installing {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemStore::default()),
            indexes: Mutex::new(Vec::new()),
            open: Arc::new(AtomicBool::new(true)),
        })
    }

    /// The indexes miss the change sets from now on, as a follower misses log entries.
    fn lag(&self) {
        self.open.store(false, Ordering::SeqCst);
    }

    /// What the state machine does after a snapshot install: every index builds a new
    /// image from the store and installs it.
    async fn install_snapshot(&self) {
        let view = self.inner.read(ReadConsistency::Local).await.expect("view");
        let indexes = self
            .indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for index in indexes {
            let image = index.build(view.as_ref()).expect("build");
            index.install(image);
        }
        self.open.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Store for Installing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&index));
        self.inner.register_index(Arc::new(Gate {
            index,
            open: Arc::clone(&self.open),
        }))
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

// ---------------------------------------------------------------------------------------
// The log lines of the test's thread.

mod logs {
    use std::sync::{Arc, Mutex, PoisonError};

    use tracing::{
        Event, Level, Metadata,
        field::{Field, Visit},
        span::{Attributes, Id, Record},
        subscriber::{DefaultGuard, Interest, Subscriber},
    };

    /// One event: its level, its target and its message and fields as text.
    #[derive(Debug, Clone)]
    pub struct Line {
        pub level: Level,
        pub target: String,
        pub text: String,
    }

    #[derive(Clone, Default)]
    pub struct Lines(Arc<Mutex<Vec<Line>>>);

    impl Lines {
        /// Every event from now on, of this thread (the test's runtime runs on it).
        pub fn capture() -> (Self, DefaultGuard) {
            let lines = Self::default();
            let guard = tracing::subscriber::set_default(lines.clone());
            (lines, guard)
        }

        pub fn all(&self) -> Vec<Line> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The events at `level` whose text names `what`.
        pub fn naming(&self, level: Level, what: &str) -> usize {
            self.all()
                .iter()
                .filter(|line| line.level == level && line.text.contains(what))
                .count()
        }

        /// The events at `level` or more severe.
        pub fn at_least(&self, level: Level) -> Vec<Line> {
            self.all()
                .into_iter()
                .filter(|line| line.level <= level)
                .collect()
        }
    }

    struct Text(String);

    impl Visit for Text {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }

    impl Subscriber for Lines {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::always()
        }

        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut text = Text(String::new());
            event.record(&mut text);
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Line {
                    level: *event.metadata().level(),
                    target: event.metadata().target().to_owned(),
                    text: text.0,
                });
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }
}

use logs::Lines;
use tracing::Level;

// ---------------------------------------------------------------------------------------
// Commits.

/// The committer's settings of these tests: the writer of the derived rows writes only
/// when asked, so that the store sees the lease commits alone.
fn settings() -> CommitSettings {
    CommitSettings {
        derived: DerivedSettings {
            interval: Duration::from_secs(3_600),
            max_items: 100_000,
            ..DerivedSettings::default()
        },
        ..CommitSettings::default()
    }
}

/// An `Active` grant of client `client` at `at` in `scope`.
fn grant(vrf: VrfId, scope: PrefixId, at: Ipv4Addr, client: u32) -> PendingChange {
    change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        at,
        client,
        BindingState::Active,
        Timestamp::now(),
        from_now(3_600),
    )
}

/// An address of 198.51.100.0/24.
fn addr_b(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, last)
}

/// Submits `change` under `ticket` and waits for its completion.
async fn commit(
    store: &StoreLeases,
    change: &PendingChange,
    ticket: u64,
) -> Result<Revision, CommitError> {
    store.submit(change, Ticket(ticket)).expect("taken");
    let mut done = completions(store, 1, Duration::from_secs(30)).await;
    assert_eq!(done.len(), 1, "one completion");
    let done = done.remove(0);
    assert_eq!(done.ticket, Ticket(ticket));
    done.outcome
}

/// The row of `dhcp.leases` at `(vrf, at)`, if any, with its revision.
async fn lease_row(
    store: &dyn Store,
    vrf: VrfId,
    at: Ipv4Addr,
) -> Option<(BindingState, Revision)> {
    let rows = rows(store).await;
    rows.leases
        .get(&(vrf, at))
        .map(|lease| (lease.state, rows.revisions[&(vrf, at)]))
}

// ---------------------------------------------------------------------------------------
// The injected clock: each test that moves time has its own.

fn clock_base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

macro_rules! test_clock {
    ($now:ident, $skew:ident) => {
        static $skew: AtomicU64 = AtomicU64::new(0);
        fn $now() -> Instant {
            clock_base() + Duration::from_secs($skew.load(Ordering::SeqCst))
        }
    };
}

// =======================================================================================
// F1

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f1_the_image_of_a_start_carries_the_revision_of_each_scope_row() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let a = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let b = network(
        &store,
        &config,
        vrf,
        "198.51.100.0/24",
        ("198.51.100.100", "198.51.100.199"),
    )
    .await;
    // The rows get revisions of their own: an edit of one, an exclusion stamped on the
    // other, and a write of an unrelated row after both.
    describe(&config, a, "edited").await;
    config
        .create_exclusion(
            &cx(),
            b,
            IpAddr::V4(addr_b(150)),
            IpAddr::V4(addr_b(155)),
            None,
        )
        .await
        .expect("an exclusion");
    scope_rows(store.as_ref(), &[PrefixId::generate()]).await;
    assert_ne!(
        stored(store.as_ref(), a).await,
        stored(store.as_ref(), b).await
    );

    // The image a start builds from `config::load::data`.
    let image = image_of(store.as_ref()).await;
    assert_revisions_held(store.as_ref(), &image, 2).await;
    // The image of the role's feed at its registration.
    let mut feed = store_feed::register(Arc::clone(&store)).expect("the feed");
    let data = feed.snapshot().await.expect("the first image");
    let image = build(&data).image;
    assert_revisions_held(store.as_ref(), &image, 2).await;
    assert_eq!(
        data.scope_revisions.get(&a).copied(),
        stored(store.as_ref(), a).await
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f1_the_image_of_a_snapshot_install_carries_the_revision_of_each_scope_row() {
    let installing = Installing::new();
    let store: Arc<dyn Store> = Arc::clone(&installing) as Arc<dyn Store>;
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let a = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let mut feed = store_feed::register(Arc::clone(&store)).expect("the feed");
    let before = feed.snapshot().await.expect("the first image");
    let old = before
        .scope_revisions
        .get(&a)
        .copied()
        .expect("a's revision");

    // The node misses the change sets that a snapshot later covers: an edit of a and a new
    // scope.
    installing.lag();
    let edited = describe(&config, a, "edited while behind").await;
    let b = network(
        &store,
        &config,
        vrf,
        "198.51.100.0/24",
        ("198.51.100.100", "198.51.100.199"),
    )
    .await;
    installing.install_snapshot().await;
    let event = tokio::time::timeout(Duration::from_secs(30), feed.next())
        .await
        .expect("an event")
        .expect("the feed");
    let FeedEvent::Reset(data) = event else {
        panic!("a snapshot install resets the feed, got {event:?}");
    };
    let image = build(&data).image;
    assert_revisions_held(store.as_ref(), &image, 2).await;
    assert_eq!(image.scope(a).map(|scope| scope.revision), Some(edited));
    assert_ne!(edited, old);
    assert!(image.scope(b).is_some());
}

fn raft_config(dir: &Path) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(dir);
    config.fsync_probe_samples = 0;
    config
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("a listing") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("a copy");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f1_a_store_opened_from_a_restored_copy_builds_the_revision_of_each_scope_row() {
    let dir = tempfile::tempdir().expect("a directory");
    let (original, restored) = (dir.path().join("original"), dir.path().join("restored"));
    let vrf = VrfId::generate();
    let (a, edited) = {
        let raft = Arc::new(
            RaftStore::open(raft_config(&original))
                .await
                .expect("opens"),
        );
        let store: Arc<dyn Store> = Arc::clone(&raft) as Arc<dyn Store>;
        let config = ConfigService::with_direct_jobs(Arc::clone(&store));
        let a = network(
            &store,
            &config,
            vrf,
            "192.0.2.0/24",
            ("192.0.2.100", "192.0.2.199"),
        )
        .await;
        network(
            &store,
            &config,
            vrf,
            "198.51.100.0/24",
            ("198.51.100.100", "198.51.100.199"),
        )
        .await;
        let edited = describe(&config, a, "before the backup").await;
        drop((config, store));
        raft.shutdown().await.expect("the store shuts down");
        (a, edited)
    };
    copy_dir(&original, &restored);

    let raft = Arc::new(
        RaftStore::open(raft_config(&restored))
            .await
            .expect("opens"),
    );
    let store: Arc<dyn Store> = Arc::clone(&raft) as Arc<dyn Store>;
    let image = image_of(store.as_ref()).await;
    assert_revisions_held(store.as_ref(), &image, 2).await;
    assert_eq!(image.scope(a).map(|scope| scope.revision), Some(edited));
    let mut feed = store_feed::register(Arc::clone(&store)).expect("the feed");
    let image = build(&feed.snapshot().await.expect("the first image")).image;
    assert_revisions_held(store.as_ref(), &image, 2).await;
    drop((feed, store));
    raft.shutdown().await.expect("the store shuts down");
}

// =======================================================================================
// F2

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f2_a_delta_folding_two_change_sets_gives_each_scope_row_its_own_revision() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let s = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let t = network(
        &store,
        &config,
        vrf,
        "198.51.100.0/24",
        ("198.51.100.100", "198.51.100.199"),
    )
    .await;
    let mut feed = store_feed::register(Arc::clone(&store)).expect("the feed");
    let mut data: DhcpData = feed.snapshot().await.expect("the first image");

    // Two change sets before the feed is read: the first writes t's row, the second s's.
    let first = describe(&config, t, "first").await;
    let second = describe(&config, s, "second").await;
    assert!(first < second);
    let mut folded = false;
    while data.revision < second {
        let event = tokio::time::timeout(Duration::from_secs(30), feed.next())
            .await
            .expect("an event")
            .expect("the feed");
        let FeedEvent::Delta(delta) = event else {
            panic!("a delta, got {event:?}");
        };
        let scope_rows: Vec<(PrefixId, Revision)> = delta
            .changes
            .iter()
            .filter_map(|change| match change {
                Change::Scope(prefix, Some((_, revision))) => Some((*prefix, *revision)),
                _ => None,
            })
            .collect();
        if scope_rows.iter().any(|(prefix, _)| *prefix == t)
            && scope_rows.iter().any(|(prefix, _)| *prefix == s)
        {
            folded = true;
            // The row's own revision, never the delta's end.
            assert!(scope_rows.contains(&(t, first)), "{scope_rows:?}");
            assert!(scope_rows.contains(&(s, second)), "{scope_rows:?}");
            assert_ne!(first, delta.to);
        }
        data.apply(&delta).expect("the delta follows");
    }
    assert!(
        folded,
        "the case needs one delta that folds both change sets"
    );
    assert_eq!(data.scope_revisions.get(&t).copied(), Some(first));
    assert_eq!(data.scope_revisions.get(&s).copied(), Some(second));
    let image = build(&data).image;
    assert_revisions_held(store.as_ref(), &image, 2).await;
}

// =======================================================================================
// F3

#[test]
fn f3_the_engine_stamps_an_active_change_with_the_revision_of_its_scope_in_the_image() {
    use engine_world::{Ask, SERVER, World, ip};
    let mut world = World::new();
    let mut next = 100u64;
    world.reserve(
        |scope| {
            next += 1;
            scope.revision = Revision(next);
        },
        [],
    );
    let mut scratch = Scratch::new();
    let home = world.scope_of(ip("192.0.2.150")).revision;
    assert_ne!(home, Revision::ZERO);

    // An ACK.
    let mut request = Ask::new(MessageType::Request, 0x30);
    request.requested = Some(ip("192.0.2.150"));
    request.server_id = Some(SERVER);
    let answer = world.run(&request.bytes(), engine_world::t0(), &mut scratch);
    assert!(matches!(answer.action, Action::CommitThenReply { .. }));
    let granted = scratch.change.clone();
    assert_eq!(granted.state, BindingState::Active);
    assert_eq!(granted.scope_revision, Some(home));
    world.commit(&granted);

    // Its renewal.
    let mut renew = Ask::new(MessageType::Request, 0x30);
    renew.giaddr = None;
    renew.ciaddr = Some(ip("192.0.2.150"));
    let answer = world.run(&renew.bytes(), engine_world::at(3_000), &mut scratch);
    assert!(matches!(answer.action, Action::CommitThenReply { .. }));
    assert_eq!(scratch.change.kind, LeaseEventKind::Renewed);
    assert_eq!(scratch.change.scope_revision, Some(home));

    // A reservation.
    let mut reserved = Ask::new(MessageType::Request, 0x20);
    reserved.requested = Some(ip("192.0.2.20"));
    reserved.server_id = Some(SERVER);
    let answer = world.run(&reserved.bytes(), engine_world::t0(), &mut scratch);
    assert!(matches!(answer.action, Action::CommitThenReply { .. }));
    assert_eq!(scratch.change.addr, ip("192.0.2.20"));
    assert_eq!(scratch.change.state, BindingState::Active);
    assert_eq!(scratch.change.scope_revision, Some(home));
}

// =======================================================================================
// F4

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f4_an_active_batch_expects_its_scope_row_at_the_decided_revision_and_adds_no_read() {
    let watched = Watched::new(Arc::new(MemStore::default()));
    let store: Arc<dyn Store> = Arc::clone(&watched) as Arc<dyn Store>;
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let decided = scope_rows(watched.inner.as_ref(), &[scope]).await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());

    let (reads, batches) = (watched.reads(), watched.batches().len());
    for k in 0..20u8 {
        let granted = decided_on(grant(vrf, scope, addr(k + 1), u32::from(k)), decided);
        commit(&leases, &granted, u64::from(k))
            .await
            .expect("committed");
    }
    let active_reads = watched.reads() - reads;
    let proposed = watched.batches();
    assert_eq!(proposed.len() - batches, 20, "one batch per change");
    for expectations in &proposed[batches..] {
        assert_eq!(
            expectations,
            &vec![(tables::SCOPES.key(&scope), Some(decided))],
            "the batch expects the scope's row at the decided revision"
        );
    }

    // The same number of changes of the same shape that leave their rows not active
    // (fresh clients, no row ended): the fence is the difference, and it reads nothing.
    let reads = watched.reads();
    for k in 0..20u8 {
        let released = change(
            LeaseEventKind::Released,
            vrf,
            scope,
            addr(k + 101),
            u32::from(k) + 1_000,
            BindingState::Released,
            Timestamp::now(),
            Timestamp::now(),
        );
        commit(&leases, &decided_on(released, decided), 100 + u64::from(k))
            .await
            .expect("committed");
    }
    assert_eq!(
        active_reads,
        watched.reads() - reads,
        "the fence adds no read"
    );
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F5

#[tokio::test]
async fn f5_an_active_change_without_a_scope_revision_is_refused_before_a_proposal() {
    let (lines, _guard) = Lines::capture();
    let watched = Watched::new(Arc::new(MemStore::default()));
    let store: Arc<dyn Store> = Arc::clone(&watched) as Arc<dyn Store>;
    let (vrf, s, u) = (
        VrfId::generate(),
        PrefixId::generate(),
        PrefixId::generate(),
    );
    scope_rows(watched.inner.as_ref(), &[s, u]).await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());

    let unstamped = [
        grant(vrf, s, addr(1), 1),
        grant(vrf, s, addr(2), 2),
        grant(vrf, u, addr(3), 3),
    ];
    for (ticket, change) in (0u64..).zip(&unstamped) {
        assert_eq!(change.scope_revision, None);
        let outcome = commit(&leases, change, ticket).await;
        assert!(
            matches!(outcome, Err(CommitError::Refused(_))),
            "{outcome:?}"
        );
    }
    assert!(watched.batches().is_empty(), "no proposal");
    assert_eq!(leases.stats().fenced, 3);
    assert!(rows(watched.inner.as_ref()).await.leases.is_empty());
    // One error per scope.
    assert_eq!(
        lines.naming(Level::ERROR, &s.to_string()),
        1,
        "{:?}",
        lines.all()
    );
    assert_eq!(
        lines.naming(Level::ERROR, &u.to_string()),
        1,
        "{:?}",
        lines.all()
    );
    assert_eq!(lines.at_least(Level::ERROR).len(), 2, "{:?}", lines.all());
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F6

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "each writer of the scope row, one after another"
)]
async fn f6_any_write_of_the_scope_row_between_decision_and_apply_refuses_the_active_change() {
    let (lines, _guard) = Lines::capture();
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let s = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());
    let mut client = 0u32;
    let mut try_at = async |decided: Revision| {
        client += 1;
        let at = addr(u8::try_from(client).expect("few clients"));
        let outcome = commit(
            &leases,
            &decided_on(grant(vrf, s, at, client), decided),
            u64::from(client),
        )
        .await;
        (at, outcome)
    };

    // The control: decided on the row the store holds, the change commits.
    let held = stored(store.as_ref(), s).await.expect("s");
    let (_, outcome) = try_at(held).await;
    outcome.expect("committed on the held row");

    let (mut fenced, mut last) = (0, held);
    for write in [
        "edit",
        "exclusion create",
        "exclusion delete",
        "disable",
        "delete",
        "re-create",
    ] {
        let decided = stored(store.as_ref(), s).await;
        if let Some(decided) = decided {
            last = decided;
        }
        match write {
            "edit" => {
                describe(&config, s, "edited").await;
            }
            "exclusion create" => {
                config
                    .create_exclusion(&cx(), s, IpAddr::V4(addr(150)), IpAddr::V4(addr(155)), None)
                    .await
                    .expect("an exclusion");
            }
            "exclusion delete" => {
                let id = config
                    .create_exclusion(&cx(), s, IpAddr::V4(addr(160)), IpAddr::V4(addr(165)), None)
                    .await
                    .expect("an exclusion")
                    .0
                    .id;
                let decided_now = stored(store.as_ref(), s).await;
                config
                    .delete_exclusion(&cx(), s, id, None)
                    .await
                    .expect("deleted");
                let (at, outcome) = try_at(decided_now.expect("s")).await;
                assert!(
                    matches!(outcome, Err(CommitError::Refused(_))),
                    "{write}: {outcome:?}"
                );
                assert_eq!(lease_row(store.as_ref(), vrf, at).await, None, "{write}");
                fenced += 1;
                assert_eq!(leases.stats().fenced, fenced, "{write}");
                continue;
            }
            "disable" => {
                disable(&config, s).await;
            }
            "delete" => {
                config.delete_scope(&cx(), s, None).await.expect("deleted");
            }
            _ => {
                create_scope(&config, s).await;
            }
        }
        // `delete` leaves no row; `re-create` follows it, decided on the deleted scope's
        // last row.
        let decided = decided.unwrap_or(last);
        let (at, outcome) = try_at(decided).await;
        assert!(
            matches!(outcome, Err(CommitError::Refused(_))),
            "{write}: {outcome:?}"
        );
        assert_eq!(
            lease_row(store.as_ref(), vrf, at).await,
            None,
            "{write}: no row"
        );
        fenced += 1;
        assert_eq!(leases.stats().fenced, fenced, "{write}");
        assert!(!leases.gate().refusing(), "{write}: the gate stays open");
        assert!(leases.accepting(), "{write}");
    }

    // The control again: decided on the re-created row, the change commits.
    let held = stored(store.as_ref(), s).await.expect("s");
    let (_, outcome) = try_at(held).await;
    outcome.expect("committed on the re-created row");
    assert!(
        lines.at_least(Level::WARN).is_empty(),
        "a refusal by the fence is no warning: {:?}",
        lines.at_least(Level::WARN)
    );
    assert!(
        lines
            .all()
            .iter()
            .any(|line| line.level == Level::DEBUG && line.target.starts_with("tenko_dhcp")),
        "a debug line in place of the warning: {:?}",
        lines.all()
    );
    stop.cancel();
    task.await.expect("the committer");
}

#[tokio::test]
async fn f6_a_refusal_for_the_scope_row_and_a_lease_row_together_counts_as_fenced() {
    let (lines, _guard) = Lines::capture();
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let decided = scope_rows(store.as_ref(), &[s]).await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());
    commit(&leases, &decided_on(grant(vrf, s, addr(7), 7), decided), 1)
        .await
        .expect("committed");

    // The store's lease row changes behind the role's table, and so does the scope row.
    let mut row = rows(store.as_ref()).await.leases[&(vrf, addr(7))].clone();
    row.ends = from_now(7_200);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    batch
        .put_typed(&tables::LEASES, &(vrf, addr(7)), &row)
        .expect("a lease row");
    let behind = store.propose(batch).await.expect("written").revision;
    scope_rows(store.as_ref(), &[s]).await;

    let renewal = decided_on(
        change(
            LeaseEventKind::Renewed,
            vrf,
            s,
            addr(7),
            7,
            BindingState::Active,
            Timestamp::now(),
            from_now(3_600),
        ),
        decided,
    );
    let outcome = commit(&leases, &renewal, 2).await;
    assert!(
        matches!(outcome, Err(CommitError::Refused(_))),
        "{outcome:?}"
    );
    assert_eq!(leases.stats().fenced, 1);
    assert!(!leases.gate().refusing(), "the gate stays open");
    assert_eq!(
        lease_row(store.as_ref(), vrf, addr(7))
            .await
            .map(|(_, revision)| revision),
        Some(behind),
        "the row is not written"
    );
    assert!(
        lines.at_least(Level::WARN).is_empty(),
        "{:?}",
        lines.at_least(Level::WARN)
    );
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F7

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f7_a_change_that_leaves_its_row_not_active_expects_no_scope_row() {
    let watched = Watched::new(Arc::new(MemStore::default()));
    let store: Arc<dyn Store> = Arc::clone(&watched) as Arc<dyn Store>;
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let old = scope_rows(watched.inner.as_ref(), &[s]).await;
    // The scope row changed after every decision below.
    scope_rows(watched.inner.as_ref(), &[s]).await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());

    let kinds = [
        (LeaseEventKind::Released, BindingState::Released),
        (LeaseEventKind::Declined, BindingState::Abandoned),
        (LeaseEventKind::Conflict, BindingState::Abandoned),
        (LeaseEventKind::Expired, BindingState::Expired),
        (LeaseEventKind::Reclaimed, BindingState::Released),
    ];
    let mut ticket = 0u64;
    for (kind, state) in kinds {
        for stamp in [None, Some(old)] {
            ticket += 1;
            let mut ended = change(
                kind,
                vrf,
                s,
                addr(u8::try_from(ticket).expect("few")),
                u32::try_from(ticket).expect("few"),
                state,
                Timestamp::now(),
                Timestamp::now(),
            );
            ended.scope_revision = stamp;
            commit(&leases, &ended, ticket)
                .await
                .unwrap_or_else(|error| panic!("{kind:?} {stamp:?}: {error}"));
        }
    }
    let proposed = watched.batches();
    assert_eq!(proposed.len(), 10);
    assert!(
        proposed.iter().all(Vec::is_empty),
        "no batch expects the scope row: {proposed:?}"
    );
    assert_eq!(leases.stats().fenced, 0);
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F8

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f8_a_commit_late_past_the_wait_and_then_refused_by_a_disable_writes_no_row() {
    let watched = Watched::new(Arc::new(MemStore::default()));
    let store: Arc<dyn Store> = Arc::clone(&watched) as Arc<dyn Store>;
    let config = ConfigService::with_direct_jobs(Arc::clone(&watched.inner));
    let vrf = VrfId::generate();
    let s = network(
        &watched.inner,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let decided = stored(watched.inner.as_ref(), s).await.expect("s");
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());

    // The proposal waits in the store past the committer's 2 s wait.
    watched.hold();
    let outcome = commit(
        &leases,
        &decided_on(grant(vrf, s, addr(120), 1), decided),
        1,
    )
    .await;
    assert!(
        matches!(outcome, Err(CommitError::Refused(_))),
        "{outcome:?}"
    );
    assert_eq!(leases.stats().timed_out, 1);
    assert_eq!(watched.returned(), 0, "the proposal is still held");

    // The scope is turned off, then the late proposal reaches the store.
    disable(&config, s).await;
    watched.release();
    wait_until_async("the late batch is refused by the fence", async || {
        leases.stats().fenced == 1
    })
    .await;
    assert_eq!(watched.returned(), 1);
    assert_eq!(
        lease_row(watched.inner.as_ref(), vrf, addr(120)).await,
        None
    );
    let mut more = Vec::new();
    leases.completions(&mut more);
    assert!(more.is_empty(), "no second completion: {more:?}");
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F10

#[tokio::test]
async fn f10_refusals_of_one_old_scope_revision_warn_once_and_not_before_5_s() {
    let (lines, _guard) = Lines::capture();
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let old = scope_rows(store.as_ref(), &[s]).await;
    scope_rows(store.as_ref(), &[s]).await;
    let (leases, _, stop, task) = start(Arc::clone(&store), settings());
    let scope = s.to_string();

    let client = AtomicU64::new(0);
    let refuse = async || {
        let k = client.fetch_add(1, Ordering::SeqCst) + 1;
        let at = addr(u8::try_from(k % 250 + 1).expect("below 256"));
        let outcome = commit(
            &leases,
            &decided_on(grant(vrf, s, at, u32::try_from(k).expect("few")), old),
            k,
        )
        .await;
        assert!(
            matches!(outcome, Err(CommitError::Refused(_))),
            "{outcome:?}"
        );
    };
    let first = Instant::now();
    refuse().await;
    assert_eq!(
        lines.naming(Level::WARN, &scope),
        0,
        "no warning at the first refusal"
    );
    wait_until_async("the fence warns about the scope", async || {
        refuse().await;
        lines.naming(Level::WARN, &scope) > 0
    })
    .await;
    assert!(
        first.elapsed() >= Duration::from_secs(5),
        "warned {:?} after the first refusal",
        first.elapsed()
    );
    for _ in 0..5 {
        refuse().await;
    }
    assert_eq!(
        lines.naming(Level::WARN, &scope),
        1,
        "one warning per scope and minute"
    );
    stop.cancel();
    task.await.expect("the committer");
}

test_clock!(f10_now, F10_SKEW);

#[tokio::test]
async fn f10_with_an_injected_clock_warns_after_5_s_again_after_60_s_and_anew_per_revision() {
    let (lines, _guard) = Lines::capture();
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let first_old = scope_rows(store.as_ref(), &[s]).await;
    scope_rows(store.as_ref(), &[s]).await;
    let (leases, _, stop, task) = start(
        Arc::clone(&store),
        CommitSettings {
            now: f10_now,
            ..settings()
        },
    );
    let scope = s.to_string();
    let client = AtomicU64::new(0);
    let refuse_at = async |secs: u64, decided: Revision| {
        F10_SKEW.store(secs, Ordering::SeqCst);
        let k = client.fetch_add(1, Ordering::SeqCst) + 1;
        let at = addr(u8::try_from(k % 250 + 1).expect("below 256"));
        let outcome = commit(
            &leases,
            &decided_on(grant(vrf, s, at, u32::try_from(k).expect("few")), decided),
            k,
        )
        .await;
        assert!(
            matches!(outcome, Err(CommitError::Refused(_))),
            "{outcome:?}"
        );
        lines.naming(Level::WARN, &scope)
    };

    assert_eq!(refuse_at(0, first_old).await, 0);
    assert_eq!(refuse_at(4, first_old).await, 0, "not before 5 s");
    assert_eq!(refuse_at(5, first_old).await, 1, "one at 5 s");
    assert_eq!(refuse_at(30, first_old).await, 1, "at most one per 60 s");
    assert_eq!(refuse_at(64, first_old).await, 1, "at most one per 60 s");
    assert_eq!(refuse_at(65, first_old).await, 2, "the next after 60 s");

    // A new revision starts the count again: its refusals warn 5 s after its first.
    let second_old = stored(store.as_ref(), s).await.expect("s");
    scope_rows(store.as_ref(), &[s]).await;
    assert_eq!(
        refuse_at(200, second_old).await,
        2,
        "a new revision's first refusal"
    );
    assert_eq!(
        refuse_at(204, second_old).await,
        2,
        "not before 5 s of its own"
    );
    assert_eq!(refuse_at(205, second_old).await, 3, "5 s after its first");
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F11

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "the writers of section 4, one after another"
)]
async fn f11_after_a_disable_no_lease_row_of_the_scope_becomes_active_above_its_revision() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let s = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.1", "192.0.2.254"),
    )
    .await;
    let (leases, table, stop, task) = start(Arc::clone(&store), settings());

    // 100 clients hold leases decided on the enabled scope.
    let old = stored(store.as_ref(), s).await.expect("s");
    let held: Vec<PendingChange> = (1..=100u8)
        .map(|k| decided_on(grant(vrf, s, addr(k), u32::from(k)), old))
        .collect();
    for (ticket, granted) in (0u64..).zip(&held) {
        leases.submit(granted, Ticket(ticket)).expect("taken");
    }
    let done = completions(&leases, held.len(), Duration::from_secs(30)).await;
    assert!(done.iter().all(|done| done.outcome.is_ok()), "{done:?}");

    let rd = disable(&config, s).await;

    // 1,000 renewals of those clients and 100 new leases, all decided on the old image.
    let mut late = Vec::new();
    for round in 0..10u64 {
        for granted in &held {
            let mut renewal = granted.clone();
            renewal.kind = LeaseEventKind::Renewed;
            renewal.cltt = Timestamp::now();
            renewal.ends = from_now(3_600 + round);
            late.push(renewal);
        }
    }
    for k in 101..=200u8 {
        late.push(decided_on(grant(vrf, s, addr(k), u32::from(k)), old));
    }
    for (ticket, change) in (1_000u64..).zip(&late) {
        leases.submit(change, Ticket(ticket)).expect("taken");
    }
    let done = completions(&leases, late.len(), Duration::from_secs(60)).await;
    assert_eq!(done.len(), late.len(), "every late change completes");
    assert!(
        done.iter()
            .all(|done| matches!(done.outcome, Err(CommitError::Refused(_)))),
        "every late change is refused"
    );

    // The writers that leave a row not active: a release and a conflict mark through the
    // committer, and the expiry round.
    let mut ended = held[0].clone();
    ended.kind = LeaseEventKind::Released;
    ended.state = BindingState::Released;
    ended.scope_revision = None;
    commit(&leases, &ended, 5_000).await.expect("a release");
    let mut marked = decided_on(grant(vrf, s, addr(250), 250), old);
    marked.kind = LeaseEventKind::Conflict;
    marked.state = BindingState::Abandoned;
    commit(&leases, &marked, 5_001)
        .await
        .expect("a conflict mark");
    let expiry =
        ExpiryService::new(Arc::clone(&store), NODE, ExpirySettings::default()).with_table(table);
    let round = expiry
        .round(0, from_now(100_000))
        .await
        .expect("an expiry round");
    assert!(round.expired > 0, "the round ends rows: {round:?}");

    let rows = rows(store.as_ref()).await;
    for (key, lease) in &rows.leases {
        if lease.scope == s && lease.state == BindingState::Active {
            assert!(
                rows.revisions[key] <= rd,
                "{key:?} became active at {:?}, after the disable at {rd:?}",
                rows.revisions[key]
            );
        }
    }
    stop.cancel();
    task.await.expect("the committer");
}

// =======================================================================================
// F12: `dhcp.role.lagging` from the role's report. The clock is injected through the
// committer's settings, a stopped follower through `LocalNode::hold_follower`.

async fn role_over(store: Arc<dyn Store>, now: fn() -> Instant) -> Role {
    Role::start(
        store,
        NODE,
        RoleSettings {
            server: ServerConfig::default(),
            commit: CommitSettings { now, ..settings() },
            probe: false,
            probe_expected: false,
            server6: Server6Config::default(),
        },
    )
    .await
    .expect("the role")
}

test_clock!(f12a_now, F12A_SKEW);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f12a_a_stopped_follower_raises_lagging_after_60_s_beside_own_commits_and_ends_on_catch_up()
{
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let s = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let role = role_over(Arc::clone(&store), f12a_now).await;
    let node = role.node();
    wait_until_async("the scope is served", async || node.status().scopes == 1).await;
    assert_eq!(node.status().lagging, None);

    // The follower stops; a change set of the role's tables waits, and no client asks.
    node.hold_follower(true);
    let edited = describe(&config, s, "while the follower is stopped").await;
    F12A_SKEW.store(59, Ordering::SeqCst);
    assert_eq!(node.status().lagging, None, "not raised before 60 s");
    F12A_SKEW.store(61, Ordering::SeqCst);
    let lagging = node.status().lagging.expect("raised after 60 s");
    assert!(lagging.behind_secs >= 60, "{lagging:?}");
    assert!(lagging.scopes.is_empty(), "no fence warning: {lagging:?}");

    // The role's own lease commits go on and do not hide it.
    let lease_store = node.lease_store();
    for k in 0..10u8 {
        let granted = decided_on(grant(vrf, s, addr(100 + k), u32::from(k)), edited);
        lease_store
            .submit(&granted, Ticket(u64::from(k)))
            .expect("taken");
    }
    wait_until_async("the role's own commits land", async || {
        lease_store.stats().committed == 10
    })
    .await;
    F12A_SKEW.store(70, Ordering::SeqCst);
    assert!(
        node.status().lagging.is_some(),
        "still raised beside the role's own commits"
    );
    assert_eq!(
        node.status().lag,
        0,
        "the status field `lag` does not see it"
    );

    // The follower catches up: the warning ends by itself.
    node.hold_follower(false);
    wait_until_async("the warning ends", async || node.status().lagging.is_none()).await;
    role.stop().await;
}

test_clock!(f12a_reset_now, F12A_RESET_SKEW);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f12a_a_pending_reset_counts_as_a_change_set_the_role_has_not_applied() {
    let installing = Installing::new();
    let store: Arc<dyn Store> = Arc::clone(&installing) as Arc<dyn Store>;
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let role = role_over(Arc::clone(&store), f12a_reset_now).await;
    let node = role.node();
    wait_until_async("the scope is served", async || node.status().scopes == 1).await;

    node.hold_follower(true);
    installing.install_snapshot().await;
    F12A_RESET_SKEW.store(59, Ordering::SeqCst);
    assert_eq!(node.status().lagging, None, "not raised before 60 s");
    F12A_RESET_SKEW.store(61, Ordering::SeqCst);
    assert!(node.status().lagging.is_some(), "a pending reset counts");
    node.hold_follower(false);
    wait_until_async("the reset is applied and the warning ends", async || {
        let status = node.status();
        status.installs == 1 && status.lagging.is_none()
    })
    .await;
    role.stop().await;
}

test_clock!(f12b_now, F12B_SKEW);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f12b_a_fence_warning_raises_lagging_naming_its_scope_for_600_s() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let s = network(
        &store,
        &config,
        vrf,
        "192.0.2.0/24",
        ("192.0.2.100", "192.0.2.199"),
    )
    .await;
    let role = role_over(Arc::clone(&store), f12b_now).await;
    let node = role.node();
    wait_until_async("the scope is served", async || node.status().scopes == 1).await;
    let old = stored(store.as_ref(), s).await.expect("s");
    let edited = describe(&config, s, "edited").await;
    wait_until_async("the edit is served", async || {
        node.status().revision >= edited
    })
    .await;

    // Changes decided on the old row, 5 s apart: the fence warns (F10).
    let lease_store = node.lease_store();
    for (k, secs) in [(1u8, 0u64), (2, 5)] {
        F12B_SKEW.store(secs, Ordering::SeqCst);
        let refused = decided_on(grant(vrf, s, addr(100 + k), u32::from(k)), old);
        lease_store
            .submit(&refused, Ticket(u64::from(k)))
            .expect("taken");
        wait_until_async("the fence refuses the change", async || {
            lease_store.stats().fenced == u64::from(k)
        })
        .await;
    }
    let lagging = node
        .status()
        .lagging
        .expect("raised by the fence's warning");
    assert_eq!(lagging.scopes, vec![s]);
    F12B_SKEW.store(5 + 600, Ordering::SeqCst);
    assert!(
        node.status().lagging.is_some(),
        "up to 600 s after the warning"
    );
    F12B_SKEW.store(5 + 601, Ordering::SeqCst);
    assert_eq!(node.status().lagging, None, "ends by itself");
    role.stop().await;
}
