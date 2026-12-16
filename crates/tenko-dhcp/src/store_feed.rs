//! The in-process DHCP feed (plan section 2.2, WP7.5): the `dhcp` role of a controller
//! reads its rows from the controller's own store through a [`DerivedIndex`], as the `dns`
//! role does (`tenko_dns::store_feed`).
//!
//! [`register`] registers a [`StoreIndex`] with the store and returns the [`StoreFeed`]
//! the role follows. The store drives the index:
//!
//! - **build and install**: at registration, and again whenever the store rebuilds its
//!   derived indexes (a snapshot install on the Raft store), the index reads every row the
//!   role serves from ([`crate::config::load::data`]: the `dhcp` tables of the node role,
//!   the leases, and the IPAM rows of `NODE_IPAM_TABLES`) into one [`DhcpData`] and hands
//!   it to the feed. The first image is what [`DhcpFeed::snapshot`] returns before the role
//!   listens; a later one reaches the role as one [`FeedEvent::Reset`], from which it
//!   builds the configuration image and the lease table aside and swaps both at once.
//! - **apply**: every change set that touches those tables becomes one [`Delta`] with the
//!   changed rows read at the change set's revision, in revision order. `apply` only looks
//!   the rows up and queues their stored bytes; the feed decodes them, never the store's
//!   apply path. A change set that cannot be read or decoded makes the feed read a whole
//!   image instead (a reset), so a delta never goes missing.
//!
//! The rows of `dhcp.leases.by_client` are in the filter (the index is part of a lease
//! commit) but are not carried: the role derives its client index from the rows. A change
//! set that touches none of the tables does not reach the feed, so a delta runs from the
//! revision of the previous one (or the image) to its own.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use serde::{Serialize, de::DeserializeOwned};
use tenko_core::{
    Revision, TableName,
    codec::KeyCodec,
    dhcp::tables::{
        CLASSES, EXCLUSIONS, FILTERS, LEASES, LEASES6, MOVING, NODE_IPAM_TABLES, NODE_TABLES,
        OPTION_DEFS, OPTION_SETS, POLICIES, POOLS, SCOPES, SETTINGS, SHARED_NETWORKS,
    },
    table::TableDef,
};
use tenko_ipam::tables::{ADDRESSES, HOSTS, INTERFACES, PREFIXES, RANGES};
use tenko_store::{
    ChangeSet, DerivedIndex, IndexImage, ReadConsistency, ReadView, Store, StoreError, WatchFilter,
    downcast_image,
};
use tokio::sync::Notify;

use crate::feed::{Change, Delta, DhcpData, DhcpFeed, FeedError, FeedEvent};

/// The name of the derived index.
pub const INDEX: &str = "dhcp.serving";

/// What the index hands to the feed.
#[derive(Debug)]
enum Pushed {
    /// A complete image (registration, a rebuild after a snapshot install).
    Image(Box<DhcpData>),
    /// The rows of one change set, at its revision, as the store holds them.
    Changes {
        revision: Revision,
        rows: Vec<RawRow>,
    },
    /// A change set could not be read: the feed reads a whole image instead.
    Lost(Revision),
}

/// One changed row as stored: its table, its encoded key, its encoded value (`None` when it
/// was removed) and, for a row of `dhcp.scopes`, the revision that wrote it (the lease
/// fence, WP14.2 T4d-a).
#[derive(Debug)]
struct RawRow {
    table: TableName,
    key: Bytes,
    value: Option<Bytes>,
    revision: Option<Revision>,
}

/// Change sets at least this large are decoded on the blocking pool.
const DECODE_ASIDE: usize = 64;

/// Rows of queued change sets merged into one delta at most.
const MERGE_ROWS: usize = 100_000;

/// The queue between the store's apply path and the feed: never blocks the store.
#[derive(Debug)]
struct Queue {
    items: Mutex<Waiting>,
    ready: Notify,
    // WP14.2 T4d-a: the clock of the stamps (`CommitSettings::now`).
    now: fn() -> Instant,
}

// WP14.2 T4d-a: `dhcp.role.lagging` (a) reads the age of the oldest item not applied.
/// The queued items, each stamped when the store pushed it, and the stamp of the oldest item
/// the follower took and has not applied yet: kept while a reset fails.
#[derive(Debug, Default)]
struct Waiting {
    items: VecDeque<(Instant, Pushed)>,
    taken: Option<Instant>,
}

impl Queue {
    fn new(now: fn() -> Instant) -> Self {
        Self {
            items: Mutex::default(),
            ready: Notify::new(),
            now,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, item: Pushed) {
        let mut waiting = self.lock();
        waiting.items.push_back(((self.now)(), item));
        drop(waiting);
        self.ready.notify_one();
    }

    fn len(&self) -> usize {
        self.lock().items.len()
    }

    /// After a read of a whole image failed: the next read is at or above every item queued
    /// now, so they are dropped, except the last queued image and what follows it (the next
    /// snapshot takes that image, and the store pushes in revision order). The age of what is
    /// dropped stays until a reset is applied. Keeps the queue bounded while reads fail.
    fn drop_covered(&self) {
        let mut waiting = self.lock();
        let keep = waiting
            .items
            .iter()
            .rposition(|(_, item)| matches!(item, Pushed::Image(_)))
            .unwrap_or(waiting.items.len());
        if let Some(at) = waiting
            .items
            .front()
            .map(|(at, _)| *at)
            .filter(|_| keep > 0)
        {
            waiting.taken.get_or_insert(at);
        }
        waiting.items.drain(..keep);
    }

    /// The stamp of the oldest item the follower has not applied: one it took, else the
    /// first one queued.
    fn oldest(&self) -> Option<Instant> {
        let waiting = self.lock();
        waiting
            .taken
            .or_else(|| waiting.items.front().map(|(at, _)| *at))
    }
}

/// The image the store builds aside and installs.
struct Image(DhcpData);

impl IndexImage for Image {
    fn revision(&self) -> Revision {
        self.0.revision
    }
}

/// Every row the role serves from at the view's revision, the leases included.
///
/// # Errors
///
/// A store or codec error.
pub fn read_image(view: &dyn ReadView) -> Result<DhcpData, StoreError> {
    crate::config::load::data(view, true).map_err(|error| StoreError::Codec(error.to_string()))
}

/// The derived index of the `dhcp` role. Registered once per process by [`register`].
#[derive(Debug)]
pub struct StoreIndex {
    queue: Arc<Queue>,
    /// The revision of the newest change the store applied (or of the newest image).
    pushed: Arc<AtomicU64>,
}

impl StoreIndex {
    fn raw(changes: &ChangeSet, view: &dyn ReadView) -> Result<Vec<RawRow>, StoreError> {
        let mut rows = Vec::with_capacity(changes.changes.len());
        for change in &changes.changes {
            let stored = if change.deleted {
                None
            } else {
                view.get(&change.table, &change.key)?
            };
            // The row's own revision, never the delta's: one delta folds several change sets.
            let revision = stored
                .as_ref()
                .filter(|_| change.table == *SCOPES.name())
                .map(|versioned| versioned.revision);
            rows.push(RawRow {
                table: change.table.clone(),
                key: change.key.clone(),
                value: stored.map(|versioned| versioned.value),
                revision,
            });
        }
        Ok(rows)
    }
}

fn decode_row<K: KeyCodec, V: Serialize + DeserializeOwned>(
    table: &TableDef<K, V>,
    row: &RawRow,
) -> Result<(K, Option<V>), StoreError> {
    let key = table.decode_key(&row.key)?;
    let value = row
        .value
        .as_ref()
        .map(|value| table.decode(value))
        .transpose()?;
    Ok((key, value))
}

/// Decodes one row into its change; rows of tables the role does not carry give `None`.
fn decode_one(row: &RawRow) -> Result<Option<Change>, StoreError> {
    let table = &row.table;
    macro_rules! pick {
        ($($def:expr => $variant:ident),* $(,)?) => {
            $(if table == $def.name() {
                let (key, value) = decode_row(&$def, row)?;
                return Ok(Some(Change::$variant(key, value)));
            })*
        };
    }
    if table == SETTINGS.name() {
        let ((), value) = decode_row(&SETTINGS, row)?;
        return Ok(Some(Change::Settings(value)));
    }
    if table == SCOPES.name() {
        let (key, value) = decode_row(&SCOPES, row)?;
        let value = value
            .map(|scope| {
                row.revision
                    .map(|revision| (scope, revision))
                    .ok_or_else(|| {
                        StoreError::Codec("a scope row of the DHCP feed has no revision".to_owned())
                    })
            })
            .transpose()?;
        return Ok(Some(Change::Scope(key, value)));
    }
    pick!(
        SHARED_NETWORKS => SharedNetwork,
        POOLS => Pool,
        EXCLUSIONS => Exclusion,
        OPTION_DEFS => OptionDef,
        OPTION_SETS => OptionSet,
        CLASSES => Class,
        POLICIES => Policy,
        FILTERS => Filter,
        LEASES => Lease,
        // WP9.1: the DHCPv6 leases.
        LEASES6 => Lease6,
        // The clients of move jobs (ADR 0027).
        MOVING => Moving,
        PREFIXES => Prefix,
        RANGES => Range,
        HOSTS => Host,
        INTERFACES => Interface,
        ADDRESSES => Address,
    );
    Ok(None)
}

/// Decodes the changed rows of change sets; rows of other tables are skipped.
fn decode(rows: &[RawRow]) -> Result<Vec<Change>, StoreError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(change) = decode_one(row)? {
            out.push(change);
        }
    }
    Ok(out)
}

impl DerivedIndex for StoreIndex {
    fn name(&self) -> &'static str {
        INDEX
    }

    fn filter(&self) -> WatchFilter {
        WatchFilter::tables(NODE_TABLES.iter().chain(NODE_IPAM_TABLES.iter()).cloned())
    }

    fn build(&self, view: &dyn ReadView) -> Result<Box<dyn IndexImage>, StoreError> {
        Ok(Box::new(Image(read_image(view)?)))
    }

    fn install(&self, image: Box<dyn IndexImage>) {
        if let Some(image) = downcast_image::<Image>(image) {
            let Image(data) = *image;
            self.pushed
                .fetch_max(data.revision.get(), Ordering::Relaxed);
            self.queue.push(Pushed::Image(Box::new(data)));
        }
    }

    fn apply(&self, changes: &ChangeSet, view: &dyn ReadView) {
        self.pushed
            .fetch_max(changes.revision.get(), Ordering::Relaxed);
        match Self::raw(changes, view) {
            Ok(rows) => self.queue.push(Pushed::Changes {
                revision: changes.revision,
                rows,
            }),
            Err(error) => {
                tracing::error!(%error, revision = %changes.revision, "the DHCP feed could not read a change set; it reads a whole image instead");
                self.queue.push(Pushed::Lost(changes.revision));
            }
        }
    }
}

/// What the role reads about its feed for the status report.
#[derive(Debug, Clone)]
pub struct FeedProgress {
    pushed: Arc<AtomicU64>,
    queue: Arc<Queue>,
}

impl FeedProgress {
    /// The revision of the newest change of the role's tables the store applied.
    pub fn store_revision(&self) -> Revision {
        Revision(self.pushed.load(Ordering::Relaxed))
    }

    /// Revisions between that change and `held` (0 when the role holds it).
    pub fn lag(&self, held: Revision) -> u64 {
        self.store_revision().get().saturating_sub(held.get())
    }

    // WP14.2 T4d-a: `dhcp.role.lagging` (a).
    /// How long the oldest change of the role's tables that the role has not applied has
    /// waited, a pending reset included; zero when it holds every change pushed. Measured
    /// by the feed's clock, with no traffic needed.
    pub fn behind(&self) -> Duration {
        self.queue.oldest().map_or(Duration::ZERO, |at| {
            (self.queue.now)().saturating_duration_since(at)
        })
    }
}

/// The feed the `dhcp` role follows: the [`DhcpFeed`] over a [`StoreIndex`].
pub struct StoreFeed {
    store: Arc<dyn Store>,
    queue: Arc<Queue>,
    pushed: Arc<AtomicU64>,
    /// The revision of the image or the last event handed out.
    held: Revision,
}

impl std::fmt::Debug for StoreFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreFeed")
            .field("held", &self.held)
            .field("queued", &self.queue.len())
            .finish_non_exhaustive()
    }
}

/// Registers the index of the `dhcp` role with `store` and returns its feed. The store
/// builds the first image here, from a local read view: run it off the async threads.
///
/// # Errors
///
/// The store error of the first build.
pub fn register(store: Arc<dyn Store>) -> Result<StoreFeed, StoreError> {
    register_with_clock(store, Instant::now)
}

// WP14.2 T4d-a: the role's clock stamps the queue (`CommitSettings::now`).
/// [`register`] with the clock that stamps each change the store pushes
/// ([`FeedProgress::behind`]).
///
/// # Errors
///
/// The store error of the first build.
pub fn register_with_clock(
    store: Arc<dyn Store>,
    now: fn() -> Instant,
) -> Result<StoreFeed, StoreError> {
    let queue = Arc::new(Queue::new(now));
    let pushed = Arc::new(AtomicU64::new(0));
    store.register_index(Arc::new(StoreIndex {
        queue: Arc::clone(&queue),
        pushed: Arc::clone(&pushed),
    }))?;
    Ok(StoreFeed {
        store,
        queue,
        pushed,
        held: Revision::ZERO,
    })
}

impl StoreFeed {
    /// The progress of the store's side, for the status report.
    pub fn progress(&self) -> FeedProgress {
        FeedProgress {
            pushed: Arc::clone(&self.pushed),
            queue: Arc::clone(&self.queue),
        }
    }

    // WP14.2 T4d-a: what the follower took is applied; `behind` counts from the next.
    /// Says that the follower applied the last event it took (or a reset): the age of
    /// [`FeedProgress::behind`] counts from the next queued change.
    pub fn applied(&self) {
        self.queue.lock().taken = None;
    }

    async fn read_fresh(&self) -> Result<DhcpData, FeedError> {
        let view = self
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| FeedError::Source(error.to_string()))?;
        tokio::task::spawn_blocking(move || read_image(view.as_ref()))
            .await
            .map_err(|error| FeedError::Source(error.to_string()))?
            .map_err(|error| FeedError::Source(error.to_string()))
    }

    /// Appends the change sets queued right behind one, up to [`MERGE_ROWS`] rows, and
    /// moves `revision` to the last of them.
    fn merge_queued(&self, revision: &mut Revision, rows: &mut Vec<RawRow>) {
        let mut waiting = self.queue.lock();
        while rows.len() < MERGE_ROWS {
            let Some((_, Pushed::Changes { revision: next, .. })) = waiting.items.front() else {
                break;
            };
            *revision = *next;
            if let Some((_, Pushed::Changes { rows: mut more, .. })) = waiting.items.pop_front() {
                rows.append(&mut more);
            }
        }
    }

    async fn reset(&mut self) -> Result<FeedEvent, FeedError> {
        let data = self.read_fresh().await?;
        self.held = data.revision;
        self.pushed
            .fetch_max(data.revision.get(), Ordering::Relaxed);
        Ok(FeedEvent::Reset(Box::new(data)))
    }

    /// The next queued item the feed does not hold yet; the follower has taken it until
    /// [`Self::applied`] (an item the feed holds already is dropped, never taken).
    fn next_queued(&mut self) -> Option<Pushed> {
        let mut waiting = self.queue.lock();
        while let Some((at, item)) = waiting.items.pop_front() {
            // WP14.2 T4d-a: an image the store installs is a reset also at the revision
            // the feed holds: a snapshot install rebuilds the image.
            let fresh = match &item {
                Pushed::Changes { revision, .. } | Pushed::Lost(revision) => *revision > self.held,
                Pushed::Image(data) => data.revision >= self.held,
            };
            if fresh {
                waiting.taken.get_or_insert(at);
                return Some(item);
            }
        }
        None
    }
}

impl DhcpFeed for StoreFeed {
    async fn snapshot(&mut self) -> Result<DhcpData, FeedError> {
        let queued = {
            let mut waiting = self.queue.lock();
            match waiting.items.front() {
                Some((_, Pushed::Image(_))) => waiting.items.pop_front(),
                _ => None,
            }
        };
        let data = match queued {
            Some((_, Pushed::Image(data))) => *data,
            _ => self
                .read_fresh()
                .await
                .inspect_err(|_| self.queue.drop_covered())?,
        };
        self.held = data.revision;
        self.pushed
            .fetch_max(data.revision.get(), Ordering::Relaxed);
        Ok(data)
    }

    async fn next(&mut self) -> Result<FeedEvent, FeedError> {
        loop {
            let queue = Arc::clone(&self.queue);
            let notified = queue.ready.notified();
            if let Some(item) = self.next_queued() {
                return match item {
                    Pushed::Image(data) => {
                        self.held = data.revision;
                        Ok(FeedEvent::Reset(data))
                    }
                    Pushed::Changes {
                        mut revision,
                        mut rows,
                    } => {
                        self.merge_queued(&mut revision, &mut rows);
                        // Public issue 88: past these rows also when they fail to decode, so
                        // that the follower sees a gap until a whole image is read.
                        let from = std::mem::replace(&mut self.held, revision);
                        let decoded = if rows.len() < DECODE_ASIDE {
                            decode(&rows)
                        } else {
                            tokio::task::spawn_blocking(move || decode(&rows))
                                .await
                                .map_err(|error| FeedError::Source(error.to_string()))?
                        };
                        match decoded {
                            Ok(changes) => Ok(FeedEvent::Delta(Delta {
                                from,
                                to: revision,
                                changes,
                            })),
                            Err(error) => {
                                tracing::error!(%error, %revision, "the DHCP feed could not decode a change set; it reads a whole image instead");
                                self.reset().await
                            }
                        }
                    }
                    Pushed::Lost(revision) => {
                        self.held = revision;
                        self.reset().await
                    }
                };
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SKEW: AtomicU64 = AtomicU64::new(0);

    fn clock() -> Instant {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now) + Duration::from_secs(SKEW.load(Ordering::SeqCst))
    }

    fn changes(revision: u64) -> Pushed {
        Pushed::Changes {
            revision: Revision(revision),
            rows: Vec::new(),
        }
    }

    #[tokio::test]
    async fn the_age_counts_from_the_oldest_item_not_applied_and_never_from_one_held() {
        let store: Arc<dyn Store> = Arc::new(tenko_store::MemStore::default());
        let mut feed = register_with_clock(store, clock).expect("the feed");
        let progress = feed.progress();
        feed.snapshot().await.expect("the first image");
        let held = feed.held.get();
        SKEW.store(0, Ordering::SeqCst);
        assert_eq!(progress.behind(), Duration::ZERO, "nothing queued");

        // A queued change counts from its push.
        feed.queue.push(changes(held + 1));
        SKEW.store(30, Ordering::SeqCst);
        assert_eq!(progress.behind(), Duration::from_secs(30));
        // Taken, it keeps counting until applied, also behind a newer one.
        assert!(feed.next_queued().is_some());
        feed.held = Revision(held + 1);
        feed.queue.push(changes(held + 2));
        SKEW.store(50, Ordering::SeqCst);
        assert_eq!(progress.behind(), Duration::from_secs(50), "the taken one");
        feed.applied();
        assert_eq!(
            progress.behind(),
            Duration::from_secs(20),
            "the next queued"
        );
        // Taken again before an apply (a reset that failed): the older stamp stays.
        assert!(feed.next_queued().is_some());
        feed.held = Revision(held + 2);
        feed.queue.push(changes(held + 3));
        assert!(feed.next_queued().is_some());
        feed.held = Revision(held + 3);
        assert_eq!(
            progress.behind(),
            Duration::from_secs(20),
            "the older taken one"
        );
        feed.applied();
        assert_eq!(progress.behind(), Duration::ZERO);

        // A change the feed holds already is dropped, never taken.
        feed.queue.push(changes(held + 3));
        assert!(feed.next_queued().is_none());
        SKEW.store(90, Ordering::SeqCst);
        assert_eq!(progress.behind(), Duration::ZERO, "a dropped change");

        // An image at the revision the feed holds is a reset to apply.
        let data = DhcpData {
            revision: Revision(held + 3),
            ..DhcpData::default()
        };
        feed.queue.push(Pushed::Image(Box::new(data)));
        assert!(matches!(feed.next_queued(), Some(Pushed::Image(_))));
        SKEW.store(100, Ordering::SeqCst);
        assert_eq!(
            progress.behind(),
            Duration::from_secs(10),
            "a pending reset"
        );
    }

    /// A store over [`tenko_store::MemStore`] whose reads fail while `refuse` is set.
    #[derive(Debug, Default)]
    struct Refusing {
        inner: tenko_store::MemStore,
        refuse: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Store for Refusing {
        async fn propose(
            &self,
            batch: tenko_store::WriteBatch,
        ) -> Result<tenko_store::Committed, StoreError> {
            self.inner.propose(batch).await
        }

        async fn read(
            &self,
            consistency: ReadConsistency,
        ) -> Result<Arc<dyn ReadView>, StoreError> {
            if self.refuse.load(Ordering::SeqCst) {
                return Err(StoreError::Timeout);
            }
            self.inner.read(consistency).await
        }

        fn watch(
            &self,
            from: Option<Revision>,
            filter: WatchFilter,
        ) -> Result<tenko_store::ChangeStream, StoreError> {
            self.inner.watch(from, filter)
        }

        fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
            self.inner.register_index(index)
        }

        fn status(&self) -> tenko_store::StoreStatus {
            self.inner.status()
        }

        fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
            self.inner.leadership()
        }
    }

    /// Whether `result` is the error of a read the [`Refusing`] store refused.
    fn refused<T>(result: Result<T, FeedError>) -> bool {
        result.err() == Some(FeedError::Source(StoreError::Timeout.to_string()))
    }

    /// A feed over a [`Refusing`] store, its first image taken, on `now`.
    async fn refusing(now: fn() -> Instant) -> (Arc<Refusing>, StoreFeed) {
        let store = Arc::new(Refusing::default());
        let mut feed =
            register_with_clock(Arc::clone(&store) as Arc<dyn Store>, now).expect("the feed");
        feed.snapshot().await.expect("the first image");
        (store, feed)
    }

    fn image(revision: u64) -> Pushed {
        Pushed::Image(Box::new(DhcpData {
            revision: Revision(revision),
            ..DhcpData::default()
        }))
    }

    /// The revisions of the queued items.
    fn queued(feed: &StoreFeed) -> Vec<u64> {
        let waiting = feed.queue.lock();
        waiting
            .items
            .iter()
            .map(|(_, item)| match item {
                Pushed::Image(data) => data.revision.get(),
                Pushed::Changes { revision, .. } | Pushed::Lost(revision) => revision.get(),
            })
            .collect()
    }

    static BOUNDED_SKEW: AtomicU64 = AtomicU64::new(0);

    fn bounded_clock() -> Instant {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now) + Duration::from_secs(BOUNDED_SKEW.load(Ordering::SeqCst))
    }

    // Public issue 88 follow-up: the follower retries a failed read every second, and the
    // store keeps pushing meanwhile.
    #[tokio::test]
    async fn the_queue_stays_bounded_while_reads_fail_and_the_age_keeps_growing() {
        let (store, mut feed) = refusing(bounded_clock).await;
        let progress = feed.progress();
        let held = feed.held.get();
        store.refuse.store(true, Ordering::SeqCst);
        let mut revision = held;
        for secs in 0..100u64 {
            BOUNDED_SKEW.store(secs, Ordering::SeqCst);
            for _ in 0..10 {
                revision += 1;
                feed.queue.push(changes(revision));
            }
            assert!(refused(feed.snapshot().await), "the read is refused");
            assert_eq!(queued(&feed), Vec::<u64>::new(), "after failed read {secs}");
            assert_eq!(
                progress.behind(),
                Duration::from_secs(secs),
                "the age grows"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_read_drops_only_what_stands_before_the_last_queued_image() {
        let (store, mut feed) = refusing(Instant::now).await;
        let held = feed.held.get();
        store.refuse.store(true, Ordering::SeqCst);
        feed.queue.push(changes(held + 5));
        feed.queue.push(image(held + 6));
        feed.queue.push(changes(held + 7));
        assert!(refused(feed.snapshot().await), "the read is refused");
        assert_eq!(
            queued(&feed),
            [held + 6, held + 7],
            "set 7 stays behind the image"
        );

        let data = feed.snapshot().await.expect("the queued image, no read");
        assert_eq!(data.revision.get(), held + 6);
        let Ok(FeedEvent::Delta(delta)) = feed.next().await else {
            panic!("set 7 as a delta");
        };
        assert_eq!((delta.from.get(), delta.to.get()), (held + 6, held + 7));
    }

    // Public issue 88: past a change set lost or not decoded also when the reset fails, so
    // that a caller of `next` after the `Err` sees a gap, never a delta over the set.
    #[tokio::test]
    async fn a_failed_reset_leaves_the_feed_past_the_set_it_skipped() {
        let (store, mut feed) = refusing(Instant::now).await;
        let held = feed.held.get();
        let garbage = RawRow {
            table: LEASES.name().clone(),
            key: Bytes::from_static(b"no key"),
            value: Some(Bytes::from_static(b"no CBOR")),
            revision: None,
        };
        let skipped = [
            Pushed::Lost(Revision(held + 1)),
            Pushed::Changes {
                revision: Revision(held + 3),
                rows: vec![garbage],
            },
        ];
        for (skipped, next) in skipped.into_iter().zip([held + 2, held + 4]) {
            let at = match &skipped {
                Pushed::Changes { revision, .. } | Pushed::Lost(revision) => revision.get(),
                Pushed::Image(_) => unreachable!(),
            };
            store.refuse.store(true, Ordering::SeqCst);
            feed.queue.push(skipped);
            assert!(refused(feed.next().await), "the reset is refused");
            store.refuse.store(false, Ordering::SeqCst);
            feed.queue.push(changes(next));
            let Ok(FeedEvent::Delta(delta)) = feed.next().await else {
                panic!("the next set as a delta");
            };
            assert!(delta.from.get() >= at, "{} over {at}", delta.from.get());
        }
    }
}
