//! The warning `dhcp.role.lagging` (WP14.2 T4d-a): it forgets a scope that left the store
//! (the lease fence keeps one entry per scope, and a scope deleted leaves the list of scopes
//! the fence warned about), and a reset that fails keeps it raised until a reset succeeds:
//! no later change set is applied over one that was lost or could not be decoded (public
//! issue 88). Documentation addresses (RFC 5737) only.

mod lease_support;

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;

use lease_support::{NODE, addr, change, decided_on, from_now, scope_rows, t0};
use tenko_core::{
    PrefixId, Principal, SystemComponent, Timestamp, VrfId,
    dhcp::{BindingState, LeaseEventKind, tables},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    testing::wait_until_async,
};
use tenko_dhcp::{
    lease::{CommitSettings, derived::DerivedSettings},
    role::{DhcpNode as _, Role, RoleSettings},
    server::ServerConfig,
    store::{LeaseStore as _, Ticket},
    v6::server::Server6Config,
};
use tenko_ipam::tables::PREFIXES;
use tenko_store::{
    ChangeSet, ChangeStream, Committed, CounterKey, DerivedIndex, IndexImage, KeyRange, Leadership,
    MemStore, ReadConsistency, ReadView, Store, StoreError, StoreStatus, TableName, Versioned,
    WatchFilter, WriteBatch,
};

static SKEW: AtomicU64 = AtomicU64::new(0);

fn clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(SKEW.load(Ordering::SeqCst))
}

static RESET_SKEW: AtomicU64 = AtomicU64::new(0);

fn reset_clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(RESET_SKEW.load(Ordering::SeqCst))
}

static LOST_SKEW: AtomicU64 = AtomicU64::new(0);

fn lost_clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(LOST_SKEW.load(Ordering::SeqCst))
}

static UNDECODED_SKEW: AtomicU64 = AtomicU64::new(0);

fn undecoded_clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(UNDECODED_SKEW.load(Ordering::SeqCst))
}

/// The role over `store`, its feed and fence on the clock `now`.
async fn start(store: &Arc<dyn Store>, now: fn() -> Instant) -> Role {
    Role::start(
        Arc::clone(store),
        NODE,
        RoleSettings {
            server: ServerConfig::default(),
            commit: CommitSettings {
                now,
                derived: DerivedSettings {
                    interval: Duration::from_secs(3_600),
                    ..DerivedSettings::default()
                },
                ..CommitSettings::default()
            },
            probe: false,
            probe_expected: false,
            server6: Server6Config::default(),
        },
    )
    .await
    .expect("the role")
}

// ---------------------------------------------------------------------------------------
// A store whose reads fail on demand, and whose derived index cannot read a change set
// while `lossy` is set: the feed then reads a whole image instead (a reset).

struct Failing {
    inner: Arc<dyn Store>,
    lossy: Arc<AtomicBool>,
    /// Reads to refuse from now on.
    refuse: AtomicUsize,
}

impl std::fmt::Debug for Failing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Failing")
    }
}

#[async_trait::async_trait]
impl Store for Failing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        let mut left = self.refuse.load(Ordering::SeqCst);
        let refused = loop {
            let Some(next) = left.checked_sub(1) else {
                break false;
            };
            match self
                .refuse
                .compare_exchange(left, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break true,
                Err(now) => left = now,
            }
        };
        if refused {
            return Err(StoreError::Timeout);
        }
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<tenko_core::Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(Arc::new(Lossy {
            index,
            lossy: Arc::clone(&self.lossy),
        }))
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

struct Lossy {
    index: Arc<dyn DerivedIndex>,
    lossy: Arc<AtomicBool>,
}

impl std::fmt::Debug for Lossy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lossy")
    }
}

impl DerivedIndex for Lossy {
    fn name(&self) -> &'static str {
        tenko_dhcp::store_feed::INDEX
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
        if self.lossy.load(Ordering::SeqCst) {
            self.index.apply(changes, &Unreadable(view.revision()));
        } else {
            self.index.apply(changes, view);
        }
    }
}

/// A view whose every read fails.
struct Unreadable(tenko_core::Revision);

impl ReadView for Unreadable {
    fn revision(&self) -> tenko_core::Revision {
        self.0
    }

    fn get(&self, _: &TableName, _: &[u8]) -> Result<Option<Versioned>, StoreError> {
        Err(StoreError::Timeout)
    }

    fn scan(
        &self,
        _: &TableName,
        _: KeyRange,
        _: usize,
        _: bool,
    ) -> Result<Vec<(Bytes, Versioned)>, StoreError> {
        Err(StoreError::Timeout)
    }

    fn counter(&self, _: &CounterKey) -> Result<u64, StoreError> {
        Err(StoreError::Timeout)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_reset_keeps_the_warning_and_a_reset_that_succeeds_ends_it() {
    let failing = Arc::new(Failing {
        inner: Arc::new(MemStore::default()),
        lossy: Arc::new(AtomicBool::new(false)),
        refuse: AtomicUsize::new(0),
    });
    let store: Arc<dyn Store> = Arc::clone(&failing) as Arc<dyn Store>;
    let role = start(&store, reset_clock).await;
    let node = role.node();
    let installs = node.status().installs;

    // A change set the index cannot read, and every read of a whole image fails until the
    // test lets them through: the feed's and each retry of the follower. The role keeps its
    // old image.
    failing.lossy.store(true, Ordering::SeqCst);
    failing.refuse.store(REFUSE, Ordering::SeqCst);
    scope_rows(store.as_ref(), &[PrefixId::generate()]).await;
    wait_until_async("the reset and a retry failed", async || {
        failing.refuse.load(Ordering::SeqCst) <= REFUSE - 2
    })
    .await;
    RESET_SKEW.store(61, Ordering::SeqCst);
    let lagging = node
        .status()
        .lagging
        .expect("a failed reset is still pending");
    assert!(lagging.behind_secs >= 60, "{lagging:?}");
    assert_eq!(node.status().installs, installs, "no image installed");

    // Reads work again: the next reset succeeds and the warning ends.
    failing.lossy.store(false, Ordering::SeqCst);
    failing.refuse.store(0, Ordering::SeqCst);
    wait_until_async(
        "the retry installs an image and the warning ends",
        async || {
            let status = node.status();
            status.installs > installs && status.lagging.is_none()
        },
    )
    .await;
    role.stop().await;
}

/// Lease row `k` of 192.0.2.0/24 in `batch`.
fn put_lease(batch: &mut WriteBatch, vrf: VrfId, k: u8) {
    let lease = change(
        LeaseEventKind::Granted,
        vrf,
        PrefixId::generate(),
        addr(k),
        u32::from(k),
        BindingState::Active,
        Timestamp::now(),
        from_now(3_600),
    )
    .to_lease(NODE, None);
    batch
        .put_typed(&tables::LEASES, &(vrf, addr(k)), &lease)
        .expect("a lease row");
}

/// Whether the role's table holds lease row `k`.
fn holds(node: &tenko_dhcp::role::LocalNode, vrf: VrfId, k: u8) -> bool {
    node.leases()
        .read()
        .sorted_rows()
        .contains_key(&(vrf, addr(k)))
}

/// A change set the feed loses (`lossy`) or cannot decode (a lease row that is no CBOR),
/// both reads of a whole image refused, then a readable change set while reads still fail:
/// the role applies nothing over the first set and the warning stands past 60 s. When reads
/// work again, the next change set brings the whole image, the first set's row in it.
async fn no_change_set_is_applied_over_one_skipped(
    lossy: bool,
    skew: &'static AtomicU64,
    now: fn() -> Instant,
) {
    let failing = Arc::new(Failing {
        inner: Arc::new(MemStore::default()),
        lossy: Arc::new(AtomicBool::new(false)),
        refuse: AtomicUsize::new(0),
    });
    let store: Arc<dyn Store> = Arc::clone(&failing) as Arc<dyn Store>;
    let role = start(&store, now).await;
    let node = role.node();
    let vrf = VrfId::generate();
    let garbage = tables::LEASES.key(&(vrf, addr(9)));
    let batch = || WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());

    failing.lossy.store(lossy, Ordering::SeqCst);
    failing.refuse.store(REFUSE, Ordering::SeqCst);
    let mut first = batch();
    put_lease(&mut first, vrf, 1);
    if !lossy {
        first.put(
            tables::LEASES.name().clone(),
            garbage.clone(),
            Bytes::from_static(b"no CBOR"),
        );
    }
    store.propose(first).await.expect("the first change set");
    wait_until_async("both reads of a whole image failed", async || {
        failing.refuse.load(Ordering::SeqCst) <= REFUSE - 2
    })
    .await;

    // A readable change set while every read fails.
    failing.lossy.store(false, Ordering::SeqCst);
    let mut second = batch();
    put_lease(&mut second, vrf, 2);
    store.propose(second).await.expect("the second change set");
    let left = failing.refuse.load(Ordering::SeqCst);
    wait_until_async(
        "the role read again after the second change set",
        async || holds(&node, vrf, 2) || failing.refuse.load(Ordering::SeqCst) < left,
    )
    .await;
    skew.store(61, Ordering::SeqCst);
    let lagging = node
        .status()
        .lagging
        .expect("the first change set is not applied yet");
    assert!(lagging.behind_secs >= 60, "{lagging:?}");
    assert!(!holds(&node, vrf, 1) && !holds(&node, vrf, 2));

    // Reads work again: the next change set brings the whole image.
    failing.refuse.store(0, Ordering::SeqCst);
    let mut third = batch();
    put_lease(&mut third, vrf, 3);
    third.delete(tables::LEASES.name().clone(), garbage);
    store.propose(third).await.expect("the third change set");
    wait_until_async("the image holds every change set", async || {
        (1..=3).all(|k| holds(&node, vrf, k)) && node.status().lagging.is_none()
    })
    .await;
    role.stop().await;
}

/// Reads a test refuses: more than the role makes in any test's run.
const REFUSE: usize = 1_000_000;

/// A store whose reads fail, and the role over it with a lost change set it cannot read.
async fn lost_while_reads_fail(now: fn() -> Instant) -> (Arc<Failing>, Role, VrfId) {
    let failing = Arc::new(Failing {
        inner: Arc::new(MemStore::default()),
        lossy: Arc::new(AtomicBool::new(false)),
        refuse: AtomicUsize::new(0),
    });
    let store: Arc<dyn Store> = Arc::clone(&failing) as Arc<dyn Store>;
    let role = start(&store, now).await;
    let vrf = VrfId::generate();
    failing.lossy.store(true, Ordering::SeqCst);
    failing.refuse.store(REFUSE, Ordering::SeqCst);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    put_lease(&mut batch, vrf, 1);
    store.propose(batch).await.expect("the lost change set");
    failing.lossy.store(false, Ordering::SeqCst);
    wait_until_async("the role retries its read", async || {
        failing.refuse.load(Ordering::SeqCst) <= REFUSE - 3
    })
    .await;
    (failing, role, vrf)
}

static QUIET_SKEW: AtomicU64 = AtomicU64::new(0);

fn quiet_clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(QUIET_SKEW.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quiet_store_heals_once_reads_work_again() {
    let (failing, role, vrf) = lost_while_reads_fail(quiet_clock).await;
    let node = role.node();
    QUIET_SKEW.store(61, Ordering::SeqCst);
    assert!(node.status().lagging.is_some(), "the lost change set waits");
    assert!(!holds(&node, vrf, 1));

    // Reads work again and nothing is written: the role reads its image by itself.
    failing.refuse.store(0, Ordering::SeqCst);
    wait_until_async(
        "the role holds the lost change and the warning ends",
        async || holds(&node, vrf, 1) && node.status().lagging.is_none(),
    )
    .await;
    role.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_the_follower_while_it_retries() {
    let (_failing, role, _) = lost_while_reads_fail(Instant::now).await;
    let stopping = tokio::spawn(role.stop());
    wait_until_async("the stop returns", async || stopping.is_finished()).await;
    stopping.await.expect("the stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_change_set_is_applied_over_a_lost_one() {
    no_change_set_is_applied_over_one_skipped(true, &LOST_SKEW, lost_clock).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_change_set_is_applied_over_one_not_decoded() {
    no_change_set_is_applied_over_one_skipped(false, &UNDECODED_SKEW, undecoded_clock).await;
}

/// The IPAM network `cidr` of `vrf`, written straight into the store: a scope row of it is
/// a scope of the image.
async fn network(store: &dyn Store, vrf: VrfId, cidr: &str) -> PrefixId {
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
        meta: Meta::new(Stamp::new(t0(), Principal::system(SystemComponent::Api))),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch
        .put_typed(&PREFIXES, &prefix.id, &prefix)
        .expect("prefix");
    store.propose(batch).await.expect("the network");
    prefix.id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_scope_leaves_the_scopes_of_the_lagging_warning() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let vrf = VrfId::generate();
    let s = network(store.as_ref(), vrf, "192.0.2.0/24").await;
    let other = network(store.as_ref(), vrf, "198.51.100.0/24").await;
    let old = scope_rows(store.as_ref(), &[s, other]).await;
    scope_rows(store.as_ref(), &[s]).await;
    let role = start(&store, clock).await;
    let node = role.node();
    assert_eq!(node.status().scopes, 2, "both scopes are in the image");

    // Changes decided on the old row, 5 s apart: the fence warns about s.
    let lease_store = node.lease_store();
    for (k, secs) in [(1u8, 0u64), (2, 5)] {
        SKEW.store(secs, Ordering::SeqCst);
        let granted = change(
            LeaseEventKind::Granted,
            vrf,
            s,
            addr(100 + k),
            u32::from(k),
            BindingState::Active,
            Timestamp::now(),
            from_now(3_600),
        );
        lease_store
            .submit(&decided_on(granted, old), Ticket(u64::from(k)))
            .expect("taken");
        wait_until_async("the fence refuses the change", async || {
            lease_store.stats().fenced == u64::from(k)
        })
        .await;
    }
    let lagging = node.status().lagging.expect("the fence's warning");
    assert_eq!(lagging.scopes, vec![s]);
    assert_eq!(lagging.networks, ["192.0.2.0/24"], "named by its network");
    assert_eq!(lagging.behind_secs, 0, "no wait past its threshold");

    // Another scope's edit installs a new image: s stays named.
    let edited = scope_rows(store.as_ref(), &[other]).await;
    wait_until_async("the role holds the edit", async || {
        node.status().revision >= edited
    })
    .await;
    let lagging = node.status().lagging.expect("the fence's warning");
    assert_eq!(lagging.scopes, vec![s], "an edit of another scope keeps s");

    // The scope is deleted: the warning names it no more, well inside its 600 s.
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&tables::SCOPES, &s);
    store.propose(batch).await.expect("the delete");
    wait_until_async("the deleted scope leaves the warning", async || {
        let status = node.status();
        status.scopes == 1 && status.lagging.is_none()
    })
    .await;
    role.stop().await;
}
