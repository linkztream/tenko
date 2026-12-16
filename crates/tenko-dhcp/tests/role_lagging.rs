//! The warning `dhcp.role.lagging` (WP14.2 T4d-a): it forgets a scope that left the store
//! (the lease fence keeps one entry per scope, and a scope deleted leaves the list of scopes
//! the fence warned about), and a reset that fails keeps it raised until a reset succeeds.
//! Documentation addresses (RFC 5737) only.

mod lease_support;

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;

use lease_support::{NODE, addr, change, decided_on, from_now, scope_rows};
use tenko_core::{
    PrefixId, Principal, SystemComponent, Timestamp, VrfId,
    dhcp::{BindingState, LeaseEventKind, tables},
    testing::wait_until_async,
};
use tenko_dhcp::{
    lease::{CommitSettings, derived::DerivedSettings},
    role::{DhcpNode as _, Role, RoleSettings},
    server::ServerConfig,
    store::{LeaseStore as _, Ticket},
    v6::server::Server6Config,
};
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
    let role = Role::start(
        Arc::clone(&store),
        NODE,
        RoleSettings {
            server: ServerConfig::default(),
            commit: CommitSettings {
                now: reset_clock,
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
    .expect("the role");
    let node = role.node();
    let installs = node.status().installs;

    // A change set the index cannot read, and both reads of a whole image fail: the one of
    // the feed and the one of the follower's retry. The role keeps its old image.
    failing.lossy.store(true, Ordering::SeqCst);
    failing.refuse.store(2, Ordering::SeqCst);
    scope_rows(store.as_ref(), &[PrefixId::generate()]).await;
    wait_until_async("both resets failed", async || {
        failing.refuse.load(Ordering::SeqCst) == 0
    })
    .await;
    RESET_SKEW.store(61, Ordering::SeqCst);
    let lagging = node
        .status()
        .lagging
        .expect("a failed reset is still pending");
    assert!(lagging.behind_secs >= 60, "{lagging:?}");

    // The next reset fails once and the retry reads the image: the warning ends.
    failing.refuse.store(1, Ordering::SeqCst);
    scope_rows(store.as_ref(), &[PrefixId::generate()]).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_scope_leaves_the_scopes_of_the_lagging_warning() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let old = scope_rows(store.as_ref(), &[s]).await;
    scope_rows(store.as_ref(), &[s]).await;
    let role = Role::start(
        Arc::clone(&store),
        NODE,
        RoleSettings {
            server: ServerConfig::default(),
            commit: CommitSettings {
                now: clock,
                ..CommitSettings::default()
            },
            probe: false,
            probe_expected: false,
            server6: Server6Config::default(),
        },
    )
    .await
    .expect("the role");
    let node = role.node();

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

    // The scope is deleted: the warning names it no more, well inside its 600 s.
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&tables::SCOPES, &s);
    store.propose(batch).await.expect("the delete");
    wait_until_async("the deleted scope leaves the warning", async || {
        node.status().lagging.is_none()
    })
    .await;
    role.stop().await;
}
