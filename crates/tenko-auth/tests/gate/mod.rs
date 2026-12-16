//! A store that puts the proposals of concurrent requests in a fixed order, shared by the
//! test crates that race requests (`mod gate;`).
//!
//! Three modes, each armed by the test:
//!
//! - The barrier ([`GatedStore::armed`]): the proposals of two requests wait for each other,
//!   so that both read the same state before either writes.
//! - The hold ([`GatedStore::hold`]): one proposal, chosen by its content, waits at the store
//!   until the test releases it ([`GatedStore::release`]), which the test does after another
//!   request has committed. The order is fixed, not timed: the test waits for the held
//!   proposal to arrive ([`GatedStore::held`]) before it starts the other request.
//! - The late answer ([`GatedStore::time_out_after_commit`]): one proposal, chosen by its
//!   content, commits and is then answered with [`StoreError::Timeout`], as a store answers
//!   a write whose outcome it cannot report in time.
//!
//! Its disk pressure ([`GatedStore::pressure`]) is what the test sets; the inner store
//! admits every write whatever it shows, as a store whose pressure fell after a reading.
#![allow(
    dead_code,
    reason = "each test crate that includes the module uses a part of it"
)]

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tenko_core::Revision;
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, MemStore, Pressure, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};
use tokio::sync::{Barrier, Notify, watch};

/// How long a proposal waits at the barrier for the other request's proposal, and how long
/// a held proposal and the test wait for each other. The limit is no part of what the tests
/// check: a wait that reaches it means the order did not happen, and the test fails.
pub const GATE_LIMIT: Duration = Duration::from_secs(30);

/// Chooses a proposal by its content.
type Choice = Box<dyn Fn(&WriteBatch) -> bool + Send + Sync>;

/// A store over a [`MemStore`] that orders the proposals of concurrent requests (see the
/// module).
pub struct GatedStore {
    pub inner: Arc<MemStore>,
    pub gate: Barrier,
    pub armed: AtomicBool,
    /// Proposals that passed the barrier together with another one.
    pub met: AtomicUsize,
    /// Proposals that waited at the barrier alone until its time-out.
    pub missed: AtomicUsize,
    hold: Mutex<Option<Choice>>,
    arrived: Notify,
    released: Notify,
    late: Mutex<Option<Choice>>,
    /// The disk pressure the store shows (normal until the test sets it).
    pub pressure: watch::Sender<Pressure>,
}

impl GatedStore {
    pub fn new(inner: Arc<MemStore>) -> Self {
        Self {
            inner,
            gate: Barrier::new(2),
            armed: AtomicBool::new(false),
            met: AtomicUsize::new(0),
            missed: AtomicUsize::new(0),
            hold: Mutex::new(None),
            arrived: Notify::new(),
            released: Notify::new(),
            late: Mutex::new(None),
            pressure: watch::channel(Pressure::Normal).0,
        }
    }

    /// Asserts that the two requests met at the barrier: both proposals passed it together,
    /// none waited alone.
    pub fn assert_raced(&self) {
        assert_eq!(
            (
                self.met.load(Ordering::SeqCst),
                self.missed.load(Ordering::SeqCst)
            ),
            (2, 0),
            "the two requests did not reach the store together: the race did not happen"
        );
    }

    /// Holds the next proposal that `chosen` picks at the store, before it commits, until
    /// [`GatedStore::release`]. Every other proposal passes.
    pub fn hold(&self, chosen: impl Fn(&WriteBatch) -> bool + Send + Sync + 'static) {
        *self.hold.lock().expect("the hold") = Some(Box::new(chosen));
    }

    /// Waits until the chosen proposal waits at the store: its request has read what it
    /// read and has not committed.
    ///
    /// # Panics
    ///
    /// When no chosen proposal arrives within [`GATE_LIMIT`]: the order did not happen.
    pub async fn held(&self) {
        tokio::time::timeout(GATE_LIMIT, self.arrived.notified())
            .await
            .expect("the chosen proposal reaches the store: the order did not happen");
    }

    /// Lets the held proposal commit.
    pub fn release(&self) {
        self.released.notify_one();
    }

    /// Commits the next proposal that `chosen` picks and answers it with
    /// [`StoreError::Timeout`].
    pub fn time_out_after_commit(
        &self,
        chosen: impl Fn(&WriteBatch) -> bool + Send + Sync + 'static,
    ) {
        *self.late.lock().expect("the late answer") = Some(Box::new(chosen));
    }

    /// Takes the choice in `slot` when it picks `batch`.
    fn take_if_chosen(slot: &Mutex<Option<Choice>>, batch: &WriteBatch) -> bool {
        slot.lock()
            .expect("a choice")
            .take_if(|chosen| chosen(batch))
            .is_some()
    }
}

#[async_trait::async_trait]
impl Store for GatedStore {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        // Only a request's proposals: the service's own background writes (the PIN rule date
        // at start, the sweeps) carry no request and would meet one request at the gate in
        // place of the other.
        if batch.request.is_some() && self.armed.load(Ordering::SeqCst) {
            match tokio::time::timeout(GATE_LIMIT, self.gate.wait()).await {
                Ok(_) => {
                    self.met.fetch_add(1, Ordering::SeqCst);
                    // One race per arming: later proposals of the same requests pass.
                    self.armed.store(false, Ordering::SeqCst);
                }
                Err(_) => {
                    self.missed.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        if Self::take_if_chosen(&self.hold, &batch) {
            self.arrived.notify_one();
            tokio::time::timeout(GATE_LIMIT, self.released.notified())
                .await
                .expect("the test releases the held proposal: the order did not happen");
        }
        let late = Self::take_if_chosen(&self.late, &batch);
        let committed = self.inner.propose(batch).await?;
        if late {
            return Err(StoreError::Timeout);
        }
        Ok(committed)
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
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }

    fn max_batch_bytes(&self) -> usize {
        self.inner.max_batch_bytes()
    }

    fn pressure(&self) -> watch::Receiver<Pressure> {
        self.pressure.subscribe()
    }
}
