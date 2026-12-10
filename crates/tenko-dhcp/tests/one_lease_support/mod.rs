//! Helpers of the one-bound-lease and history tests: a store whose commits wait behind a
//! gate the test opens (a slow store without a timed sleep), whether a row is bound at a
//! time, legacy rows written straight into the store and the table, and the history of one
//! address in the order it was stored.

#![allow(dead_code, reason = "each test binary uses a part of the helpers")]

use std::{net::Ipv4Addr, sync::Arc};

use tenko_core::{
    Principal, Revision, SystemComponent, Timestamp, VrfId,
    dhcp::{BindingState, Lease, LeaseEvent, LeaseRef, tables},
};
use tenko_dhcp::{
    lease::SharedLeases,
    role::commands::{self, HistoryArgs},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};

/// A store whose proposals wait while its gate is closed; reads pass at once.
pub struct GatedStore {
    inner: Arc<dyn Store>,
    open: tokio::sync::watch::Sender<bool>,
}

impl GatedStore {
    /// A gated store over `inner`, open.
    pub fn new(inner: Arc<dyn Store>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            open: tokio::sync::watch::Sender::new(true),
        })
    }

    /// Holds every proposal from now on until [`GatedStore::open`].
    pub fn close(&self) {
        self.open.send_replace(false);
    }

    /// Lets the held proposals and every later one through.
    pub fn open(&self) {
        self.open.send_replace(true);
    }
}

#[async_trait::async_trait]
impl Store for GatedStore {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let mut open = self.open.subscribe();
        open.wait_for(|open| *open)
            .await
            .expect("the gate's sender lives as long as the store");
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
        self.inner.register_index(index)
    }
    fn status(&self) -> StoreStatus {
        self.inner.status()
    }
    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

/// Whether `lease` binds its address to its client at `at`.
pub fn bound(lease: &Lease, at: Timestamp) -> bool {
    lease.state == BindingState::Active && lease.ends > at
}

/// Writes `leases` into `store` in one batch, as a version before one bound lease per
/// client could have left them, the client index pointing at the last one, and gives them
/// to `table` at the commit's revision.
pub async fn seed(store: &dyn Store, table: &SharedLeases, leases: &[Lease]) {
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    for lease in leases {
        batch
            .put_typed(&tables::LEASES, &(lease.vrf, lease.addr), lease)
            .expect("a lease row encodes");
    }
    let last = leases.last().expect("a lease to seed");
    batch
        .put_typed(
            &tables::LEASES_BY_CLIENT,
            &(last.scope, last.client.identity()),
            &LeaseRef {
                vrf: last.vrf,
                addr: last.addr,
            },
        )
        .expect("an index row encodes");
    let committed = store.propose(batch).await.expect("the seed commits");
    for lease in leases {
        table.apply_at(lease.clone(), committed.revision);
    }
}

/// The history of `addr` as `dhcp.history.read` answers it, oldest first (the read answers
/// newest first).
pub async fn history(store: &dyn Store, vrf: VrfId, addr: Ipv4Addr) -> Vec<LeaseEvent> {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let mut items = commands::read_history(
        view.as_ref(),
        &HistoryArgs {
            addr: Some(addr),
            ..HistoryArgs::default()
        },
    )
    .expect("the history reads")
    .items;
    items.retain(|event| event.vrf == vrf);
    items.reverse();
    items
}
