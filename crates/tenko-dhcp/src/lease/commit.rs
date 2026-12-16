//! The production [`LeaseStore`]: lease changes committed through the store's coalescer
//! before the role answers (plan section 2.1, P3-Q1, ADR 0019 points 3 and 4).
//!
//! [`StoreLeases::submit`] is the hand-off of the DORA path: it copies the change into a
//! queue allocated up front and wakes the [`Committer`], without allocating or waiting
//! (`tests/lease_alloc.rs`). The committer, a task of the role:
//!
//! 1. takes the queued changes in order and builds each ([`batch::build`]) from the row the
//!    role's table holds for the address into the synchronous batch, the lease row and the
//!    client index rows it moves, and the history event, the derived row (ADR 0030; no
//!    observation fact since ADR 0031); a change that leaves its client active at an
//!    address ends the client's other active rows in the scope in the same batch, each with
//!    its expired history row and an expectation of the revision the table holds for it
//!    ([`batch::end_other`]);
//! 2. proposes the batches concurrently, up to [`CommitSettings::max_in_flight`], so the
//!    store's coalescer folds the waiting ones into one Raft entry and one fsync. Changes
//!    that touch the same address or the same client (as new or as previous holder) are
//!    proposed one after another, each built from the table after the one before it
//!    applied, so the rows and the index never depend on the order commits finish in;
//! 3. when a batch commits (durable on this node: the store answers after its log entry is
//!    on disk and applied), applies the row to the role's table at the commit's revision
//!    (and the row it ended) and only then reports the ticket committed with that revision:
//!    the ACK the worker sends for it is released by the durable commit and the table holds
//!    what it promised.
//!    The derived batch goes to the asynchronous writer ([`super::derived`]), which writes
//!    it within the next 250 ms in a batch of its own; a refused commit drops it;
//! 4. reports a ticket failed when its commit is refused, or when it has not committed
//!    within [`CommitSettings::commit_wait`] of its hand-off (the worker drops the request
//!    as the DNS update path answers SERVFAIL past its index wait; a commit that lands
//!    later still reaches the table, and the client's retry finds the lease).
//!
//! WP14.2 T4d-a, the lease fence: the batch of a change that leaves its row `Active` expects
//! the scope's row (`dhcp.scopes`) at the revision of the image the change was decided on
//! ([`PendingChange::scope_revision`]). A store that holds another row (an edit, a disable)
//! refuses the batch at apply, also after the wait, so no row of a scope becomes `Active`
//! after the batch that disabled it. Such a refusal leaves the gate open; a scope whose
//! changes keep expecting one old row for 5 s gets a warning (the role decides on an image
//! the store has left).
//!
//! A refusal of the store closes the [`RefusalGate`] (P3-Q14): the hand-off refuses until
//! the gate's trial interval passes, and the worker answers from
//! [`RefusalGate::decide`].
//!
//! E32: the queue is made for [`CommitSettings::queue`] changes, which the role sizes from
//! the image ([`crate::sizing`]) with the configured value as the cap, and grows with a
//! new image ([`StoreLeases::grow`]).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{BuildHasher, Hash, RandomState},
    pin::pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tenko_core::{
    NodeId, PrefixId, Revision, Timestamp,
    dhcp::{BindingState, Lease, lease::MAX_IDENTITY, tables},
};
use tenko_store::{
    FailedPrecondition, ReadConsistency, ReadViewExt, Store, StoreError, WriteBatch,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::{
    LeaseTable, PendingChange,
    batch::{self, BuildError},
    derived::{DerivedFlusher, DerivedSettings, DerivedWriter},
    metrics,
    refusal::RefusalGate,
    table::SharedLeases,
};
use crate::store::{CommitError, Completion, LeaseStore, SubmitError, Ticket};

/// The committer's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    unpredictable_function_pointer_comparisons,
    reason = "two settings compare equal only with the same clock; a test gives its own"
)]
pub struct CommitSettings {
    /// Changes the hand-off queue holds; a full queue drops the request (`queue`). E32: the
    /// role starts it at the room of the image ([`crate::sizing`]), this value its cap.
    pub queue: usize,
    /// Batches proposed at once.
    pub max_in_flight: usize,
    /// How long after its hand-off a change may take to commit before its request is
    /// dropped.
    pub commit_wait: Duration,
    /// How long after a refusal the gate stays closed before a trial.
    pub retry_after: Duration,
    /// The asynchronous writer of the derived rows (ADR 0030).
    pub derived: DerivedSettings,
    // WP14.2 T4d-a: the clock of the fence's warning and the role's lag warning.
    /// The clock of the timers of the lease fence's warning and of the role's warning
    /// `dhcp.role.lagging`; a test gives its own.
    pub now: fn() -> std::time::Instant,
}

impl Default for CommitSettings {
    fn default() -> Self {
        Self {
            queue: 4_096,
            max_in_flight: 512,
            commit_wait: Duration::from_secs(2),
            retry_after: Duration::from_secs(1),
            derived: DerivedSettings::default(),
            now: std::time::Instant::now,
        }
    }
}

/// What the committer has done since it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommitStats {
    /// Changes handed off.
    pub submitted: u64,
    /// Changes committed.
    pub committed: u64,
    /// Changes whose commit the store refused.
    pub refused: u64,
    /// Changes reported failed because their commit took longer than the wait.
    pub timed_out: u64,
    /// Changes refused because another client holds the address.
    pub held_by_other: u64,
    // WP14.2 T4d-a: the lease fence.
    /// Changes to an `Active` row refused by the lease fence: their scope's row changed
    /// after the decision (also counted in `refused`), or they named no revision of it.
    pub fenced: u64,
}

#[derive(Debug, Default)]
struct Counters {
    submitted: AtomicU64,
    committed: AtomicU64,
    refused: AtomicU64,
    timed_out: AtomicU64,
    held_by_other: AtomicU64,
    fenced: AtomicU64,
}

/// A scope's fenced changes that keep expecting one row this long mean an image behind
/// the store.
const BEHIND_AFTER: Duration = Duration::from_secs(5);

/// At most one warning per scope in this time.
const BEHIND_WARN_EVERY: Duration = Duration::from_secs(60);

/// The fence's refusals of one scope: the revision they expected, the first of them, and
/// the last warning.
#[derive(Debug, Clone, Copy)]
struct Behind {
    revision: Revision,
    first: Instant,
    warned: Option<Instant>,
}

/// What the committer remembers of the lease fence: one entry per scope.
#[derive(Debug, Default)]
struct Fence {
    /// Scopes with a change that named no revision of its scope (logged once each).
    unstamped: HashSet<PrefixId>,
    /// Scopes whose changes the store refused for their scope's row.
    behind: HashMap<PrefixId, Behind>,
}

impl Fence {
    /// Notes that the store refused a change of `scope` that expected its row at
    /// `revision`; whether to warn now: the changes of the scope have expected that row
    /// for at least [`BEHIND_AFTER`], and the scope had no warning in [`BEHIND_WARN_EVERY`].
    /// Another revision starts the count again.
    fn behind(&mut self, scope: PrefixId, revision: Revision, now: Instant) -> bool {
        let entry = self.behind.entry(scope).or_insert(Behind {
            revision,
            first: now,
            warned: None,
        });
        if entry.revision != revision {
            entry.revision = revision;
            entry.first = now;
            return false;
        }
        let due = now.saturating_duration_since(entry.first) >= BEHIND_AFTER
            && entry
                .warned
                .is_none_or(|at| now.saturating_duration_since(at) >= BEHIND_WARN_EVERY);
        if due {
            entry.warned = Some(now);
        }
        due
    }

    /// The scopes warned about at most `within` before `now`, in order.
    fn warned(&self, now: Instant, within: Duration) -> Vec<PrefixId> {
        let mut scopes: Vec<PrefixId> = self
            .behind
            .iter()
            .filter(|(_, entry)| {
                entry
                    .warned
                    .is_some_and(|at| now.saturating_duration_since(at) <= within)
            })
            .map(|(scope, _)| *scope)
            .collect();
        scopes.sort_unstable();
        scopes
    }

    /// Forgets the scopes `keep` refuses: the memory stays one entry per scope that exists.
    fn retain(&mut self, keep: impl Fn(PrefixId) -> bool) {
        self.unstamped.retain(|scope| keep(*scope));
        self.behind.retain(|scope, _| keep(*scope));
    }
}

/// Whether the store refused a batch for the row of `scope` in `dhcp.scopes`, whatever
/// else it reports.
fn fenced_by(error: &StoreError, scope: PrefixId) -> bool {
    let StoreError::PreconditionFailed(failures) = error else {
        return false;
    };
    let key = tables::SCOPES.key(&scope);
    failures.iter().any(|failure| match failure {
        FailedPrecondition::Version {
            table, key: failed, ..
        } => table == tables::SCOPES.name() && *failed == key,
        FailedPrecondition::Counter { .. } => false,
    })
}

#[derive(Debug)]
struct Queued {
    change: PendingChange,
    ticket: Ticket,
    at: Instant,
}

struct Shared {
    node: NodeId,
    // E32: the queue grows with the image; read under the queue's lock.
    capacity: AtomicUsize,
    queue: Mutex<VecDeque<Queued>>,
    wake: Notify,
    completions: Mutex<Vec<Completion>>,
    done: Notify,
    // WP9.1: shared with the DHCPv6 lease store, so that one refusal state covers both.
    gate: Arc<RefusalGate>,
    leases: SharedLeases,
    counters: Counters,
    // WP9.6: the writer of the derived rows.
    derived: DerivedWriter,
    // WP14.2 T4d-a: the lease fence and the clock of its warning.
    fence: Mutex<Fence>,
    now: fn() -> Instant,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("node", &self.node)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// Counts a change the store refused for its scope's row, which changed after the
    /// decision (the client retries and gets a decision on the new row), and warns once the
    /// scope's changes keep expecting one old row ([`Fence::behind`]).
    fn fenced(&self, scope: PrefixId, revision: Revision, error: &StoreError) {
        self.counters.fenced.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%error, %scope, "a lease change was refused: its scope changed after the decision");
        let warn = self
            .fence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .behind(scope, revision, (self.now)());
        if warn {
            tracing::warn!(%scope, %revision, "for 5 s the dhcp role has decided on a row of this scope that the store no longer holds; its new leases are refused until the role reads the store again");
        }
    }

    fn complete(&self, ticket: Ticket, outcome: Result<Revision, CommitError>) {
        self.completions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Completion { ticket, outcome });
        self.done.notify_one();
    }
}

/// The lease store on the replicated store: the hand-off side, shared by the workers.
#[derive(Debug, Clone)]
pub struct StoreLeases {
    shared: Arc<Shared>,
}

/// The committer task of a [`StoreLeases`]; run it with [`Committer::run`].
pub struct Committer {
    shared: Arc<Shared>,
    store: Arc<dyn Store>,
    settings: CommitSettings,
    hasher: RandomState,
    flusher: DerivedFlusher,
}

impl std::fmt::Debug for Committer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Committer")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl StoreLeases {
    /// A lease store for `node` that commits to `store` and applies its commits to
    /// `leases`; and its committer.
    pub fn new(
        store: Arc<dyn Store>,
        leases: SharedLeases,
        node: NodeId,
        settings: CommitSettings,
    ) -> (Self, Committer) {
        let capacity = settings.queue.max(1);
        let (derived, flusher) = DerivedWriter::new(Arc::clone(&store), settings.derived);
        let shared = Arc::new(Shared {
            node,
            capacity: AtomicUsize::new(capacity),
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            wake: Notify::new(),
            completions: Mutex::new(Vec::with_capacity(capacity)),
            done: Notify::new(),
            gate: Arc::new(RefusalGate::new(settings.retry_after)),
            leases,
            counters: Counters::default(),
            derived,
            fence: Mutex::new(Fence::default()),
            now: settings.now,
        });
        (
            Self {
                shared: Arc::clone(&shared),
            },
            Committer {
                shared,
                store,
                settings,
                hasher: RandomState::new(),
                flusher,
            },
        )
    }

    // WP9.6: the writer of the history rows.
    /// The asynchronous writer of the derived rows: [`DerivedWriter::flush`] waits until
    /// the history of every change committed so far is written.
    pub fn derived(&self) -> &DerivedWriter {
        &self.shared.derived
    }

    /// The refusal state (P3-Q14).
    pub fn gate(&self) -> &RefusalGate {
        &self.shared.gate
    }

    // WP9.1: the DHCPv6 lease store shares the gate.
    /// The refusal state as a handle, for the DHCPv6 lease store of the same role.
    pub fn gate_handle(&self) -> Arc<RefusalGate> {
        Arc::clone(&self.shared.gate)
    }

    /// The table the committer applies its commits to.
    pub fn leases(&self) -> &SharedLeases {
        &self.shared.leases
    }

    /// Waits until a completion is ready (one waiter: the role's completion loop).
    pub async fn completed(&self) {
        self.shared.done.notified().await;
    }

    /// The counts since the start.
    pub fn stats(&self) -> CommitStats {
        let counters = &self.shared.counters;
        CommitStats {
            submitted: counters.submitted.load(Ordering::Relaxed),
            committed: counters.committed.load(Ordering::Relaxed),
            refused: counters.refused.load(Ordering::Relaxed),
            timed_out: counters.timed_out.load(Ordering::Relaxed),
            held_by_other: counters.held_by_other.load(Ordering::Relaxed),
            fenced: counters.fenced.load(Ordering::Relaxed),
        }
    }

    // WP14.2 T4d-a: `dhcp.role.lagging` (b).
    /// The scopes the lease fence warned about (an image the store has left) at most
    /// `within` ago by the committer's clock, in order.
    pub fn fence_warned(&self, within: Duration) -> Vec<PrefixId> {
        self.shared
            .fence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .warned((self.shared.now)(), within)
    }

    /// Forgets what the lease fence holds of the scopes `keep` refuses (a scope deleted).
    /// Called by the role when it installs an image, never on the DORA path.
    pub fn fence_retain(&self, keep: impl Fn(PrefixId) -> bool) {
        self.shared
            .fence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(keep);
    }

    // E32: the queue grows with the image.
    /// The changes the hand-off queue holds.
    pub fn capacity(&self) -> usize {
        self.shared.capacity.load(Ordering::Relaxed)
    }

    /// Grows the hand-off queue to `capacity` changes; a smaller one changes nothing.
    /// Allocates: called by the role when it installs an image, never on the DORA path.
    pub fn grow(&self, capacity: usize) {
        grow_queue(&self.shared.queue, &self.shared.capacity, capacity);
    }

    /// Changes waiting in the hand-off queue.
    pub fn queued(&self) -> usize {
        self.shared
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl LeaseStore for StoreLeases {
    fn submit(&self, change: &PendingChange, ticket: Ticket) -> Result<(), SubmitError> {
        if !self.shared.gate.accepting() {
            return Err(SubmitError::Refused);
        }
        {
            let mut queue = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if queue.len() >= self.shared.capacity.load(Ordering::Relaxed) {
                return Err(SubmitError::Full);
            }
            queue.push_back(Queued {
                change: change.clone(),
                ticket,
                at: Instant::now(),
            });
        }
        self.shared
            .counters
            .submitted
            .fetch_add(1, Ordering::Relaxed);
        self.shared.wake.notify_one();
        Ok(())
    }

    fn completions(&self, out: &mut Vec<Completion>) {
        out.append(
            &mut self
                .shared
                .completions
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn accepting(&self) -> bool {
        self.shared.gate.accepting()
    }
}

// E32: the hand-off queues of both families grow with the image.
/// Grows a hand-off queue whose bound is `capacity` to `to` entries: the larger queue is
/// made outside the lock, the waiting entries move into it under the lock, and the bound
/// rises with it, so a hand-off never pushes past the room it has.
pub(crate) fn grow_queue<T>(queue: &Mutex<VecDeque<T>>, capacity: &AtomicUsize, to: usize) {
    if to <= capacity.load(Ordering::Relaxed) {
        return;
    }
    let mut grown: VecDeque<T> = VecDeque::with_capacity(to);
    let mut held = queue.lock().unwrap_or_else(PoisonError::into_inner);
    if to <= capacity.load(Ordering::Relaxed) {
        return;
    }
    grown.extend(held.drain(..));
    let old = std::mem::replace(&mut *held, grown);
    capacity.store(to, Ordering::Relaxed);
    drop(held);
    drop(old);
}

/// Whether a store error means the store cannot commit now (P3-Q14), rather than a fault
/// of the batch.
fn is_refusal(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::NoQuorum
            | StoreError::Timeout
            | StoreError::ShuttingDown
            | StoreError::Stopped
            | StoreError::Storage(_)
    )
}

/// A row a change ends as the table held it, and the revision the table held it at.
type Held = (Lease, Option<Revision>);

/// Expects each row a change ends, held by the table at a revision, at the revision that
/// wrote it, read from the store: the table's revision of a row is its image's or its
/// delta's after a start or a follow, not that one. A row the store holds otherwise than the
/// table did changed since (the sweep or another commit ended it): the change fails as a
/// failed precondition, without a proposal, so a row is never ended twice.
async fn expect_held(
    store: &dyn Store,
    batch: &mut WriteBatch,
    held: &[Held],
) -> Result<(), StoreError> {
    if held.is_empty() {
        return Ok(());
    }
    let view = store.read(ReadConsistency::Local).await?;
    let mut failed = Vec::new();
    for (lease, expected) in held {
        let key = (lease.vrf, lease.addr);
        match view.get_typed(&tables::LEASES, &key)? {
            Some((stored, revision)) if stored == *lease => {
                batch.expect_typed(&tables::LEASES, &key, Some(revision));
            }
            stored => failed.push(FailedPrecondition::Version {
                table: tables::LEASES.name().clone(),
                key: tables::LEASES.key(&key),
                expected: *expected,
                actual: stored.map(|(_, revision)| revision),
            }),
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(StoreError::PreconditionFailed(failed))
    }
}

type InFlight = FuturesUnordered<BoxFuture<'static, [u64; 3]>>;

impl Committer {
    /// Runs until `stop` fires; then waits for the batches in flight, fails the changes
    /// still queued and lets the writer of the derived rows flush what it holds.
    pub async fn run(self, stop: CancellationToken) {
        let Self {
            shared,
            store,
            settings,
            hasher,
            flusher,
        } = self;
        let flushing = CancellationToken::new();
        let writer = tokio::spawn(flusher.run(flushing.clone()));
        let committer = Self::parts(shared, store, settings, hasher);
        committer.commit_loop(stop).await;
        flushing.cancel();
        let _ = writer.await;
    }

    fn parts(
        shared: Arc<Shared>,
        store: Arc<dyn Store>,
        settings: CommitSettings,
        hasher: RandomState,
    ) -> Running {
        Running {
            shared,
            store,
            settings,
            hasher,
        }
    }
}

/// The committer while it runs (its flusher runs beside it).
struct Running {
    shared: Arc<Shared>,
    store: Arc<dyn Store>,
    settings: CommitSettings,
    hasher: RandomState,
}

impl Running {
    fn key_of(&self, value: impl Hash) -> u64 {
        self.hasher.hash_one(value)
    }

    /// The keys a change touches: its address, its client, and the client that holds the
    /// address now.
    fn keys(&self, change: &PendingChange) -> [u64; 3] {
        let mut identity = [0u8; MAX_IDENTITY];
        let len = change.identity(&mut identity);
        let address = self.key_of((0u8, change.vrf, change.addr));
        let client = self.key_of((1u8, change.scope, &identity[..len]));
        let holder = self
            .shared
            .leases
            .read()
            .get(change.vrf, change.addr)
            .map_or(client, |held| {
                let mut held_identity = [0u8; MAX_IDENTITY];
                let held_len = held.client.identity(&mut held_identity);
                self.key_of((1u8, held.scope, &held_identity[..held_len]))
            });
        [address, client, holder]
    }

    async fn commit_loop(self, stop: CancellationToken) {
        let mut inflight: InFlight = FuturesUnordered::new();
        let mut busy: HashSet<u64> = HashSet::new();
        let mut deferred: VecDeque<Queued> = VecDeque::new();
        loop {
            if stop.is_cancelled() {
                break;
            }
            self.schedule(&mut inflight, &mut busy, &mut deferred);
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                Some(keys) = inflight.next(), if !inflight.is_empty() => {
                    for key in keys {
                        busy.remove(&key);
                    }
                }
                () = self.shared.wake.notified() => {}
            }
        }
        while inflight.next().await.is_some() {}
        let queued: Vec<Queued> = {
            let mut queue = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            deferred.drain(..).chain(queue.drain(..)).collect()
        };
        for queued in queued {
            self.shared.complete(
                queued.ticket,
                Err(CommitError::Refused(
                    "the lease committer stopped".to_owned(),
                )),
            );
        }
    }

    /// Starts what may start: the deferred changes first, in order, then the queue's, while
    /// the in-flight limit allows; a change whose keys are busy, or touched by an earlier
    /// waiting change, waits its turn.
    fn schedule(
        &self,
        inflight: &mut InFlight,
        busy: &mut HashSet<u64>,
        deferred: &mut VecDeque<Queued>,
    ) {
        let max = self.settings.max_in_flight.max(1);
        let mut blocked: HashSet<u64> = busy.clone();
        let mut waiting = std::mem::take(deferred);
        loop {
            let queued = if let Some(queued) = waiting.pop_front() {
                queued
            } else {
                if inflight.len() >= max || deferred.len() >= max {
                    break;
                }
                let next = self
                    .shared
                    .queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front();
                match next {
                    Some(queued) => queued,
                    None => break,
                }
            };
            // The holder of the address may have changed while the change waited.
            let keys = self.keys(&queued.change);
            let free = keys.iter().all(|key| !blocked.contains(key));
            blocked.extend(keys);
            if free && inflight.len() < max {
                if let Some(future) = self.start(&queued, keys) {
                    busy.extend(keys);
                    inflight.push(future);
                }
            } else {
                deferred.push_back(queued);
            }
        }
    }

    /// Builds the batch of `change` from the table at `now`, with the client's other active
    /// rows in the scope ended in it ([`batch::end_other`]), so an old address does not stay
    /// leased to the client until its end; returns the batch, the ended rows and the rows
    /// they end as the table held them, with the revision it held them at. With `fence`
    /// the batch expects the scope's row at that revision (WP14.2 T4d-a).
    fn build(
        &self,
        change: &PendingChange,
        fence: Option<Revision>,
        now: Timestamp,
    ) -> Result<(batch::LeaseBatch, Vec<Lease>, Vec<Held>), BuildError> {
        let node = self.shared.node;
        let table = self.shared.leases.read();
        let previous = table.lease(change.vrf, change.addr);
        let key = (change.vrf, change.addr);
        let mut identity = [0u8; MAX_IDENTITY];
        let len = change.identity(&mut identity);
        // Only a change that leaves its client active ends its other rows; a renewal has none.
        let others = if change.state == BindingState::Active {
            table.active_rows(change.scope, &identity[..len], key)
        } else {
            Vec::new()
        };
        let ended = batch::end_other(change, &others, node);
        let ended_keys: Vec<_> = ended.iter().map(|(row, _)| (row.vrf, row.addr)).collect();
        let mut built = batch::build(
            change,
            node,
            previous.as_ref(),
            |lease| table.index_after(lease, &ended_keys),
            now,
        )?;
        for (row, event) in &ended {
            built
                .batch
                .put_typed(&tables::LEASES, &(row.vrf, row.addr), row)
                .and_then(|staged| batch::put_history(staged, event, None))
                .map_err(|error| BuildError::Encode(error.to_string()))?;
        }
        let held = others
            .into_iter()
            .map(|row| {
                let revision = table.row_revision(row.vrf, row.addr);
                (row, revision)
            })
            .collect();
        if let Some(revision) = fence {
            built
                .batch
                .expect_typed(&tables::SCOPES, &change.scope, Some(revision));
        }
        Ok((built, ended.into_iter().map(|(row, _)| row).collect(), held))
    }

    /// WP14.2 T4d-a: the revision of its scope's row a change to an `Active` row expects;
    /// none for another change. A change to an `Active` row that names none is refused
    /// ([`Self::unstamped`]): `Err` then.
    fn fence_of(&self, queued: &Queued) -> Result<Option<Revision>, ()> {
        if queued.change.state != BindingState::Active {
            return Ok(None);
        }
        if let Some(revision) = queued.change.scope_revision {
            return Ok(Some(revision));
        }
        self.unstamped(queued);
        Err(())
    }

    /// Refuses a change to an `Active` row that names no revision of its scope: a fault in
    /// the code, never a state; logged once per scope.
    fn unstamped(&self, queued: &Queued) {
        let scope = queued.change.scope;
        self.shared.counters.fenced.fetch_add(1, Ordering::Relaxed);
        let first = self
            .shared
            .fence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unstamped
            .insert(scope);
        if first {
            tracing::error!(%scope, "a lease change to an active row names no revision of its scope; it is refused");
        }
        self.shared.complete(
            queued.ticket,
            Err(CommitError::Refused(
                "the lease change names no revision of its scope".to_owned(),
            )),
        );
    }

    /// Builds the batch of a change and returns the future that commits it, or completes
    /// the ticket at once when the change cannot be built.
    fn start(&self, queued: &Queued, keys: [u64; 3]) -> Option<BoxFuture<'static, [u64; 3]>> {
        let scope = queued.change.scope;
        let Ok(fence) = self.fence_of(queued) else {
            return None;
        };
        let built = self.build(&queued.change, fence, Timestamp::now());
        let (built, ended, held) = match built {
            Ok(built) => built,
            Err(error) => {
                if error == BuildError::HeldByOther {
                    self.shared
                        .counters
                        .held_by_other
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.shared
                    .complete(queued.ticket, Err(CommitError::Refused(error.to_string())));
                return None;
            }
        };
        let shared = Arc::clone(&self.shared);
        let store = Arc::clone(&self.store);
        let deadline = tokio::time::Instant::from_std(queued.at + self.settings.commit_wait);
        let wait = self.settings.commit_wait;
        let (ticket, at) = (queued.ticket, queued.at);
        Some(Box::pin(async move {
            let proposed_at = built.batch.proposed_at;
            let mut batch = built.batch;
            let mut propose = pin!(async {
                expect_held(store.as_ref(), &mut batch, &held).await?;
                store.propose(batch).await
            });
            let mut late = false;
            let result = tokio::select! {
                result = &mut propose => result,
                () = tokio::time::sleep_until(deadline) => {
                    late = true;
                    shared.counters.timed_out.fetch_add(1, Ordering::Relaxed);
                    shared.complete(
                        ticket,
                        Err(CommitError::Refused(format!(
                            "the lease change did not commit within {} ms",
                            wait.as_millis()
                        ))),
                    );
                    propose.await
                }
            };
            match result {
                Ok(committed) => {
                    let derived =
                        batch::history_batch(&built.history, Some(committed.revision), proposed_at);
                    {
                        let mut table = shared.leases.write();
                        table.apply_at(built.lease, committed.revision);
                        for row in ended {
                            table.apply_at(row, committed.revision);
                        }
                    }
                    shared.leases.changed();
                    shared.gate.committed();
                    shared.counters.committed.fetch_add(1, Ordering::Relaxed);
                    metrics::COMMIT_DURATION
                        .observe(u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX));
                    // ADR 0030: the history row goes to the writer (a push into its queue,
                    // never a wait) before the ticket completes, so that a flush after a
                    // completion covers it; ADR 0031: it names the commit's revision.
                    match derived {
                        Ok(derived) => {
                            shared.derived.push(derived);
                        }
                        Err(error) => {
                            tracing::warn!(%error, "the history row of a lease change did not encode");
                        }
                    }
                    if !late {
                        shared.complete(ticket, Ok(committed.revision));
                    }
                }
                Err(error) => {
                    shared.counters.refused.fetch_add(1, Ordering::Relaxed);
                    if matches!(error, StoreError::DiskReserve { .. }) {
                        // The store refuses this change for room on its disk, not every
                        // change: a renewal of the same size still passes, so the gate stays
                        // open.
                        metrics::STORE_REFUSED.inc();
                        tracing::debug!(%error, "a lease change was refused for room on the disk");
                    } else if is_refusal(&error) {
                        shared.gate.refused(&error.to_string());
                    } else if let Some(revision) = fence
                        && fenced_by(&error, scope)
                    {
                        shared.fenced(scope, revision, &error);
                    } else {
                        tracing::warn!(%error, "a lease change was not committed");
                    }
                    if !late {
                        shared.complete(ticket, Err(CommitError::Refused(error.to_string())));
                    }
                }
            }
            keys
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    #[test]
    fn a_scope_behind_warns_after_5_s_of_one_revision_then_once_a_minute() {
        let (mut fence, scope, start) = (Fence::default(), PrefixId::generate(), Instant::now());
        let old = Revision(7);
        assert!(!fence.behind(scope, old, start));
        assert!(!fence.behind(scope, old, at(start, 4)));
        assert!(fence.behind(scope, old, at(start, 5)));
        assert!(!fence.behind(scope, old, at(start, 6)));
        assert!(!fence.behind(scope, old, at(start, 64)));
        assert!(fence.behind(scope, old, at(start, 65)));
    }

    #[test]
    fn another_revision_starts_the_count_again() {
        let (mut fence, scope, start) = (Fence::default(), PrefixId::generate(), Instant::now());
        assert!(!fence.behind(scope, Revision(7), start));
        assert!(!fence.behind(scope, Revision(9), at(start, 5)));
        assert!(!fence.behind(scope, Revision(9), at(start, 9)));
        assert!(fence.behind(scope, Revision(9), at(start, 10)));
    }

    #[test]
    fn each_scope_counts_on_its_own() {
        let (mut fence, start) = (Fence::default(), Instant::now());
        let (one, two) = (PrefixId::generate(), PrefixId::generate());
        assert!(!fence.behind(one, Revision(7), start));
        assert!(!fence.behind(two, Revision(7), at(start, 5)));
        assert!(fence.behind(one, Revision(7), at(start, 5)));
        assert!(fence.behind(two, Revision(7), at(start, 10)));
    }

    #[test]
    fn the_scopes_warned_about_are_those_of_the_window_in_order_and_a_dropped_scope_leaves() {
        let (mut fence, start) = (Fence::default(), Instant::now());
        let (mut one, mut two) = (PrefixId::generate(), PrefixId::generate());
        if two < one {
            std::mem::swap(&mut one, &mut two);
        }
        let within = Duration::from_secs(600);
        assert!(!fence.behind(two, Revision(7), start));
        assert!(fence.behind(two, Revision(7), at(start, 5)));
        assert!(!fence.behind(one, Revision(7), at(start, 5)));
        assert!(fence.behind(one, Revision(7), at(start, 10)));
        assert_eq!(fence.warned(at(start, 10), within), vec![one, two]);
        assert_eq!(fence.warned(at(start, 605), within), vec![one, two]);
        assert_eq!(fence.warned(at(start, 606), within), vec![one]);
        assert_eq!(fence.warned(at(start, 611), within), Vec::new());

        assert!(fence.unstamped.insert(one));
        assert!(fence.unstamped.insert(two));
        fence.retain(|scope| scope == two);
        assert_eq!(fence.warned(at(start, 10), within), vec![two]);
        assert_eq!(fence.unstamped, HashSet::from([two]));
    }

    fn failure(table: &tenko_core::TableName, key: bytes::Bytes) -> FailedPrecondition {
        FailedPrecondition::Version {
            table: table.clone(),
            key,
            expected: Some(Revision(3)),
            actual: Some(Revision(4)),
        }
    }

    #[test]
    fn a_refusal_is_the_fences_only_when_it_names_the_scopes_row() {
        let scope = PrefixId::generate();
        let lease = failure(tables::LEASES.name(), bytes::Bytes::from_static(b"lease"));
        let own = failure(tables::SCOPES.name(), tables::SCOPES.key(&scope));
        let other = failure(
            tables::SCOPES.name(),
            tables::SCOPES.key(&PrefixId::generate()),
        );
        let refused = StoreError::PreconditionFailed;
        assert!(fenced_by(&refused(vec![own.clone()]), scope));
        assert!(fenced_by(&refused(vec![lease.clone(), own]), scope));
        assert!(!fenced_by(&refused(vec![lease, other]), scope));
        assert!(!fenced_by(&StoreError::Timeout, scope));
    }
}
