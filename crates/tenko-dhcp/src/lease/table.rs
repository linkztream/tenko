//! The role's lease table (plan section 2.2): every row of `dhcp.leases` in memory, indexed
//! by address and by client, so that the DORA path never reads the store.
//!
//! [`LeaseIndex`] is the production [`LeaseTable`]: a hash map by VRF and address of
//! compact rows ([`super::row`]: the fields the DORA path reads inline, the client and the
//! rest in one boxed byte string), and a client index by a keyed hash of the scope and the
//! client identity whose entries list the addresses of that client's rows, so that moving
//! the index to a client's lease (its active row, then its latest) never scans the table. Two clients whose hashes
//! collide share an entry and each lookup keeps only the rows of the client asked for, so
//! a collision costs a comparison, never a wrong answer. It follows the rules of the
//! reference [`MemLeaseTable`](super::MemLeaseTable) (`tests/lease_table.rs` checks the
//! two against each other on random sequences):
//!
//! - a row replaces the held one unless the held one is newer: written at a later revision
//!   when both revisions are known ([`LeaseIndex::apply_at`]), else with a later client
//!   transaction time (`cltt`). So the role's own commit and the feed's copy of it give one
//!   row whatever order they arrive in, and an older copy never overwrites a newer row;
//! - the client index points at the client's lease in a scope: its active row, then the
//!   latest `cltt`, then the highest address ([`LeaseIndex::index_after`]), as
//!   `dhcp.leases.by_client` does.
//!
//! A row costs about 148 octets in the map (with its key and its share of the spare
//! buckets) and 43 in the client index, plus its byte string: about 214 octets a lease all
//! in for the rows of M30, against about 1 KiB when the whole `Lease` sat in the map
//! (`bench/phase3-dhcp/results/2026-10-26-e32-after-memory.md`).
//!
//! [`SharedLeases`] is the handle the workers read through (a read lock per lookup, which
//! does not allocate) and the committer and the feed write through; it also tells waiters
//! when the table reaches a revision.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    net::Ipv4Addr,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use tenko_core::{
    PrefixId, Revision, Timestamp, VrfId,
    dhcp::{BindingState, Lease, LeaseRef, lease::MAX_IDENTITY, write_identity},
};
use tokio::sync::Notify;

use super::{
    LeaseTable,
    row::{LeaseView, Row},
};

/// The key of a row: its VRF and address.
type Key = (VrfId, Ipv4Addr);

/// The rows of one entry of the client index: usually one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    One(Key),
    Many(Box<[Key]>),
}

impl Keys {
    fn as_slice(&self) -> &[Key] {
        match self {
            Self::One(key) => std::slice::from_ref(key),
            Self::Many(keys) => keys,
        }
    }
}

/// One entry of the client index that a lease change moves: the client of `scope` and
/// `identity` now points at `target`, or has no row left in the scope (`None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexUpdate {
    /// The scope.
    pub scope: PrefixId,
    /// The client identity ([`tenko_core::dhcp::ClientKey::identity`]).
    pub identity: Vec<u8>,
    /// Where the index entry points after the change.
    pub target: Option<LeaseRef>,
}

/// The production lease table.
#[derive(Debug, Clone, Default)]
pub struct LeaseIndex {
    rows: HashMap<Key, Row>,
    /// The keyed hash of a scope and a client identity, to the rows of that client there.
    clients: HashMap<u64, Keys>,
    /// The keyed hash of a scope and a MAC address, to the active rows of that MAC there
    /// (the limit `leases_per_mac`): one entry per device, not per row.
    macs: HashMap<u64, u32>,
    // WP14.2: membership stands in for the adoption mark on the DORA path, whose rows do not
    // decode it.
    /// The rows that carry an adoption mark.
    adopted: HashSet<Key>,
    hasher: RandomState,
    revision: Revision,
    /// The revision up to which the table holds every change of the rows: the image it was
    /// built from or the end of the feed's last delta. The role's own commits, applied before
    /// the feed delivers them, do not move it, as they may finish out of order.
    complete: Revision,
    /// The encoder's buffer, so that a row costs one allocation of its own size.
    scratch: Vec<u8>,
}

/// The identity of a lease's client, written into a stack buffer.
fn identity_of(lease: &Lease, out: &mut [u8; MAX_IDENTITY]) -> usize {
    write_identity(
        lease.client.htype,
        &lease.client.chaddr.0,
        lease.client.client_id.as_ref().map(|id| id.0.as_slice()),
        out,
    )
}

impl LeaseIndex {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// A table with room for `capacity` rows.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            rows: HashMap::with_capacity(capacity),
            clients: HashMap::with_capacity(capacity),
            ..Self::default()
        }
    }

    /// A table holding `rows`, each written at the given revision, at the table revision
    /// `revision`.
    pub fn from_rows(
        rows: impl IntoIterator<Item = (Lease, Revision)>,
        revision: Revision,
    ) -> Self {
        let rows = rows.into_iter();
        let mut table = Self::with_capacity(rows.size_hint().0);
        for (lease, at) in rows {
            table.apply_at(lease, at);
        }
        table.revision = revision;
        table.complete = revision;
        table
    }

    /// The highest revision the table has applied (its own commits and the feed's).
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// The revision up to which the table holds every change of the rows, which a read of
    /// the table states as its own: a row written at a later revision may be missing yet.
    pub fn complete(&self) -> Revision {
        self.complete
    }

    /// Records that the table holds every change up to `revision` (a feed delta's end).
    pub fn advance(&mut self, revision: Revision) {
        if revision > self.revision {
            self.revision = revision;
        }
        if revision > self.complete {
            self.complete = revision;
        }
    }

    /// The revision that wrote the row of an address, when known.
    pub fn row_revision(&self, vrf: VrfId, addr: Ipv4Addr) -> Option<Revision> {
        self.rows.get(&(vrf, addr)).map(|row| row.revision)
    }

    /// The rows written at a revision after `revision`, with their revisions.
    pub fn rows_after(&self, revision: Revision) -> Vec<(Lease, Revision)> {
        self.rows
            .iter()
            .filter(|(_, row)| row.revision > revision)
            .map(|(key, row)| (row.to_lease(key.0, key.1), row.revision))
            .collect()
    }

    /// Every row as the DORA path reads it, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = LeaseView<'_>> {
        self.rows.iter().map(|(key, row)| row.view(key.0, key.1))
    }

    /// Every row whole, in no particular order (allocates per row).
    pub fn leases(&self) -> impl Iterator<Item = Lease> + '_ {
        self.rows
            .iter()
            .map(|(key, row)| row.to_lease(key.0, key.1))
    }

    /// The rows by VRF and address, ordered: for comparisons with the store and the
    /// reference table.
    pub fn sorted_rows(&self) -> BTreeMap<(VrfId, Ipv4Addr), Lease> {
        self.rows
            .iter()
            .map(|(key, row)| (*key, row.to_lease(key.0, key.1)))
            .collect()
    }

    /// The client index, ordered as `dhcp.leases.by_client` is keyed.
    pub fn client_index(&self) -> BTreeMap<(PrefixId, Vec<u8>), LeaseRef> {
        let mut out = BTreeMap::new();
        let mut identity = [0u8; MAX_IDENTITY];
        for row in self.rows.values() {
            let len = row.client().identity(&mut identity);
            let entry = (row.scope, identity[..len].to_vec());
            if out.contains_key(&entry) {
                continue;
            }
            if let Some((vrf, addr)) = self.best(row.scope, &identity[..len], None, &[], None) {
                out.insert(entry, LeaseRef { vrf, addr });
            }
        }
        out
    }

    /// The rows in each binding state, for the lazy gauge `tenko_dhcp_leases{state}`.
    pub fn counts_by_state(&self) -> [(BindingState, usize); 7] {
        let mut counts = [
            (BindingState::Free, 0),
            (BindingState::Active, 0),
            (BindingState::Expired, 0),
            (BindingState::Released, 0),
            (BindingState::Abandoned, 0),
            (BindingState::Reset, 0),
            (BindingState::Backup, 0),
        ];
        for row in self.rows.values() {
            if let Some(slot) = counts.iter_mut().find(|(state, _)| *state == row.state) {
                slot.1 += 1;
            }
        }
        counts
    }

    /// The rows whose state ends at or before `now` and that expiry moves on: active
    /// bindings past their end, abandoned addresses past their hold.
    pub fn due(&self, now: Timestamp) -> Vec<(VrfId, Ipv4Addr)> {
        let mut due: Vec<_> = self
            .rows
            .iter()
            .filter(|(_, row)| {
                matches!(row.state, BindingState::Active | BindingState::Abandoned)
                    && row.ends <= now
            })
            .map(|(key, _)| *key)
            .collect();
        due.sort_unstable();
        due
    }

    /// Takes a committed row written at `revision` (`Revision::ZERO` when unknown) and
    /// returns whether it replaced or added a row. The held row stays when it was written
    /// at a later revision (both known), or when its `cltt` is later.
    pub fn apply_at(&mut self, lease: Lease, revision: Revision) -> bool {
        let key = (lease.vrf, lease.addr);
        if let Some(held) = self.rows.get(&key) {
            let newer_held = if held.revision != Revision::ZERO && revision != Revision::ZERO {
                held.revision > revision
            } else {
                held.cltt > lease.cltt
            };
            if newer_held {
                return false;
            }
        }
        let scope = lease.scope;
        let mut identity = [0u8; MAX_IDENTITY];
        let len = identity_of(&lease, &mut identity);
        let counted = (lease.state == BindingState::Active)
            .then(|| super::client_mac(&lease.client))
            .flatten();
        if lease.adopted.is_some() {
            self.adopted.insert(key);
        } else if !self.adopted.is_empty() {
            self.adopted.remove(&key);
        }
        let row = Row::new(&lease, revision, &mut self.scratch);
        drop(lease);
        let previous = self.rows.insert(key, row);
        if revision > self.revision {
            self.revision = revision;
        }
        if let Some(mac) = counted {
            self.count_mac(scope, mac, true);
        }
        if let Some(previous) = &previous {
            self.uncount(previous);
        }
        if let Some(previous) = previous {
            let mut held_identity = [0u8; MAX_IDENTITY];
            let held_len = previous.client().identity(&mut held_identity);
            if previous.scope != scope || held_identity[..held_len] != identity[..len] {
                self.detach(previous.scope, &held_identity[..held_len], key);
            }
        }
        self.attach(scope, &identity[..len], key);
        true
    }

    /// Removes the row of an address; returns it.
    pub fn take(&mut self, vrf: VrfId, addr: Ipv4Addr) -> Option<Lease> {
        let row = self.rows.remove(&(vrf, addr))?;
        self.uncount(&row);
        self.adopted.remove(&(vrf, addr));
        let mut identity = [0u8; MAX_IDENTITY];
        let len = row.client().identity(&mut identity);
        self.detach(row.scope, &identity[..len], (vrf, addr));
        Some(row.to_lease(vrf, addr))
    }

    /// Counts an active row of `mac` in `scope` in or out.
    fn count_mac(&mut self, scope: PrefixId, mac: [u8; 6], add: bool) {
        let hash = self.hasher.hash_one((scope, b'm', mac));
        if add {
            *self.macs.entry(hash).or_default() += 1;
        } else if let Some(count) = self.macs.get_mut(&hash) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.macs.remove(&hash);
            }
        }
    }

    /// Counts a row that leaves the table out of the MAC counts.
    fn uncount(&mut self, row: &Row) {
        if row.state == BindingState::Active
            && let Some(mac) = row.client().mac_for_limits()
        {
            self.count_mac(row.scope, mac, false);
        }
    }

    fn client_hash(&self, scope: PrefixId, identity: &[u8]) -> u64 {
        self.hasher.hash_one((scope, identity))
    }

    fn attach(&mut self, scope: PrefixId, identity: &[u8], key: Key) {
        let hash = self.client_hash(scope, identity);
        match self.clients.get_mut(&hash) {
            None => {
                self.clients.insert(hash, Keys::One(key));
            }
            Some(keys) if keys.as_slice().contains(&key) => {}
            Some(keys) => {
                let grown: Box<[Key]> = keys
                    .as_slice()
                    .iter()
                    .copied()
                    .chain(std::iter::once(key))
                    .collect();
                *keys = Keys::Many(grown);
            }
        }
    }

    fn detach(&mut self, scope: PrefixId, identity: &[u8], key: Key) {
        let hash = self.client_hash(scope, identity);
        let Some(keys) = self.clients.get_mut(&hash) else {
            return;
        };
        let left: Vec<Key> = keys
            .as_slice()
            .iter()
            .copied()
            .filter(|held| *held != key)
            .collect();
        match left.as_slice() {
            [] => {
                self.clients.remove(&hash);
            }
            [one] => *keys = Keys::One(*one),
            _ => *keys = Keys::Many(left.into_boxed_slice()),
        }
    }

    /// The client's lease in `scope`: its active row, then the latest `cltt`, then the highest
    /// address, among its rows other than `skip`, with the rows at `ended` read as ended,
    /// and `extra` (a key, whether its row is active, and the `cltt` of a row about to be
    /// written there). The rank reads only the rows, never the clock, so every node builds
    /// the same index. Does not allocate.
    fn best(
        &self,
        scope: PrefixId,
        identity: &[u8],
        skip: Option<Key>,
        ended: &[Key],
        extra: Option<(Key, bool, Timestamp)>,
    ) -> Option<Key> {
        let mut best: Option<((bool, Timestamp, Ipv4Addr), Key)> = None;
        let mut consider = |key: Key, active: bool, cltt: Timestamp| {
            let rank = (active, cltt, key.1);
            if best.is_none_or(|(held, _)| rank > held) {
                best = Some((rank, key));
            }
        };
        let keys = self
            .clients
            .get(&self.client_hash(scope, identity))
            .map_or(&[][..], Keys::as_slice);
        for key in keys {
            if Some(*key) == skip {
                continue;
            }
            if let Some(row) = self.rows.get(key)
                && row.scope == scope
                && row.client().is(identity)
            {
                let active = row.state == BindingState::Active && !ended.contains(key);
                consider(*key, active, row.cltt);
            }
        }
        if let Some((key, active, cltt)) = extra {
            consider(key, active, cltt);
        }
        best.map(|(_, key)| key)
    }

    /// The client's active rows in `scope`, other than the one at `skip`.
    pub fn active_rows(
        &self,
        scope: PrefixId,
        identity: &[u8],
        skip: (VrfId, Ipv4Addr),
    ) -> Vec<Lease> {
        self.clients
            .get(&self.client_hash(scope, identity))
            .map_or(&[][..], Keys::as_slice)
            .iter()
            .filter(|key| **key != skip)
            .filter_map(|key| {
                let row = self.rows.get(key)?;
                (row.scope == scope
                    && row.state == BindingState::Active
                    && row.client().is(identity))
                .then(|| row.to_lease(key.0, key.1))
            })
            .collect()
    }

    /// Whether the row at `at` is active. The stored entry of a client whose index names
    /// no active row may be stale (the sweep and an operator's release end a row without
    /// writing the index), so a change writes it even when the table's choice stays.
    fn is_active(&self, at: Option<(VrfId, Ipv4Addr)>) -> bool {
        at.and_then(|at| self.rows.get(&at))
            .is_some_and(|row| row.state == BindingState::Active)
    }

    /// The entries of the client index that applying `lease` in place of the row held at
    /// its address would change: the new client's entry when it moves, and the previous
    /// holder's when another client held the address, with the rows at `ended` ending in
    /// the same batch. The batch of a lease change writes exactly these
    /// (`dhcp.leases.by_client`).
    pub fn index_after(&self, lease: &Lease, ended: &[(VrfId, Ipv4Addr)]) -> Vec<IndexUpdate> {
        let key = (lease.vrf, lease.addr);
        let mut out = Vec::new();
        let identity = lease.client.identity();
        let current = self.best(lease.scope, &identity, None, &[], None);
        let extra = (key, lease.state == BindingState::Active, lease.cltt);
        let best = self.best(lease.scope, &identity, Some(key), ended, Some(extra));
        if best != current || !self.is_active(current) {
            out.push(IndexUpdate {
                scope: lease.scope,
                identity: identity.clone(),
                target: best.map(|(vrf, addr)| LeaseRef { vrf, addr }),
            });
        }
        if let Some(previous) = self.rows.get(&key) {
            let mut held = [0u8; MAX_IDENTITY];
            let held_len = previous.client().identity(&mut held);
            let held_identity = &held[..held_len];
            if previous.scope != lease.scope || held_identity != identity.as_slice() {
                let current = self.best(previous.scope, held_identity, None, &[], None);
                let best = self.best(previous.scope, held_identity, Some(key), &[], None);
                if best != current || !self.is_active(current) {
                    out.push(IndexUpdate {
                        scope: previous.scope,
                        identity: held_identity.to_vec(),
                        target: best.map(|(vrf, addr)| LeaseRef { vrf, addr }),
                    });
                }
            }
        }
        out
    }
}

impl LeaseTable for LeaseIndex {
    fn get(&self, vrf: VrfId, addr: Ipv4Addr) -> Option<LeaseView<'_>> {
        self.rows.get(&(vrf, addr)).map(|row| row.view(vrf, addr))
    }

    fn by_client(&self, scope: PrefixId, identity: &[u8]) -> Option<LeaseView<'_>> {
        let (vrf, addr) = self.best(scope, identity, None, &[], None)?;
        self.get(vrf, addr)
    }

    fn lease(&self, vrf: VrfId, addr: Ipv4Addr) -> Option<Lease> {
        self.rows
            .get(&(vrf, addr))
            .map(|row| row.to_lease(vrf, addr))
    }

    fn apply(&mut self, lease: Lease) {
        self.apply_at(lease, Revision::ZERO);
    }

    fn remove(&mut self, vrf: VrfId, addr: Ipv4Addr) {
        self.take(vrf, addr);
    }

    fn len(&self) -> usize {
        self.rows.len()
    }

    fn mac_bindings(&self, scope: PrefixId, mac: [u8; 6]) -> usize {
        self.macs
            .get(&self.hasher.hash_one((scope, b'm', mac)))
            .map_or(0, |count| *count as usize)
    }

    fn adopted_row(
        &self,
        scope: PrefixId,
        key: &[u8],
        at: Option<Ipv4Addr>,
        now: Timestamp,
    ) -> Option<LeaseView<'_>> {
        // Nothing to probe on a node without adopted rows: the miss of a new client.
        if self.adopted.is_empty() || 2 + key.len() > MAX_IDENTITY {
            return None;
        }
        let mut best = None;
        let mut probe = [0u8; MAX_IDENTITY];
        // At most three probes of the client index, one per stored form of the key.
        for form in super::ADOPTED_FORMS {
            let len = 2 + key.len();
            probe[..2].copy_from_slice(&form);
            probe[2..len].copy_from_slice(key);
            let Some(keys) = self.clients.get(&self.client_hash(scope, &probe[..len])) else {
                continue;
            };
            for held in keys.as_slice() {
                let Some(row) = self.rows.get(held) else {
                    continue;
                };
                if !self.adopted.contains(held)
                    || row.scope != scope
                    || row.state != BindingState::Active
                    || !row.client().is(&probe[..len])
                {
                    continue;
                }
                let bound = row.ends > super::batch::reuse_now(now, row.cltt);
                let rank = super::adopted_rank(bound, held.1, at, row.cltt);
                if best.is_none_or(|(top, _)| rank > top) {
                    best = Some((rank, *held));
                }
            }
        }
        let (_, (vrf, addr)) = best?;
        self.get(vrf, addr)
    }
}

#[derive(Debug, Default)]
struct SharedInner {
    table: RwLock<LeaseIndex>,
    advanced: Notify,
}

/// The lease table shared by the workers (readers), the committer and the feed (writers).
#[derive(Debug, Clone, Default)]
pub struct SharedLeases(Arc<SharedInner>);

impl SharedLeases {
    /// A handle on `table`.
    pub fn new(table: LeaseIndex) -> Self {
        Self(Arc::new(SharedInner {
            table: RwLock::new(table),
            advanced: Notify::new(),
        }))
    }

    /// A read guard: the DORA path's lookups. Does not allocate.
    pub fn read(&self) -> RwLockReadGuard<'_, LeaseIndex> {
        self.0.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// A write guard. Waiters on a revision are told when it is dropped through
    /// [`SharedLeases::changed`]; writers call it after a commit or a delta.
    pub fn write(&self) -> RwLockWriteGuard<'_, LeaseIndex> {
        self.0.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the waiters of [`SharedLeases::wait_for`].
    pub fn changed(&self) {
        self.0.advanced.notify_waiters();
    }

    /// Applies a committed row at its revision and wakes the waiters.
    pub fn apply_at(&self, lease: Lease, revision: Revision) -> bool {
        let applied = self.write().apply_at(lease, revision);
        self.changed();
        applied
    }

    /// Replaces the whole table, as a reset of the feed does: the new one is built aside.
    pub fn install(&self, table: LeaseIndex) {
        *self.write() = table;
        self.changed();
    }

    /// The table's revision.
    pub fn revision(&self) -> Revision {
        self.read().revision()
    }

    /// Waits until the table holds `revision`, at most `bound`; returns whether it does.
    pub async fn wait_for(&self, revision: Revision, bound: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            let notified = self.0.advanced.notified();
            if self.revision() >= revision {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.revision() >= revision;
            }
        }
    }
}
