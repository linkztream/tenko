//! The store contract (plan section 2.4, ADR 0002, ADR 0011).
//!
//! A write is a [`WriteBatch`]: physical mutations with preconditions and audit drafts,
//! computed by the proposer from a [`ReadView`] and checked deterministically at apply.
//! Domain logic never runs inside the store, so replicas of different versions apply a
//! batch identically (OPS-08).
//!
//! Every [`Store`] implementation upholds these invariants, and
//! the conformance suite (`tenko_store::testing`, feature `testing`) checks them:
//!
//! 1. **Atomic batches, one revision each.** A batch either applies completely or not at
//!    all, and an applied batch increments the store-wide [`Revision`] by exactly one. A
//!    failed batch (preconditions, idempotency, validation) changes nothing, consumes no
//!    revision and no audit sequence number.
//! 2. **Preconditions at apply.** [`Precondition::Version`] compares the revision of the
//!    key's current value (`None`: the key must be absent); [`Precondition::Counter`]
//!    compares a counter (absent counters are 0). All failures are reported together in
//!    [`StoreError::PreconditionFailed`].
//! 3. **Idempotency.** A batch with an idempotency key is recorded under
//!    (`Principal::subject`, key). Proposing a batch with the same fingerprint again
//!    returns the first [`Committed`] with `replayed: true` and applies nothing; a different
//!    batch under the same key fails with [`StoreError::IdempotencyMismatch`]. The
//!    fingerprint covers principal, key, preconditions, mutations and audit drafts, not
//!    `proposed_at` or `request`. Only committed batches record their key.
//! 4. **Audit chain.** The drafts of a batch become `AuditRecord`s at apply, with
//!    gap-free sequence numbers from 1, `at = proposed_at`, the batch's principal and
//!    request, linked and sealed with SHA-256 (see `tenko_core::audit`), stored in
//!    [`tables::AUDIT`] in the same atomic step. [`Committed::audit`] lists their numbers.
//! 5. **Journal and watch.** Every applied batch appends a [`ChangeSet`] (the changed keys
//!    of user tables plus the new `sys.audit` rows) to [`tables::JOURNAL`]. [`Store::watch`]
//!    replays it and then follows live commits, in revision order.
//! 6. **Derived indexes** are built aside from a read view, installed atomically and then
//!    kept current by [`DerivedIndex::apply`] in revision order, on the apply path, before
//!    `propose` returns on the proposing node.
//! 7. **Validation before the log** ([`WriteBatch::validate`]): size limit, no writes to
//!    reserved tables, and no plaintext in secret-bearing tables (NEVER-01).

use std::{
    any::Any,
    collections::BTreeSet,
    fmt,
    ops::{Bound, RangeBounds},
    sync::Arc,
};

use bytes::Bytes;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tenko_core::{
    Anchors, AuditSeq, Coded, CounterKey, IdempotencyKey, NodeId, ObjectRef, Principal, RequestCtx,
    RequestId, Revision, SystemComponent, TableName, Timestamp, UserId,
    audit::{AuditDraft, Digest},
    codec::{CodecError, KeyCodec, KeyError, canonical_sha256, prefix_successor},
    secret::VaultEnvelope,
    table::TableDef,
};

/// Tables the store maintains itself. Batches may read them but never write them.
pub mod tables {
    use tenko_core::{AuditSeq, Revision, TableName, audit::AuditRecord, table::TableDef};

    use super::ChangeSet;

    /// Sealed audit records by sequence number.
    pub const AUDIT: TableDef<AuditSeq, AuditRecord> = TableDef::new("sys.audit");
    /// Change sets by revision; feeds `watch` and SSE replay (ADR 0008).
    pub const JOURNAL: TableDef<Revision, ChangeSet> = TableDef::new("sys.journal");
    /// Counters (`Mutation::Bump`): key is the encoded `CounterKey`, value a big-endian
    /// `u64`.
    pub const COUNTERS: TableName = TableName::from_static("sys.counters");
    /// Idempotency records by principal subject and key.
    pub const IDEMPOTENCY: TableName = TableName::from_static("sys.idempotency");

    /// Whether batches are forbidden to write the table.
    pub fn is_reserved(table: &TableName) -> bool {
        [AUDIT.name(), JOURNAL.name(), &COUNTERS, &IDEMPOTENCY].contains(&table)
    }
}

/// A precondition, checked deterministically when the batch applies.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Precondition {
    /// The key's current value was written at `expect`; `None` means the key is absent.
    Version {
        /// The table.
        table: TableName,
        /// The encoded key.
        key: Bytes,
        /// The expected revision of the current value.
        expect: Option<Revision>,
    },
    /// The counter has the expected value (absent counters are 0).
    Counter {
        /// The counter.
        counter: CounterKey,
        /// The expected value.
        expect: u64,
    },
}

/// A physical change.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Mutation {
    /// Inserts or replaces a value.
    Put {
        /// The table.
        table: TableName,
        /// The encoded key.
        key: Bytes,
        /// The encoded value.
        value: Bytes,
    },
    /// Removes a value; removing an absent key is a no-op.
    Delete {
        /// The table.
        table: TableName,
        /// The encoded key.
        key: Bytes,
    },
    /// Increments a counter by one.
    Bump {
        /// The counter.
        counter: CounterKey,
    },
}

/// What a sign-in's batch holds, for the disk guard below its margin
/// (`docs/cluster.md` section 12.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignIn {
    /// The writes of a completed sign-in (or of its password step): only valid credentials
    /// reach them.
    Completed,
    /// The writes of a failed sign-in: its record, a lock, an alarm; with the existing account
    /// it tried, which is never its principal (the audit chain records who wrote).
    Failed(Option<UserId>),
    /// The one write that disables an account ([`WriteBatch::mark_access_removal`]): below the
    /// margin it passes down to the floor when it is small and deletes nothing. Never forwarded.
    Removal,
}

/// A set of mutations that applies atomically with one revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteBatch {
    /// Who writes (mandatory, NEVER-03).
    pub principal: Principal,
    /// The proposer's clock; apply never reads the replica's clock.
    pub proposed_at: Timestamp,
    /// The request that produced the batch.
    #[serde(default)]
    pub request: Option<RequestId>,
    /// Idempotency key (API-04).
    #[serde(default)]
    pub idempotency: Option<IdempotencyKey>,
    /// Checked at apply; any failure rejects the whole batch.
    #[serde(default)]
    pub preconditions: Vec<Precondition>,
    /// Applied in order; a later mutation of the same key wins.
    #[serde(default)]
    pub mutations: Vec<Mutation>,
    /// Sealed into the audit chain at apply (IAM-18).
    #[serde(default)]
    pub audit: Vec<AuditDraft>,
    /// Set by [`WriteBatch::completed_sign_in`] and [`WriteBatch::failed_sign_in`], and on
    /// the leader from a follower's forward. Never encoded, so never in the Raft log: a batch
    /// read back from the log has none, and a forward carries it beside the batch.
    #[serde(skip)]
    pub(crate) sign_in: Option<SignIn>,
}

impl WriteBatch {
    /// An empty batch.
    pub fn new(principal: Principal, proposed_at: Timestamp) -> Self {
        Self {
            principal,
            proposed_at,
            request: None,
            idempotency: None,
            preconditions: Vec::new(),
            mutations: Vec::new(),
            audit: Vec::new(),
            sign_in: None,
        }
    }

    /// An empty batch for the writes of `user`'s completed sign-in, written by the sign-in
    /// on the account's behalf: below the store's margin it passes within the budget only
    /// valid credentials reach, and within the account's share of it.
    pub fn completed_sign_in(user: UserId, proposed_at: Timestamp) -> Self {
        let principal = Principal::System {
            component: SystemComponent::Auth,
            on_behalf_of: Some(user),
        };
        Self {
            sign_in: Some(SignIn::Completed),
            ..Self::new(principal, proposed_at)
        }
    }

    /// An empty batch for the writes of a failed sign-in that tried `account`, if it exists:
    /// below the store's margin it passes within the small budget of failures, and only
    /// while the account's share of the completed budget has room.
    pub fn failed_sign_in(
        principal: Principal,
        account: Option<UserId>,
        proposed_at: Timestamp,
    ) -> Self {
        Self {
            sign_in: Some(SignIn::Failed(account)),
            ..Self::new(principal, proposed_at)
        }
    }

    /// Marks the batch as the write that disables an account, so that it passes the disk guard
    /// below the margin while it holds at most 4 KiB, no delete and one small audit draft.
    pub fn mark_access_removal(&mut self) -> &mut Self {
        self.sign_in = Some(SignIn::Removal);
        self
    }

    /// The sign-in the batch was made for, if any.
    pub fn sign_in(&self) -> Option<SignIn> {
        self.sign_in
    }

    /// An empty batch carrying the principal, time, request id and idempotency key of a
    /// request.
    pub fn for_request(ctx: &RequestCtx) -> Self {
        Self {
            request: Some(ctx.request),
            idempotency: ctx.idempotency.clone(),
            ..Self::new(ctx.principal.clone(), ctx.now)
        }
    }

    /// Adds a `Put`.
    pub fn put(
        &mut self,
        table: TableName,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
    ) -> &mut Self {
        self.mutations.push(Mutation::Put {
            table,
            key: key.into(),
            value: value.into(),
        });
        self
    }

    /// Adds a `Delete`.
    pub fn delete(&mut self, table: TableName, key: impl Into<Bytes>) -> &mut Self {
        self.mutations.push(Mutation::Delete {
            table,
            key: key.into(),
        });
        self
    }

    /// Adds a `Bump`.
    pub fn bump(&mut self, counter: CounterKey) -> &mut Self {
        self.mutations.push(Mutation::Bump { counter });
        self
    }

    /// Adds a version precondition (`None`: the key must be absent).
    pub fn expect_version(
        &mut self,
        table: TableName,
        key: impl Into<Bytes>,
        expect: Option<Revision>,
    ) -> &mut Self {
        self.preconditions.push(Precondition::Version {
            table,
            key: key.into(),
            expect,
        });
        self
    }

    /// Adds a counter precondition.
    pub fn expect_counter(&mut self, counter: CounterKey, expect: u64) -> &mut Self {
        self.preconditions
            .push(Precondition::Counter { counter, expect });
        self
    }

    /// Adds an audit draft.
    pub fn audit(&mut self, draft: AuditDraft) -> &mut Self {
        self.audit.push(draft);
        self
    }

    /// Adds a typed `Put`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Codec`] if the value cannot be encoded.
    pub fn put_typed<K: KeyCodec, V: Serialize + DeserializeOwned>(
        &mut self,
        table: &TableDef<K, V>,
        key: &K,
        value: &V,
    ) -> Result<&mut Self, StoreError> {
        let value = table.encode(value)?;
        Ok(self.put(table.name().clone(), table.key(key), value))
    }

    /// Adds a typed `Delete`.
    pub fn delete_typed<K: KeyCodec, V: Serialize + DeserializeOwned>(
        &mut self,
        table: &TableDef<K, V>,
        key: &K,
    ) -> &mut Self {
        self.delete(table.name().clone(), table.key(key))
    }

    /// Adds a typed version precondition.
    pub fn expect_typed<K: KeyCodec, V: Serialize + DeserializeOwned>(
        &mut self,
        table: &TableDef<K, V>,
        key: &K,
        expect: Option<Revision>,
    ) -> &mut Self {
        self.expect_version(table.name().clone(), table.key(key), expect)
    }

    /// Whether the batch has no preconditions, mutations or audit drafts.
    pub fn is_empty(&self) -> bool {
        self.preconditions.is_empty() && self.mutations.is_empty() && self.audit.is_empty()
    }

    /// Payload size used for the batch limit: table names, keys and values of mutations
    /// and preconditions, plus the encoded audit drafts.
    pub fn payload_size(&self) -> usize {
        let mutations: usize = self
            .mutations
            .iter()
            .map(|m| match m {
                Mutation::Put { table, key, value } => {
                    table.as_str().len() + key.len() + value.len()
                }
                Mutation::Delete { table, key } => table.as_str().len() + key.len(),
                Mutation::Bump { counter } => {
                    counter.name().as_str().len() + counter.qualifier().len()
                }
            })
            .sum();
        let preconditions: usize = self
            .preconditions
            .iter()
            .map(|p| match p {
                Precondition::Version { table, key, .. } => table.as_str().len() + key.len() + 8,
                Precondition::Counter { counter, .. } => {
                    counter.name().as_str().len() + counter.qualifier().len() + 8
                }
            })
            .sum();
        let audit = tenko_core::codec::to_cbor(&self.audit).map_or(0, |bytes| bytes.len());
        mutations + preconditions + audit
    }

    /// The idempotency fingerprint: SHA-256 over the canonical CBOR of the principal, the
    /// idempotency key, the preconditions, the mutations and the audit drafts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Codec`] if the batch cannot be encoded.
    pub fn fingerprint(&self) -> Result<Digest, StoreError> {
        #[derive(Serialize)]
        struct Fingerprinted<'a> {
            principal: &'a Principal,
            idempotency: &'a Option<IdempotencyKey>,
            preconditions: &'a [Precondition],
            mutations: &'a [Mutation],
            audit: &'a [AuditDraft],
        }
        Ok(Digest(canonical_sha256(&Fingerprinted {
            principal: &self.principal,
            idempotency: &self.idempotency,
            preconditions: &self.preconditions,
            mutations: &self.mutations,
            audit: &self.audit,
        })?))
    }

    /// The validation every store runs before a batch enters the log: the size limit,
    /// no writes to [reserved tables](tables::is_reserved), and only
    /// [vault envelopes](VaultEnvelope) in secret-bearing tables (NEVER-01).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::BatchTooLarge`], [`StoreError::ReservedTable`] or
    /// [`StoreError::PlaintextSecret`].
    pub fn validate(&self, max_batch_bytes: usize) -> Result<(), StoreError> {
        let size = self.payload_size();
        if size > max_batch_bytes {
            return Err(StoreError::BatchTooLarge {
                size,
                limit: max_batch_bytes,
            });
        }
        for mutation in &self.mutations {
            let table = match mutation {
                Mutation::Put { table, .. } | Mutation::Delete { table, .. } => table,
                Mutation::Bump { .. } => continue,
            };
            if tables::is_reserved(table) {
                return Err(StoreError::ReservedTable {
                    table: table.clone(),
                });
            }
            if let Mutation::Put { table, value, .. } = mutation
                && table.is_secret_bearing()
                && !VaultEnvelope::is_envelope(value)
            {
                return Err(StoreError::PlaintextSecret {
                    table: table.clone(),
                });
            }
        }
        Ok(())
    }
}

/// The result of an applied batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Committed {
    /// The batch's revision.
    pub revision: Revision,
    /// Sequence numbers of the batch's audit records, in draft order.
    pub audit: Vec<AuditSeq>,
    /// `true` when an earlier commit was returned for a repeated idempotency key.
    pub replayed: bool,
}

/// A precondition that did not hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailedPrecondition {
    /// A version precondition.
    Version {
        /// The table.
        table: TableName,
        /// The encoded key.
        key: Bytes,
        /// What the batch expected.
        expected: Option<Revision>,
        /// The revision of the current value (`None`: absent).
        actual: Option<Revision>,
    },
    /// A counter precondition.
    Counter {
        /// The counter.
        counter: CounterKey,
        /// What the batch expected.
        expected: u64,
        /// The current value.
        actual: u64,
    },
}

/// How fresh a read view must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadConsistency {
    /// Whatever this node has applied.
    Local,
    /// At least this revision (read-your-writes); waits for the node to catch up, then
    /// fails with [`StoreError::Timeout`].
    AtLeast(Revision),
    /// Everything committed before the call (asks the leader for its commit index).
    Linearizable,
}

/// A value with the revision of the batch that wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Versioned {
    /// The encoded value.
    pub value: Bytes,
    /// The revision that wrote it.
    pub revision: Revision,
}

/// A range of encoded keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyRange {
    /// Lower bound.
    pub start: Bound<Bytes>,
    /// Upper bound.
    pub end: Bound<Bytes>,
}

impl KeyRange {
    /// Every key.
    pub fn all() -> Self {
        Self {
            start: Bound::Unbounded,
            end: Bound::Unbounded,
        }
    }

    /// Every key that starts with `prefix` (for composite keys, an encoded leading
    /// component such as `encode_key(&(vrf,))`).
    pub fn prefix(prefix: impl Into<Bytes>) -> Self {
        let prefix = prefix.into();
        let end = prefix_successor(&prefix)
            .map_or(Bound::Unbounded, |end| Bound::Excluded(Bytes::from(end)));
        Self {
            start: Bound::Included(prefix),
            end,
        }
    }

    /// Keys from `start` (inclusive) to `end` (exclusive).
    pub fn between(start: impl Into<Bytes>, end: impl Into<Bytes>) -> Self {
        Self {
            start: Bound::Included(start.into()),
            end: Bound::Excluded(end.into()),
        }
    }

    /// Keys after `key` (exclusive), within the same range: the next page of a forward
    /// scan.
    ///
    /// The result never admits a key the range did not admit before: a `key` below the
    /// range's start keeps the start, and a `key` at or beyond its end gives an empty
    /// range ([`is_empty`](Self::is_empty)).
    #[must_use]
    pub fn after(mut self, key: impl Into<Bytes>) -> Self {
        let key = key.into();
        let narrows = match &self.start {
            Bound::Included(start) => key >= *start,
            Bound::Excluded(start) => key > *start,
            Bound::Unbounded => true,
        };
        if narrows {
            self.start = Bound::Excluded(key);
        }
        self
    }

    /// Keys before `key` (exclusive), within the same range: the next page of a reverse
    /// scan.
    ///
    /// The result never admits a key the range did not admit before: a `key` above the
    /// range's end keeps the end, and a `key` at or below its start gives an empty range
    /// ([`is_empty`](Self::is_empty)).
    #[must_use]
    pub fn before(mut self, key: impl Into<Bytes>) -> Self {
        let key = key.into();
        let narrows = match &self.end {
            Bound::Included(end) => key <= *end,
            Bound::Excluded(end) => key < *end,
            Bound::Unbounded => true,
        };
        if narrows {
            self.end = Bound::Excluded(key);
        }
        self
    }

    /// Whether `key` lies in the range.
    pub fn contains(&self, key: &[u8]) -> bool {
        let after_start = match &self.start {
            Bound::Included(start) => key >= &start[..],
            Bound::Excluded(start) => key > &start[..],
            Bound::Unbounded => true,
        };
        let before_end = match &self.end {
            Bound::Included(end) => key <= &end[..],
            Bound::Excluded(end) => key < &end[..],
            Bound::Unbounded => true,
        };
        after_start && before_end
    }

    /// Whether no key can lie in the range (inverted or empty bounds).
    pub fn is_empty(&self) -> bool {
        match (&self.start, &self.end) {
            (Bound::Unbounded, _) | (_, Bound::Unbounded) => false,
            (Bound::Included(start), Bound::Included(end)) => start > end,
            (Bound::Included(start) | Bound::Excluded(start), Bound::Excluded(end))
            | (Bound::Excluded(start), Bound::Included(end)) => start >= end,
        }
    }
}

impl RangeBounds<Bytes> for KeyRange {
    fn start_bound(&self) -> Bound<&Bytes> {
        self.start.as_ref()
    }
    fn end_bound(&self) -> Bound<&Bytes> {
        self.end.as_ref()
    }
}

/// A consistent snapshot of the store at one revision (an MVCC read transaction).
pub trait ReadView: Send + Sync {
    /// The revision the view reads at.
    fn revision(&self) -> Revision;

    /// The current value of a key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Storage`] on storage failure.
    fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError>;

    /// Up to `limit` entries in key order (descending when `reverse`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Storage`] on storage failure.
    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(Bytes, Versioned)>, StoreError>;

    /// The value of a counter (0 if never bumped).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Storage`] on storage failure.
    fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError>;
}

/// Typed access through a [`TableDef`]; implemented for every [`ReadView`].
pub trait ReadViewExt: ReadView {
    /// Reads and decodes one value with its revision.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Codec`] if the stored value does not decode, or a storage
    /// error.
    fn get_typed<K: KeyCodec, V: Serialize + DeserializeOwned>(
        &self,
        table: &TableDef<K, V>,
        key: &K,
    ) -> Result<Option<(V, Revision)>, StoreError> {
        self.get(table.name(), &table.key(key))?
            .map(|versioned| Ok((table.decode(&versioned.value)?, versioned.revision)))
            .transpose()
    }

    /// Scans and decodes a range of a table.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Codec`] if a key or value does not decode, or a storage
    /// error.
    fn scan_typed<K: KeyCodec, V: Serialize + DeserializeOwned>(
        &self,
        table: &TableDef<K, V>,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(K, V, Revision)>, StoreError> {
        self.scan(table.name(), range, limit, reverse)?
            .into_iter()
            .map(|(key, versioned)| {
                Ok((
                    table.decode_key(&key)?,
                    table.decode(&versioned.value)?,
                    versioned.revision,
                ))
            })
            .collect()
    }
}

impl<T: ReadView + ?Sized> ReadViewExt for T {}

/// One changed key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Change {
    /// The table.
    pub table: TableName,
    /// The encoded key.
    pub key: Bytes,
    /// Whether the key was removed (otherwise it was written).
    pub deleted: bool,
}

/// The journal entry of one applied batch.
///
/// `changes` lists every changed key of user tables and the new `sys.audit` rows, once
/// each, sorted by table and key. Counters, the journal itself and idempotency records are
/// not listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSet {
    /// The batch's revision.
    pub revision: Revision,
    /// Who wrote it.
    pub principal: Principal,
    /// The proposer's time.
    pub at: Timestamp,
    /// The changed keys.
    pub changes: Vec<Change>,
}

/// Which changes a watcher or an index receives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchFilter {
    all: bool,
    tables: BTreeSet<TableName>,
    namespaces: BTreeSet<String>,
}

impl WatchFilter {
    /// Every change set, including those without changes.
    pub fn all() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    /// Changes in the given tables.
    pub fn tables(tables: impl IntoIterator<Item = TableName>) -> Self {
        Self {
            tables: tables.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Changes in tables of the given namespaces (`ipam`, `jobs`, `sys`, ...).
    pub fn namespaces<S: Into<String>>(namespaces: impl IntoIterator<Item = S>) -> Self {
        Self {
            namespaces: namespaces.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Adds a table.
    #[must_use]
    pub fn with_table(mut self, table: TableName) -> Self {
        self.tables.insert(table);
        self
    }

    /// Whether changes of `table` pass.
    pub fn matches(&self, table: &TableName) -> bool {
        self.all || self.tables.contains(table) || self.namespaces.contains(table.namespace())
    }

    /// The part of a change set that passes: `None` when nothing passes. With
    /// [`WatchFilter::all`] every change set passes unchanged.
    pub fn apply(&self, changes: &ChangeSet) -> Option<ChangeSet> {
        if self.all {
            return Some(changes.clone());
        }
        let kept: Vec<Change> = changes
            .changes
            .iter()
            .filter(|change| self.matches(&change.table))
            .cloned()
            .collect();
        (!kept.is_empty()).then(|| ChangeSet {
            changes: kept,
            ..changes.clone()
        })
    }
}

/// A watch stream ended because the consumer cannot continue from where it is; the
/// client reloads its state (SSE `reset`, ADR 0008).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WatchError {
    /// The consumer fell further behind the live revision than the store buffers.
    #[error("watcher lagged behind after revision {last}")]
    Lagged {
        /// The last revision delivered to the consumer.
        last: Revision,
    },
    /// The journal no longer holds the revisions the consumer needs.
    #[error("journal compacted; the oldest retained revision is {oldest}")]
    Compacted {
        /// The oldest revision still in the journal.
        oldest: Revision,
    },
}

impl Coded for WatchError {
    fn code(&self) -> &'static str {
        match self {
            WatchError::Lagged { .. } => "sys.store.watch_lagged",
            WatchError::Compacted { .. } => "sys.store.compacted",
        }
    }
    fn http_status(&self) -> u16 {
        410
    }
}

/// Change sets in revision order; ends after an error.
pub type ChangeStream = BoxStream<'static, Result<ChangeSet, WatchError>>;

/// A built index image, handed from [`DerivedIndex::build`] to [`DerivedIndex::install`].
pub trait IndexImage: Any + Send + Sync {
    /// The revision of the view the image was built from.
    fn revision(&self) -> Revision;

    /// Approximate memory use in bytes, for status (OPS-20).
    fn memory_bytes(&self) -> usize {
        0
    }
}

/// Recovers the concrete image type inside [`DerivedIndex::install`].
pub fn downcast_image<T: IndexImage>(image: Box<dyn IndexImage>) -> Option<Box<T>> {
    let any: Box<dyn Any + Send + Sync> = image;
    any.downcast::<T>().ok()
}

/// An in-memory structure derived from store tables (a serving index, the prefix tree).
///
/// The store builds a new image aside from a read view (at registration, at start and,
/// for the Raft store, on snapshot install), installs it atomically, so readers never see
/// a cleared index, and then calls [`apply`](DerivedIndex::apply) for every later change set
/// that passes [`filter`](DerivedIndex::filter), in revision order, without gaps.
///
/// `apply` runs on the store's apply path: it must be fast, must not panic and must not
/// call back into the store; it reads the changed values through the view it is given.
pub trait DerivedIndex: Send + Sync + 'static {
    /// A name for status and logs.
    fn name(&self) -> &str {
        std::any::type_name::<Self>()
    }

    /// The tables the index derives from. Defaults to everything.
    fn filter(&self) -> WatchFilter {
        WatchFilter::all()
    }

    /// Builds a complete image from a view. Runs aside, without blocking writers.
    ///
    /// # Errors
    ///
    /// Returns a store error if reading or decoding fails; registration then fails.
    fn build(&self, view: &dyn ReadView) -> Result<Box<dyn IndexImage>, StoreError>;

    /// Replaces the live image atomically (an `arc_swap::ArcSwap` store).
    fn install(&self, image: Box<dyn IndexImage>);

    /// Applies one change set. `view` reads the store at `changes.revision`.
    fn apply(&self, changes: &ChangeSet, view: &dyn ReadView);
}

/// Write coalescing limits of the Raft store (ADR 0002 decision 4, defaults from Spike A).
/// `MemStore` uses only `max_batch_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescerConfig {
    /// Batches per Raft entry.
    pub max_batches_per_entry: usize,
    /// Bytes per Raft entry.
    pub max_entry_bytes: usize,
    /// Entries in flight before proposers wait.
    pub max_inflight_entries: usize,
    /// Payload limit of one batch ([`WriteBatch::payload_size`]); a bulk import splits into
    /// batches below it.
    pub max_batch_bytes: usize,
}

impl Default for CoalescerConfig {
    fn default() -> Self {
        Self {
            max_batches_per_entry: 1_000,
            max_entry_bytes: 8 * 1024 * 1024,
            max_inflight_entries: 4,
            max_batch_bytes: 16 * 1024 * 1024,
        }
    }
}

/// The role of this node in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreRole {
    /// An in-memory store (tests and development).
    Memory,
    /// Raft leader.
    Leader,
    /// Raft follower.
    Follower,
    /// Raft learner (catching up, not voting).
    Learner,
    /// Raft candidate (election in progress).
    Candidate,
    /// Shutting down.
    Shutdown,
}

/// Status of one derived index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexStatus {
    /// The index name.
    pub name: String,
    /// The last revision built or applied.
    pub revision: Revision,
    /// Approximate memory use of the installed image at install time.
    pub memory_bytes: usize,
}

/// Store status for health checks and the dashboard (OPS-20). Cheap to call: sizes are
/// cached values, not computed on demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    /// This node's role.
    pub role: StoreRole,
    /// This node's id (`None` for `MemStore`).
    pub node: Option<NodeId>,
    /// The current leader.
    pub leader: Option<NodeId>,
    /// The last applied revision.
    pub revision: Revision,
    /// Entries this node is behind the leader's commit index (`Some(0)` when current).
    pub lag: Option<u64>,
    /// The last audit sequence number.
    pub audit_head: AuditSeq,
    /// The oldest revision in the journal (`None` while it is empty).
    pub journal_oldest: Option<Revision>,
    /// Change sets in the journal.
    pub journal_len: u64,
    /// Bytes of live keys and values.
    pub data_bytes: u64,
    /// Bytes on disk (`None` for `MemStore`).
    pub disk_bytes: Option<u64>,
    /// Median latency in microseconds of a durable commit on the data directory, measured
    /// by the start-up probe (OPS-19; the store warns above 10 ms). `None` for `MemStore` or
    /// when the probe did not run.
    pub fsync_p50_micros: Option<u64>,
    /// Bytes of the state-machine file alone (`None` for `MemStore`). Compare with
    /// `data_bytes`: a node is re-seeded from a snapshot when the file passes about twice
    /// the live data (ADR 0002).
    #[serde(default)]
    pub sm_file_bytes: Option<u64>,
    /// Registered derived indexes.
    pub indexes: Vec<IndexStatus>,
    /// Whether this member reaches a quorum (OPS-26). Status written before Slice 3 reads
    /// as [`QuorumState::Single`].
    #[serde(default)]
    pub quorum: QuorumState,
    /// The Raft term this member knows (`1` for `MemStore`).
    #[serde(default)]
    pub term: u64,
    /// The members of the cluster with their replication state, filled on the leader only
    /// (empty on a follower and for `MemStore`).
    #[serde(default)]
    pub members: Vec<MemberStatus>,
    /// Set once this member's state machine stopped at a committed entry it cannot apply
    /// ([`APPLY_STOPPED`]): the member serves nothing new until it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<ApplyStopped>,
}

/// Where and why a member's state machine stopped applying the log ([`APPLY_STOPPED`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyStopped {
    /// The index of the log entry it cannot apply.
    pub index: u64,
    /// The term of that entry.
    pub term: u64,
    /// Why, with what the operator does about it.
    pub reason: String,
}

/// Whether a member of the store can reach a quorum (OPS-26, plan section 2.2). The
/// partition layer refuses writes on a member that is not [`QuorumState::Single`] or
/// [`QuorumState::Healthy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QuorumState {
    /// The only voter: never isolated (`MemStore` and a single controller).
    #[default]
    Single,
    /// A leader is known and in contact with a quorum.
    Healthy,
    /// No leader is known; an election is running.
    Electing {
        /// When the member lost its leader.
        since: Timestamp,
    },
    /// No contact with a quorum for longer than `[cluster] isolation_after_ms`; reads serve
    /// the local copy, writes are refused.
    Isolated {
        /// When the member became isolated.
        since: Timestamp,
        /// The last message from a leader (follower) or the last quorum acknowledgment
        /// (leader), if any.
        last_contact: Option<Timestamp>,
        /// The last revision this member applied: the age of its local copy.
        applied: Revision,
    },
    /// Stopped for good by a record of another history of the cluster (the cluster
    /// recovery): reads serve the local copy, writes are refused with the reason's code, the
    /// Raft node no longer elects or replicates. Only an operator lifts it (a restart after
    /// the rejoin or the undo of a forced step).
    Fenced {
        /// When this member stopped writing.
        since: Timestamp,
        /// The last revision this member applied.
        applied: Revision,
        /// Why.
        reason: FenceReason,
    },
}

impl QuorumState {
    /// The state's name on the wire and in events: `single`, `healthy`, `electing`,
    /// `isolated` or `fenced`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Healthy => "healthy",
            Self::Electing { .. } => "electing",
            Self::Isolated { .. } => "isolated",
            Self::Fenced { .. } => "fenced",
        }
    }
}

/// Why a member stopped writing for good ([`QuorumState::Fenced`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceReason {
    /// A newer generation of the cluster superseded this member's history.
    Superseded,
    /// A competing forced generation was seen; an operator chooses which one stays.
    Conflict,
    /// The first start after a forced step found the old cluster alive and did not take
    /// office.
    MajorityAlive,
    /// A leader of another node, above this member's own vote, reached it while it was its
    /// own only voter: its store was started from an older copy.
    Reverted,
    /// A leader sent log entries or a snapshot that differ from what this member holds as
    /// committed.
    Diverged,
    /// A reason this build does not know: as strict as [`FenceReason::Superseded`].
    #[serde(other)]
    Unknown,
}

impl FenceReason {
    /// How strict the fence is: a later fence never weakens an earlier one. Superseded,
    /// reverted, diverged and a reason this build does not know rank above a conflict, which
    /// ranks above a live old majority.
    pub const fn strictness(self) -> u8 {
        match self {
            Self::MajorityAlive => 0,
            Self::Conflict => 1,
            Self::Superseded | Self::Reverted | Self::Diverged | Self::Unknown => 2,
        }
    }

    /// The error code of a write refused for this reason.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Superseded | Self::Unknown => "cluster.superseded",
            Self::Conflict => "cluster.recover.conflict",
            Self::MajorityAlive => "cluster.recover.majority_alive",
            Self::Reverted => "cluster.member.reverted",
            Self::Diverged => "cluster.member.diverged",
        }
    }

    /// What the operator of controller `node` does about a fence the store raised on what
    /// a leader sent (`docs/cluster.md` section 12.3): the one text of the status notice, the
    /// refused write and the forced step. `None` for the fences of a forced step.
    pub fn way_out(self, node: impl std::fmt::Display) -> Option<String> {
        let rejoin = format!(
            "remove this one there (tenko cluster remove {node} --yes), empty its data \
             directory including node/ and join it again (tenko cluster join)"
        );
        match self {
            Self::Reverted => Some(format!(
                "its store was started from a copy older than its cluster, and what it wrote \
                 since is lost when it rejoins (docs/cluster.md section 12.3). While another \
                 controller of the cluster runs with a quorum, {rejoin}. Only if this copy is \
                 all that is left of the cluster, stop it and run tenko cluster recover --force \
                 --despite-older-copy on it: every controller that still runs then stops \
                 writing for good when it meets this copy, and the writes made after the copy \
                 was taken are lost"
            )),
            Self::Diverged => Some(format!(
                "a leader sent entries that differ from what it holds as committed: the \
                 controllers hold two histories, and either side may be the one that stopped; \
                 neither may stop when the leader's log no longer reaches back to this \
                 controller's commit point and it sends a newer snapshot: the newer rows on \
                 the member are then replaced, so never restore one member alone \
                 (docs/cluster.md section 12.3). If the controllers that still run have a \
                 quorum and hold the rows to keep, {rejoin}; the rows of this controller that \
                 the others do not have are lost. Otherwise stop every controller, run tenko \
                 cluster recover --inspect on each, choose the copy to keep and run tenko \
                 cluster recover --force on it, with --accept-older when --compare ranks \
                 another copy first (that order does not show which copy holds the rows to \
                 keep); the others must then be brought back with an empty data directory and \
                 a new node id (section 12.11), and what they held beyond that copy is lost"
            )),
            _ => None,
        }
    }
}

impl QuorumState {
    /// Whether writes can commit through this member.
    pub fn accepts_writes(&self) -> bool {
        matches!(self, Self::Single | Self::Healthy)
    }
}

/// Who leads the store, as one member sees it ([`Store::leadership`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Leadership {
    /// The leader.
    pub leader: NodeId,
    /// The term of its leadership.
    pub term: u64,
    /// Whether this member is the leader and has applied every entry up to its first
    /// commit in the term, so leader-only work never starts on a stale view.
    pub is_self: bool,
}

/// The replication state of one member, as the leader sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberStatus {
    /// The member.
    pub node: NodeId,
    /// A voter (otherwise a learner catching up).
    pub voter: bool,
    /// The last log index known to match the leader's log.
    pub matched: Option<u64>,
    /// Entries the member is behind the leader's last log index.
    pub lag_entries: Option<u64>,
    /// Milliseconds since the leader last heard from the member.
    pub last_contact_ms: Option<u64>,
}

/// The precondition that fences a leader-only write to the term of office it was planned
/// in: the counter [`tenko_core::cluster::LEADER_EPOCH`] still has the value `epoch` that
/// [`tenko_core::cluster::LeaderService::run`] received. Once another member has taken
/// office the counter has moved on and the batch fails with
/// [`StoreError::PreconditionFailed`], so a deposed leader cannot write.
pub fn fence(epoch: u64) -> Precondition {
    Precondition::Counter {
        counter: tenko_core::cluster::LEADER_EPOCH,
        expect: epoch,
    }
}

/// Whether a write failed its [`fence`]: another member took office after the epoch the
/// batch was fenced with, whatever other preconditions failed beside it.
pub fn fenced_out(error: &StoreError) -> bool {
    matches!(error, StoreError::PreconditionFailed(failures) if failures.iter().any(|failure| {
        matches!(failure, FailedPrecondition::Counter { counter, .. } if *counter == tenko_core::cluster::LEADER_EPOCH)
    }))
}

/// Finds the [`Anchors`] of an object for scope checks (IAM-01, plan section 2.5): a prefix
/// anchors to itself and its ancestors, an address or a range to its most specific prefix,
/// a host to its site and the prefixes of its addresses, and so on. Implemented over the
/// prefix tree by `tenko-ipam`; the authorizer of `tenko-auth` asks it before
/// [`tenko_core::ScopeFilter::admits`]. It lives here, beside [`ReadView`], because both
/// crates depend on this one and the anchors of most objects need a read.
pub trait AnchorResolver: Send + Sync {
    /// The anchors of `object` in `view`.
    ///
    /// # Errors
    ///
    /// A storage or decoding failure of the read.
    fn anchors(&self, view: &dyn ReadView, object: &ObjectRef) -> Result<Anchors, StoreError>;
}

impl StoreStatus {
    /// `sm_file_bytes / data_bytes` when both are known and there is live data.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn sm_file_ratio(&self) -> Option<f64> {
        let file = self.sm_file_bytes?;
        (self.data_bytes > 0).then(|| file as f64 / self.data_bytes as f64)
    }
}

/// The code of the error that stops a member's state machine at a committed entry it
/// cannot apply: the log line and the stopped node's fatal error carry it with the entry's
/// index and the reason. Such an entry is never skipped, because a member that skipped it
/// would hold a state the others do not; it stays stopped until its binary can apply the
/// entry (for an entry of a newer release: until it runs that release).
pub const APPLY_STOPPED: &str = "sys.store.apply_stopped";

/// The code of a snapshot file the store could not write: the log keeps the entries it
/// would cover until a snapshot can be written ([`StoreSafety::snapshot_failed`]).
pub const SNAPSHOT_FAILED: &str = "sys.store.snapshot_failed";

/// The free space below which the store takes no write at all, only its own snapshot and
/// compaction: what a prune batch needs (`raft::disk`). Only a person gets a store out of
/// it (`docs/cluster.md` section 12.12).
pub const DISK_FLOOR_BYTES: u64 = 128 * 1024 * 1024;

/// The bytes of completed sign-ins ([`WriteBatch::completed_sign_in`]) the store takes a
/// minute below its margin (`docs/cluster.md` section 12.12).
pub const SIGN_IN_BYTES_PER_MINUTE: u64 = 1024 * 1024;

/// The share of [`SIGN_IN_BYTES_PER_MINUTE`] one account's completed sign-ins may take a
/// minute below the margin (`docs/cluster.md` section 12.12).
pub const SIGN_IN_ACCOUNT_BYTES_PER_MINUTE: u64 = 32 * 1024;

/// The bytes of failed sign-ins ([`WriteBatch::failed_sign_in`]) the store takes a minute
/// below its margin; anybody can spend them, so they are few.
pub const FAILED_SIGN_IN_BYTES_PER_MINUTE: u64 = 64 * 1024;

/// The code of a free space of the data directory that cannot be read: the store takes
/// only writes that free space until it can ([`StoreSafety::free_unknown`]).
pub const DISK_UNKNOWN: &str = "sys.store.disk_unknown";

/// The free space of a store's data directory against the two lines the store keeps there
/// (`docs/cluster.md` section 12.12): `reserve` (the live data, twice the latest snapshot
/// and 256 MiB) and `margin` (twice the reserve).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pressure {
    /// Above the margin: every write passes.
    #[default]
    Normal,
    /// Below the margin: only writes that free space, and sign-ins, pass
    /// ([`StoreError::DiskReserve`]).
    Margin,
    /// Below the reserve: only writes that free space pass, small ones down to a floor, and
    /// the store's own snapshot and compaction run.
    Reserve,
}

/// What keeps a store running on its disk, for the status: the free space against its two
/// lines, the work that frees space, and a stopped Raft core ([`StoreError::Stopped`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one status report, not a state"
)]
pub struct StoreSafety {
    /// Free bytes of the data directory's file system, as last read.
    pub free_bytes: u64,
    /// The reserve line in bytes.
    pub reserve_bytes: u64,
    /// The margin line in bytes.
    pub margin_bytes: u64,
    /// Where the free space stands against the lines.
    pub pressure: Pressure,
    /// A compaction of the state file runs now.
    pub compacting: bool,
    /// A snapshot is being built now.
    pub snapshotting: bool,
    /// The last snapshot file could not be written; the log keeps its entries and the
    /// snapshot is retried once a snapshot fits.
    pub snapshot_failed: bool,
    /// Why the Raft core stopped, once it did.
    pub stopped: Option<String>,
    /// Whether a start cures the stop: the disk was full when it stopped. The process then
    /// ends with a failure status once the free space covers a start, and the service
    /// manager starts it again; after any other stop the process stays up.
    pub restartable: bool,
    /// The free space of the data directory could not be read at the last reading; the
    /// guard then holds at least the margin.
    pub free_unknown: bool,
    /// Seconds since the store opened.
    pub running_secs: u64,
}

/// The shortest run of a store before its process ends for a restart: systemd stops a unit
/// for good after five starts in 300 seconds, so one start a minute at most stays below.
pub const RESTART_AFTER_SECS: u64 = 61;

impl StoreSafety {
    /// Whether the process should end now so that its service manager starts it again: the
    /// Raft core stopped on a full disk, the free space covers a start (it is above the
    /// reserve), and the store ran [`RESTART_AFTER_SECS`]. A process that ended into a full
    /// disk, or that stops again at once, would fail its starts until the service manager
    /// gives up; one that stopped on another failure would fail to open its store at the
    /// next start, which the service manager does not restart.
    pub fn restart_due(&self) -> bool {
        self.stopped.is_some()
            && self.restartable
            && self.pressure != Pressure::Reserve
            && self.running_secs >= RESTART_AFTER_SECS
    }
}

/// Store errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// One or more preconditions did not hold; nothing was applied. Re-read and retry.
    #[error("{} precondition(s) failed", .0.len())]
    PreconditionFailed(Vec<FailedPrecondition>),
    /// The idempotency key was used before for a different batch: a change was made under
    /// the key, perhaps by an earlier attempt of the same request whose batch carried a new
    /// id or time.
    #[error(
        "a change was already made under this idempotency key, perhaps by an earlier \
         attempt of this request: read it before you try again; a new request needs a new key"
    )]
    IdempotencyMismatch,
    /// The batch exceeds the payload limit.
    #[error("batch of {size} bytes exceeds the limit of {limit} bytes")]
    BatchTooLarge {
        /// The payload size.
        size: usize,
        /// The limit.
        limit: usize,
    },
    /// No Raft quorum is reachable.
    #[error("no quorum")]
    NoQuorum,
    /// The operation timed out.
    #[error("store operation timed out")]
    Timeout,
    /// The store is shutting down.
    #[error("store is shutting down")]
    ShuttingDown,
    /// The Raft core stopped on a storage failure; the process restarts once a start fits
    /// on the disk.
    #[error("the store stopped on a storage failure and restarts once its disk has room")]
    Stopped,
    /// The data directory's free space is below a line the store keeps for its snapshot and
    /// compaction, and the batch does not free space (`docs/cluster.md` section 12.12).
    #[error(
        "{free} bytes free on the store's disk, below the {needed} it keeps free \
         (docs/cluster.md section 12.12 gives the steps on a full disk)"
    )]
    DiskReserve {
        /// The free bytes.
        free: u64,
        /// The line in bytes.
        needed: u64,
    },
    /// The requested revision is older than the journal retains.
    #[error("journal compacted; the oldest retained revision is {oldest}")]
    Compacted {
        /// The oldest revision still in the journal.
        oldest: Revision,
    },
    /// A batch writes a table the store maintains itself.
    #[error("table {table} is maintained by the store and cannot be written")]
    ReservedTable {
        /// The table.
        table: TableName,
    },
    /// A batch writes a value that is not a vault envelope into a secret-bearing table
    /// (NEVER-01).
    #[error("plaintext value for secret-bearing table {table}")]
    PlaintextSecret {
        /// The table.
        table: TableName,
    },
    /// The storage engine failed.
    #[error("storage failure: {0}")]
    Storage(String),
    /// A key or value did not encode or decode.
    #[error("encoding failure: {0}")]
    Codec(String),
}

impl From<CodecError> for StoreError {
    fn from(error: CodecError) -> Self {
        StoreError::Codec(error.to_string())
    }
}

impl From<KeyError> for StoreError {
    fn from(error: KeyError) -> Self {
        StoreError::Codec(error.to_string())
    }
}

/// The codes of [`StoreError`]. Code that holds only the code of an error (a cluster or job
/// error that crossed a crate or the wire) compares it with these, never with a literal.
impl StoreError {
    /// [`StoreError::PreconditionFailed`]: a lost race; re-read and retry.
    pub const PRECONDITION_FAILED: &'static str = "sys.store.precondition_failed";
    /// [`StoreError::IdempotencyMismatch`].
    pub const IDEMPOTENCY_MISMATCH: &'static str = "sys.store.idempotency_mismatch";
    /// [`StoreError::BatchTooLarge`].
    pub const BATCH_TOO_LARGE: &'static str = "sys.store.batch_too_large";
    /// [`StoreError::NoQuorum`].
    pub const NO_QUORUM: &'static str = "sys.store.no_quorum";
    /// [`StoreError::Timeout`].
    pub const TIMEOUT: &'static str = "sys.store.timeout";
    /// [`StoreError::ShuttingDown`].
    pub const SHUTTING_DOWN: &'static str = "sys.store.shutting_down";
    /// [`StoreError::Stopped`].
    pub const STOPPED: &'static str = "sys.store.stopped";
    /// [`StoreError::DiskReserve`].
    pub const DISK_RESERVE: &'static str = "sys.store.disk_reserve";
    /// [`StoreError::Compacted`].
    pub const COMPACTED: &'static str = "sys.store.compacted";
    /// [`StoreError::ReservedTable`].
    pub const RESERVED_TABLE: &'static str = "sys.store.reserved_table";
    /// [`StoreError::PlaintextSecret`].
    pub const PLAINTEXT_SECRET: &'static str = "sys.store.plaintext_secret";
    /// [`StoreError::Storage`].
    pub const STORAGE: &'static str = "sys.store.storage";
    /// [`StoreError::Codec`].
    pub const CODEC: &'static str = "sys.store.codec";

    /// Whether the batch may still apply although this error answered it: an unknown
    /// outcome, not a refusal. The caller reads before it writes again or gives up.
    pub fn outcome_unknown(&self) -> bool {
        Self::outcome_unknown_code(self.code())
    }

    /// [`StoreError::outcome_unknown`] for an error that crossed a crate or the wire as its
    /// code.
    pub fn outcome_unknown_code(code: &str) -> bool {
        [
            Self::TIMEOUT,
            Self::SHUTTING_DOWN,
            Self::STOPPED,
            Self::STORAGE,
            Self::NO_QUORUM,
        ]
        .contains(&code)
    }
}

impl Coded for StoreError {
    fn code(&self) -> &'static str {
        match self {
            StoreError::PreconditionFailed(_) => Self::PRECONDITION_FAILED,
            StoreError::IdempotencyMismatch => Self::IDEMPOTENCY_MISMATCH,
            StoreError::BatchTooLarge { .. } => Self::BATCH_TOO_LARGE,
            StoreError::NoQuorum => Self::NO_QUORUM,
            StoreError::Timeout => Self::TIMEOUT,
            StoreError::ShuttingDown => Self::SHUTTING_DOWN,
            StoreError::Stopped => Self::STOPPED,
            StoreError::DiskReserve { .. } => Self::DISK_RESERVE,
            StoreError::Compacted { .. } => Self::COMPACTED,
            StoreError::ReservedTable { .. } => Self::RESERVED_TABLE,
            StoreError::PlaintextSecret { .. } => Self::PLAINTEXT_SECRET,
            StoreError::Storage(_) => Self::STORAGE,
            StoreError::Codec(_) => Self::CODEC,
        }
    }

    fn http_status(&self) -> u16 {
        match self {
            StoreError::PreconditionFailed(_) => 409,
            StoreError::IdempotencyMismatch => 422,
            StoreError::BatchTooLarge { .. } => 413,
            StoreError::NoQuorum
            | StoreError::Timeout
            | StoreError::ShuttingDown
            | StoreError::Stopped => 503,
            // Insufficient Storage (RFC 4918).
            StoreError::DiskReserve { .. } => 507,
            StoreError::Compacted { .. } => 410,
            StoreError::ReservedTable { .. }
            | StoreError::PlaintextSecret { .. }
            | StoreError::Storage(_)
            | StoreError::Codec(_) => 500,
        }
    }

    fn params(&self) -> std::collections::BTreeMap<&'static str, String> {
        match self {
            StoreError::PreconditionFailed(failures) => {
                [("count", failures.len().to_string())].into()
            }
            StoreError::BatchTooLarge { size, limit } => {
                [("size", size.to_string()), ("limit", limit.to_string())].into()
            }
            StoreError::Compacted { oldest } => [("oldest", oldest.to_string())].into(),
            StoreError::DiskReserve { free, needed } => {
                [("free", free.to_string()), ("needed", needed.to_string())].into()
            }
            StoreError::ReservedTable { table } | StoreError::PlaintextSecret { table } => {
                [("table", table.to_string())].into()
            }
            _ => std::collections::BTreeMap::new(),
        }
    }
}

/// The replicated store (ADR 0002): one Raft group over redb in production, [`MemStore`]
/// in tests. Every package builds against this trait.
///
/// [`MemStore`]: crate::mem::MemStore
#[async_trait::async_trait]
pub trait Store: Send + Sync + 'static {
    /// Validates and applies a batch (see the module invariants).
    ///
    /// # Errors
    ///
    /// Returns the [`StoreError`] that stopped the batch. A refusal (a failed precondition,
    /// a batch too large, the disk reserve) applied nothing. An error for which
    /// [`StoreError::outcome_unknown`] holds is an unknown outcome: after a `Timeout`, a
    /// shutdown or a failed apply the batch may still commit and apply, at the latest at
    /// the next start; the caller reads the store before it writes again.
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError>;

    /// As [`Store::propose`], and fires `logged` once the batch can no longer be lost or
    /// refused: the Raft store at the Raft commit of its entry, before the apply, for a batch
    /// without preconditions and without an idempotency key (the apply cannot refuse it);
    /// every other batch, a batch forwarded to another member's leader, and a store without
    /// that path, only with an `Ok` result. An `Ok` result comes with the signal, with one
    /// exception: a batch this node queued as leader, whose entry openraft then refused
    /// (`ForwardToLeader`), is forwarded to the new leader and returns `Ok` with `logged`
    /// dropped, since the first attempt used it up. A `logged` dropped unfired means
    /// nothing: the caller waits for the result.
    ///
    /// When `logged` fires the write may not be readable yet, on this member either (on the
    /// forward path it fires after the leader's apply and this member's own, at the commit
    /// before both): read-your-writes holds from the result.
    ///
    /// # Errors
    ///
    /// As [`Store::propose`]. An error can also come with or before `logged`: after a
    /// `Timeout` or a shutdown the batch may still commit, and `logged` may fire after the
    /// error. Such an error is an unknown outcome, not a refusal; a caller stops listening
    /// to `logged` once it has the result. An error after `logged` leaves the entry committed
    /// in the log: it applies at the latest at the next start, unless its apply fails there
    /// too. If its apply fails in this process, the caller gets `Stopped`, and `Local`
    /// reads serve a state without the answered write until the restart.
    async fn propose_logged(
        &self,
        batch: WriteBatch,
        logged: tokio::sync::oneshot::Sender<()>,
    ) -> Result<Committed, StoreError> {
        let committed = self.propose(batch).await?;
        let _ = logged.send(());
        Ok(committed)
    }

    // WP9.6 (ADR 0030): the background class.
    /// As [`Store::propose`], in the background class: a write nobody waits on now (the
    /// DHCP role's history and lease facts). The Raft store packs it behind the foreground
    /// batches waiting, at most one small background batch beside them per entry, and never
    /// lets it wait longer than a quarter of a second; a store without classes proposes it
    /// as any batch.
    ///
    /// # Errors
    ///
    /// As [`Store::propose`].
    async fn propose_background(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.propose(batch).await
    }

    /// A consistent read view.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Timeout`] if `AtLeast` or `Linearizable` cannot be met in
    /// time, or [`StoreError::NoQuorum`].
    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError>;

    /// A stream of change sets after `from` (the last revision the caller has seen, as an
    /// SSE `Last-Event-ID`), then live ones. `None` starts at the current revision.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Compacted`] if revisions after `from` are no longer in the
    /// journal.
    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError>;

    /// Builds, installs and from then on maintains a derived index.
    ///
    /// # Errors
    ///
    /// Returns the error of [`DerivedIndex::build`].
    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError>;

    /// Role, leader, revision, lag and cached sizes.
    fn status(&self) -> StoreStatus;

    /// Who leads, as this member sees it: `None` while no leader is known. The value
    /// changes when the leader or the term changes and when this member's `is_self` turns
    /// true after it has applied its first commit of the term. The leader supervisor of
    /// `tenko serve` starts leader-only work on `is_self` and stops it when that ends.
    /// `MemStore` is always the leader.
    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>>;

    // The reconciler's proposal batches (the Slice 8 follow-ups): the limit a writer splits
    // its work under.
    /// The payload limit of one batch ([`WriteBatch::payload_size`]), the store's
    /// `max_batch_bytes` ([`CoalescerConfig`]); a writer with more than that splits its
    /// work into batches below it. A store that wraps another and does not say reports the
    /// default limit.
    fn max_batch_bytes(&self) -> usize {
        CoalescerConfig::default().max_batch_bytes
    }

    /// The pressure on the store's disk ([`Pressure`]), to wait on: work that frees space
    /// (prunes) runs when it leaves [`Pressure::Normal`]. A store without a disk guard
    /// stays normal.
    fn pressure(&self) -> tokio::sync::watch::Receiver<Pressure> {
        tokio::sync::watch::channel(Pressure::Normal).1
    }

    /// The disk guard and the Raft core's state ([`StoreSafety`]); `None` for a store
    /// without them.
    fn safety(&self) -> Option<StoreSafety> {
        None
    }

    /// Whether this member is the only voter of its group (`false` for a store without
    /// one). The Raft store reads the effective membership, which may not be committed yet,
    /// as of openraft's last metrics update: a caller that accepts a loss on it re-reads it
    /// for each decision and never caches it. Not cheap: it clones openraft's metrics.
    fn sole_voter(&self) -> bool {
        false
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verb = if self.deleted { "deleted" } else { "written" };
        write!(
            f,
            "{} {} {verb}",
            self.table,
            tenko_core::serde_util::to_hex(&self.key)
        )
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::{
        SystemComponent, audit::AuditAction, codec::encode_key, secret::VaultEnvelope,
    };

    use super::*;

    const HOSTS: TableName = TableName::from_static("ipam.hosts");

    fn batch() -> WriteBatch {
        WriteBatch::new(
            Principal::system(SystemComponent::Ipam),
            "2026-10-09T12:00:00Z".parse().expect("time"),
        )
    }

    /// Every error answers the code of its constant, and the constants are distinct: the
    /// callers that hold only a code compare it with them.
    #[test]
    fn every_store_error_answers_its_code_constant() {
        let errors = [
            StoreError::PreconditionFailed(Vec::new()),
            StoreError::IdempotencyMismatch,
            StoreError::BatchTooLarge { size: 2, limit: 1 },
            StoreError::NoQuorum,
            StoreError::Timeout,
            StoreError::ShuttingDown,
            StoreError::Stopped,
            StoreError::DiskReserve { free: 1, needed: 2 },
            StoreError::Compacted {
                oldest: Revision(1),
            },
            StoreError::ReservedTable { table: HOSTS },
            StoreError::PlaintextSecret { table: HOSTS },
            StoreError::Storage(String::new()),
            StoreError::Codec(String::new()),
        ];
        // No wildcard: a new variant does not compile until it is listed above and has a
        // constant below.
        for error in &errors {
            match error {
                StoreError::PreconditionFailed(_)
                | StoreError::IdempotencyMismatch
                | StoreError::BatchTooLarge { .. }
                | StoreError::NoQuorum
                | StoreError::Timeout
                | StoreError::ShuttingDown
                | StoreError::Stopped
                | StoreError::DiskReserve { .. }
                | StoreError::Compacted { .. }
                | StoreError::ReservedTable { .. }
                | StoreError::PlaintextSecret { .. }
                | StoreError::Storage(_)
                | StoreError::Codec(_) => {}
            }
        }
        // An unknown outcome exactly where the batch may still apply.
        let unknown: Vec<&str> = errors
            .iter()
            .filter(|error| error.outcome_unknown())
            .map(Coded::code)
            .collect();
        assert_eq!(
            unknown,
            [
                StoreError::NO_QUORUM,
                StoreError::TIMEOUT,
                StoreError::SHUTTING_DOWN,
                StoreError::STOPPED,
                StoreError::STORAGE
            ]
        );
        for error in &errors {
            assert_eq!(
                StoreError::outcome_unknown_code(error.code()),
                error.outcome_unknown()
            );
        }
        let constants = [
            StoreError::PRECONDITION_FAILED,
            StoreError::IDEMPOTENCY_MISMATCH,
            StoreError::BATCH_TOO_LARGE,
            StoreError::NO_QUORUM,
            StoreError::TIMEOUT,
            StoreError::SHUTTING_DOWN,
            StoreError::STOPPED,
            StoreError::DISK_RESERVE,
            StoreError::COMPACTED,
            StoreError::RESERVED_TABLE,
            StoreError::PLAINTEXT_SECRET,
            StoreError::STORAGE,
            StoreError::CODEC,
        ];
        let codes: Vec<&str> = errors.iter().map(Coded::code).collect();
        assert_eq!(codes, constants);
        let distinct: std::collections::BTreeSet<&str> = constants.into_iter().collect();
        assert_eq!(distinct.len(), constants.len(), "{constants:?}");
        assert_eq!(
            StoreError::PRECONDITION_FAILED,
            "sys.store.precondition_failed"
        );
        assert_eq!(StoreError::NO_QUORUM, "sys.store.no_quorum");
    }

    #[test]
    fn a_stopped_store_restarts_only_once_a_start_fits_and_after_a_minute() {
        let safety = |pressure, running_secs, stopped: bool| StoreSafety {
            free_bytes: 0,
            reserve_bytes: 0,
            margin_bytes: 0,
            pressure,
            compacting: false,
            snapshotting: false,
            snapshot_failed: false,
            stopped: stopped.then(|| "No space left on device (os error 28)".to_owned()),
            restartable: true,
            free_unknown: false,
            running_secs,
        };
        let not_cured = StoreSafety {
            restartable: false,
            ..safety(Pressure::Normal, RESTART_AFTER_SECS, true)
        };
        assert!(!not_cured.restart_due(), "a start would not open the store");
        assert!(safety(Pressure::Margin, RESTART_AFTER_SECS, true).restart_due());
        assert!(
            !safety(Pressure::Margin, RESTART_AFTER_SECS, false).restart_due(),
            "running"
        );
        assert!(
            !safety(Pressure::Reserve, RESTART_AFTER_SECS, true).restart_due(),
            "a start would not fit"
        );
        assert!(
            !safety(Pressure::Normal, RESTART_AFTER_SECS - 1, true).restart_due(),
            "it stopped right after a start"
        );
    }

    #[test]
    fn key_ranges() {
        let range = KeyRange::prefix(vec![1, 2]);
        assert!(range.contains(&[1, 2]));
        assert!(range.contains(&[1, 2, 0xFF]));
        assert!(!range.contains(&[1, 3]));
        assert!(!range.is_empty());
        assert!(KeyRange::between(vec![2], vec![1]).is_empty());
        assert!(KeyRange::between(vec![1], vec![1]).is_empty());
        assert!(!KeyRange::all().is_empty());
        let page = KeyRange::prefix(vec![1]).after(vec![1, 5]);
        assert!(!page.contains(&[1, 5]));
        assert!(page.contains(&[1, 6]));
    }

    /// Keys of one and two bytes from `0x00` to `0x05`, to compare two ranges by the keys
    /// they admit.
    fn probe_keys() -> Vec<Vec<u8>> {
        let mut keys = vec![vec![]];
        for a in 0..=5_u8 {
            keys.push(vec![a]);
            for b in [0_u8, 5, 0xFF] {
                keys.push(vec![a, b]);
            }
        }
        keys
    }

    /// `narrowed` admits only keys `range` admits, and of those exactly the ones `keep`
    /// accepts.
    fn admits_only(range: &KeyRange, narrowed: &KeyRange, keep: impl Fn(&[u8]) -> bool) {
        for key in probe_keys() {
            assert_eq!(
                narrowed.contains(&key),
                range.contains(&key) && keep(&key),
                "{key:?} in {narrowed:?} narrowed from {range:?}"
            );
        }
    }

    #[test]
    fn after_never_widens_the_range() {
        let included = KeyRange::between(vec![2], vec![4]);
        let excluded = KeyRange {
            start: Bound::Excluded(Bytes::from_static(&[2])),
            end: Bound::Included(Bytes::from_static(&[4])),
        };
        for range in [included, excluded] {
            // Below the start: the start stays.
            let below = range.clone().after(vec![1, 5]);
            assert_eq!(below, range);
            assert!(!below.contains(&[1, 6]));
            // At the start: that key is out from now on.
            let at = range.clone().after(vec![2]);
            assert_eq!(at.start, Bound::Excluded(Bytes::from_static(&[2])));
            admits_only(&range, &at, |key| key > &[2][..]);
            // Inside: the start moves up to the key.
            let inside = range.clone().after(vec![3]);
            assert_eq!(inside.start, Bound::Excluded(Bytes::from_static(&[3])));
            admits_only(&range, &inside, |key| key > &[3][..]);
            // At and beyond the end: empty, never a range a scan reads from.
            for key in [vec![4], vec![4, 0], vec![5]] {
                let past = range.clone().after(key.clone());
                assert!(past.is_empty(), "{past:?} after {key:?}");
                admits_only(&range, &past, |_| false);
            }
        }
        // Unbounded ends: the key becomes the start; the open end stays open.
        let open = KeyRange::all().after(vec![3]);
        assert_eq!(open.start, Bound::Excluded(Bytes::from_static(&[3])));
        assert_eq!(open.end, Bound::Unbounded);
        assert!(!open.is_empty());
        admits_only(&KeyRange::all(), &open, |key| key > &[3][..]);
        let to = KeyRange {
            start: Bound::Unbounded,
            end: Bound::Excluded(Bytes::from_static(&[4])),
        };
        assert!(to.clone().after(vec![4]).is_empty());
        admits_only(&to, &to.clone().after(vec![1]), |key| key > &[1][..]);
    }

    #[test]
    fn before_never_widens_the_range() {
        let excluded = KeyRange::between(vec![2], vec![4]);
        let included = KeyRange {
            start: Bound::Excluded(Bytes::from_static(&[2])),
            end: Bound::Included(Bytes::from_static(&[4])),
        };
        for range in [excluded, included] {
            // Above the end: the end stays.
            let above = range.clone().before(vec![5]);
            assert_eq!(above, range);
            assert!(!above.contains(&[4, 5]));
            // At the end: that key is out from now on.
            let at = range.clone().before(vec![4]);
            assert_eq!(at.end, Bound::Excluded(Bytes::from_static(&[4])));
            admits_only(&range, &at, |key| key < &[4][..]);
            // Inside: the end moves down to the key.
            let inside = range.clone().before(vec![3]);
            assert_eq!(inside.end, Bound::Excluded(Bytes::from_static(&[3])));
            admits_only(&range, &inside, |key| key < &[3][..]);
            // At and below the start: empty.
            for key in [vec![2], vec![1, 5], vec![]] {
                let past = range.clone().before(key.clone());
                assert!(past.is_empty(), "{past:?} before {key:?}");
                admits_only(&range, &past, |_| false);
            }
        }
        // Unbounded ends: the key becomes the end; the open start stays open.
        let open = KeyRange::all().before(vec![3]);
        assert_eq!(open.start, Bound::Unbounded);
        assert_eq!(open.end, Bound::Excluded(Bytes::from_static(&[3])));
        assert!(!open.is_empty());
        admits_only(&KeyRange::all(), &open, |key| key < &[3][..]);
        let from = KeyRange::prefix(vec![2]);
        assert_eq!(from.clone().before(vec![4]), from);
        admits_only(&from, &from.clone().before(vec![2, 5]), |key| {
            key < &[2, 5][..]
        });
    }

    #[test]
    fn prefix_pages_stay_inside_the_prefix() {
        let prefix = KeyRange::prefix(vec![2]);
        for cursor in [vec![], vec![1], vec![1, 0xFF], vec![2]] {
            admits_only(&prefix, &prefix.clone().after(cursor.clone()), |key| {
                key > &cursor[..]
            });
        }
        for cursor in [vec![3], vec![3, 0], vec![5], vec![2, 0xFF, 0xFF]] {
            admits_only(&prefix, &prefix.clone().before(cursor.clone()), |key| {
                key < &cursor[..]
            });
        }
        assert!(prefix.clone().after(vec![3]).is_empty());
        assert!(prefix.clone().before(vec![2]).is_empty());
        // The last prefix has no successor: its end is open, its start still holds.
        let last = KeyRange::prefix(vec![0xFF]);
        assert_eq!(last.clone().after(vec![1]), last);
        assert!(!last.clone().after(vec![0xFF, 1]).contains(&[0xFF, 1]));
        assert!(last.clone().after(vec![0xFF, 1]).contains(&[0xFF, 2]));
    }

    #[test]
    fn validation_rejects_reserved_tables_secrets_and_size() {
        let mut b = batch();
        b.put(tables::AUDIT.name().clone(), vec![1], vec![2]);
        assert!(matches!(
            b.validate(1024),
            Err(StoreError::ReservedTable { .. })
        ));

        let secrets = TableName::from_static("vault.secrets");
        let mut b = batch();
        b.put(secrets.clone(), vec![1], b"plaintext".to_vec());
        assert!(matches!(
            b.validate(1024),
            Err(StoreError::PlaintextSecret { .. })
        ));

        let envelope = VaultEnvelope {
            format: 1,
            key_id: "kek".to_owned(),
            payload: Bytes::from_static(b"sealed"),
        }
        .to_bytes()
        .expect("envelope");
        let mut b = batch();
        b.put(secrets, vec![1], envelope);
        assert!(b.validate(1024).is_ok());

        let mut b = batch();
        b.put(HOSTS, vec![1], vec![0; 2048]);
        assert!(matches!(
            b.validate(1024),
            Err(StoreError::BatchTooLarge { limit: 1024, .. })
        ));
    }

    #[test]
    fn fingerprint_ignores_time_and_request() {
        let mut a = batch();
        a.put(HOSTS, encode_key(&1_u64), vec![1])
            .audit(AuditDraft::success(
                AuditAction::from_static("ipam.host.create"),
                vec![],
            ));
        let mut b = a.clone();
        b.proposed_at = "2026-10-10T00:00:00Z".parse().expect("time");
        b.request = Some(RequestId::generate());
        assert_eq!(a.fingerprint(), b.fingerprint());
        b.put(HOSTS, encode_key(&2_u64), vec![2]);
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn filters_select_changes() {
        let changes = ChangeSet {
            revision: Revision(3),
            principal: Principal::system(SystemComponent::Ipam),
            at: Timestamp::UNIX_EPOCH,
            changes: vec![
                Change {
                    table: HOSTS,
                    key: Bytes::from_static(&[1]),
                    deleted: false,
                },
                Change {
                    table: tables::AUDIT.name().clone(),
                    key: Bytes::from_static(&[2]),
                    deleted: false,
                },
            ],
        };
        assert_eq!(WatchFilter::all().apply(&changes), Some(changes.clone()));
        let ipam = WatchFilter::namespaces(["ipam"])
            .apply(&changes)
            .expect("passes");
        assert_eq!(ipam.changes.len(), 1);
        assert_eq!(ipam.revision, Revision(3));
        assert!(
            WatchFilter::tables([TableName::from_static("jobs.jobs")])
                .apply(&changes)
                .is_none()
        );
    }

    #[test]
    fn fence_expects_the_leader_epoch() {
        let mut b = batch();
        b.preconditions.push(fence(7));
        assert_eq!(
            b.preconditions,
            vec![Precondition::Counter {
                counter: tenko_core::cluster::LEADER_EPOCH,
                expect: 7,
            }]
        );
        assert!(QuorumState::Single.accepts_writes());
        assert!(QuorumState::Healthy.accepts_writes());
        assert!(
            !QuorumState::Electing {
                since: Timestamp::UNIX_EPOCH
            }
            .accepts_writes()
        );
        assert_eq!(QuorumState::default(), QuorumState::Single);
    }

    /// Any failed fence among the failures is fenced out; another counter or a version alone
    /// is not.
    #[test]
    fn a_failed_fence_among_other_failures_is_fenced_out() {
        let version = FailedPrecondition::Version {
            table: TableName::from_static("dhcp.leases"),
            key: Bytes::new(),
            expected: None,
            actual: Some(Revision(1)),
        };
        let counter = |counter| FailedPrecondition::Counter {
            counter,
            expected: 7,
            actual: 8,
        };
        let fence = counter(tenko_core::cluster::LEADER_EPOCH);
        let other = counter(CounterKey::new("sys.other"));
        let failed = |failures| StoreError::PreconditionFailed(failures);
        assert!(fenced_out(&failed(vec![version.clone(), fence])));
        assert!(!fenced_out(&failed(vec![version, other])));
        assert!(!fenced_out(&failed(Vec::new())));
        assert!(!fenced_out(&StoreError::NoQuorum));
    }

    #[test]
    fn errors_are_coded() {
        assert_eq!(StoreError::IdempotencyMismatch.http_status(), 422);
        assert_eq!(
            StoreError::Compacted {
                oldest: Revision(7)
            }
            .params()["oldest"],
            "7"
        );
        assert_eq!(
            WatchError::Lagged { last: Revision(1) }.code(),
            "sys.store.watch_lagged"
        );
    }
}
