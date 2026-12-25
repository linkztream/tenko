//! The findings index: one derived, in-memory index over the sources, kept up to date from
//! the store's change sets.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use bytes::Bytes;
use ipnet::IpNet;
use serde::{Serialize, de::DeserializeOwned};
use tenko_core::{
    ObjectRef, PrefixId, Revision, Timestamp, VrfId,
    codec::KeyCodec,
    serde_util::{from_hex, to_hex},
    table::TableDef,
};
use tenko_jobs::{
    model::JobState,
    tables::{BY_STATE, JOBS},
};
use tenko_store::{ChangeSet, KeyRange, ReadView, StoreError, TableName};

use super::{
    map::{self, HealthItem, ViewFinding},
    model::{
        Finding, FindingArea, FindingCounts, FindingKind, FindingLevel, FindingSource,
        FindingsConfig, SubjectKind,
    },
};
use crate::{
    codes,
    error::{IpamError, IpamResult},
    net::{contains_ip, contains_net},
    proposals::model::{OPEN_KEYS, PROPOSALS},
    reconcile::view,
    tables::ALARMS,
};

/// Largest page.
pub const MAX_LIMIT: usize = 1_000;
/// Page size when the caller gives none.
pub const DEFAULT_LIMIT: usize = 100;

/// How many keys of rows that do not decode a log line names.
const LOGGED_KEYS: usize = 5;

/// Rows by table and raw key.
type Rows = BTreeSet<(TableName, Bytes)>;

/// One entry of the index.
#[derive(Debug, Clone)]
struct Entry {
    finding: Arc<Finding>,
    /// A conflict row of the view: hidden while an open conflict proposal is about this
    /// address, so the same conflict is listed and counted once.
    covered_by_conflict: Option<(VrfId, IpAddr)>,
    /// An open conflict proposal: the address it is about.
    conflict_subject: Option<(VrfId, IpAddr)>,
}

#[derive(Debug, Default)]
struct State {
    /// The newest store revision applied.
    revision: Revision,
    /// Every finding by identifier.
    entries: BTreeMap<String, Entry>,
    /// The addresses of open conflict proposals, with how many there are.
    conflicts: BTreeMap<(VrfId, IpAddr), u32>,
    /// When each health condition was first seen by this index.
    health_since: BTreeMap<String, Timestamp>,
    /// When each topology finding was first seen by this index.
    topology_since: BTreeMap<String, Timestamp>,
    /// The rows that do not decode: the ones the last good load met, and the changes since.
    unread_rows: Rows,
    /// A load failed after a good one.
    unread_load: bool,
    /// The reconciliation view could not be read.
    unread_view: bool,
    /// The reconciliation view has been read once.
    view_read: bool,
    /// The counts of every visible finding, until the next change.
    counts: Option<FindingCounts>,
}

impl State {
    fn visible(&self, entry: &Entry) -> bool {
        entry
            .covered_by_conflict
            .is_none_or(|address| !self.conflicts.contains_key(&address))
    }

    fn insert(&mut self, entry: Entry) {
        self.remove(&entry.finding.id.clone());
        if let Some(address) = entry.conflict_subject {
            *self.conflicts.entry(address).or_default() += 1;
        }
        self.entries.insert(entry.finding.id.clone(), entry);
        self.counts = None;
    }

    fn remove(&mut self, id: &str) -> bool {
        let Some(old) = self.entries.remove(id) else {
            return false;
        };
        if let Some(address) = old.conflict_subject
            && let Some(count) = self.conflicts.get_mut(&address)
        {
            *count -= 1;
            if *count == 0 {
                self.conflicts.remove(&address);
            }
        }
        self.counts = None;
        true
    }

    /// Removes every entry whose identifier starts with `prefix`.
    fn remove_prefixed(&mut self, prefix: &str) {
        let ids: Vec<String> = self
            .entries
            .range(prefix.to_owned()..)
            .take_while(|(id, _)| id.starts_with(prefix))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.remove(&id);
        }
    }

    fn put(&mut self, id: &str, finding: Option<Finding>) -> bool {
        match finding {
            Some(finding) => {
                let conflict = finding.source == FindingSource::Proposal
                    && finding.kind == FindingKind::Conflict;
                let conflict_subject = conflict
                    .then(|| finding.subject.vrf.zip(finding.subject.ip))
                    .flatten();
                let unchanged = self
                    .entries
                    .get(id)
                    .is_some_and(|entry| *entry.finding == finding);
                if !unchanged {
                    self.insert(Entry {
                        finding: Arc::new(finding),
                        covered_by_conflict: None,
                        conflict_subject,
                    });
                }
                !unchanged
            }
            None => self.remove(id),
        }
    }

    /// Lists the marker from `now` on while something is unread, and takes it away after.
    /// Answers whether it came or went; one that stays keeps its time.
    fn mark(&mut self, now: Timestamp) -> bool {
        let unread = self.unread_load || self.unread_view || !self.unread_rows.is_empty();
        if unread == self.entries.contains_key(map::UNREAD_ID) {
            return false;
        }
        self.put(map::UNREAD_ID, unread.then(|| map::of_unread(now)))
    }

    /// Says in the log how many rows of each of `tables` do not decode, and the first keys.
    fn log_unread_rows(&self, tables: &BTreeSet<TableName>) {
        for table in tables {
            let of_table = || self.unread_rows.iter().filter(|(own, _)| own == table);
            let rows = of_table().count();
            if rows == 0 {
                continue;
            }
            let keys: Vec<String> = of_table()
                .filter_map(|(_, key)| key_text(table, key))
                .take(LOGGED_KEYS)
                .collect();
            tracing::warn!(
                %table,
                rows,
                keys = keys.join(", "),
                "rows that the findings come from do not decode; their findings may be missing or out of date"
            );
        }
    }
}

/// What one row of a followed table says of its finding.
struct Row {
    /// The identifier of the finding and the record; none when the key does not decode.
    of: Option<(String, ObjectRef)>,
    /// The finding, if the row gives one now.
    finding: Option<Finding>,
    /// The row is there and does not decode, so it says nothing of its finding.
    unread: bool,
}

impl Row {
    /// Decodes the row `key` of the followed table `table`, which holds `value` or is gone.
    fn decode(table: &TableName, key: &[u8], value: Option<&[u8]>) -> Self {
        if table == PROPOSALS.name() {
            let source = FindingSource::Proposal;
            Self::typed(&PROPOSALS, source, key, value, map::of_proposal)
        } else if table == ALARMS.name() {
            Self::typed(&ALARMS, FindingSource::Alarm, key, value, map::of_alarm)
        } else {
            Self::typed(&JOBS, FindingSource::Job, key, value, map::of_job)
        }
    }

    fn typed<K, V>(
        table: &TableDef<K, V>,
        source: FindingSource,
        key: &[u8],
        value: Option<&[u8]>,
        finding: impl Fn(&V) -> Option<Finding>,
    ) -> Self
    where
        K: KeyCodec + Copy + std::fmt::Display,
        V: Serialize + DeserializeOwned,
        ObjectRef: From<K>,
    {
        let id = table.decode_key(key).ok();
        let record = value.map(|value| table.decode(value));
        Self {
            of: id.map(|id| {
                (
                    map::finding_id(source, &id.to_string()),
                    ObjectRef::from(id),
                )
            }),
            unread: matches!(record, Some(Err(_))) || (value.is_some() && id.is_none()),
            finding: id.and_then(|_| finding(&record?.ok()?)),
        }
    }

    /// Reads and decodes the row `key` of the followed table `table`.
    fn read(view: &dyn ReadView, table: &TableName, key: &[u8]) -> Result<Self, StoreError> {
        let row = view.get(table, key)?;
        Ok(Self::decode(
            table,
            key,
            row.as_ref().map(|row| row.value.as_ref()),
        ))
    }
}

/// The row of a followed table that the finding `id` stands for; none for a finding of
/// another source, and for a text that is not the identifier of a finding.
fn row_of(id: &str) -> Option<(TableName, Bytes)> {
    fn row<K: KeyCodec + std::str::FromStr + ToString, V: Serialize + DeserializeOwned>(
        table: &TableDef<K, V>,
        text: &str,
    ) -> Option<(TableName, Bytes)> {
        let key: K = text.parse().ok()?;
        (key.to_string() == text).then(|| (table.name().clone(), table.key(&key)))
    }
    let (source, record) = id.split_once(':')?;
    if source == FindingSource::Proposal.as_str() {
        row(&PROPOSALS, record)
    } else if source == FindingSource::Alarm.as_str() {
        row(&ALARMS, record)
    } else if source == FindingSource::Job.as_str() {
        row(&JOBS, record)
    } else {
        None
    }
}

/// The key of a row that does not decode as the log names it: the identifier in it. None for
/// a key that does not decode, and for every key of the open proposals: such a key can hold
/// a MAC address where the redaction of the diagnostics does not see it.
fn key_text(table: &TableName, key: &[u8]) -> Option<String> {
    if table == OPEN_KEYS.name() {
        None
    } else if table == BY_STATE.name() {
        let (_, job) = BY_STATE.decode_key(key).ok()?;
        Some(job.to_string())
    } else {
        let (_, record) = Row::decode(table, key, None).of?;
        Some(record.id.to_string())
    }
}

/// What the caller could not read ([`FindingsIndex::set_unread`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The proposals, alarms and jobs: a load after a good one failed.
    Load,
    /// The reconciliation view.
    View,
}

/// What applying a change set changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// The source records whose findings appeared, changed or went away: proposals,
    /// prefixes (their alarms) and jobs.
    pub changed: Vec<ObjectRef>,
    /// Whether a table the reconciliation view reads changed, so the view's findings need a
    /// refresh.
    pub view_inputs: bool,
    /// Whether the marker ([`map::of_unread`]) came or went.
    pub marker: bool,
}

/// The tables the index follows record by record.
fn followed(table: &TableName) -> bool {
    table == PROPOSALS.name() || table == ALARMS.name() || table == JOBS.name()
}

/// Whether a table is an input of the reconciliation view: the IPAM intent and observation
/// tables, the DHCP configuration and leases, the probes' scopes. The alarms and the open
/// key rows are not; a proposal is (a rogue or an orphan links its proposal).
pub fn view_input(table: &TableName) -> bool {
    if table == ALARMS.name() || table == OPEN_KEYS.name() {
        return false;
    }
    matches!(table.namespace(), "ipam" | "dhcp" | "scan")
}

/// Filters and paging of the findings list. Empty lists match everything.
#[derive(Debug, Clone, Default)]
pub struct FindingQuery {
    /// Any of these severities.
    pub severities: Vec<FindingLevel>,
    /// Any of these kinds.
    pub kinds: Vec<FindingKind>,
    /// Any of these subject kinds.
    pub subjects: Vec<SubjectKind>,
    /// Any of these areas.
    pub areas: Vec<FindingArea>,
    /// Any of these sources.
    pub sources: Vec<FindingSource>,
    /// Findings inside any of these prefixes: the subject's prefix, or its address or
    /// network inside the prefix in the same VRF. A prefix filter gives one, a site filter
    /// the prefixes of the site; `None` filters nothing, an empty list matches nothing.
    pub within: Option<Vec<(PrefixId, VrfId, IpNet)>>,
    /// Text contained in the summary, the subject's label or the code (without case).
    pub text: Option<String>,
    /// Page size, 1 to [`MAX_LIMIT`]; [`DEFAULT_LIMIT`] when absent.
    pub limit: Option<usize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// A page of findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingPage {
    /// The findings: the most urgent first, then the newest, then by identifier.
    pub items: Vec<Finding>,
    /// Cursor of the next page.
    pub next_cursor: Option<String>,
    /// The revision the index has applied.
    pub revision: Revision,
}

fn invalid_filter(name: &str, detail: impl Into<String>) -> IpamError {
    IpamError::new(codes::INVALID_FILTER, 400, detail)
        .titled("Invalid filter")
        .param("name", name)
        .field(name, codes::INVALID_FILTER)
}

/// The sort key of a finding: severity, the newest first, identifier.
fn sort_key(finding: &Finding) -> Vec<u8> {
    let mut key = Vec::with_capacity(48);
    key.push(finding.severity as u8);
    // Signed nanoseconds in an order-preserving unsigned form, inverted: the newest first.
    let since = (finding.since.unix_nanos() ^ i128::MIN).cast_unsigned();
    key.extend_from_slice(&(!since).to_be_bytes());
    key.extend_from_slice(finding.id.as_bytes());
    key
}

fn within(finding: &Finding, prefixes: &[(PrefixId, VrfId, IpNet)]) -> bool {
    let subject = &finding.subject;
    prefixes.iter().any(|(id, vrf, cidr)| {
        subject.prefix == Some(*id)
            || subject.objects.contains(&ObjectRef::from(*id))
            || (subject.vrf.is_none_or(|own| own == *vrf)
                && (subject.ip.is_some_and(|ip| contains_ip(cidr, ip))
                    || subject.cidr.is_some_and(|net| contains_net(cidr, &net))))
    })
}

impl FindingQuery {
    /// Whether `finding` passes. The marker passes every filter except the severity: what
    /// could not be read may be what the filter asks for.
    fn matches(&self, finding: &Finding) -> bool {
        (self.severities.is_empty() || self.severities.contains(&finding.severity))
            && (finding.id == map::UNREAD_ID || self.matches_subject(finding))
    }

    fn matches_subject(&self, finding: &Finding) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&finding.kind))
            && (self.subjects.is_empty() || self.subjects.contains(&finding.subject.kind))
            && (self.areas.is_empty() || self.areas.contains(&finding.area))
            && (self.sources.is_empty() || self.sources.contains(&finding.source))
            && self
                .within
                .as_ref()
                .is_none_or(|prefixes| within(finding, prefixes))
            && self.text.as_ref().is_none_or(|text| {
                let text = text.to_lowercase();
                finding.summary.to_lowercase().contains(&text)
                    || finding.subject.label.to_lowercase().contains(&text)
                    || finding.code.to_lowercase().contains(&text)
            })
    }
}

/// What the findings of the reconciliation view are derived from, read from one view at one
/// time ([`FindingsIndex::read_view`]); it holds no view.
pub struct ViewRead {
    read: view::ViewRead,
    revision: Revision,
    now: Timestamp,
}

impl std::fmt::Debug for ViewRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewRead")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// The findings index (the findings model of `docs/reconciliation.md`): proposals, alarms
/// and jobs are applied record by record from the change sets ([`FindingsIndex::apply`]);
/// the findings of the reconciliation view, which derives them from intent and observation
/// on read, are replaced as a whole when its inputs changed ([`FindingsIndex::refresh_view`],
/// rate limited by the caller); health conditions are set by the status
/// ([`FindingsIndex::set_health`]). A request reads the index, never the sources.
///
/// What cannot be read is said. The finding of a row that does not decode stays as it last
/// was. An alarm or a job hides nothing else; an open proposal or a row of its key table also
/// makes the view unread, which reads both. While such a row, the view ([`Unread::View`]) or a
/// load after a good one ([`Unread::Load`]) is unread the index lists one finding more, the
/// marker ([`map::of_unread`]).
#[derive(Debug)]
pub struct FindingsIndex {
    config: FindingsConfig,
    state: RwLock<State>,
    // ADR 0031: the lease view the reconciliation view reads.
    leases: std::sync::OnceLock<std::sync::Arc<crate::observe::dhcp::LeaseFacts>>,
}

impl FindingsIndex {
    /// An empty index.
    pub fn new(config: FindingsConfig) -> Self {
        Self {
            config,
            state: RwLock::new(State::default()),
            leases: std::sync::OnceLock::new(),
        }
    }

    /// Gives the index the lease view the findings of the reconciliation view read (ADR
    /// 0031), once; without one they see no lease.
    pub fn set_leases(&self, leases: std::sync::Arc<crate::observe::dhcp::LeaseFacts>) {
        let _ = self.leases.set(leases);
    }

    /// The lease view, when the index has one.
    pub fn leases(&self) -> Option<&std::sync::Arc<crate::observe::dhcp::LeaseFacts>> {
        self.leases.get()
    }

    /// The settings.
    pub fn config(&self) -> &FindingsConfig {
        &self.config
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The newest store revision applied.
    pub fn revision(&self) -> Revision {
        self.read().revision
    }

    /// What a change set touches, without reading anything: whether it changes a record the
    /// index follows (a proposal, an alarm, a job), so [`Self::apply`] needs a read view,
    /// whether it changes an input of the reconciliation view, and whether the index must be
    /// loaded again: a row of a key table changed that the last load could not read, and the
    /// index does not follow those tables.
    pub fn touches(&self, changes: &ChangeSet) -> (bool, bool, bool) {
        let records = changes.changes.iter().any(|change| followed(&change.table));
        let inputs = changes
            .changes
            .iter()
            .any(|change| view_input(&change.table));
        let state = self.read();
        let load = !state.unread_rows.is_empty()
            && changes.changes.iter().any(|change| {
                let row = (change.table.clone(), change.key.clone());
                !followed(&row.0) && state.unread_rows.contains(&row)
            });
        (records, inputs, load)
    }

    /// Records that the index is current at `revision`, for a change set that touches no
    /// record it follows.
    pub fn advance(&self, revision: Revision) {
        let mut state = self.write();
        if revision > state.revision {
            state.revision = revision;
            // The cached counts stay valid; they carry the revision.
            if let Some(counts) = state.counts.as_mut() {
                counts.revision = revision;
            }
        }
    }

    /// Reads every followed source from `owned` at `now` and replaces the proposals, alarms
    /// and jobs of the index. A row that does not decode keeps the finding that the index has
    /// of it. The findings of the reconciliation view are the caller's to refresh
    /// ([`Self::read_view`], [`Self::refresh_view`]).
    ///
    /// # Errors
    ///
    /// Store errors; the index is left as it was, and the caller says so
    /// ([`Self::set_unread`]).
    pub fn load(&self, owned: Arc<dyn ReadView>, now: Timestamp) -> IpamResult<()> {
        let view = owned.as_ref();
        let scan = |table: &TableName, range| view.scan(table, range, usize::MAX, false);
        let mut unread_rows = Rows::new();
        // The rows of the open proposals and of the jobs that wait, as the key tables name them.
        let mut named: Vec<(TableName, Bytes)> = Vec::new();
        for (key, row) in scan(OPEN_KEYS.name(), KeyRange::all())? {
            let id = OPEN_KEYS.decode(&row.value);
            if let Ok(id) = &id {
                named.push((PROPOSALS.name().clone(), PROPOSALS.key(id)));
            }
            if id.is_err() || OPEN_KEYS.decode_key(&key).is_err() {
                unread_rows.insert((OPEN_KEYS.name().clone(), key));
            }
        }
        let mut rows: Vec<Row> = Vec::new();
        for (key, row) in scan(ALARMS.name(), KeyRange::all())? {
            let alarm = Row::decode(ALARMS.name(), &key, Some(&row.value));
            if alarm.unread {
                unread_rows.insert((ALARMS.name().clone(), key));
            }
            rows.push(alarm);
        }
        // Only jobs that wait can wait for a person: `jobs.by_state` names them.
        for state in [JobState::Waiting, JobState::RollingBack] {
            let range = KeyRange::prefix(tenko_core::codec::encode_key(&state));
            for (key, row) in scan(BY_STATE.name(), range)? {
                let id = BY_STATE.decode_key(&key);
                if let Ok((_, id)) = &id {
                    named.push((JOBS.name().clone(), JOBS.key(id)));
                }
                if id.is_err() || BY_STATE.decode(&row.value).is_err() {
                    unread_rows.insert((BY_STATE.name().clone(), key));
                }
            }
        }
        // A key row that does not decode can hide which finding it is about: the own record of
        // each finding that no key names decides whether it stays.
        if unread_rows.iter().any(|(table, _)| !followed(table)) {
            let met: Rows = named.iter().cloned().collect();
            let state = self.read();
            named.extend(
                state
                    .entries
                    .keys()
                    .filter_map(|id| row_of(id))
                    .filter(|row| row.0 != *ALARMS.name() && !met.contains(row)),
            );
        }
        for (table, key) in named {
            let row = Row::read(view, &table, &key)?;
            if row.unread {
                unread_rows.insert((table, key));
            }
            rows.push(row);
        }
        let revision = view.revision();
        drop(owned);
        let mut state = self.write();
        let kept: Vec<Entry> = rows
            .iter()
            .filter(|row| row.unread)
            .filter_map(|row| state.entries.get(&row.of.as_ref()?.0).cloned())
            .collect();
        for prefix in ["proposal:", "alarm:", "job:"] {
            state.remove_prefixed(prefix);
        }
        for entry in kept {
            state.insert(entry);
        }
        for row in rows.into_iter().filter(|row| !row.unread) {
            if let Some((id, _)) = row.of {
                state.put(&id, row.finding);
            }
        }
        let changed: BTreeSet<TableName> = state
            .unread_rows
            .symmetric_difference(&unread_rows)
            .map(|(table, _)| table.clone())
            .collect();
        state.unread_rows = unread_rows;
        state.unread_load = false;
        state.mark(now);
        state.revision = state.revision.max(revision);
        state.counts = None;
        state.log_unread_rows(&changed);
        Ok(())
    }

    /// Applies one change set, reading the changed records from `view` (at or after the
    /// change set's revision). A row that does not decode leaves its finding as it was.
    ///
    /// # Errors
    ///
    /// Store errors; nothing of the change set is applied.
    pub fn apply(&self, view: &dyn ReadView, changes: &ChangeSet) -> IpamResult<Applied> {
        let mut applied = Applied::default();
        let mut rows = Vec::new();
        for change in &changes.changes {
            if view_input(&change.table) {
                applied.view_inputs = true;
            }
            if followed(&change.table) {
                rows.push((change, Row::read(view, &change.table, &change.key)?));
            }
        }
        let mut state = self.write();
        let mut tables = BTreeSet::new();
        for (change, row) in rows {
            let key = (change.table.clone(), change.key.clone());
            let news = if row.unread {
                state.unread_rows.insert(key)
            } else {
                state.unread_rows.remove(&key)
            };
            if news {
                tables.insert(change.table.clone());
            }
            if !row.unread
                && let Some((id, object)) = row.of
                && state.put(&id, row.finding)
            {
                applied.changed.push(object);
            }
        }
        applied.marker = state.mark(changes.at);
        state.revision = state.revision.max(changes.revision);
        state.log_unread_rows(&tables);
        Ok(applied)
    }

    /// Reads from `view` the one record that the finding `id` stands for, and answers its
    /// finding, if it has one now: for an identifier that the index lacks while the marker is
    /// up. None for a finding that is no proposal, alarm or job.
    ///
    /// # Errors
    ///
    /// `sys.store.codec` when the record does not decode, without what it holds, and the
    /// error of a store that cannot read it.
    pub fn read_record(view: &dyn ReadView, id: &str) -> IpamResult<Option<Finding>> {
        let Some((table, key)) = row_of(id) else {
            return Ok(None);
        };
        let row = Row::read(view, &table, &key)?;
        if row.unread {
            return Err(IpamError::new(
                StoreError::CODEC,
                500,
                "the record of this finding cannot be read",
            ));
        }
        Ok(row.finding)
    }

    fn view_findings(&self, read: &ViewRead) -> Vec<ViewFinding> {
        let now = read.now;
        let derived = view::findings_view(&read.read);
        let mut out: Vec<ViewFinding> = derived
            .rows
            .iter()
            .filter_map(|row| {
                map::of_row(
                    row,
                    derived.unseen_since.get(&row.key).copied(),
                    now,
                    &self.config,
                )
            })
            .collect();
        out.extend(derived.artifacts.iter().map(|artifact| ViewFinding {
            finding: map::of_artifact(artifact),
            covered_by_conflict: None,
        }));
        out
    }

    fn replace_view(state: &mut State, derived: Vec<ViewFinding>) -> bool {
        let before: BTreeMap<String, Arc<Finding>> = state
            .entries
            .range("reconcile:".to_owned()..)
            .take_while(|(id, _)| id.starts_with("reconcile:"))
            .map(|(id, entry)| (id.clone(), Arc::clone(&entry.finding)))
            .collect();
        state.remove_prefixed("reconcile:");
        let mut after = BTreeMap::new();
        for item in derived {
            let finding = Arc::new(item.finding);
            after.insert(finding.id.clone(), Arc::clone(&finding));
            state.insert(Entry {
                finding,
                covered_by_conflict: item.covered_by_conflict,
                conflict_subject: None,
            });
        }
        before != after
    }

    /// Reads from `view` what the findings of the reconciliation view at `now` are derived
    /// from ([`FindingsIndex::refresh_view`]). It owns what it read: the caller drops the view
    /// before the findings are computed.
    ///
    /// # Errors
    ///
    /// Store and decoding errors.
    pub fn read_view(&self, view: &dyn ReadView, now: Timestamp) -> IpamResult<ViewRead> {
        Ok(ViewRead {
            read: view::ViewRead::load(view, self.leases.get().map(AsRef::as_ref), now)?,
            revision: view.revision(),
            now,
        })
    }

    /// Replaces the findings of the reconciliation view with what they derive from `read`.
    /// Answers whether the list changed, the marker included.
    pub fn refresh_view(&self, read: &ViewRead) -> bool {
        let derived = self.view_findings(read);
        let mut state = self.write();
        let changed = Self::replace_view(&mut state, derived);
        state.revision = state.revision.max(read.revision);
        state.unread_view = false;
        state.view_read = true;
        state.mark(read.now) || changed
    }

    /// Says that `what` could not be read at `now`: the marker is up until a good
    /// [`Self::load`] or [`Self::refresh_view`] reads it. Answers whether the list changed.
    pub fn set_unread(&self, what: Unread, now: Timestamp) -> bool {
        let mut state = self.write();
        match what {
            Unread::Load => state.unread_load = true,
            Unread::View => state.unread_view = true,
        }
        state.mark(now)
    }

    /// Whether the reconciliation view is unread and has not been read since the start, so
    /// that the index cannot know any finding of it.
    pub fn view_never_read(&self) -> bool {
        let state = self.read();
        state.unread_view && !state.view_read
    }

    /// Replaces the health findings with `items` as of `now`; a condition keeps the time it
    /// was first seen while it lasts. The marker is no condition of the status, so it stays
    /// as it is. Answers whether they changed.
    pub fn set_health(&self, items: &[HealthItem], now: Timestamp) -> bool {
        let mut state = self.write();
        let mut ids: BTreeSet<String> = items.iter().map(HealthItem::id).collect();
        ids.insert(map::UNREAD_ID.to_owned());
        state.health_since.retain(|id, _| ids.contains(id));
        let mut changed = false;
        let gone: Vec<String> = state
            .entries
            .range("health:".to_owned()..)
            .take_while(|(id, _)| id.starts_with("health:"))
            .filter(|(id, _)| !ids.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            changed |= state.remove(&id);
        }
        for item in items {
            let id = item.id();
            if id == map::UNREAD_ID {
                continue;
            }
            let first = *state.health_since.entry(id.clone()).or_insert(now);
            // A condition that knows when it was raised (the disk warning) says so itself.
            let since = item
                .params
                .get("raised_at")
                .and_then(|at| at.parse().ok())
                .unwrap_or(first);
            changed |= state.put(&id, Some(map::of_health(item, since)));
        }
        changed
    }

    /// Replaces the topology's findings (its root and the WLAN rules) with `findings` as of
    /// `now`; a finding keeps the time it was first seen while it lasts. Answers whether they
    /// changed.
    pub fn set_topology(&self, findings: Vec<Finding>, now: Timestamp) -> bool {
        const PREFIX: &str = "topology:";
        let mut state = self.write();
        let ids: BTreeSet<String> = findings.iter().map(|f| f.id.clone()).collect();
        state.topology_since.retain(|id, _| ids.contains(id));
        let mut changed = false;
        let gone: Vec<String> = state
            .entries
            .range(PREFIX.to_owned()..)
            .take_while(|(id, _)| id.starts_with(PREFIX))
            .filter(|(id, _)| !ids.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            changed |= state.remove(&id);
        }
        for mut finding in findings {
            if !finding.id.starts_with(PREFIX) {
                continue;
            }
            finding.since = *state
                .topology_since
                .entry(finding.id.clone())
                .or_insert(now);
            let id = finding.id.clone();
            changed |= state.put(&id, Some(finding));
        }
        changed
    }

    /// One finding by identifier, if it is listed.
    pub fn get(&self, id: &str) -> Option<Finding> {
        let state = self.read();
        state
            .entries
            .get(id)
            .filter(|entry| state.visible(entry))
            .map(|entry| (*entry.finding).clone())
    }

    /// The counts of every listed finding. Cached until the next change, so a read costs a
    /// copy.
    pub fn counts(&self) -> FindingCounts {
        if let Some(counts) = self.read().counts {
            return counts;
        }
        let mut state = self.write();
        let counts = Self::count(&state, &|_| true);
        state.counts = Some(counts);
        counts
    }

    /// The counts of the listed findings that `keep` admits (a scoped reader).
    pub fn counts_where(&self, keep: &dyn Fn(&Finding) -> bool) -> FindingCounts {
        Self::count(&self.read(), keep)
    }

    fn count(state: &State, keep: &dyn Fn(&Finding) -> bool) -> FindingCounts {
        let mut counts = FindingCounts {
            revision: state.revision,
            ..FindingCounts::default()
        };
        for entry in state.entries.values() {
            if state.visible(entry) && keep(&entry.finding) {
                counts.add(&entry.finding);
            }
        }
        counts
    }

    /// Lists findings (see [`FindingQuery`]) that `keep` admits.
    ///
    /// # Errors
    ///
    /// `ipam.invalid_filter` for a limit out of range, `ipam.invalid_cursor`.
    pub fn list(
        &self,
        query: &FindingQuery,
        keep: &dyn Fn(&Finding) -> bool,
    ) -> IpamResult<FindingPage> {
        let limit = match query.limit {
            None => DEFAULT_LIMIT,
            Some(limit) if (1..=MAX_LIMIT).contains(&limit) => limit,
            Some(_) => {
                return Err(invalid_filter(
                    "limit",
                    format!("limit is 1 to {MAX_LIMIT}"),
                ));
            }
        };
        let after = query
            .cursor
            .as_deref()
            .map(|text| {
                from_hex(text).ok_or_else(|| {
                    IpamError::new(codes::INVALID_CURSOR, 400, "the cursor is malformed")
                        .titled("Invalid cursor")
                        .field("cursor", codes::INVALID_CURSOR)
                })
            })
            .transpose()?;
        let state = self.read();
        let mut rows: Vec<(Vec<u8>, Arc<Finding>)> = state
            .entries
            .values()
            .filter(|entry| state.visible(entry))
            .filter(|entry| query.matches(&entry.finding) && keep(&entry.finding))
            .map(|entry| (sort_key(&entry.finding), Arc::clone(&entry.finding)))
            .filter(|(key, _)| after.as_ref().is_none_or(|after| key > after))
            .collect();
        let revision = state.revision;
        drop(state);
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = if more {
            rows.last().map(|(key, _)| to_hex(key))
        } else {
            None
        };
        Ok(FindingPage {
            items: rows
                .into_iter()
                .map(|(_, finding)| (*finding).clone())
                .collect(),
            next_cursor,
            revision,
        })
    }

    /// How many findings the index holds, hidden ones included (tests and metrics).
    pub fn len(&self) -> usize {
        self.read().entries.len()
    }

    /// Whether the index holds no finding.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts a finding as if a source had produced it (tests and benchmarks).
    #[doc(hidden)]
    pub fn insert_for_test(&self, finding: Finding) {
        let id = finding.id.clone();
        self.write().put(&id, Some(finding));
    }

    /// Replaces the findings of the view (tests).
    #[cfg(test)]
    pub(crate) fn insert_view_for_test(&self, derived: Vec<ViewFinding>) {
        Self::replace_view(&mut self.write(), derived);
    }
}
