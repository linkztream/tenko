//! The zone service (WP4.2, plan sections 2.4 and 2.5, ADR 0017): zones, RRsets, access
//! lists and TSIG keys in the replicated store.
//!
//! The engine reads what this service writes and never writes itself. Every write is
//! planned against a read view, checked with the rules of the model and committed as one
//! batch with its audit record; a batch expects the versions it read, so a concurrent
//! change makes it stale and the service plans again ([`ZoneConfig::max_attempts`]).
//!
//! | Module | What |
//! |---|---|
//! | this module | [`ZoneService`]: zones (create, read, change, delete) and RRset reads |
//! | [`records`] | batch changes of RRsets with a dry run and a diff |
//! | [`serial`] | SOA serials per policy |
//! | [`journal`] | the IXFR journal of each zone scope, bounded by entries and days |
//! | [`zonefile`] | the zone file reader (`$ORIGIN`, `$TTL`, `$GENERATE`; `$INCLUDE` refused) and writer, Tenko's own |
//! | [`encoding`] | base64, base32hex and hex for zone files and TSIG secrets |
//! | [`export`] | the zone file export (MIG-15) |
//! | [`import`] | the zone file import: preview, then a background job in chunks |
//! | [`acl`] | access lists |
//! | [`keys`] | TSIG keys, the secret in the vault |
//! | [`kerberos`] | the Kerberos account of secure updates: adopt, import, rotation, self-test, the watcher (WP13.3) |
//! | [`ownership`] | the owners of names: the locator-name list, the owner view, release and assignment (WP13.4) |
//! | [`jobs`] | the inline job of every change but DHCP's name updates, and the job runner stand-in |
//! | [`views`] | views, their positions and the scope rule (WP6.4) |
//! | [`secondary`] | secondary and catalog zones: transfers in as a leader service (WP6.1) |
//! | [`signing`] | the signing state, the writes of a signing pass, the rollover's start (WP6.3) |
//! | [`flip`] | the flip of a zone between secondary and primary in place, and the release of frozen names |
//!
//! # Zones
//!
//! A primary or RPZ zone holds data: on creation each scope gets the apex SOA (from
//! [`SoaDefaults`] and the first serial of the policy) and the NS set of the name servers
//! given. A secondary zone is created empty and filled by zone transfers ([`secondary`]),
//! whose RRsets carry the origin `transfer` and are read-only to every other writer
//! (`dns.zone.secondary`); a stub or forward zone is a row only. A change of the SOA values rewrites the SOA of every scope with the next
//! serial; a new scope gets an SOA and a copy of the default scope's NS set; a removed
//! scope loses its RRsets and journal. Deleting a zone removes its RRsets and journal in
//! the same batch when they fit in one; a larger zone loses its row first (the engine stops
//! serving it) and the rest is purged in batches right after.
//!
//! The RRsets per origin of a zone are counted with store counters (added and removed per
//! zone and origin), so a zone list needs no scan of the records.

pub mod acl;
pub mod encoding;
mod error;
pub mod export;
pub mod follow;
pub mod import;
pub mod jobs;
pub mod journal;
// WP13.3: the Kerberos account of secure updates.
pub mod kerberos;
// WP13.3: end.
pub mod keys;
// WP13.4: the owner view.
pub mod ownership;
pub mod records;
// WP6.1: the leader service of secondary and catalog zones, and the read-only rule.
pub mod secondary;
pub mod serial;
// WP6.4: views and the scope rule.
pub mod views;
// WP6.3: the signer's entry points and the writes of a signing pass.
pub mod signing;
pub mod zonefile;
// The flip of a zone in place and the release of its frozen names.
pub mod flip;
// The compare of a takeover zone with its run's domain controllers.
pub mod compare;
// WP14.2: a DHCP takeover's adoption of Windows' DHCP names as `dhcp` records.
pub mod adopt;

#[cfg(test)]
mod publish_tests;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, sync::Arc};

use tenko_core::{
    CounterKey, ObjectRef, PrefixId, RequestCtx, Revision, TenantId,
    audit::{AuditDraft, FieldChange},
    codec::key::{encode_key, prefix_successor},
    dns::{
        DnsName, DnssecMode, DnssecPolicy, JournalEntry, JournalRecord, Origin, Publish, Rdata,
        RecordData, RrSet, RrSetKey, Rtype, ScopeName, SecondarySource, SerialPolicy, SoaDefaults,
        TransferPolicy, UpdatePolicy, Zone, ZoneId, ZoneKind, ZoneScope, audit, check_apex, codes,
        tables::{ACLS, JOURNAL, JOURNAL_BYTES, NAME_OWNERS, RRSETS, TRANSFER_STATE, ZONES},
    },
    ipam::Stamp,
    metrics::{Counter, Desc},
};
use tenko_store::{KeyRange, ReadConsistency, ReadView, ReadViewExt, Store, WriteBatch, format};
use tenko_vault::Vault;

use crate::xfr::access::run_exception;

pub use error::{ZoneError, ZoneResult};
pub use import::ImportStaging;
pub use jobs::{DirectJobs, Written, ZoneJobs};
pub use journal::JournalLimits;

/// Limits of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneConfig {
    /// Changes in one batch.
    pub max_changes: usize,
    /// The journal bounds per zone scope.
    pub journal: JournalLimits,
    /// RRsets per batch of an import.
    pub import_chunk: usize,
    /// Plans before a contended write gives up.
    pub max_attempts: u32,
    /// The largest zone file an import takes, in bytes.
    pub max_zone_file_bytes: usize,
    /// Records one `$GENERATE` line may produce.
    pub max_generate: u32,
}

impl Default for ZoneConfig {
    fn default() -> Self {
        Self {
            max_changes: 10_000,
            journal: JournalLimits::default(),
            import_chunk: 5_000,
            max_attempts: 16,
            max_zone_file_bytes: 1 << 30,
            max_generate: 65_536,
        }
    }
}

/// A new zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewZone {
    /// The apex.
    pub name: DnsName,
    /// What the zone is.
    pub kind: ZoneKind,
    /// The owning tenant.
    pub tenant: Option<TenantId>,
    /// Scopes besides `default`.
    pub scopes: Vec<ZoneScope>,
    /// How the serial moves.
    pub serial: SerialPolicy,
    /// The SOA values.
    pub soa: SoaDefaults,
    /// The apex NS set of a primary or RPZ zone.
    pub name_servers: Vec<DnsName>,
    /// Zone transfers and NOTIFY.
    pub transfer: TransferPolicy,
    /// Dynamic updates.
    pub update: UpdatePolicy,
    /// Signing.
    pub dnssec: DnssecPolicy,
    /// The servers of a secondary, stub or forward zone.
    pub source: Option<SecondarySource>,
    /// Free text.
    pub description: Option<String>,
    /// The IPAM prefix whose reverse zone this is (plan section 2.6); set by the DNS
    /// actuator of IPAM, never by the API.
    pub reverse_of: Option<PrefixId>,
    // WP6.1: catalog zones.
    /// A catalog zone (RFC 9432, [`Zone::catalog`]).
    pub catalog: bool,
}

/// Changes to a zone; the name and the kind do not change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneChange {
    /// The scopes, `default` included.
    pub scopes: Option<Vec<ZoneScope>>,
    /// How the serial moves.
    pub serial: Option<SerialPolicy>,
    /// The SOA values.
    pub soa: Option<SoaDefaults>,
    /// Zone transfers and NOTIFY.
    pub transfer: Option<TransferPolicy>,
    /// Dynamic updates.
    pub update: Option<UpdatePolicy>,
    /// Signing.
    pub dnssec: Option<DnssecPolicy>,
    /// The servers of a secondary, stub or forward zone.
    pub source: Option<SecondarySource>,
    /// Free text; an empty string clears it.
    pub description: Option<String>,
    /// The IPAM prefix whose reverse zone this is; `Some(None)` clears it (the DNS actuator
    /// of IPAM adopts a zone with it, never the API).
    pub reverse_of: Option<Option<PrefixId>>,
    // WP6.1: catalog zones.
    /// Whether the zone is a catalog zone (RFC 9432).
    pub catalog: Option<bool>,
    /// The mapping of one scope, `None` clearing it: the one writer of [`ZoneScope::publish`]
    /// (`PUT` and `DELETE /dns/zones/{id}/scopes/{scope}/publish`), from data format
    /// [`PUBLISH_FORMAT`] on.
    pub publish: Option<(ScopeName, Option<Publish>)>,
}

/// The data format from which a zone scope keeps its mapping ([`ZoneScope::publish`]): a
/// binary of an earlier format would drop the mapping unseen at its next write of the zone.
pub const PUBLISH_FORMAT: u32 = 10;

/// What a zone list shows besides the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSummary {
    /// The SOA serial of the default scope, 0 for a zone without data.
    pub soa_serial: u32,
    /// RRsets in all scopes.
    pub rrsets: u64,
    /// RRsets per origin present, sorted by origin.
    pub origins: Vec<(Origin, u64)>,
}

/// A zone as read, with the revision of its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRow {
    /// The zone.
    pub zone: Zone,
    /// The revision of the row.
    pub revision: Revision,
}

/// What a zone write reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneWritten {
    /// The zone after the write.
    pub zone: Zone,
    /// The revision of the write.
    pub revision: Revision,
    /// The inline job; none when nothing changed.
    pub job: Option<tenko_core::JobId>,
}

const ORIGINS: [Origin; 7] = [
    Origin::Manual,
    Origin::Ipam,
    Origin::Dynamic,
    Origin::Dhcp,
    Origin::Ad,
    Origin::Transfer,
    // WP6.3: the signer's rows.
    Origin::Dnssec,
];

fn origin_index(origin: Origin) -> u8 {
    match origin {
        Origin::Manual => 0,
        Origin::Ipam => 1,
        Origin::Dynamic => 2,
        Origin::Dhcp => 3,
        Origin::Ad => 4,
        Origin::Transfer => 5,
        // WP6.3: the signer's rows.
        Origin::Dnssec => 6,
    }
}

pub(crate) fn origin_added(zone: ZoneId, origin: Origin) -> CounterKey {
    CounterKey::with("dns.rrsets.added", &(zone, origin_index(origin)))
}

fn origin_removed(zone: ZoneId, origin: Origin) -> CounterKey {
    CounterKey::with("dns.rrsets.removed", &(zone, origin_index(origin)))
}

/// The RRsets of one origin in a zone, from its counters.
///
/// # Errors
///
/// The store's error.
pub(crate) fn origin_count(view: &dyn ReadView, zone: ZoneId, origin: Origin) -> ZoneResult<u64> {
    let added = view.counter(&origin_added(zone, origin))?;
    Ok(added.saturating_sub(view.counter(&origin_removed(zone, origin))?))
}

/// The version of the zone set: every zone create and delete bumps it (so that two creates
/// of one name cannot both commit), and so do a change of a zone's scopes, kind or `served`
/// and every NS RRset written ([`stage_put`], [`stage_delete`]). A batch that expects it was
/// planned on the zones and delegations that answer now. An absent counter reads 0; the key
/// keeps its first name, which stored data holds.
pub fn zone_set() -> CounterKey {
    CounterKey::new("dns.zones.names")
}

/// `tenko_dns_zone_write_retries_total`: zone writes planned again after a stale commit.
pub static WRITE_RETRIES: Counter = Counter::new(Desc::counter(
    "tenko_dns_zone_write_retries",
    "Zone writes planned again because the zone changed meanwhile",
));

/// `tenko_dns_zone_write_exhausted_total`: zone writes refused when every attempt was stale.
pub static WRITE_EXHAUSTED: Counter = Counter::new(Desc::counter(
    "tenko_dns_zone_write_exhausted",
    "Zone writes refused because the zone kept changing over every attempt",
));

/// Adds the write of `new` over `old` at the revision it was read (or over no RRset) to
/// `batch`, with its counters. The batch expects that revision (or the key's absence), so
/// a write made since the plan makes it stale.
///
/// # Errors
///
/// `sys.internal` when `old` is an RRset of another key (its expectation would name the
/// wrong row), or a codec error.
pub(crate) fn stage_put(
    batch: &mut WriteBatch,
    old: Option<(&RrSet, Revision)>,
    new: &RrSet,
) -> ZoneResult<()> {
    if old.is_some_and(|(old, _)| old.key() != new.key()) {
        let detail = format!("an RRset staged over another key: {:?}", new.key());
        return Err(ZoneError::new(
            tenko_core::error::codes::INTERNAL,
            500,
            detail,
        ));
    }
    batch.expect_typed(&RRSETS, &new.key(), old.map(|(_, revision)| revision));
    stage_put_unchecked(batch, old.map(|(old, _)| old), new)
}

/// [`stage_put`] without the expectation.
///
/// # Errors
///
/// A codec error.
// shortcut: an import chunk expects nothing it replaces (the import's module doc); P3a'-2
// makes it expect each key, the scope SOA and the zone row, and then this goes.
fn stage_put_unchecked(batch: &mut WriteBatch, old: Option<&RrSet>, new: &RrSet) -> ZoneResult<()> {
    batch.put_typed(&RRSETS, &new.key(), new)?;
    // shortcut: an apex NS write bumps the zone set too (an RRset does not know its apex);
    // tell the two apart when the retry metric shows apex NS edits replanning other writes.
    if new.rtype == Rtype::NS {
        batch.bump(zone_set());
    }
    match old {
        Some(old) if old.origin == new.origin => {}
        Some(old) => {
            batch.bump(origin_removed(old.zone, old.origin));
            batch.bump(origin_added(new.zone, new.origin));
        }
        None => {
            batch.bump(origin_added(new.zone, new.origin));
        }
    }
    Ok(())
}

/// Stages one planned change of the RRset at `key`, `old` with the revision it was read at
/// (`None`: absent): a write, a deletion, or with nothing to write the expectation alone.
///
/// # Errors
///
/// A codec error.
pub(crate) fn stage_change(
    batch: &mut WriteBatch,
    key: &RrSetKey,
    old: Option<(&RrSet, Revision)>,
    new: Option<&RrSet>,
) -> ZoneResult<()> {
    match (old, new) {
        (old, Some(new)) => stage_put(batch, old, new)?,
        (Some((old, revision)), None) => stage_delete(batch, old, revision),
        (None, None) => {
            batch.expect_typed(&RRSETS, key, None);
        }
    }
    Ok(())
}

/// Adds the deletion of `old`, read at `revision`, to `batch`, with its counter; the batch
/// expects that revision.
pub(crate) fn stage_delete(batch: &mut WriteBatch, old: &RrSet, revision: Revision) {
    batch.expect_typed(&RRSETS, &old.key(), Some(revision));
    batch.delete_typed(&RRSETS, &old.key());
    batch.bump(origin_removed(old.zone, old.origin));
    if old.rtype == Rtype::NS {
        batch.bump(zone_set());
    }
}

/// Every RRset of a zone scope, with its revision.
fn scope_rows(
    view: &dyn ReadView,
    zone: ZoneId,
    scope: &ScopeName,
) -> ZoneResult<Vec<(RrSetKey, RrSet, Revision)>> {
    let range = rrset_range(zone, Some(scope), None);
    Ok(view.scan_typed(&RRSETS, range, usize::MAX, false)?)
}

/// The key range of a zone's RRsets, of one scope, or of one owner name in a scope.
pub(crate) fn rrset_range(
    zone: ZoneId,
    scope: Option<&ScopeName>,
    name: Option<&DnsName>,
) -> KeyRange {
    let prefix = match (scope, name) {
        (Some(scope), Some(name)) => encode_key(&(zone, scope.clone(), name.clone())),
        (Some(scope), None) => encode_key(&(zone, scope.clone())),
        _ => encode_key(&zone),
    };
    KeyRange::prefix(prefix)
}

/// The RRsets of one owner name in a scope, with their revisions.
///
/// # Errors
///
/// The store's error.
pub(crate) fn node(
    view: &dyn ReadView,
    zone: ZoneId,
    scope: &ScopeName,
    name: &DnsName,
) -> ZoneResult<Vec<(RrSet, Revision)>> {
    Ok(view
        .scan_typed(
            &RRSETS,
            rrset_range(zone, Some(scope), Some(name)),
            usize::MAX,
            false,
        )?
        .into_iter()
        .map(|(_, rrset, revision)| (rrset, revision))
        .collect())
}

/// The SOA record data of a zone scope's SOA RRset.
pub(crate) fn soa_data(rrset: &RrSet) -> Option<RecordData> {
    rrset
        .records()
        .ok()
        .and_then(|records| records.into_iter().next())
        .filter(|data| matches!(data, RecordData::Soa { .. }))
}

/// The serial of an SOA RRset.
pub(crate) fn soa_serial(rrset: &RrSet) -> Option<u32> {
    match soa_data(rrset) {
        Some(RecordData::Soa { serial, .. }) => Some(serial),
        _ => None,
    }
}

/// The SOA RRset of a scope from its values and a serial.
pub(crate) fn soa_rrset(
    zone: &Zone,
    scope: &ScopeName,
    soa: &SoaDefaults,
    serial: u32,
    stamp: Stamp,
) -> RrSet {
    RrSet {
        zone: zone.id,
        scope: scope.clone(),
        name: zone.name.clone(),
        rtype: Rtype::SOA,
        ttl: soa.ttl,
        rdata: vec![Rdata::from_data(&RecordData::Soa {
            mname: soa.mname.clone(),
            rname: soa.rname.clone(),
            serial,
            refresh: soa.refresh,
            retry: soa.retry,
            expire: soa.expire,
            minimum: soa.minimum,
        })],
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: stamp,
    }
}

/// The records of an RRset as journal records.
pub(crate) fn journal_records(rrset: &RrSet) -> impl Iterator<Item = JournalRecord> + '_ {
    rrset.rdata.iter().map(|rdata| JournalRecord {
        name: rrset.name.clone(),
        rtype: rrset.rtype,
        ttl: rrset.ttl,
        rdata: rdata.clone(),
    })
}

/// The name a change of `zone` flushes on every DNS node: a stub zone's apex.
fn stub_suffix(zone: &Zone) -> Option<&DnsName> {
    (zone.kind == ZoneKind::Stub).then_some(&zone.name)
}

/// Whether a zone of this kind holds RRsets.
pub fn holds_data(kind: ZoneKind) -> bool {
    matches!(kind, ZoneKind::Primary | ZoneKind::Rpz)
}

/// The zone service. Cheap to share as `Arc<ZoneService>`.
pub struct ZoneService {
    store: Arc<dyn Store>,
    jobs: Arc<dyn ZoneJobs>,
    vault: Option<Arc<dyn Vault>>,
    staging: Arc<ImportStaging>,
    config: ZoneConfig,
    direct: Option<Arc<DirectJobs>>,
    /// The flips and releases that run on this node ([`flip`]).
    flips: flip::Permits,
    /// The one compare that runs on this node ([`compare`]).
    compares: tokio::sync::Semaphore,
}

impl std::fmt::Debug for ZoneService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneService")
            .field("config", &self.config)
            .field("vault", &self.vault.is_some())
            .finish_non_exhaustive()
    }
}

/// Registers the step handlers of the zone service with the job engine: `dns.write` and
/// the steps of an import, which read the zone files staged in `staging`.
pub fn register_steps(engine: &mut tenko_jobs::JobEngine, staging: &Arc<ImportStaging>) {
    for handler in step_handlers(staging) {
        engine.register(handler);
    }
}

/// The step handlers of the zone service.
pub fn step_handlers(staging: &Arc<ImportStaging>) -> Vec<Arc<dyn tenko_jobs::StepHandler>> {
    let mut handlers: Vec<Arc<dyn tenko_jobs::StepHandler>> = vec![Arc::new(jobs::WriteStep)];
    handlers.extend(import::step_handlers(staging));
    handlers
}

/// The error of a failed commit: a failed fence is 412, not stale, since planning again
/// cannot bring the office back; any other store error as it is.
pub(crate) fn commit_error(error: tenko_store::StoreError) -> ZoneError {
    if tenko_store::fenced_out(&error) {
        ZoneError::new(
            tenko_store::StoreError::PRECONDITION_FAILED,
            412,
            "another member has taken office",
        )
    } else {
        ZoneError::from(error)
    }
}

impl ZoneService {
    /// The service over `store`, writing through `jobs`; TSIG keys need the `vault`. The
    /// import steps registered with the engine must share `staging` ([`register_steps`]).
    pub fn new(
        store: Arc<dyn Store>,
        jobs: Arc<dyn ZoneJobs>,
        vault: Option<Arc<dyn Vault>>,
        staging: Arc<ImportStaging>,
        config: ZoneConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            jobs,
            vault,
            staging,
            config,
            direct: None,
            flips: flip::Permits::default(),
            compares: tokio::sync::Semaphore::new(1),
        })
    }

    /// A service that runs its jobs in place ([`DirectJobs`]), for tests and tools.
    pub fn with_direct_jobs(
        store: Arc<dyn Store>,
        vault: Option<Arc<dyn Vault>>,
        config: ZoneConfig,
    ) -> Arc<Self> {
        let staging = Arc::new(ImportStaging::default());
        let mut direct = DirectJobs::new(Arc::clone(&store));
        for handler in step_handlers(&staging) {
            direct.register(handler);
        }
        let direct = Arc::new(direct);
        Arc::new(Self {
            store,
            jobs: Arc::clone(&direct) as Arc<dyn ZoneJobs>,
            vault,
            staging,
            config,
            direct: Some(direct),
            flips: flip::Permits::default(),
            compares: tokio::sync::Semaphore::new(1),
        })
    }

    /// The store.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// The limits.
    pub fn config(&self) -> ZoneConfig {
        self.config
    }

    /// The job runner.
    pub fn jobs(&self) -> &Arc<dyn ZoneJobs> {
        &self.jobs
    }

    /// The in-place job runner of a service made with [`ZoneService::with_direct_jobs`],
    /// which keeps the background jobs it ran.
    pub fn direct_jobs(&self) -> Option<&Arc<DirectJobs>> {
        self.direct.as_ref()
    }

    /// A read view, at least at `at_least` when given (read-your-writes).
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn view(&self, at_least: Option<Revision>) -> ZoneResult<Arc<dyn ReadView>> {
        let consistency = match at_least {
            Some(revision) => ReadConsistency::AtLeast(revision),
            None => ReadConsistency::Local,
        };
        Ok(self.store.read(consistency).await?)
    }

    async fn fresh_view(&self, attempt: u32) -> ZoneResult<Arc<dyn ReadView>> {
        let consistency = if attempt == 0 {
            ReadConsistency::Local
        } else {
            ReadConsistency::Linearizable
        };
        Ok(self.store.read(consistency).await?)
    }

    /// Plans with `plan` against fresh views and commits its batch as an inline job (one
    /// planned without a job directly), planning again after a stale write. `plan`
    /// returns the batch, a summary line, the targets and its own result, or `None` when
    /// there is nothing to write.
    pub(crate) async fn execute<T, F>(
        &self,
        cx: &RequestCtx,
        mut plan: F,
    ) -> ZoneResult<(T, Option<Written>)>
    where
        F: FnMut(&dyn ReadView) -> ZoneResult<Planned<T>>,
    {
        self.execute_async(cx, |view| std::future::ready(plan(view.as_ref())))
            .await
    }

    /// [`ZoneService::execute`] with a plan that takes its view and may run elsewhere (a
    /// blocking thread for a plan over a whole zone).
    pub(crate) async fn execute_async<T, F, P>(
        &self,
        cx: &RequestCtx,
        mut plan: P,
    ) -> ZoneResult<(T, Option<Written>)>
    where
        P: FnMut(Arc<dyn ReadView>) -> F,
        F: Future<Output = ZoneResult<Planned<T>>>,
    {
        let mut last = None;
        for attempt in 0..self.config.max_attempts {
            if attempt > 0 {
                WRITE_RETRIES.inc();
            }
            let view = self.fresh_view(attempt).await?;
            let planned = plan(view).await?;
            let Some(write) = planned.write else {
                return Ok((planned.result, None));
            };
            let journals = journal::appended_scopes(&write.batch);
            // Only DHCP's name updates are planned without a job
            // ([`ZoneService::change_dhcp_names`]); the batch keeps its audit record.
            let written = if write.job {
                jobs::commit(
                    self.jobs.as_ref(),
                    cx,
                    write.summary,
                    write.targets,
                    write.batch,
                )
                .await
            } else {
                self.store
                    .propose(write.batch)
                    .await
                    .map(|committed| Written {
                        revision: committed.revision,
                        job: None,
                        replayed: false,
                    })
                    .map_err(commit_error)
            };
            match written {
                Ok(written) => return Ok((planned.result, Some(written))),
                Err(error) if error.is_stale() => {
                    tracing::debug!(attempt, "zone write stale; planning again");
                    last = Some(error);
                }
                Err(error) => {
                    if error.coded().code == tenko_store::StoreError::DISK_RESERVE {
                        journal::trim(self.store.as_ref(), self.config.journal, &journals).await;
                    }
                    return Err(error);
                }
            }
        }
        WRITE_EXHAUSTED.inc();
        Err(last.unwrap_or_else(|| {
            ZoneError::new(
                tenko_store::StoreError::PRECONDITION_FAILED,
                409,
                "the zone changed meanwhile",
            )
        }))
    }

    // ----- reads ------------------------------------------------------------------------

    /// A zone.
    ///
    /// # Errors
    ///
    /// `dns.zone.not_found`, or the store's error.
    pub fn zone(view: &dyn ReadView, id: ZoneId) -> ZoneResult<ZoneRow> {
        view.get_typed(&ZONES, &id)?
            .map(|(zone, revision)| ZoneRow { zone, revision })
            .ok_or_else(|| ZoneError::zone_not_found(id))
    }

    /// Every zone, by name.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn zones(view: &dyn ReadView) -> ZoneResult<Vec<ZoneRow>> {
        let mut zones: Vec<ZoneRow> = view
            .scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?
            .into_iter()
            .map(|(_, zone, revision)| ZoneRow { zone, revision })
            .collect();
        zones.sort_by(|a, b| {
            a.zone
                .name
                .as_str()
                .cmp(b.zone.name.as_str())
                .then(a.zone.id.cmp(&b.zone.id))
        });
        Ok(zones)
    }

    /// The zone whose apex is `name`.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn zone_by_name(view: &dyn ReadView, name: &DnsName) -> ZoneResult<Option<ZoneRow>> {
        Ok(Self::zones(view)?
            .into_iter()
            .find(|row| &row.zone.name == name))
    }

    /// The serial and the RRset counts of a zone.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn summary(view: &dyn ReadView, zone: &Zone) -> ZoneResult<ZoneSummary> {
        let mut origins = Vec::new();
        let mut rrsets = 0u64;
        for origin in ORIGINS {
            let count = origin_count(view, zone.id, origin)?;
            if count > 0 {
                origins.push((origin, count));
                rrsets += count;
            }
        }
        let soa_serial = view
            .get_typed(
                &RRSETS,
                &tenko_core::dns::RrSetKey {
                    zone: zone.id,
                    scope: ScopeName::DEFAULT,
                    name: zone.name.clone(),
                    rtype: Rtype::SOA,
                },
            )?
            .and_then(|(rrset, _)| soa_serial(&rrset))
            .unwrap_or_default();
        Ok(ZoneSummary {
            soa_serial,
            rrsets,
            origins,
        })
    }

    /// The serial of a scope's SOA, if the scope has one.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn scope_serial(
        view: &dyn ReadView,
        zone: &Zone,
        scope: &ScopeName,
    ) -> ZoneResult<Option<u32>> {
        Ok(view
            .get_typed(
                &RRSETS,
                &tenko_core::dns::RrSetKey {
                    zone: zone.id,
                    scope: scope.clone(),
                    name: zone.name.clone(),
                    rtype: Rtype::SOA,
                },
            )?
            .and_then(|(rrset, _)| soa_serial(&rrset)))
    }

    // ----- zone writes ------------------------------------------------------------------

    /// Creates a zone; a primary or RPZ zone gets the apex SOA and NS set in every scope.
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid`, `dns.zone.exists`, `dns.record.invalid` for a bad name server,
    /// or a store or job error.
    pub async fn create(&self, cx: &RequestCtx, new: NewZone) -> ZoneResult<ZoneWritten> {
        self.create_with(cx, new, true).await
    }

    /// Creates an unserved secondary zone, as a takeover run's session does (ADR 0038): it
    /// refreshes from its primaries and answers nothing until a flip to primary serves it.
    ///
    /// # Errors
    ///
    /// As [`ZoneService::create`]; `dns.zone.invalid` (`served`) for any other kind.
    pub async fn create_unserved(&self, cx: &RequestCtx, new: NewZone) -> ZoneResult<ZoneWritten> {
        self.create_with(cx, new, false).await
    }

    #[allow(clippy::too_many_lines, reason = "one plan of a new zone")]
    async fn create_with(
        &self,
        cx: &RequestCtx,
        new: NewZone,
        served: bool,
    ) -> ZoneResult<ZoneWritten> {
        // Every create comes here (API, command line, import, migrate, takeover), and a
        // mapping has one writer: the publish route of an existing zone.
        if new.scopes.iter().any(|scope| scope.publish.is_some()) {
            return Err(ZoneError::zone_invalid(
                "scopes.publish",
                "a scope gets its mapping through /dns/zones/{id}/scopes/{scope}/publish once the zone exists",
            ));
        }
        let id = ZoneId::generate();
        let stamp = Stamp::new(cx.now, cx.principal.clone());
        let mut scopes = vec![ZoneScope::default_scope()];
        scopes.extend(new.scopes.iter().cloned());
        let zone = Zone {
            id,
            name: new.name.clone(),
            kind: new.kind,
            tenant: new.tenant,
            scopes,
            serial: new.serial,
            soa: new.soa.clone(),
            transfer: new.transfer.clone(),
            update: new.update.clone(),
            dnssec: new.dnssec.clone(),
            source: new.source.clone(),
            reverse_of: new.reverse_of,
            catalog: new.catalog,
            served,
            description: clean_description(new.description.clone()),
            created: stamp.clone(),
            updated: stamp.clone(),
        };
        zone.validate()?;
        let apex_sets = if holds_data(zone.kind) {
            if new.name_servers.is_empty() {
                return Err(ZoneError::zone_invalid(
                    "name_servers",
                    "a primary or RPZ zone needs at least one name server",
                ));
            }
            let mut sets = Vec::new();
            for scope in &zone.scopes {
                let soa = soa_rrset(
                    &zone,
                    &scope.name,
                    &zone.soa,
                    serial::first(zone.serial, cx.now),
                    stamp.clone(),
                );
                let ns = ns_rrset(
                    &zone,
                    &scope.name,
                    &new.name_servers,
                    zone.soa.ttl,
                    stamp.clone(),
                )?;
                soa.check(&zone.name)?;
                ns.check(&zone.name)?;
                check_apex(&zone.name, [&soa, &ns])?;
                sets.push(soa);
                sets.push(ns);
            }
            sets
        } else {
            if !new.name_servers.is_empty() {
                return Err(ZoneError::zone_invalid(
                    "name_servers",
                    "only a primary or RPZ zone has an NS set of its own",
                ));
            }
            Vec::new()
        };
        let ((), written) = self
            .execute(cx, |view| {
                if Self::zone_by_name(view, &zone.name)?.is_some() {
                    return Err(ZoneError::new(
                        tenko_core::dns::codes::ZONE_EXISTS,
                        409,
                        format!("a zone {} exists", zone.name),
                    )
                    .param("name", zone.name.as_str()));
                }
                secondary::check_catalog_unique(view, &zone)?;
                let mut batch = WriteBatch::for_request(cx);
                stage_acl_refs(&mut batch, view, &zone)?;
                batch.expect_counter(zone_set(), view.counter(&zone_set())?);
                batch.bump(zone_set());
                batch.expect_typed(&ZONES, &zone.id, None);
                batch.put_typed(&ZONES, &zone.id, &zone)?;
                for rrset in &apex_sets {
                    stage_put(&mut batch, None, rrset)?;
                }
                let mut draft =
                    AuditDraft::success(audit::ZONE_CREATE, vec![ObjectRef::from(zone.id)])
                        .with_source_ip(cx.source_ip)
                        .with_context("name", zone.name.as_str())
                        .with_context("kind", kind_name(zone.kind));
                if zone.dnssec.mode != DnssecMode::Off {
                    draft = draft.with_change(FieldChange {
                        object: None,
                        field: "dnssec".to_owned(),
                        old: None,
                        new: serde_json::to_string(&zone.dnssec).ok(),
                    });
                }
                batch.audit(crate::forwarders::flushing(
                    draft,
                    stub_suffix(&zone).as_slice(),
                ));
                Ok(Planned::write(
                    (),
                    batch,
                    format!("create zone {}", zone.name),
                    vec![ObjectRef::from(zone.id)],
                ))
            })
            .await?;
        let written = written.ok_or_else(internal_nothing_written)?;
        Ok(ZoneWritten {
            zone,
            revision: written.revision,
            job: written.job,
        })
    }

    /// Changes a zone. With `expect`, only the row at that revision changes. A change that
    /// ends a takeover run's exception ([`run_exception`]) is audited as
    /// `dns.transfer.exception_end`; none starts it.
    ///
    /// # Errors
    ///
    /// `dns.zone.not_found`, `dns.zone.invalid`, `dns.zone.run_list` for a change that would
    /// start the exception, `dns.dnssec.rollover_running` (409) for a changed `dnssec` while
    /// a rollover job of the zone is not final, 412 when `expect` is stale, or a store or job
    /// error. Who may change `dnssec` is the caller's check.
    #[allow(clippy::too_many_lines, reason = "one plan of a zone change")]
    pub async fn update(
        &self,
        cx: &RequestCtx,
        id: ZoneId,
        change: ZoneChange,
        expect: Option<Revision>,
    ) -> ZoneResult<ZoneWritten> {
        let limits = self.config.journal;
        let (zone, written) = self
            .execute(cx, |view| {
                let row = Self::zone(view, id)?;
                check_expect(expect, row.revision)?;
                let before = row.zone;
                let mut zone = before.clone();
                let stamp = Stamp::new(cx.now, cx.principal.clone());
                let mut fields = Vec::new();
                if let Some(scopes) = &change.scopes {
                    zone.scopes = keep_publish(&before, scopes)?;
                    fields.push("scopes");
                }
                if let Some((name, publish)) = &change.publish {
                    let stored = format::read_stored(view)?.map(|(stored, _)| stored.version);
                    if stored.is_none_or(|version| version < PUBLISH_FORMAT) {
                        return Err(ZoneError::zone_invalid(
                            "publish",
                            "the data format is below 10 until every controller runs this version: map the scope after the upgrade",
                        ));
                    }
                    let Some(scope) = zone.scopes.iter_mut().find(|scope| &scope.name == name)
                    else {
                        return Err(ZoneError::zone_invalid("scope", "the zone has no such scope"));
                    };
                    scope.publish = publish.clone().map(sorted);
                    fields.push("publish");
                }
                if let Some(policy) = change.serial {
                    zone.serial = policy;
                    fields.push("serial");
                }
                if let Some(soa) = &change.soa {
                    zone.soa = soa.clone();
                    fields.push("soa");
                }
                if let Some(transfer) = &change.transfer {
                    zone.transfer = transfer.clone();
                    fields.push("transfer");
                }
                if let Some(update) = &change.update {
                    zone.update = update.clone();
                    fields.push("update");
                }
                if let Some(dnssec) = &change.dnssec {
                    zone.dnssec = dnssec.clone();
                    fields.push("dnssec");
                }
                if let Some(source) = &change.source {
                    zone.source = Some(source.clone());
                    fields.push("source");
                }
                if let Some(description) = &change.description {
                    zone.description = clean_description(Some(description.clone()));
                    fields.push("description");
                }
                if let Some(reverse_of) = change.reverse_of {
                    zone.reverse_of = reverse_of;
                    fields.push("reverse_of");
                }
                if let Some(catalog) = change.catalog {
                    zone.catalog = catalog;
                    fields.push("catalog");
                }
                zone.validate()?;
                secondary::check_catalog_unique(view, &zone)?;
                if zone == before {
                    return Ok(Planned::nothing(zone));
                }
                if run_exception(&before).is_none()
                    && let Some(list) = run_exception(&zone)
                {
                    let refused = ZoneError::new(codes::ZONE_RUN_LIST, 409, "only a takeover run's flip lets the run's domain controllers transfer the zone without TSIG: attach another access list, or keep `require_tsig` on");
                    return Err(refused.param("list", list.to_string()));
                }
                // Any change of the signing policy waits for a running rollover.
                let signing = if zone.dnssec == before.dnssec {
                    None
                } else {
                    Some(signing::refuse_running_rollover(view, &before)?)
                };
                zone.updated = stamp.clone();
                let mut batch = WriteBatch::for_request(cx);
                if let Some(revision) = signing {
                    batch.expect_typed(&tenko_core::dns::tables::SIGN_STATE, &id, revision);
                }
                if let Some(id) = run_exception(&before).filter(|_| run_exception(&zone).is_none())
                    && let Some((list, _)) = view.get_typed(&ACLS, &id)?
                {
                    let end = audit::TRANSFER_EXCEPTION_END;
                    acl::stage_exception(cx, &mut batch, &before, &list, end);
                }
                stage_acl_refs(&mut batch, view, &zone)?;
                // WP6.4: a scope a view names is not removed.
                views::stage_zone_refs(&mut batch, view, &before, Some(&zone))?;
                if let Some((scope, _)) = &change.publish {
                    views::stage_publish_refs(&mut batch, view, &zone, scope)?;
                }
                batch.expect_typed(&ZONES, &id, Some(row.revision));
                batch.put_typed(&ZONES, &id, &zone)?;
                if zone.scopes != before.scopes {
                    batch.bump(zone_set());
                }
                let leftovers = if holds_data(zone.kind) {
                    Self::stage_scope_changes(&mut batch, view, &before, &zone, &stamp, limits)?
                } else {
                    0
                };
                let mut draft = AuditDraft::success(audit::ZONE_UPDATE, vec![ObjectRef::from(id)])
                    .with_source_ip(cx.source_ip)
                    .with_context("name", zone.name.as_str());
                if leftovers > 0 {
                    draft = draft.with_context("leftovers", leftovers.to_string());
                }
                if let Some((scope, _)) = &change.publish {
                    draft = draft.with_context("scope", scope.as_str());
                }
                for field in &fields {
                    // The signing policy holds no key material; its JSON shows on, off and
                    // the changed setting.
                    let (old, new) = if *field == "dnssec" {
                        let policy = |zone: &Zone| serde_json::to_string(&zone.dnssec).ok();
                        (policy(&before), policy(&zone))
                    } else {
                        (None, None)
                    };
                    draft = draft.with_change(FieldChange {
                        object: None,
                        field: (*field).to_owned(),
                        old,
                        new,
                    });
                }
                let flushed = stub_suffix(&zone).filter(|_| zone.source != before.source);
                batch.audit(crate::forwarders::flushing(draft, flushed.as_slice()));
                Ok(Planned::write(
                    zone.clone(),
                    batch,
                    format!("change zone {}", zone.name),
                    vec![ObjectRef::from(id)],
                ))
            })
            .await?;
        let view = self.view(written.map(|w| w.revision)).await?;
        let row = Self::zone(view.as_ref(), id)?;
        Ok(ZoneWritten {
            zone: if written.is_some() { row.zone } else { zone },
            revision: written.map_or(row.revision, |w| w.revision),
            job: written.and_then(|w| w.job),
        })
    }

    /// The SOA rewrites, new scopes and removed scopes of a zone change; returns how many
    /// leftover rows the new scopes cleared.
    fn stage_scope_changes(
        batch: &mut WriteBatch,
        view: &dyn ReadView,
        before: &Zone,
        zone: &Zone,
        stamp: &Stamp,
        limits: JournalLimits,
    ) -> ZoneResult<usize> {
        let mut leftovers = 0;
        let default_ns = view
            .get_typed(
                &RRSETS,
                &tenko_core::dns::RrSetKey {
                    zone: zone.id,
                    scope: ScopeName::DEFAULT,
                    name: zone.name.clone(),
                    rtype: Rtype::NS,
                },
            )?
            .map(|(rrset, _)| rrset);
        for scope in &zone.scopes {
            if before.has_scope(&scope.name) {
                if before.soa == zone.soa {
                    continue;
                }
                let key = tenko_core::dns::RrSetKey {
                    zone: zone.id,
                    scope: scope.name.clone(),
                    name: zone.name.clone(),
                    rtype: Rtype::SOA,
                };
                let Some((old, revision)) = view.get_typed(&RRSETS, &key)? else {
                    continue;
                };
                let current = soa_serial(&old).unwrap_or_default();
                let next = serial::next(zone.serial, current, stamp.at);
                let new = soa_rrset(zone, &scope.name, &zone.soa, next, stamp.clone());
                new.check(&zone.name)?;
                stage_put(batch, Some((&old, revision)), &new)?;
                let entry = JournalEntry {
                    zone: zone.id,
                    scope: scope.name.clone(),
                    from_serial: current,
                    to_serial: next,
                    revision: view.revision(),
                    at: stamp.at,
                    removed: journal_records(&old).collect(),
                    added: journal_records(&new).collect(),
                };
                journal::stage_append(batch, view, limits, &entry)?;
            } else {
                let mut apex = vec![soa_rrset(
                    zone,
                    &scope.name,
                    &zone.soa,
                    serial::first(zone.serial, stamp.at),
                    stamp.clone(),
                )];
                if let Some(ns) = &default_ns {
                    let mut copy = ns.clone();
                    copy.scope = scope.name.clone();
                    copy.updated = stamp.clone();
                    apex.push(copy);
                }
                // The backstop of the removal below: rows left in the scope (by a writer
                // that does not step its SOA, or before removals expected their rows) give
                // way, owner rows included.
                let mut left: BTreeMap<RrSetKey, (RrSet, Revision)> =
                    scope_rows(view, zone.id, &scope.name)?
                        .into_iter()
                        .map(|(_, rrset, revision)| (rrset.key(), (rrset, revision)))
                        .collect();
                for rrset in &apex {
                    let old = left.remove(&rrset.key());
                    stage_put(batch, old.as_ref().map(|(row, rev)| (row, *rev)), rrset)?;
                }
                for (rrset, revision) in left.values() {
                    stage_delete(batch, rrset, *revision);
                }
                leftovers += left.len()
                    + ownership::stage_scope_owners_delete(batch, view, zone.id, &scope.name)?;
            }
        }
        for scope in &before.scopes {
            if zone.has_scope(&scope.name) {
                continue;
            }
            // Each row with its revision, the SOA included: a records write committed
            // meanwhile steps the SOA, so the removal plans again and finds its row. Writers
            // that do not step it (the signer's chunks of a full pass, import chunks, owner
            // writes) can still leave a row; adding the scope again clears it (above).
            for (_, rrset, revision) in &scope_rows(view, zone.id, &scope.name)? {
                stage_delete(batch, rrset, *revision);
            }
            // WP13.4: and its owners.
            ownership::stage_scope_owners_delete(batch, view, zone.id, &scope.name)?;
            journal::stage_reset(batch, view, zone.id, &scope.name)?;
        }
        Ok(leftovers)
    }

    /// Deletes a zone with its RRsets and journal; a zone that held a takeover run's exception
    /// is audited as `dns.transfer.exception_end` too.
    ///
    /// # Errors
    ///
    /// `dns.zone.not_found`, 412 when `expect` is stale, or a store or job error.
    pub async fn delete(
        &self,
        cx: &RequestCtx,
        id: ZoneId,
        expect: Option<Revision>,
    ) -> ZoneResult<Written> {
        let chunk = self.config.import_chunk;
        let (rest, written) = self
            .execute(cx, |view| {
                let row = Self::zone(view, id)?;
                check_expect(expect, row.revision)?;
                let zone = row.zone;
                let mut batch = WriteBatch::for_request(cx);
                if let Some(id) = run_exception(&zone)
                    && let Some((list, _)) = view.get_typed(&ACLS, &id)?
                {
                    let end = audit::TRANSFER_EXCEPTION_END;
                    acl::stage_exception(cx, &mut batch, &zone, &list, end);
                }
                batch.expect_typed(&ZONES, &id, Some(row.revision));
                batch.delete_typed(&ZONES, &id);
                batch.delete_typed(&TRANSFER_STATE, &id);
                // WP6.4: a zone a view names is not deleted.
                views::stage_zone_refs(&mut batch, view, &zone, None)?;
                batch.expect_counter(zone_set(), view.counter(&zone_set())?);
                batch.bump(zone_set());
                let rows =
                    view.scan_typed(&RRSETS, rrset_range(id, None, None), chunk + 1, false)?;
                let complete = rows.len() <= chunk;
                for (_, rrset, revision) in rows.iter().take(chunk) {
                    stage_delete(&mut batch, rrset, *revision);
                }
                // WP13.4: the owner rows of the zone go with it.
                let owners_left = ownership::stage_zone_owners_delete(&mut batch, view, id, chunk)?;
                let complete = complete && !owners_left;
                for scope in &zone.scopes {
                    journal::stage_reset(&mut batch, view, id, &scope.name)?;
                }
                let draft = AuditDraft::success(audit::ZONE_DELETE, vec![ObjectRef::from(id)])
                    .with_source_ip(cx.source_ip)
                    .with_context("name", zone.name.as_str());
                batch.audit(crate::forwarders::flushing(
                    draft,
                    stub_suffix(&zone).as_slice(),
                ));
                Ok(Planned::write(
                    !complete,
                    batch,
                    format!("delete zone {}", zone.name),
                    vec![ObjectRef::from(id)],
                ))
            })
            .await?;
        let written = written.ok_or_else(internal_nothing_written)?;
        // The zone is gone once its row is: a purge that fails is finished by the leader's
        // sweep ([`ZoneService::purge_orphans`]), so the delete still succeeded.
        if rest && let Err(error) = self.purge(id).await {
            tracing::warn!(zone = %id, %error, "the records of a deleted zone are removed by the next sweep");
        }
        Ok(written)
    }

    /// Removes the RRsets, owner rows, transfer stamps and journals of every zone that no longer exists,
    /// and returns how many zones had some. It reads one key per zone of each table, not
    /// every row.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn purge_orphans(&self) -> ZoneResult<usize> {
        let view = self.view(None).await?;
        let mut orphans = std::collections::BTreeSet::new();
        for (table, zone_of) in [
            (
                RRSETS.name(),
                (|key: &[u8]| RRSETS.decode_key(key).ok().map(|key| key.zone))
                    as fn(&[u8]) -> Option<ZoneId>,
            ),
            (NAME_OWNERS.name(), |key: &[u8]| {
                NAME_OWNERS.decode_key(key).ok().map(|key| key.zone)
            }),
            (TRANSFER_STATE.name(), |key: &[u8]| {
                TRANSFER_STATE.decode_key(key).ok()
            }),
            (JOURNAL.name(), |key: &[u8]| {
                JOURNAL.decode_key(key).ok().map(|(zone, _, _)| zone)
            }),
        ] {
            let mut start = std::ops::Bound::Unbounded;
            loop {
                let range = KeyRange {
                    start,
                    end: std::ops::Bound::Unbounded,
                };
                let Some((key, _)) = view.scan(table, range, 1, false)?.into_iter().next() else {
                    break;
                };
                let Some(zone) = zone_of(&key) else { break };
                if view.get_typed(&ZONES, &zone)?.is_none() {
                    orphans.insert(zone);
                }
                match prefix_successor(&encode_key(&zone)) {
                    Some(next) => start = std::ops::Bound::Included(next.into()),
                    None => break,
                }
            }
        }
        drop(view);
        for zone in &orphans {
            self.purge(*zone).await?;
        }
        Ok(orphans.len())
    }

    /// Deletes the RRsets left of a deleted zone, in batches, as the DNS component.
    async fn purge(&self, id: ZoneId) -> ZoneResult<()> {
        let system = RequestCtx::system(tenko_core::SystemComponent::Dns);
        let mut stale = 0;
        loop {
            let view = self.view(None).await?;
            if view.get_typed(&ZONES, &id)?.is_some() {
                return Ok(());
            }
            let rows = view.scan_typed(
                &RRSETS,
                rrset_range(id, None, None),
                self.config.import_chunk,
                false,
            )?;
            let mut batch = WriteBatch::for_request(&system);
            for (_, rrset, revision) in &rows {
                stage_delete(&mut batch, rrset, *revision);
            }
            // WP13.4: and the owner rows.
            let owners_left = ownership::stage_zone_owners_delete(
                &mut batch,
                view.as_ref(),
                id,
                self.config.import_chunk,
            )?;
            if view.get_typed(&TRANSFER_STATE, &id)?.is_some() {
                batch.delete_typed(&TRANSFER_STATE, &id);
            }
            // The journal of every scope, and its count of bytes.
            for table in [JOURNAL.name(), JOURNAL_BYTES.name()] {
                let range = KeyRange::prefix(encode_key(&id));
                for (key, _) in view.scan(table, range, self.config.import_chunk, false)? {
                    batch.delete(table.clone(), key);
                }
            }
            if rows.is_empty() && !owners_left && batch.is_empty() {
                return Ok(());
            }
            // A write planned before the zone went may land in between: read again, at most
            // `max_attempts` times in a row.
            match self.store.propose(batch).await.map_err(commit_error) {
                Err(error) if error.is_stale() && stale < self.config.max_attempts => stale += 1,
                Err(error) => return Err(error),
                Ok(_) => stale = 0,
            }
        }
    }

    /// The RRsets of a zone scope in key order (canonical name order, then type), from
    /// after `after` (a store key of a previous page), filtered; at most `limit`, and the
    /// key to continue from when more may follow.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn rrsets(
        view: &dyn ReadView,
        zone: &Zone,
        filter: &RrSetFilter,
        after: Option<&[u8]>,
        limit: usize,
    ) -> ZoneResult<RrSetPage> {
        let mut out = Vec::new();
        let prefix = encode_key(&(zone.id, filter.scope.clone()));
        let mut cursor = page_start(&prefix, after)?;
        let step = limit.clamp(64, 4096);
        loop {
            let mut range = rrset_range(zone.id, Some(&filter.scope), None);
            if let Some(cursor) = &cursor {
                range = range.after(cursor.clone());
            }
            let rows = view.scan(RRSETS.name(), range, step, false)?;
            let exhausted = rows.len() < step;
            for (key, versioned) in rows {
                cursor = Some(key.to_vec());
                let rrset: RrSet = RRSETS.decode(&versioned.value)?;
                if filter.matches(zone, &rrset) {
                    out.push((rrset, versioned.revision));
                    if out.len() == limit {
                        return Ok((out, cursor));
                    }
                }
            }
            if exhausted {
                return Ok((out, None));
            }
        }
    }
}

// WP13.4: a page's cursor stays inside the prefix it pages.
/// The key a page continues after: the cursor's key, which must lie inside `prefix`. A
/// key below the prefix would move the scan's start out of it (`KeyRange::after` replaces
/// the lower bound), so it is refused rather than read.
///
/// # Errors
///
/// 400 `sys.invalid_cursor` for a key outside `prefix`.
pub(crate) fn page_start(prefix: &[u8], after: Option<&[u8]>) -> ZoneResult<Option<Vec<u8>>> {
    match after {
        None => Ok(None),
        Some(key) if key.starts_with(prefix) => Ok(Some(key.to_vec())),
        Some(_) => Err(ZoneError::new(
            "sys.invalid_cursor",
            400,
            "the cursor does not belong to this list",
        )),
    }
}

/// A page of RRsets with their revisions, and the store key to continue after.
pub type RrSetPage = (Vec<(RrSet, Revision)>, Option<Vec<u8>>);

/// The filter of an RRset list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrSetFilter {
    /// The scope.
    pub scope: ScopeName,
    /// Owner names starting with this text, relative to the apex (`www`, `_ldap._tcp`;
    /// `@` is the apex).
    pub name: Option<String>,
    /// One type.
    pub rtype: Option<Rtype>,
    /// One origin; without it the rows of the signer (`dnssec`) are left out.
    pub origin: Option<Origin>,
}

impl RrSetFilter {
    /// Every RRset of a scope.
    pub fn scope(scope: ScopeName) -> Self {
        Self {
            scope,
            name: None,
            rtype: None,
            origin: None,
        }
    }

    fn matches(&self, zone: &Zone, rrset: &RrSet) -> bool {
        // WP6.3: the signer's rows show only when asked for (`?origin=dnssec`).
        if self.origin.is_none() && rrset.origin == Origin::Dnssec {
            return false;
        }
        if self.rtype.is_some_and(|rtype| rtype != rrset.rtype)
            || self.origin.is_some_and(|origin| origin != rrset.origin)
        {
            return false;
        }
        let Some(prefix) = &self.name else {
            return true;
        };
        let prefix = prefix.trim().trim_end_matches('.').to_ascii_lowercase();
        if prefix == "@" {
            return rrset.name == zone.name;
        }
        relative_name(&rrset.name, &zone.name).starts_with(&prefix)
            || rrset.name.as_str().starts_with(&prefix)
    }
}

/// A name relative to the apex: `@` for the apex itself.
pub fn relative_name(name: &DnsName, apex: &DnsName) -> String {
    if name == apex {
        return "@".to_owned();
    }
    if apex.is_root() {
        return name.as_str().to_owned();
    }
    name.as_str()
        .strip_suffix(apex.as_str())
        .and_then(|head| head.strip_suffix('.'))
        .map_or_else(|| name.as_str().to_owned(), ToOwned::to_owned)
}

/// What a plan wants written, with the result it reports.
pub(crate) struct Planned<T> {
    pub(crate) result: T,
    pub(crate) write: Option<PlannedWrite>,
}

pub(crate) struct PlannedWrite {
    pub(crate) batch: WriteBatch,
    pub(crate) summary: String,
    pub(crate) targets: Vec<ObjectRef>,
    /// Whether the write runs as an inline job; only DHCP's name updates do not.
    pub(crate) job: bool,
}

impl<T> Planned<T> {
    pub(crate) fn write(
        result: T,
        batch: WriteBatch,
        summary: String,
        targets: Vec<ObjectRef>,
    ) -> Self {
        Self {
            result,
            write: Some(PlannedWrite {
                batch,
                summary,
                targets,
                job: true,
            }),
        }
    }

    pub(crate) fn nothing(result: T) -> Self {
        Self {
            result,
            write: None,
        }
    }
}

fn ns_rrset(
    zone: &Zone,
    scope: &ScopeName,
    servers: &[DnsName],
    ttl: u32,
    stamp: Stamp,
) -> ZoneResult<RrSet> {
    let mut rdata: Vec<Rdata> = Vec::new();
    for host in servers {
        if host.is_root() || host.is_wildcard() {
            return Err(ZoneError::zone_invalid(
                "name_servers",
                "a name server is a host name",
            ));
        }
        let data = Rdata::from_data(&RecordData::Ns { host: host.clone() });
        if !rdata.contains(&data) {
            rdata.push(data);
        }
    }
    Ok(RrSet {
        zone: zone.id,
        scope: scope.clone(),
        name: zone.name.clone(),
        rtype: Rtype::NS,
        ttl,
        rdata,
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: stamp,
    })
}

fn clean_description(description: Option<String>) -> Option<String> {
    description
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// A changed scope list with each scope's stored mapping: an entry without `publish` keeps
/// it and an equal one passes, so a read-then-`PATCH` round trip works; another is refused,
/// since only the publish route changes a mapping. A new scope has none.
fn keep_publish(before: &Zone, scopes: &[ZoneScope]) -> ZoneResult<Vec<ZoneScope>> {
    scopes
        .iter()
        .map(|scope| {
            let stored = before
                .scopes
                .iter()
                .find(|old| old.name == scope.name)
                .and_then(|old| old.publish.clone());
            if scope.publish.is_some() && scope.publish != stored {
                return Err(ZoneError::zone_invalid(
                    "scopes.publish",
                    "a scope's mapping changes only through /dns/zones/{id}/scopes/{scope}/publish",
                ));
            }
            Ok(ZoneScope {
                publish: stored,
                ..scope.clone()
            })
        })
        .collect()
}

/// A mapping with its lists sorted: one form per mapping, so that equal mappings compare
/// equal (the weighing rule, a `PATCH` that echoes a read).
fn sorted(mut publish: Publish) -> Publish {
    if let Publish::To { vrfs, tenants } = &mut publish {
        vrfs.sort_unstable();
        tenants.sort_unstable();
    }
    publish
}

fn kind_name(kind: ZoneKind) -> &'static str {
    match kind {
        ZoneKind::Primary => "primary",
        ZoneKind::Secondary => "secondary",
        ZoneKind::Stub => "stub",
        ZoneKind::Forward => "forward",
        ZoneKind::Rpz => "rpz",
    }
}

/// Checks that the access lists a zone names exist and makes the batch expect them, so a
/// list deleted meanwhile makes it stale.
fn stage_acl_refs(batch: &mut WriteBatch, view: &dyn ReadView, zone: &Zone) -> ZoneResult<()> {
    for (field, id) in zone
        .transfer
        .allow
        .iter()
        .map(|id| ("transfer.allow", id))
        .chain(zone.update.allowed.iter().map(|id| ("update.allowed", id)))
    {
        let Some((_, revision)) = view.get_typed(&tenko_core::dns::tables::ACLS, id)? else {
            return Err(
                ZoneError::zone_invalid(field, "the access list does not exist")
                    .param("acl", id.to_string()),
            );
        };
        batch.expect_typed(&tenko_core::dns::tables::ACLS, id, Some(revision));
    }
    Ok(())
}

/// 412 when the client's revision is not the row's.
///
/// # Errors
///
/// `sys.store.precondition_failed` (412).
pub fn check_expect(expect: Option<Revision>, current: Revision) -> ZoneResult<()> {
    match expect {
        Some(expect) if expect != current => Err(ZoneError::new(
            "sys.store.precondition_failed",
            412,
            format!(
                "the object changed since revision {}; it is at {}",
                expect.0, current.0
            ),
        )
        .param("expected", expect.0.to_string())
        .param("current", current.0.to_string())),
        _ => Ok(()),
    }
}

pub(crate) fn internal_nothing_written() -> ZoneError {
    ZoneError::new(
        tenko_core::error::codes::INTERNAL,
        500,
        "the write reported no commit",
    )
}
