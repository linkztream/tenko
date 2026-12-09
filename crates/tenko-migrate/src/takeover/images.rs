//! The adoption of a scope's leases and names in chunks, and the rollback that restores what
//! a takeover job changed (WP14.2 design note sections 2.3.3 and 2.6). Step 3 of the job and
//! the commit's delta run [`adopt_pass`]; the compensation of step 1 runs [`restore_job`].
//!
//! A chunk is one view and one batch: the leases' rows (`tenko_dhcp::adopt`), their names
//! (`tenko_dns::zone::adopt`) and a before-image of every row it changes
//! (`migrate.takeover_images`). A chunk refused because another writer moved a row it read is
//! planned again from a new view, at most [`RETRIES`] times; a chunk refused on a row of
//! [`Checked`] or on a job record fails at once.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    Coded, JobId, ObjectRef, RequestCtx, Revision,
    audit::AuditDraft,
    codec::encode_key,
    dhcp::tables::{LEASES, SCOPES},
    dns::{Origin, RrSetKey, ScopeName, tables::RRSETS, tables::ZONES},
    migrate::{
        ImageKind, Snapshot, TakeoverCounts, TakeoverId, TakeoverImage, TakeoverState, audit,
        tables::{TAKEOVER_IMAGES, TAKEOVERS},
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    adopt::{self, Admit, Adoption, Identity, Input, Names, Plan, Planned, Scope},
    ddns::{dhcid::dhcid, names::adopted_name, plan::DHCID},
};
use tenko_dns::zone::{
    ZoneService,
    adopt::{Adoption as Named, LeaseName},
};
use tenko_jobs::{StepContext, StepError, tables::JOBS};
use tenko_store::{
    FailedPrecondition, KeyRange, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError,
    WriteBatch,
};
use tokio::sync::Mutex;

use super::check::Checked;

/// How many leases one chunk adopts. The worst lease (a 250-octet name whose A, DHCID and
/// PTR are converted and its DHCID replaced) measured 8.6 KB of batch, so 192 keep a chunk
/// near 1.6 MB, under an eighth of the store's 16 MiB limit (`tests/takeover_adopt.rs`);
/// 256 would not. Each chunk decodes the whole scope (see [`tenko_dhcp::adopt::Scope`]), so
/// fewer chunks decode less: 10,000 leases take 53 chunks.
pub const CHUNK_LEASES: usize = 192;

/// How many images one restore batch puts back.
pub const CHUNK_IMAGES: usize = 256;

/// How many times a chunk another writer got in before is planned again.
pub const RETRIES: u32 = 3;

/// The wait before the first new plan of a refused chunk; it doubles each time (100, 200,
/// 400 ms).
const BACKOFF: Duration = Duration::from_millis(100);

/// What writes a takeover job's chunks, shared by step 3, the compensation and the delta.
#[derive(Clone)]
pub struct Writer {
    /// The store.
    pub store: Arc<dyn Store>,
    /// The zone service that converts and restores the names.
    pub zones: Arc<ZoneService>,
    /// Held around each chunk's read, plan and proposal, so sibling scope jobs, which step
    /// the same zones' SOA, do not refuse each other's chunks.
    // shortcut: in-process lock, one node; the cluster phase needs a store-level fence.
    pub lock: Arc<Mutex<()>>,
    /// Leases per chunk: [`CHUNK_LEASES`]; a test sets fewer to see chunks in a /24.
    pub chunk: usize,
}

impl Writer {
    /// A writer with its own lock.
    pub fn new(store: Arc<dyn Store>, zones: Arc<ZoneService>) -> Self {
        Self {
            store,
            zones,
            lock: Arc::default(),
            chunk: CHUNK_LEASES,
        }
    }

    async fn view(&self) -> Result<Arc<dyn ReadView>, StepError> {
        Ok(self.store.read(ReadConsistency::Linearizable).await?)
    }
}

/// What a pass adopted: the counts and the skipped items of the chunks that landed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pass {
    /// The lease and name counts.
    pub counts: TakeoverCounts,
    /// The items skipped, with their codes.
    pub skipped: Vec<tenko_core::migrate::SkippedItem>,
}

fn coded(error: &(impl Coded + ?Sized)) -> StepError {
    StepError::coded(error)
}

/// The revision of `job`'s record now: a chunk that expects it fails once the job is
/// canceled, times out or rolls back.
///
/// # Errors
///
/// The store's error; `jobs.job.not_found` when the record is gone.
pub fn job_revision(view: &dyn ReadView, job: JobId) -> Result<Revision, StepError> {
    view.get_typed(&JOBS, &job)?
        .map(|(_, revision)| revision)
        .ok_or_else(|| {
            StepError::Coded(Box::new(tenko_core::CodedError::new(
                "jobs.job.not_found",
                404,
                format!("job {job} not found"),
            )))
        })
}

/// The addresses of `job`'s lease images.
fn own(view: &dyn ReadView, job: JobId) -> Result<BTreeSet<Ipv4Addr>, StepError> {
    images(view, job, ImageKind::Lease, usize::MAX)?
        .into_iter()
        .map(|(key, _, _)| Ok(LEASES.decode_key(&key).map_err(StoreError::from)?.1))
        .collect()
}

/// Up to `limit` of `job`'s images of `kind`: the row's key, the image, its revision.
fn images(
    view: &dyn ReadView,
    job: JobId,
    kind: ImageKind,
    limit: usize,
) -> Result<Vec<(Bytes, TakeoverImage, Revision)>, StepError> {
    let range = KeyRange::prefix(encode_key(&(job, kind)));
    Ok(view
        .scan_typed(&TAKEOVER_IMAGES, range, limit, false)?
        .into_iter()
        .map(|((_, _, key), image, revision)| (Bytes::from(key), image, revision))
        .collect())
}

/// Stages the image of a `table` row the job writes (`after`; none: deleted) by section
/// 2.6's rule: the first write expects the image absent and records `before`; a later one
/// keeps `before` and expects the image's revision.
fn stage_image(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    key: &(JobId, ImageKind, Vec<u8>),
    (before, after): (Option<&Bytes>, &[u8]),
    push_seq: u64,
) -> Result<(), StepError> {
    let stored = view.get_typed(&TAKEOVER_IMAGES, key)?;
    let revision = stored.as_ref().map(|(_, revision)| *revision);
    let before = match stored {
        Some((image, _)) => image.before,
        None => before.map(|bytes| HexBytes(bytes.to_vec())),
    };
    let image = TakeoverImage {
        before,
        after_hash: TakeoverImage::row_hash(Some(after)),
        push_seq,
    };
    batch.expect_typed(&TAKEOVER_IMAGES, key, revision);
    batch.put_typed(&TAKEOVER_IMAGES, key, &image)?;
    Ok(())
}

/// The DHCID RDATA Windows wrote at `key` (G-H2): the `before` of this job's image of the
/// set when the job changed it, else the stored set only when Windows' update or a transfer
/// wrote it, never a set Tenko wrote. A set of other than one record gives none: which
/// record is the writer's cannot be told.
fn windows_dhcid(
    view: &dyn ReadView,
    job: JobId,
    key: &RrSetKey,
) -> Result<Option<Vec<u8>>, StepError> {
    let encoded = RRSETS.key(key);
    let image = view.get_typed(&TAKEOVER_IMAGES, &(job, ImageKind::RrSet, encoded.to_vec()))?;
    let set = match image {
        Some((image, _)) => match image.before {
            Some(bytes) => Some(RRSETS.decode(&bytes.0).map_err(StoreError::from)?),
            None => None,
        },
        None => view
            .get_typed(&RRSETS, key)?
            .map(|(set, _)| set)
            .filter(|set| matches!(set.origin, Origin::Transfer | Origin::Dynamic)),
    };
    Ok(set
        .filter(|set| set.rdata.len() == 1)
        .map(|set| set.rdata[0].as_bytes().to_vec()))
}

/// Adopts `pushes` (the newest push of each of the scope's window mirrors) for `job` in
/// chunks of [`Writer::chunk`] leases in address order (design note section 2.3.3).
/// [`adopt::plan`] runs once; each chunk's addresses are fixed before the names are
/// adopted. Every chunk expects `checked`'s rows and `fence`'s job records at their
/// revisions; `step` adds the runner's leader fence when a job step proposes.
///
/// # Errors
///
/// A chunk refused on `checked`'s rows or a job record, one refused more than [`RETRIES`]
/// times, or a planning error. The chunks that landed stay: the job's rollback restores
/// them.
pub async fn adopt_pass(
    writer: &Writer,
    (cx, step): (&RequestCtx, Option<&StepContext>),
    job: JobId,
    checked: &Checked,
    pushes: &[Snapshot],
    fence: &[(JobId, Revision)],
) -> Result<Pass, StepError> {
    let now = cx.now;
    let view = writer.view().await?;
    let own = own(view.as_ref(), job)?;
    let input = Input {
        scope: checked.scope,
        pushes,
        own: &own,
        decline_hold_secs: checked.decline_hold_secs,
        node: checked.node,
    };
    let plan = adopt::plan(view.as_ref(), &input, now).map_err(|error| coded(&error))?;
    drop(view);
    let absent: Vec<Ipv4Addr> = plan.absent.iter().copied().collect();
    let work = (plan.leases.chunks(writer.chunk).map(Work::Adopt))
        .chain(absent.chunks(writer.chunk).map(Work::End));
    let mut pass = Pass::default();
    for work in work {
        let mut attempt = 0;
        let tally = loop {
            let chunk = Chunk {
                writer,
                cx,
                job,
                checked,
                input: &input,
                plan: &plan,
            };
            let result = {
                let _held = writer.lock.lock().await;
                match chunk.stage(work).await {
                    Ok((mut batch, tally)) => {
                        expect(&mut batch, checked, fence);
                        if let Some(step) = step {
                            tenko_jobs::fence(step, &mut batch);
                        }
                        writer.store.propose(batch).await.map(|_| tally)
                    }
                    Err(error) => return Err(error),
                }
            };
            match result {
                Ok(tally) => break tally,
                Err(error) => {
                    attempt =
                        again(error, attempt, &[SCOPES.name(), ZONES.name(), JOBS.name()]).await?;
                }
            }
        };
        add(&mut pass, tally);
    }
    Ok(pass)
}

/// Adds a landed chunk's tally to the pass.
fn add(pass: &mut Pass, tally: Adoption) {
    let (to, from) = (&mut pass.counts, tally.counts);
    to.leases_adopted += from.leases_adopted;
    to.leases_guessed += from.leases_guessed;
    to.leases_skipped += from.leases_skipped;
    to.leases_declined += from.leases_declined;
    to.names_adopted += from.names_adopted;
    to.ptrs_adopted += from.ptrs_adopted;
    to.names_frozen += from.names_frozen;
    to.names_skipped += from.names_skipped;
    pass.skipped.extend(tally.skipped);
}

/// `checked`'s rows and `fence`'s job records at their revisions.
fn expect(batch: &mut WriteBatch, checked: &Checked, fence: &[(JobId, Revision)]) {
    batch.expect_typed(&SCOPES, &checked.scope, Some(checked.scope_rev));
    let zones = checked
        .forward
        .iter()
        .map(|(zone, _, revision)| (zone, revision));
    for (zone, revision) in zones.chain(&checked.reverse) {
        batch.expect_typed(&ZONES, zone, Some(*revision));
    }
    for (job, revision) in fence {
        batch.expect_typed(&JOBS, job, Some(*revision));
    }
}

/// Whether a refused batch is planned again: on a version precondition of a table not in
/// `fatal`, the `attempt`th time, after the backoff. Returns the next attempt.
async fn again(
    error: StoreError,
    attempt: u32,
    fatal: &[&tenko_core::TableName],
) -> Result<u32, StepError> {
    let retry = match &error {
        StoreError::PreconditionFailed(failed) => failed.iter().all(|failed| {
            matches!(failed, FailedPrecondition::Version { table, .. } if !fatal.contains(&table))
        }),
        _ => false,
    };
    if !retry || attempt >= RETRIES {
        return Err(error.into());
    }
    tokio::time::sleep(BACKOFF * 2u32.pow(attempt)).await;
    Ok(attempt + 1)
}

/// What one chunk does: adopt leases, or end the job's rows no push holds any more (the
/// delta's rule; also a re-run's of step 3).
#[derive(Clone, Copy)]
enum Work<'a> {
    Adopt(&'a [Planned]),
    End(&'a [Ipv4Addr]),
}

/// A lease `admit` lets write, the identity decided for it, and its name's DHCID set with
/// Windows' DHCID there when the zone side is to adopt the name.
type Admitted = (Planned, Option<Identity>, Option<(RrSetKey, Vec<u8>)>);

/// One chunk of a pass, planned in its own view.
struct Chunk<'a> {
    writer: &'a Writer,
    cx: &'a RequestCtx,
    job: JobId,
    checked: &'a Checked,
    input: &'a Input<'a>,
    plan: &'a Plan,
}

impl Chunk<'_> {
    /// The batch of `work` and its tally, planned in a new view and a new [`Scope`] read
    /// (one per chunk and per attempt). Adopting: per lease the identity once, against
    /// Windows' DHCID at its name, then `admit`; the names of the admitted leases; then
    /// their rows.
    async fn stage(&self, work: Work<'_>) -> Result<(WriteBatch, Adoption), StepError> {
        let (cx, job, checked) = (self.cx, self.job, self.checked);
        let view = self.writer.view().await?;
        let view = view.as_ref();
        let mut scope = Scope::read(view, checked.scope).map_err(|error| coded(&error))?;
        let mut tally = Adoption::default();
        let leases = match work {
            Work::Adopt(leases) => leases,
            Work::End(absent) => {
                let part = Plan {
                    absent: absent.iter().copied().collect(),
                    ..Plan::default()
                };
                let changes = adopt::end(&mut scope, self.input, &part, cx.now)
                    .map_err(|error| coded(&error))?;
                let mut batch = WriteBatch::for_request(cx);
                for change in changes {
                    self.seal(view, &mut batch, change)?;
                }
                let ended: Vec<String> = absent.iter().map(ToString::to_string).collect();
                batch.audit(self.audited().with_context("ended", ended.join(",")));
                return Ok((batch, tally));
            }
        };
        let mut admitted: Vec<Admitted> = Vec::new();
        for lease in leases {
            let forward = (checked.forward.as_ref())
                .zip(lease.hostname.as_deref())
                .and_then(|((zone, apex, _), hostname)| {
                    adopted_name(hostname, apex).map(|name| RrSetKey {
                        zone: *zone,
                        scope: ScopeName::DEFAULT,
                        name,
                        rtype: DHCID,
                    })
                });
            let windows = match &forward {
                Some(key) => windows_dhcid(view, job, key)?,
                None => None,
            };
            let at_name = forward.as_ref().zip(windows.as_deref());
            let id = (lease.client.as_ref())
                .map(|client| adopt::identity(client, at_name.map(|(key, d)| (&key.name, d))));
            let admit = adopt::admit(view, &scope, self.input, lease, id.as_ref(), cx.now)
                .map_err(|error| coded(&error))?;
            tally.tally(
                lease,
                admit,
                id.as_ref().is_some_and(|(_, guessed)| *guessed),
            );
            if let Admit::Write { ipam } = admit {
                let named = forward.filter(|_| !ipam && id.is_some());
                admitted.push((
                    lease.clone(),
                    id,
                    named.map(|key| (key, windows.unwrap_or_default())),
                ));
            }
        }
        let mut batch = WriteBatch::for_request(cx);
        let names = self.names(view, &admitted, &mut batch, &mut tally)?;
        let entries: Vec<_> = admitted
            .into_iter()
            .map(|(lease, id, _)| {
                let names = names.get(&lease.addr).cloned().unwrap_or(Names::None);
                (lease, id, names)
            })
            .collect();
        let changes = adopt::stage(view, &mut scope, self.input, self.plan, &entries, cx.now)
            .map_err(|error| coded(&error))?;
        for change in changes {
            self.seal(view, &mut batch, change)?;
        }
        let addresses: Vec<String> = leases.iter().map(|lease| lease.addr.to_string()).collect();
        let skipped: Vec<String> = (tally.skipped.iter())
            .map(|item| format!("{}={}", item.item, item.code))
            .collect();
        batch.audit(
            self.audited()
                .with_context("addresses", addresses.join(","))
                .with_context("skipped", skipped.join(",")),
        );
        Ok((batch, tally))
    }

    fn audited(&self) -> AuditDraft {
        AuditDraft::success(
            audit::TAKEOVER_ADOPT,
            vec![
                ObjectRef::from(self.checked.scope),
                ObjectRef::from(self.job),
            ],
        )
    }

    /// Adds a lease change to `batch` with the image of each row it writes.
    fn seal(
        &self,
        view: &dyn ReadView,
        batch: &mut WriteBatch,
        change: adopt::Change,
    ) -> Result<(), StepError> {
        for image in &change.images {
            let key = (self.job, ImageKind::Lease, image.key.to_vec());
            let rows = (image.before.as_ref(), &image.after[..]);
            stage_image(view, batch, &key, rows, change.push_seq)?;
        }
        batch.preconditions.extend(change.batch.preconditions);
        batch.mutations.extend(change.batch.mutations);
        Ok(())
    }

    /// The zone side of the admitted leases with a name (T3), staged into `batch`, by
    /// address; a name skipped there is tallied and keeps DDNS off for its lease.
    fn names(
        &self,
        view: &dyn ReadView,
        admitted: &[Admitted],
        batch: &mut WriteBatch,
        tally: &mut Adoption,
    ) -> Result<BTreeMap<Ipv4Addr, Names>, StepError> {
        let Some((zone, _, _)) = self.checked.forward.as_ref() else {
            return Ok(BTreeMap::new());
        };
        let named: Vec<(&Planned, &RrSetKey, &[u8], LeaseName)> = admitted
            .iter()
            .filter_map(|(lease, id, named)| {
                let ((client, _), (key, windows)) = (id.as_ref()?, named.as_ref()?);
                let name = LeaseName {
                    addr: lease.addr.into(),
                    name: key.name.clone(),
                    dhcid: dhcid(client, &key.name),
                };
                Some((lease, key, windows.as_slice(), name))
            })
            .collect();
        if named.is_empty() {
            return Ok(BTreeMap::new());
        }
        // The frozen RFC 2317 zones have no revision in `Checked`: read in the chunk's view.
        let frozen = tenko_ipam::dns::plan::frozen_zones(view).map_err(|error| coded(&error))?;
        let leases: Vec<LeaseName> = named.iter().map(|(.., name)| name.clone()).collect();
        // The job's own mirror's sequence: the restore never reads it for a record.
        let push_seq = self.input.pushes.first().map_or(0, |push| push.sequence);
        let results = self
            .writer
            .zones
            .stage_adopt(
                view,
                self.cx,
                (self.job, push_seq),
                *zone,
                (&frozen, &self.checked.writers),
                &leases,
                batch,
            )
            .map_err(|error| coded(&error))?;
        let mut out = BTreeMap::new();
        for ((lease, key, windows, _), result) in named.into_iter().zip(results) {
            let at = match result {
                Named::Adopted { reverse } => {
                    tally.counts.names_adopted += 1;
                    tally.counts.ptrs_adopted += u32::from(reverse.is_some());
                    Names::Adopted {
                        zone: *zone,
                        forward: key.name.clone(),
                        reverse,
                        windows_dhcid: HexBytes(windows.to_vec()),
                    }
                }
                Named::Absent => Names::None,
                Named::Skipped(code) => {
                    tally.skip(key.name.to_string(), code, true);
                    Names::Skipped
                }
            };
            out.insert(lease.addr, at);
        }
        Ok(out)
    }
}

/// Restores what `job` changed (design note section 2.6), records first, then leases, one
/// batch of up to [`CHUNK_IMAGES`] images each, each with a `migrate.takeover.restore` audit
/// naming what it left; last, the job's takeover record, if one exists, becomes
/// `rolled_back`. Every image is deleted. Idempotent: a re-run finds the images left.
///
/// # Errors
///
/// A batch refused more than [`RETRIES`] times, the scope gone, or the store's error.
pub async fn restore_job(
    writer: &Writer,
    cx: &RequestCtx,
    job: JobId,
    checked: &Checked,
) -> Result<(), StepError> {
    let mirrors: BTreeSet<_> = checked.mirrors.iter().copied().collect();
    for kind in [ImageKind::RrSet, ImageKind::Lease] {
        let mut attempt = 0;
        loop {
            let result = {
                let _held = writer.lock.lock().await;
                let view = writer.view().await?;
                let view = view.as_ref();
                let found = images(view, job, kind, CHUNK_IMAGES)?;
                if found.is_empty() {
                    break;
                }
                let mut batch = WriteBatch::for_request(cx);
                let left: Vec<String> = if kind == ImageKind::RrSet {
                    let keys = (found.iter())
                        .map(|(key, ..)| RRSETS.decode_key(key).map_err(StoreError::from))
                        .collect::<Result<Vec<_>, _>>()?;
                    let left = (writer.zones)
                        .stage_restore(view, cx, job, &keys, &mut batch)
                        .map_err(|error| coded(&error))?;
                    left.iter().map(ToString::to_string).collect()
                } else {
                    let mut scope =
                        Scope::read(view, checked.scope).map_err(|error| coded(&error))?;
                    let (changes, left) = adopt::restore(&mut scope, job, &mirrors, &found, cx.now)
                        .map_err(|error| coded(&error))?;
                    for change in changes {
                        batch.preconditions.extend(change.batch.preconditions);
                        batch.mutations.extend(change.batch.mutations);
                    }
                    left.iter().map(ToString::to_string).collect()
                };
                batch.audit(
                    AuditDraft::success(
                        audit::TAKEOVER_RESTORE,
                        vec![ObjectRef::from(checked.scope), ObjectRef::from(job)],
                    )
                    .with_context("left", left.join(",")),
                );
                writer.store.propose(batch).await
            };
            match result {
                Ok(_) => attempt = 0,
                Err(error) => attempt = again(error, attempt, &[]).await?,
            }
        }
    }
    let view = writer.view().await?;
    let id = TakeoverId::for_job(job);
    if let Some((mut row, revision)) = view.get_typed(&TAKEOVERS, &id)?
        && row.state == TakeoverState::Silencing
    {
        row.state = TakeoverState::RolledBack;
        row.at = cx.now;
        let mut batch = WriteBatch::for_request(cx);
        batch.expect_typed(&TAKEOVERS, &id, Some(revision));
        batch.put_typed(&TAKEOVERS, &id, &row)?;
        writer.store.propose(batch).await?;
    }
    Ok(())
}
