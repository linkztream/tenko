//! The adoption of a scope's leases and names in chunks, and the rollback that restores what
//! a takeover job changed (WP14.2 design note sections 2.3.3 and 2.6). Step 3 of the job and
//! the commit's delta run [`adopt_pass`]; the compensation of step 1 runs [`restore_job`].
//!
//! A chunk is one view and one batch: the leases' rows (`tenko_dhcp::adopt`), their names
//! (`tenko_dns::zone::adopt`) and a before-image of every row it changes
//! (`migrate.takeover_images`). A chunk refused because another writer moved a row it read,
//! or by a store briefly unavailable, is planned again from a new view until the caller's
//! deadline; a chunk refused on a row of [`Checked`] or on a job record fails at once. A
//! chunk's planning runs off the runtime's threads: it decodes the whole scope.

use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{BuildHasher as _, RandomState},
    net::Ipv4Addr,
    ops::Range,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    CodedError, DelegationId, JobId, MirrorId, ObjectRef, PrefixId, RequestCtx, Revision,
    TableName, Timestamp,
    audit::AuditDraft,
    codec::encode_key,
    dhcp::tables::{LEASES, SCOPES},
    dns::{DnsName, Origin, RrSetKey, ScopeName, tables::RRSETS, tables::ZONES},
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
    adopt::{Adoption as Named, Forward, LeaseName},
};
use tenko_jobs::{Clock, JobError, StepContext, StepError, SystemClock, tables::JOBS};
use tenko_net::reverse::ptr_name;
use tenko_store::{
    FailedPrecondition, KeyRange, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError,
    WriteBatch,
};
use tokio::sync::Mutex;

use super::check::Checked;

/// How many leases one chunk adopts. The worst lease (`tests/takeover_adopt.rs`) measured
/// 9 582 bytes of batch, so 192 leases keep a chunk at 1.75 MiB, under 2 MiB, an eighth of the
/// store's 16 MiB limit. That case leaves out another client's expired row at the lease's own
/// address, about 600 bytes more a lease: 1.86 MiB, still under 2 MiB. Each chunk decodes the whole scope (see
/// [`tenko_dhcp::adopt::Scope`]), so fewer chunks decode less.
pub const CHUNK_LEASES: usize = 192;

/// How many images one restore batch puts back.
pub const CHUNK_IMAGES: usize = 256;

/// The wait before the first new plan of a refused batch; it doubles each time up to
/// [`MAX_BACKOFF`].
const BACKOFF: Duration = Duration::from_millis(100);

/// The longest wait between two plans of a refused batch.
const MAX_BACKOFF: Duration = Duration::from_secs(2);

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
    /// The clock the batches are stamped with and the deadlines are read on: the job
    /// engine's.
    pub clock: Arc<dyn Clock>,
}

impl Writer {
    /// A writer with its own lock, on the system clock.
    pub fn new(store: Arc<dyn Store>, zones: Arc<ZoneService>) -> Self {
        Self {
            store,
            zones,
            lock: Arc::default(),
            chunk: CHUNK_LEASES,
            clock: Arc::new(SystemClock),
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

/// Runs `work` off the runtime's threads.
///
/// # Errors
///
/// `work`'s error, or `InvalidParams` when it panicked.
pub(super) async fn off<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StepError> + Send + 'static,
) -> Result<T, StepError> {
    tokio::task::spawn_blocking(work).await.map_err(|error| {
        StepError::Coded(Box::new(CodedError::internal(format!(
            "the work stopped: {error}"
        ))))
    })?
}

/// The revision of `job`'s record now: a chunk that expects it fails once the job is
/// canceled, times out or rolls back.
///
/// # Errors
///
/// The store's error; `jobs.not_found` when the record is gone.
pub fn job_revision(view: &dyn ReadView, job: JobId) -> Result<Revision, StepError> {
    view.get_typed(&JOBS, &job)?
        .map(|(_, revision)| revision)
        .ok_or_else(|| StepError::coded(&JobError::NotFound(job)))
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

/// The DHCID RDATA at `key` that [`adopt::identity`] restores the type octet from: the
/// stored set's one record when Windows' update, a transfer or a takeover wrote it. A set
/// the takeover converted keeps Windows' bytes, so a re-run or another job reads them again.
/// A set of other than one record gives an empty RDATA, which no client's DHCID equals:
/// which record is the writer's cannot be told.
fn windows_dhcid(view: &dyn ReadView, key: &RrSetKey) -> Result<Option<Vec<u8>>, StepError> {
    let set = (view.get_typed(&RRSETS, key)?)
        .map(|(set, _)| set)
        .filter(|set| {
            matches!(
                set.origin,
                Origin::Transfer | Origin::Dynamic | Origin::Dhcp
            )
        });
    Ok(set.map(|set| match set.rdata.as_slice() {
        [one] => one.as_bytes().to_vec(),
        _ => Vec::new(),
    }))
}

/// Adopts `pushes` (the newest push of each of the scope's window mirrors) for `job` in
/// chunks of [`Writer::chunk`] leases in address order (design note section 2.3.3), each with
/// a `migrate.takeover.adopt` audit naming `run`.
/// [`adopt::plan`] runs once; each chunk's addresses are fixed before the names are
/// adopted. Every chunk expects `checked`'s rows and `fence`'s job records at their
/// revisions; `step` adds the runner's leader fence when a job step proposes. A refused
/// chunk is planned again until `deadline` (on [`Writer::clock`]).
///
/// # Errors
///
/// A chunk refused on `checked`'s rows or a job record, one still refused at `deadline`,
/// or a planning error. The chunks that landed stay: the job's rollback restores them.
pub async fn adopt_pass(
    writer: &Writer,
    (cx, step): (&RequestCtx, Option<&StepContext>),
    (job, run): (JobId, DelegationId),
    checked: &Checked,
    pushes: Vec<Snapshot>,
    fence: (&[(JobId, Revision)], Timestamp),
) -> Result<Pass, StepError> {
    prepare(writer, cx, (job, run), checked, pushes)
        .await?
        .apply(step, fence)
        .await
}

/// A pass planned and not yet written ([`prepare`]).
pub struct Prepared {
    pass: Arc<Shared>,
    plan: Arc<Plan>,
}

/// Plans `job`'s pass over `pushes` once ([`adopt_pass`] without its chunks).
///
/// # Errors
///
/// A planning or store error.
pub async fn prepare(
    writer: &Writer,
    cx: &RequestCtx,
    (job, run): (JobId, DelegationId),
    checked: &Checked,
    pushes: Vec<Snapshot>,
) -> Result<Prepared, StepError> {
    let view = writer.view().await?;
    let pass = Arc::new(Shared {
        own: own(view.as_ref(), job)?,
        writer: writer.clone(),
        cx: cx.clone(),
        job,
        run,
        checked: checked.clone(),
        pushes,
    });
    let plan = Arc::new(
        off({
            let pass = Arc::clone(&pass);
            move || {
                adopt::plan(view.as_ref(), &pass.input(), pass.cx.now)
                    .map_err(|error| StepError::coded(&error))
            }
        })
        .await?,
    );
    Ok(Prepared { pass, plan })
}

impl Prepared {
    /// The addresses whose row the job wrote, that no push holds any more and whose active
    /// lease ends after `until`: the delta would end a lease its client still holds.
    ///
    /// # Errors
    ///
    /// A store error.
    pub fn absent_after(
        &self,
        view: &dyn ReadView,
        until: Timestamp,
    ) -> Result<Vec<Ipv4Addr>, StepError> {
        let mut out = Vec::new();
        for (key, ..) in images(view, self.pass.job, ImageKind::Lease, usize::MAX)? {
            let (vrf, addr) = LEASES.decode_key(&key).map_err(StoreError::from)?;
            let row = view.get_typed(&LEASES, &(vrf, addr))?;
            let held = row.is_some_and(|(row, _)| {
                row.state == tenko_core::dhcp::BindingState::Active && row.ends > until
            });
            if held && self.plan.absent.contains(&addr) {
                out.push(addr);
            }
        }
        Ok(out)
    }

    /// The addresses the job wrote a lease row at.
    pub fn own(&self) -> BTreeSet<Ipv4Addr> {
        self.pass.own.clone()
    }

    /// Writes the planned pass in chunks ([`adopt_pass`]).
    ///
    /// # Errors
    ///
    /// As [`adopt_pass`].
    pub async fn apply(
        self,
        step: Option<&StepContext>,
        (fence, deadline): (&[(JobId, Revision)], Timestamp),
    ) -> Result<Pass, StepError> {
        let Self { pass, plan } = self;
        let (writer, checked) = (&pass.writer, &pass.checked);
        let size = writer.chunk.max(1);
        let leases = (0..plan.leases.len()).step_by(size);
        let absent: Vec<Ipv4Addr> = plan.absent.iter().copied().collect();
        let work: Vec<Work> = (leases
            .map(|at| Work::Adopt(at..(at + size).min(plan.leases.len()))))
        .chain(absent.chunks(size).map(|part| Work::End(part.to_vec())))
        .collect();
        let mut done = Pass::default();
        for work in work {
            let mut attempt = 0;
            let tally = loop {
                let result = async {
                    let _held = writer.lock.lock().await;
                    let view = writer.view().await?;
                    let (pass, plan, work) = (Arc::clone(&pass), Arc::clone(&plan), work.clone());
                    let (mut batch, tally) =
                        off(move || pass.stage(view.as_ref(), &plan, work)).await?;
                    expect(&mut batch, checked, fence);
                    if let Some(step) = step {
                        tenko_jobs::fence(step, &mut batch);
                    }
                    writer.store.propose(batch).await?;
                    Ok::<_, StepError>(tally)
                }
                .await;
                match result {
                    Ok(tally) => break tally,
                    Err(error) => {
                        let jobs = JOBS;
                        let fatal = [SCOPES.name(), ZONES.name(), jobs.name()];
                        attempt = again(writer, error, attempt, &fatal, deadline).await?;
                    }
                }
            };
            add(&mut done, tally);
        }
        Ok(done)
    }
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
/// `fatal`, or a store briefly without a quorum, while [`Writer::clock`] is before
/// `deadline`, after a backoff that doubles from [`BACKOFF`] to [`MAX_BACKOFF`] with up to
/// a quarter more, so sibling jobs do not retry in step. Returns the next attempt. A batch
/// retried after a `Timeout` that had in fact landed writes a second adopt audit for its
/// chunk; the data stays right (rule 2.6 keeps the first image, `convert` skips its own set).
async fn again(
    writer: &Writer,
    error: StepError,
    attempt: u32,
    fatal: &[&TableName],
    deadline: Timestamp,
) -> Result<u32, StepError> {
    let retry = match &error {
        StepError::Store(StoreError::PreconditionFailed(failed)) => failed.iter().all(|failed| {
            matches!(failed, FailedPrecondition::Version { table, .. } if !fatal.contains(&table))
        }),
        StepError::Store(StoreError::NoQuorum | StoreError::Timeout) => true,
        _ => false,
    };
    if !retry || writer.clock.now() >= deadline {
        return Err(error);
    }
    let backoff = BACKOFF
        .saturating_mul(2u32.saturating_pow(attempt))
        .min(MAX_BACKOFF);
    let quarter = u64::try_from(backoff.as_millis() / 4).unwrap_or(u64::MAX);
    let jitter = RandomState::new().hash_one(attempt) % (quarter + 1);
    tokio::time::sleep(backoff + Duration::from_millis(jitter)).await;
    Ok(attempt + 1)
}

/// What one chunk does: adopt the plan's leases in a range, or end the job's rows no push
/// holds any more (the delta's rule; also a re-run's of step 3).
#[derive(Clone)]
enum Work {
    Adopt(Range<usize>),
    End(Vec<Ipv4Addr>),
}

/// A lease `admit` lets write, the identity decided for it, and its name's DHCID set when
/// the zone side is to adopt the name.
type Admitted = (Planned, Option<Identity>, Option<RrSetKey>);

/// What every chunk of a pass shares, owned so a chunk's planning can run off the
/// runtime's threads.
struct Shared {
    writer: Writer,
    cx: RequestCtx,
    job: JobId,
    run: DelegationId,
    checked: Checked,
    pushes: Vec<Snapshot>,
    own: BTreeSet<Ipv4Addr>,
}

impl Shared {
    fn input(&self) -> Input<'_> {
        Input {
            scope: self.checked.scope,
            pushes: &self.pushes,
            own: &self.own,
            decline_hold_secs: self.checked.decline_hold_secs,
            node: self.checked.node,
        }
    }

    /// The batch of `work` and its tally, planned in `view` (read for this chunk and this
    /// attempt) and a new [`Scope`] read of it. Adopting: per lease the identity once,
    /// against Windows' DHCID at its name, then `admit`; the names of the admitted leases;
    /// then their rows.
    fn stage(
        &self,
        view: &dyn ReadView,
        plan: &Plan,
        work: Work,
    ) -> Result<(WriteBatch, Adoption), StepError> {
        let (cx, checked, input) = (&self.cx, &self.checked, self.input());
        let mut scope =
            Scope::read(view, checked.scope).map_err(|error| StepError::coded(&error))?;
        let mut tally = Adoption::default();
        let leases = match work {
            Work::Adopt(range) => &plan.leases[range],
            Work::End(absent) => {
                let part = Plan {
                    absent: absent.into_iter().collect(),
                    ..Plan::default()
                };
                let changes = adopt::end(&mut scope, &input, &part, cx.now)
                    .map_err(|error| StepError::coded(&error))?;
                let ended: Vec<String> = changes
                    .iter()
                    .map(|change| change.addr.to_string())
                    .collect();
                let mut batch = WriteBatch::for_request(cx);
                for change in changes {
                    self.seal(view, &mut batch, change)?;
                }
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
                Some(key) => windows_dhcid(view, key)?,
                None => None,
            };
            let at_name = forward.as_ref().zip(windows.as_deref());
            let id = (lease.client.as_ref())
                .map(|client| adopt::identity(client, at_name.map(|(key, d)| (&key.name, d))));
            let admit = adopt::admit(view, &scope, &input, lease, id.as_ref(), cx.now)
                .map_err(|error| StepError::coded(&error))?;
            tally.tally(
                lease,
                admit,
                id.as_ref().is_some_and(|(_, guessed)| *guessed),
            );
            if let Admit::Write { ipam } = admit {
                let named = forward.filter(|_| !ipam && id.is_some());
                admitted.push((lease.clone(), id, named));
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
        let changes = adopt::stage(view, &mut scope, &input, plan, &entries, cx.now)
            .map_err(|error| StepError::coded(&error))?;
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
        .with_context("run", self.run.to_string())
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
        let named: Vec<(&Planned, &RrSetKey, LeaseName)> = admitted
            .iter()
            .filter_map(|(lease, id, named)| {
                let ((client, _), key) = (id.as_ref()?, named.as_ref()?);
                let reverse = DnsName::new(&ptr_name(lease.addr.into())).ok();
                let name = LeaseName {
                    addr: lease.addr.into(),
                    name: key.name.clone(),
                    dhcid: dhcid(client, &key.name),
                    // None never happens; an empty DHCID would leave any PTR with one.
                    ptr_dhcid: reverse.map(|at| dhcid(client, &at)).unwrap_or_default(),
                };
                Some((lease, key, name))
            })
            .collect();
        if named.is_empty() {
            return Ok(BTreeMap::new());
        }
        // The frozen RFC 2317 zones have no revision in `Checked`: read in the chunk's view.
        let frozen =
            tenko_ipam::dns::plan::frozen_zones(view).map_err(|error| StepError::coded(&error))?;
        let leases: Vec<LeaseName> = named.iter().map(|(.., name)| name.clone()).collect();
        // The batch expects this row at step 1's revision (`expect`).
        let reverse = (view.get_typed(&SCOPES, &self.checked.scope)?)
            .is_some_and(|(scope, _)| scope.ddns.reverse);
        // The job's own mirror's sequence: the restore never reads it for a record.
        let push_seq = self.pushes.first().map_or(0, |push| push.sequence);
        let results = self
            .writer
            .zones
            .stage_adopt(
                view,
                &self.cx,
                (self.job, push_seq),
                *zone,
                reverse,
                (&frozen, &self.checked.writers),
                &leases,
                batch,
            )
            .map_err(|error| StepError::coded(&error))?;
        let mut out = BTreeMap::new();
        for ((lease, key, _), result) in named.into_iter().zip(results) {
            let Named {
                forward,
                reverse,
                skipped_ptr,
            } = result;
            // A PTR left beside its lease's name is listed; the name is counted once.
            if let Some((owner, code)) = skipped_ptr {
                tally.list(owner.to_string(), code);
            }
            tally.counts.ptrs_adopted += u32::from(reverse.is_some());
            if let Forward::Skipped(code) = forward {
                tally.skip(key.name.to_string(), code, true);
            }
            let at = match (forward, reverse) {
                (Forward::Adopted, reverse) => {
                    tally.counts.names_adopted += 1;
                    Names::Adopted {
                        zone: *zone,
                        forward: key.name.clone(),
                        reverse,
                    }
                }
                (Forward::Absent, None) => Names::None,
                (Forward::Skipped(_), None) => Names::Skipped,
                (forward, Some(reverse)) => Names::Ptr {
                    forward: key.name.clone(),
                    reverse,
                    ddns: forward == Forward::Absent,
                },
            };
            out.insert(lease.addr, at);
        }
        Ok(out)
    }
}

/// Restores what `job` changed (design note section 2.6) in Tenko's `scope`, whose window
/// mirrors are `mirrors`, records first, then leases, one batch of up to [`CHUNK_IMAGES`]
/// images each, each with a `migrate.takeover.restore` audit naming what it left and `run`
/// (none only for a takeover record without one: a job outside a run); last, the job's
/// takeover record, if one is still `silencing`, becomes `rolled_back`. Every image is
/// deleted. A batch refused by another writer or by a store briefly without a quorum is
/// planned again from a new view until `deadline`. Idempotent: a re-run finds the images left.
///
/// # Errors
///
/// A batch still refused at `deadline`, the scope gone, or another store error.
// shortcut: the restore's batches carry no leader fence; the cluster phase adds one.
pub async fn restore_job(
    writer: &Writer,
    cx: &RequestCtx,
    (job, run): (JobId, Option<DelegationId>),
    scope: PrefixId,
    mirrors: &[MirrorId],
    deadline: Timestamp,
) -> Result<(), StepError> {
    let mut attempt = 0;
    loop {
        let result = async {
            let _held = writer.lock.lock().await;
            let view = writer.view().await?;
            let at = (scope, mirrors);
            let Some(batch) = restore_batch(writer, cx, (job, run), at, view.as_ref())? else {
                return Ok(false);
            };
            writer.store.propose(batch).await?;
            Ok::<_, StepError>(true)
        }
        .await;
        match result {
            Ok(true) => attempt = 0,
            Ok(false) => return Ok(()),
            Err(error) => attempt = again(writer, error, attempt, &[], deadline).await?,
        }
    }
}

/// The next batch of `job`'s restore in `view`: record images first, then lease images,
/// then the takeover record still `silencing`; none when nothing is left.
fn restore_batch(
    writer: &Writer,
    cx: &RequestCtx,
    (job, run): (JobId, Option<DelegationId>),
    (scope, mirrors): (PrefixId, &[MirrorId]),
    view: &dyn ReadView,
) -> Result<Option<WriteBatch>, StepError> {
    let mut audited = AuditDraft::success(
        audit::TAKEOVER_RESTORE,
        vec![ObjectRef::from(scope), ObjectRef::from(job)],
    );
    if let Some(run) = run {
        audited = audited.with_context("run", run.to_string());
    }
    let mut batch = WriteBatch::for_request(cx);
    let records = images(view, job, ImageKind::RrSet, CHUNK_IMAGES)?;
    let leases = if records.is_empty() {
        images(view, job, ImageKind::Lease, CHUNK_IMAGES)?
    } else {
        Vec::new()
    };
    let mut gone = Vec::new();
    let left: Vec<String> = if !records.is_empty() {
        let keys = (records.iter())
            .map(|(key, ..)| RRSETS.decode_key(key).map_err(StoreError::from))
            .collect::<Result<Vec<_>, _>>()?;
        // A zone deleted since took its records with it, and its id never comes back:
        // `stage_restore` drops its images and lists their names as left; the audit names it.
        for zone in keys.iter().map(|key| key.zone).collect::<BTreeSet<_>>() {
            if view.get(ZONES.name(), &ZONES.key(&zone))?.is_none() {
                gone.push(zone.to_string());
            }
        }
        let left = (writer.zones)
            .stage_restore(view, cx, job, &keys, &mut batch)
            .map_err(|error| StepError::coded(&error))?;
        left.iter().map(ToString::to_string).collect()
    } else if !leases.is_empty() {
        let mirrors: BTreeSet<_> = mirrors.iter().copied().collect();
        let mut scope = Scope::read(view, scope).map_err(|error| StepError::coded(&error))?;
        let (changes, left) = adopt::restore(&mut scope, job, &mirrors, &leases, cx.now)
            .map_err(|error| StepError::coded(&error))?;
        for change in changes {
            batch.preconditions.extend(change.batch.preconditions);
            batch.mutations.extend(change.batch.mutations);
        }
        left.iter().map(ToString::to_string).collect()
    } else {
        let id = TakeoverId::for_job(job);
        let Some((mut row, revision)) = (view.get_typed(&TAKEOVERS, &id)?)
            .filter(|(row, _)| row.state == TakeoverState::Silencing)
        else {
            return Ok(None);
        };
        row.state = TakeoverState::RolledBack;
        row.at = cx.now;
        batch.expect_typed(&TAKEOVERS, &id, Some(revision));
        batch.put_typed(&TAKEOVERS, &id, &row)?;
        batch.audit(audited.with_context("state", "rolled_back".to_owned()));
        return Ok(Some(batch));
    };
    let audited = audited.with_context("left", left.join(","));
    batch.audit(if gone.is_empty() {
        audited
    } else {
        audited.with_context("zones_gone", gone.join(","))
    });
    Ok(Some(batch))
}
