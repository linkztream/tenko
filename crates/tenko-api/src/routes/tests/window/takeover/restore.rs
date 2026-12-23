//! The way out of a takeover whose compensation failed: a person's revert of a `silencing` row
//! whose window job ended `failed` submits one restore job, and that job gives back what the
//! window changed, once, for the rows of that window only. Written against the revert route,
//! the job records and the store, not against the restore's own code.
//!
//! The failure is made real: the window is started, adopted and noticed through the product's
//! own calls, a person cancels its jobs, and the store refuses each restore batch (`507`, the
//! disk reserve) until the compensation gives up and the job ends `failed`. Rows, job records and
//! scope rows written directly, not by the product, are named fabricated where they are
//! written. Documentation addresses only.

use std::{
    collections::BTreeSet,
    sync::{Mutex, PoisonError},
};

use tenko_core::{
    Coded as _, TableName,
    dhcp::tables::{LEASES, LEASES_BY_CLIENT, SCOPES as DHCP_SCOPES},
    dns::{
        RrSetKey, Rtype, ZoneId,
        tables::{NAME_OWNERS, RRSETS},
    },
    migrate::{
        ImageKind, TakeoverImage, audit::TAKEOVER_RESTORE, findings::TAKEOVER_BOTH_SILENT,
        tables::TAKEOVER_IMAGES,
    },
};
use tenko_jobs::{
    StepHandler,
    tables::{BY_TARGET, JOBS},
};
use tenko_migrate::mirror::findings::cases;
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, ReadView, StoreError, StoreStatus,
    WatchFilter,
};

use super::*;

/// The kind of the job a person's revert of such a row submits.
// copy-lint: allow duplicate-code the contract tests name the kind as the contract writes it, not through the code they judge
const RESTORE: &str = "migrate.takeover.restore";

/// That job's one step.
const RESTORE_STEP: &str = "migrate.takeover.restore.images";

/// The handlers of the restore job's step over `writer`, as the server registers them with its
/// job engine. The one place the tests meet the restore's code.
fn restore_handlers(writer: &Writer) -> Vec<Arc<dyn StepHandler>> {
    vec![Arc::new(tenko_migrate::takeover::restore::RestoreStep {
        writer: writer.clone(),
    })]
}

/// A writer of the takeover's batches over `store`, on the lab's clock.
pub(super) fn writer_over(lab: &Lab, store: Arc<dyn Store>) -> Writer {
    let zones = ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default());
    let mut writer = Writer::new(store, zones);
    writer.clock = Arc::new(lab.clock.clone());
    writer
}

/// The restore's handlers registered with the server's own engine, which submits the job.
fn wire(lab: &Lab) {
    let mut engine = lab.engine.clone();
    let writer = writer_over(lab, lab.run.env.store.clone());
    for handler in restore_handlers(&writer) {
        engine.register(handler);
    }
}

/// An engine over `store` on the lab's clock with the takeover job's handlers and the
/// restore's: a process of its own, as after a restart.
fn engine_over(lab: &Lab, store: Arc<dyn Store>) -> JobEngine {
    let mut engine = JobEngine::with_clock(
        Arc::clone(&store),
        EngineConfig::default(),
        Arc::new(lab.clock.clone()),
    );
    let writer = writer_over(lab, Arc::clone(&store));
    let held = Arc::clone(&lab.service);
    let steps = Arc::new(TakeoverSteps {
        writer: writer.clone(),
        newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
        check: job::check_with(
            Arc::clone(&lab.service),
            store,
            Arc::new(|_, _| None),
            3_600,
            tenko_core::NodeId(1),
        ),
        poll: Duration::from_millis(10),
    });
    for handler in steps
        .handlers()
        .into_iter()
        .chain(restore_handlers(&writer))
    {
        engine.register(handler);
    }
    engine
}

/// What [`Gate`] does with a batch that carries a restore audit.
#[derive(Debug, Clone)]
enum Mode {
    /// Lets it through.
    Open,
    /// Refuses it with the error, the lab's clock moved on by the duration first.
    Refuse(StoreError, Duration),
    /// Lets that many through, then never answers again: the process dies there.
    Hold(usize),
}

/// The store of a test's own engine: a batch that carries a `migrate.takeover.restore` audit
/// is let through, refused or held by its [`Mode`]; every other batch reaches the store.
struct Gate {
    inner: Arc<dyn Store>,
    clock: MockClock,
    mode: Mutex<Mode>,
    passed: std::sync::atomic::AtomicUsize,
    held: tokio::sync::Notify,
}

impl Gate {
    fn over(lab: &Lab, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            inner: lab.run.env.store.clone(),
            clock: lab.clock.clone(),
            mode: Mutex::new(mode),
            passed: std::sync::atomic::AtomicUsize::new(0),
            held: tokio::sync::Notify::new(),
        })
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
    }
}

/// A boxed future, as `async_trait` desugars the async methods of [`Store`].
type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

impl Store for Gate {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let restore = (batch.audit.iter())
                .any(|draft| draft.action.as_str() == TAKEOVER_RESTORE.as_str());
            if restore {
                let mode = self
                    .mode
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                match mode {
                    Mode::Open => {}
                    Mode::Refuse(error, step) => {
                        self.clock.advance(step);
                        return Err(error);
                    }
                    Mode::Hold(after) => {
                        let passed =
                            (self.passed).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if passed >= after {
                            self.held.notify_one();
                            std::future::pending::<()>().await;
                        }
                    }
                }
            }
            self.inner.propose(batch).await
        })
    }

    fn read<'life0, 'async_trait>(
        &'life0 self,
        consistency: ReadConsistency,
    ) -> Boxed<'async_trait, Result<Arc<dyn ReadView>, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.read(consistency)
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

    fn max_batch_bytes(&self) -> usize {
        self.inner.max_batch_bytes()
    }
}

/// The refusal that ends a compensation at once: the store's disk below its reserve.
fn disk_full() -> Mode {
    Mode::Refuse(
        StoreError::DiskReserve { free: 0, needed: 1 },
        Duration::ZERO,
    )
}

/// Windows' leases of the window, by plan scope: address, client, name.
const LEASED: [(usize, &str, &str, &str); 3] = [
    (0, "192.0.2.110", "00:00:5e:00:53:40", "pc-01"),
    (0, "192.0.2.111", "00:00:5e:00:53:41", "pc-02"),
    (1, "198.51.100.110", "00:00:5e:00:53:42", "pc-03"),
];

/// Fabricated, as Windows' updates and the zones' transfer left them before the window: the
/// A and DHCID of each leased name in the plan's domain, and the PTR of each lease the plan's
/// reverse zone holds.
pub(super) async fn windows_records(lab: &Lab) {
    use tenko_core::{
        dhcp::ClientKey,
        dns::{DnsName, Origin, Rdata, RecordData, RrSet, ScopeName},
        ipam::Stamp,
        serde_util::HexBytes,
    };
    use tenko_dhcp::ddns::{dhcid::dhcid, plan::DHCID};
    let zone = |index: usize| lab.run.zones[index].parse::<ZoneId>().expect("a zone id");
    let (forward, reverse) = (zone(0), zone(2));
    let stamp = Stamp::new(lab.clock.now(), Principal::system(SystemComponent::Dns));
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    for (k, ip, mac, label) in LEASED {
        let owner: DnsName = format!("{label}.{}", ZONES[0]).parse().expect("a name");
        let address: std::net::Ipv4Addr = ip.parse().expect("an address");
        let mac: tenko_core::MacAddr = mac.parse().expect("a MAC address");
        let key = ClientKey {
            htype: 1,
            chaddr: HexBytes(mac.octets().to_vec()),
            client_id: None,
        };
        let dhcid = HexBytes(dhcid(&key, &owner));
        let mut sets = vec![
            (forward, owner.clone(), Rtype::A, RecordData::A { address }),
            (
                forward,
                owner.clone(),
                DHCID,
                RecordData::Unknown {
                    rtype: DHCID,
                    data: dhcid,
                },
            ),
        ];
        if k == 0 {
            let [.., host] = address.octets();
            let ptr = format!("{host}.{}", ZONES[2]).parse().expect("a name");
            sets.push((reverse, ptr, Rtype::PTR, RecordData::Ptr { target: owner }));
        }
        for (zone, name, rtype, data) in sets {
            let set = RrSet {
                zone,
                scope: ScopeName::DEFAULT,
                name,
                rtype,
                ttl: 1_200,
                rdata: vec![Rdata::from_data(&data)],
                origin: Origin::Transfer,
                key: None,
                principal: None,
                updated: stamp.clone(),
            };
            batch.put_typed(&RRSETS, &set.key(), &set).expect("encode");
        }
    }
    lab.run.env.store.propose(batch).await.expect("commit");
}

/// The mirror's next push, as [`Lab::push`] makes it, with Windows' leases in it.
pub(super) async fn push_leases(lab: &Lab, bound: bool) {
    push_leases_ending(lab, bound, |at| {
        at.checked_add(Duration::from_secs(691_200))
            .expect("a time")
    })
    .await;
}

/// [`push_leases`] with every lease ending at `ends` of the push's time.
pub(super) async fn push_leases_ending(
    lab: &Lab,
    bound: bool,
    ends: impl FnOnce(Timestamp) -> Timestamp,
) {
    lab.clock.advance(Duration::from_secs(30));
    let sequence = 1 + (lab.sequence).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let at = lab.clock.now();
    let mut body: Value = serde_json::from_str(&push_body(sequence, at, bound)).expect("JSON");
    let ends = ends(at);
    body["dhcp"]["leases"] = LEASED
        .iter()
        .map(|(k, ip, mac, name)| {
            json!({
                "ip": ip, "scope": SCOPES[*k], "client": { "mac": mac }, "hostname": name,
                "expires": ends, "state": "active",
                "origin": { "sheet": "Get-DhcpServerv4Lease", "column": format!("IPAddress={ip}") }
            })
        })
        .collect();
    lab.run.push(0, &body.to_string()).await;
}

/// A table's rows as bytes: table, key, value.
pub(super) type Rows = Vec<(String, Vec<u8>, Vec<u8>)>;

pub(super) async fn scan(lab: &Lab, tables: &[TableName]) -> Rows {
    let view = lab.run.view().await;
    (tables.iter())
        .flat_map(|table| {
            (view.scan(table, KeyRange::all(), usize::MAX, false))
                .expect("scan")
                .into_iter()
                .map(move |(key, row)| (table.to_string(), key.to_vec(), row.value.to_vec()))
        })
        .collect()
}

/// What the window changes in Tenko's DHCP and DNS data: the leases, their client index, the
/// record sets but the zones' SOA (whose serial every change steps) and the name owners.
pub(super) async fn data(lab: &Lab) -> Rows {
    let tables = [
        LEASES.name().clone(),
        LEASES_BY_CLIENT.name().clone(),
        RRSETS.name().clone(),
        NAME_OWNERS.name().clone(),
    ];
    let soa = |key: &[u8]| {
        RRSETS
            .decode_key(key)
            .is_ok_and(|key: RrSetKey| key.rtype == Rtype::SOA)
    };
    (scan(lab, &tables).await.into_iter())
        .filter(|(table, key, _)| *table != RRSETS.name().to_string() || !soa(key))
        .collect()
}

/// Every row a revert or a restore can write but the job records and the audit: the data,
/// the images and the takeover rows.
async fn written(lab: &Lab) -> Rows {
    let mut rows = data(lab).await;
    let tables = [TAKEOVER_IMAGES.name().clone(), TAKEOVERS.name().clone()];
    rows.extend(scan(lab, &tables).await);
    rows
}

/// The images of `job`: kind and the key of the row they restore, with the image.
async fn images(lab: &Lab, job: JobId) -> Vec<(ImageKind, Vec<u8>, TakeoverImage)> {
    let view = lab.run.view().await;
    let images = view.scan_typed(&TAKEOVER_IMAGES, KeyRange::all(), usize::MAX, false);
    (images.expect("the images").into_iter())
        .filter(|((owner, _, _), _, _)| *owner == job)
        .map(|((_, kind, key), image, _)| (kind, key, image))
        .collect()
}

/// How many job records the store holds, readable or not.
pub(super) async fn job_count(lab: &Lab) -> usize {
    scan(lab, std::slice::from_ref(JOBS.name())).await.len()
}

/// The record of `job`.
pub(super) async fn record(lab: &Lab, job: JobId) -> tenko_jobs::Job {
    let view = lab.run.view().await;
    (view.get_typed(&JOBS, &job).expect("read"))
        .expect("the job")
        .0
}

/// The takeover row of `job`, with its bytes.
pub(super) async fn row(lab: &Lab, job: JobId) -> (Takeover, Vec<u8>) {
    let view = lab.run.view().await;
    let id = TakeoverId::for_job(job);
    let (row, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("the row");
    let bytes = (view
        .get(TAKEOVERS.name(), &TAKEOVERS.key(&id))
        .expect("read"))
    .expect("the row")
    .value
    .to_vec();
    (row, bytes)
}

/// Every restore job's record.
pub(super) async fn restore_jobs(lab: &Lab) -> Vec<tenko_jobs::Job> {
    (lab.jobs().await.into_iter())
        .filter(|job| job.spec.kind.as_str() == RESTORE)
        .collect()
}

/// The audits of the restore batches that took a row to `rolled_back`, by the job they name.
async fn rolled_back_audits(lab: &Lab, job: JobId) -> usize {
    (lab.run.audited(TAKEOVER_RESTORE.as_str()).await.iter())
        .filter(|record| record.draft.objects.contains(&ObjectRef::from(job)))
        .filter(|record| {
            record
                .draft
                .details
                .context
                .get("state")
                .map(String::as_str)
                == Some("rolled_back")
        })
        .count()
}

/// The person's revert of the row of `job`, confirmed with the run and the state the person
/// reads now; for a row that is over, which answers alike for both, `done`.
pub(super) async fn revert(lab: &Lab, job: JobId) -> Reply {
    let state = match row(lab, job).await.0.state {
        TakeoverState::Silencing => "silencing",
        _ => "done",
    };
    let body = json!({ "confirm": lab.run.run, "expect_state": state }).to_string();
    let path = format!("/migrate/takeovers/{}/revert", TakeoverId::for_job(job));
    lab.run.person("POST", &path, Some(&body)).await
}

/// The restore job a revert answered 202 with, checked against its record.
pub(super) async fn accepted(lab: &Lab, reply: &Reply) -> JobId {
    reply.assert_status(202);
    let id = reply.body["job"]
        .as_str()
        .expect("the job")
        .parse()
        .expect("a job id");
    assert_eq!(
        record(lab, id).await.spec.kind.as_str(),
        RESTORE,
        "{}",
        reply.text
    );
    id
}

/// A takeover window that failed: its jobs adopted Windows' leases and names, the rows went
/// `silencing` with the notice, and the jobs `fail` named, canceled by a person, ended
/// `failed` because the store refused their compensation.
pub(super) struct Failed {
    pub(super) lab: Lab,
    /// The window's jobs, in plan order.
    pub(super) jobs: Vec<JobId>,
    /// The data before the window started.
    before: Rows,
    /// The silencing rows' time.
    silencing_at: Timestamp,
}

pub(super) async fn failed(fail: &[usize]) -> Failed {
    failed_on(lab().await, fail).await
}

/// [`failed`] on `lab`.
pub(super) async fn failed_on(lab: Lab, fail: &[usize]) -> Failed {
    wire(&lab);
    names_on(&lab).await;
    windows_records(&lab).await;
    let before = data(&lab).await;
    lab.started().await;
    push_leases(&lab, true).await;
    let jobs = lab.run.window_jobs().await;
    for id in &jobs {
        let job = lab.engine.drive_once(*id).await.expect("driven");
        assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
    }
    let notice = lab.script_op("notice", None).await;
    notice.assert_status(200);
    push_leases(&lab, false).await;
    push_leases(&lab, false).await;
    let gate = Gate::over(&lab, disk_full());
    let engine = engine_over(&lab, gate);
    let person = lab.person_ctx().await;
    for k in fail {
        engine.cancel(jobs[*k], &person).await.expect("cancel");
        let job = engine.drive_once(jobs[*k]).await.expect("driven");
        assert_eq!(job.state, JobState::Failed, "setup: {:?}", job.error);
    }
    let silencing_at = row(&lab, jobs[0])
        .await
        .0
        .silencing_at
        .expect("setup: silencing");
    for id in &jobs {
        let (row, _) = row(&lab, *id).await;
        assert_eq!(row.state, TakeoverState::Silencing, "setup");
        assert_eq!(row.silencing_at, Some(silencing_at), "setup");
    }
    Failed {
        lab,
        jobs,
        before,
        silencing_at,
    }
}

impl Failed {
    /// The window's images: none may be lost before they are restored.
    async fn images(&self) -> Vec<(ImageKind, Vec<u8>, TakeoverImage)> {
        let mut all = Vec::new();
        for job in &self.jobs {
            all.extend(images(&self.lab, *job).await);
        }
        all
    }

    /// The restore job `id` driven by the server's engine.
    async fn drive(&self, id: JobId) -> tenko_jobs::Job {
        self.lab.engine.drive_once(id).await.expect("driven")
    }

    /// The window's rows' states, in plan order.
    async fn states(&self) -> Vec<TakeoverState> {
        let mut states = Vec::new();
        for job in &self.jobs {
            states.push(row(&self.lab, *job).await.0.state);
        }
        states
    }

    /// Everything back as before the window: Tenko's data as it was, no image of the window
    /// left, every row `rolled_back` by one batch.
    async fn assert_restored(&self) {
        assert_eq!(
            data(&self.lab).await,
            self.before,
            "the data before the window"
        );
        assert_eq!(self.images().await, Vec::new(), "no image left");
        for job in &self.jobs {
            assert_eq!(
                row(&self.lab, *job).await.0.state,
                TakeoverState::RolledBack
            );
            assert_eq!(rolled_back_audits(&self.lab, *job).await, 1, "{job}");
        }
    }
}

/// DNS updates on for both prepared scopes, into the run's domain zone: the push says nothing
/// of them, and the job takes over the names of a scope only where Tenko will write them.
/// Written directly: the change is no act of the run, whose records a test reads.
async fn names_on(lab: &Lab) {
    use tenko_core::dhcp::tables::SCOPES;
    let view = lab.run.view().await;
    let by = Principal::system(tenko_core::SystemComponent::Api);
    let mut batch = WriteBatch::new(by, Timestamp::now());
    for prefix in &lab.prefixes {
        let (mut scope, _) = (view.get_typed(&SCOPES, prefix).expect("read")).expect("scope");
        scope.ddns.enabled = true;
        scope.ddns.forward_zone = Some(lab.run.zones[0].parse().expect("a zone id"));
        batch.put_typed(&SCOPES, prefix, &scope).expect("scope");
    }
    lab.run.env.store.propose(batch).await.expect("written");
}

/// Whether the plan scope `k` is held against a person's change, and why.
pub(super) async fn held(lab: &Lab, k: usize) -> Option<&'static str> {
    let view = lab.run.view().await;
    let cidr = SCOPES[k].parse().expect("a network");
    tenko_ipam::takeover::scope_held(view.as_ref(), lab.prefixes[k], cidr).expect("read")
}

/// A person's change of the plan scope `k` (it stays off): its refusal's code and reason.
pub(super) async fn change_scope(lab: &Lab, k: usize) -> Result<(), (String, Option<String>)> {
    use tenko_dhcp::config::scopes::ScopeChange;
    let config = dhcp_config(lab.run.env.store.clone());
    let change = ScopeChange {
        enabled: Some(false),
        ..ScopeChange::default()
    };
    let person = lab.person_ctx().await;
    match config
        .update_scope(&person, lab.prefixes[k], change, None, true)
        .await
    {
        Ok(_) => Ok(()),
        Err(error) => {
            let error = error.to_coded_error();
            Err((error.code.to_string(), error.params.get("reason").cloned()))
        }
    }
}

// ---------------------------------------------------------------------------------------
// The setup itself.

/// The failed window this file starts from, through the product's own calls: the jobs end
/// `failed`, every row stays `silencing`, and Windows' leases and names are still recorded as
/// images. A failure here is the setup's, not the restore's.
#[tokio::test]
async fn a_failed_compensation_leaves_the_rows_silencing_and_the_images_kept() {
    let failed = failed(&[0, 1]).await;
    for job in &failed.jobs {
        assert_eq!(record(&failed.lab, *job).await.state, JobState::Failed);
    }
    let images = failed.images().await;
    let kinds: BTreeSet<_> = images
        .iter()
        .map(|(kind, ..)| format!("{kind:?}"))
        .collect();
    assert_eq!(kinds.len(), 2, "lease and record images: {kinds:?}");
    assert_ne!(
        data(&failed.lab).await,
        failed.before,
        "the window changed the data"
    );
    assert_eq!(held(&failed.lab, 0).await, Some("silencing"));
    assert_eq!(restore_jobs(&failed.lab).await.len(), 0);
}

// ---------------------------------------------------------------------------------------
// The revert of a row that is not silencing.

/// A revert of a row that is `done`, `reverted` or `rolled_back` never submits a restore job,
/// whatever else it answers.
#[tokio::test]
async fn a_revert_of_a_row_that_is_not_silencing_submits_no_restore() {
    for state in [
        TakeoverState::Done,
        TakeoverState::Reverted,
        TakeoverState::RolledBack,
    ] {
        let lab = lab().await;
        wire(&lab);
        let own = Lab::session_of(lab.run.run);
        let job = lab
            .manual_job(TAKEOVER, &own, vec![ObjectRef::from(lab.prefixes[0])])
            .await;
        lab.force_state(job, JobState::Succeeded).await;
        // Fabricated: the row of that job.
        lab.put_row(job, 0, state).await;
        let before = written(&lab).await;
        let reply = revert(&lab, job).await;
        assert_eq!(
            restore_jobs(&lab).await.len(),
            0,
            "{state:?}: {}",
            reply.text
        );
        assert_eq!(written(&lab).await, before, "{state:?}");
    }
}

/// The checks before the revert stay as they are for a silencing row: the run's session is
/// refused, a confirmation that is not the run is refused on `confirm`, and nothing is written.
#[tokio::test]
async fn a_silencing_rows_revert_keeps_the_session_and_confirmation_checks() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let before = written(lab).await;
    let jobs = job_count(lab).await;
    let path = format!(
        "/migrate/takeovers/{}/revert",
        TakeoverId::for_job(failed.jobs[0])
    );
    let body = json!({ "confirm": lab.run.run, "expect_state": "silencing" }).to_string();
    assert_refused(
        &lab.run.script("POST", &path, Some(&body)).await,
        "unlisted",
    );
    let wrong = json!({
        "confirm": tenko_core::DelegationId::generate(), "expect_state": "silencing"
    })
    .to_string();
    let reply = lab.run.person("POST", &path, Some(&wrong)).await;
    reply.assert_problem(400, "sys.invalid_request");
    assert_eq!(reply.body["params"]["field"], "confirm");
    assert_eq!(written(lab).await, before);
    assert_eq!(job_count(lab).await, jobs, "no job submitted");
}

// ---------------------------------------------------------------------------------------
// The submit.

/// A revert of a failed window's row answers 202 with one restore job: one step, no
/// parameters, targeting every target of the window's jobs.
#[tokio::test]
async fn a_failed_windows_revert_submits_one_restore_of_the_whole_window() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let reply = revert(lab, failed.jobs[1]).await;
    let id = accepted(lab, &reply).await;
    let jobs = restore_jobs(lab).await;
    assert_eq!(jobs.iter().map(|job| job.id).collect::<Vec<_>>(), [id]);
    let job = &jobs[0];
    assert_eq!(job.spec.steps.len(), 1);
    assert_eq!(job.spec.steps[0].kind.as_str(), RESTORE_STEP);
    let params: BTreeMap<String, Value> =
        tenko_core::codec::from_cbor(&job.spec.steps[0].params.0).expect("a map");
    assert!(params.is_empty(), "{params:?}");
    let mut union = BTreeSet::new();
    for window in &failed.jobs {
        union.extend(record(lab, *window).await.spec.targets);
    }
    let targets: BTreeSet<_> = job.spec.targets.iter().copied().collect();
    assert_eq!(targets, union);
}

/// The window is the rows `silencing` since the same notice of the same run: an earlier
/// window's reverted rows and this window's rolled back row are not restored, not targeted and
/// not changed, and the silencing row's job is restored alone.
#[tokio::test]
async fn only_the_silencing_rows_of_the_same_notice_are_restored() {
    let lab = lab().await;
    wire(&lab);
    let own = Lab::session_of(lab.run.run);
    let first = lab.clock.now();
    let second = first
        .checked_add(Duration::from_secs(3_600))
        .expect("a time");
    // Fabricated: two windows of the run, each a job and a row per scope.
    let mut put = Vec::new();
    for (k, job_state, row_state, at) in [
        (0, JobState::Succeeded, TakeoverState::Reverted, first),
        (1, JobState::Succeeded, TakeoverState::Reverted, first),
        (0, JobState::RolledBack, TakeoverState::RolledBack, second),
        (1, JobState::Failed, TakeoverState::Silencing, second),
    ] {
        let targets = vec![
            ObjectRef::from(lab.prefixes[k]),
            ObjectRef::from(lab.run.zones[0].parse::<ZoneId>().expect("a zone id")),
        ];
        let job = lab.manual_job(TAKEOVER, &own, targets).await;
        lab.force_state(job, job_state).await;
        put_row_at(&lab, job, k, row_state, at).await;
        put.push(job);
    }
    let others = [put[0], put[1], put[2]];
    let mut kept = Vec::new();
    for job in others {
        kept.push(row(&lab, job).await.1);
    }
    let reply = revert(&lab, put[3]).await;
    let id = accepted(&lab, &reply).await;
    let job = record(&lab, id).await;
    let targets: BTreeSet<_> = job.spec.targets.iter().copied().collect();
    let own_targets: BTreeSet<_> = record(&lab, put[3])
        .await
        .spec
        .targets
        .into_iter()
        .collect();
    assert_eq!(targets, own_targets);
    let driven = lab.engine.drive_once(id).await.expect("driven");
    assert_eq!(driven.state, JobState::Succeeded, "{:?}", driven.error);
    assert_eq!(row(&lab, put[3]).await.0.state, TakeoverState::RolledBack);
    for (job, bytes) in others.iter().zip(kept) {
        assert_eq!(row(&lab, *job).await.1, bytes, "{job} unchanged");
    }
}

/// A fabricated row of `job` for the plan scope `k` in `state`, silencing since `at`.
async fn put_row_at(lab: &Lab, job: JobId, k: usize, state: TakeoverState, at: Timestamp) {
    lab.put_row(job, k, state).await;
    let id = TakeoverId::for_job(job);
    let (mut row, _) = row(lab, job).await;
    row.silencing_at = Some(at);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&TAKEOVERS, &id, &row).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
}

// ---------------------------------------------------------------------------------------
// The refusals of the submit.

/// The refusal of a revert while an open job holds a scope of the window: 409
/// `migrate.takeover.running`, `reason=job`, the job named; nothing written.
async fn assert_held_by(lab: &Lab, reply: &Reply, job: JobId, before: &Rows, jobs: usize) {
    reply.assert_problem(409, "migrate.takeover.running");
    assert_eq!(reply.body["params"]["reason"], "job", "{}", reply.text);
    assert_eq!(
        reply.body["params"]["job"],
        job.to_string(),
        "{}",
        reply.text
    );
    assert_eq!(written(lab).await, *before, "nothing written");
    assert_eq!(job_count(lab).await, jobs, "no job submitted");
}

/// A window job that has not ended holds the window: the revert of the failed one is refused.
#[tokio::test]
async fn a_window_job_still_open_refuses_the_revert() {
    let failed = failed(&[0]).await;
    let lab = &failed.lab;
    let before = written(lab).await;
    let jobs = job_count(lab).await;
    let reply = revert(lab, failed.jobs[0]).await;
    assert_held_by(lab, &reply, failed.jobs[1], &before, jobs).await;
}

/// An open revert job on a scope of the window refuses the restore.
#[tokio::test]
async fn an_open_revert_job_on_the_window_refuses_the_restore() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let person = lab.person_ctx().await;
    let targets = vec![ObjectRef::from(lab.prefixes[1])];
    let open = lab.manual_job(REVERT, &person, targets).await;
    let before = written(lab).await;
    let jobs = job_count(lab).await;
    let reply = revert(lab, failed.jobs[0]).await;
    assert_held_by(lab, &reply, open, &before, jobs).await;
}

/// Nothing is restored twice: while the first restore job is open, a second revert of either
/// row of the window is refused and names it.
#[tokio::test]
async fn a_second_revert_while_the_restore_is_open_is_refused() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let first = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    let before = written(lab).await;
    let jobs = job_count(lab).await;
    for job in &failed.jobs {
        let reply = revert(lab, *job).await;
        assert_held_by(lab, &reply, first, &before, jobs).await;
    }
}

/// A window job that has not ended and whose record cannot be read: the store's decode error
/// passes through as 500 `sys.store.codec`, and nothing is written.
#[tokio::test]
async fn an_open_window_job_that_cannot_be_read_fails_the_revert_as_a_codec_error() {
    let failed = failed(&[0]).await;
    let lab = &failed.lab;
    // Fabricated: the open job's record overwritten with bytes that decode as no job.
    garble(lab, failed.jobs[1]).await;
    let before = written(lab).await;
    let jobs = job_count(lab).await;
    let reply = revert(lab, failed.jobs[0]).await;
    reply.assert_problem(500, "sys.store.codec");
    assert_eq!(written(lab).await, before, "nothing written");
    assert_eq!(job_count(lab).await, jobs, "no job submitted");
}

/// Fabricated: the record of `job` replaced by bytes no job decodes from; its index rows stay.
async fn garble(lab: &Lab, job: JobId) {
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put(
        JOBS.name().clone(),
        JOBS.key(&job),
        vec![0xff_u8, 0x00, 0x13],
    );
    lab.run.env.store.propose(batch).await.expect("commit");
}

/// Fabricated: the record of `job` and its index rows deleted, as a hand edit or a restored
/// backup leaves it.
async fn delete_record(lab: &Lab, job: JobId) {
    let record = record(lab, job).await;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&JOBS, &job);
    batch.delete_typed(&BY_STATE, &(record.state, job));
    for target in &record.spec.targets {
        batch.delete_typed(&BY_TARGET, &(*target, job));
    }
    lab.run.env.store.propose(batch).await.expect("commit");
}

// ---------------------------------------------------------------------------------------
// The restore.

/// The restore gives back what the window changed: Tenko's leases, client index, records and
/// name owners as before the window, no image left, each row `rolled_back` once, the job
/// succeeded. The scopes are held until then and free after it, and a second revert restores
/// nothing again.
#[tokio::test]
async fn the_restore_gives_back_the_window_once_and_frees_its_scopes() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    assert_eq!(held(lab, 0).await, Some("silencing"));
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    assert_eq!(held(lab, 0).await, Some("job"), "held by the restore job");
    assert_eq!(held(lab, 1).await, Some("job"), "held by the restore job");
    let refused = change_scope(lab, 1).await;
    assert_eq!(
        refused,
        Err((
            "migrate.takeover.running".to_owned(),
            Some("job".to_owned())
        ))
    );
    let job = failed.drive(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    failed.assert_restored().await;
    for k in 0..SCOPES.len() {
        assert_eq!(held(lab, k).await, None, "scope {k} free");
        assert_eq!(change_scope(lab, k).await, Ok(()), "scope {k}");
    }
    let after = written(lab).await;
    let again = revert(lab, failed.jobs[1]).await;
    assert_eq!(restore_jobs(lab).await.len(), 1, "{}", again.text);
    assert_eq!(written(lab).await, after, "nothing restored again");
}

/// A window job whose record is gone, cannot be read, or whose first step's output cannot be
/// read: the restore targets that job's scope by its prefix alone, takes the scope from
/// IPAM and the mirrors from the row, and leaves the store as the restore of the intact window
/// does.
#[tokio::test]
async fn a_lost_or_unreadable_job_record_is_restored_from_the_row() {
    for case in ["absent", "record", "output"] {
        let failed = failed(&[0, 1]).await;
        let lab = &failed.lab;
        let lost = failed.jobs[0];
        let kept = record(lab, failed.jobs[1]).await.spec.targets;
        let full = record(lab, lost).await.spec.targets;
        match case {
            "absent" => delete_record(lab, lost).await,
            "record" => garble(lab, lost).await,
            _ => {
                // Fabricated: the first step's output replaced by bytes it does not decode from.
                let mut job = record(lab, lost).await;
                job.steps[0].output = Some(tenko_core::serde_util::HexBytes(vec![0xff, 0x00]));
                let mut batch =
                    WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
                batch.put_typed(&JOBS, &lost, &job).expect("encode");
                lab.run.env.store.propose(batch).await.expect("commit");
            }
        }
        let id = accepted(lab, &revert(lab, failed.jobs[1]).await).await;
        let targets: BTreeSet<_> = record(lab, id).await.spec.targets.into_iter().collect();
        let mut expected: BTreeSet<_> = kept.into_iter().collect();
        if case == "output" {
            expected.extend(full);
        } else {
            expected.insert(ObjectRef::from(lab.prefixes[0]));
        }
        assert_eq!(targets, expected, "{case}");
        let job = failed.drive(id).await;
        assert_eq!(job.state, JobState::Succeeded, "{case}: {:?}", job.error);
        failed.assert_restored().await;
    }
}

/// A job record gone and the scope's row gone as well: the step fails with the code the scope's
/// read gives, the job rolls back with it, and the row stays `silencing`.
#[tokio::test]
async fn a_restore_without_the_scope_fails_and_the_row_stays_silencing() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    delete_record(lab, failed.jobs[0]).await;
    // Fabricated: the scope's row deleted by hand.
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&DHCP_SCOPES, &lab.prefixes[0]);
    lab.run.env.store.propose(batch).await.expect("commit");
    let view = lab.run.view().await;
    let read = tenko_dhcp::adopt::Scope::read(view.as_ref(), lab.prefixes[0]);
    let code = read
        .map(|_| ())
        .expect_err("setup: the scope is gone")
        .code();
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    let job = failed.drive(id).await;
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(
        job.error.as_ref().map(|error| error.code.as_ref()),
        Some(code)
    );
    assert_eq!(
        row(lab, failed.jobs[0]).await.0.state,
        TakeoverState::Silencing
    );
}

/// A job record gone and the network without a prefix: the restore is refused with
/// `dhcp.scope.not_found`, and a prefix created again does not let it through. The step needs
/// the network's scope too, which the `silencing` record refuses to have created.
#[tokio::test]
async fn a_prefix_created_again_does_not_let_the_restore_through() {
    use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES};
    let failed = failed(&[0, 1]).await;
    let (lab, lost) = (&failed.lab, failed.jobs[0]);
    delete_record(lab, lost).await;
    // Fabricated: the prefix and its scope deleted by hand, which Tenko refuses a person.
    let view = lab.run.view().await;
    let own = lab.prefixes[0];
    let (prefix, _) = (view.get_typed(&PREFIXES, &own).expect("read")).expect("the prefix");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&DHCP_SCOPES, &own);
    batch.delete_typed(&PREFIXES, &own);
    batch.delete_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr));
    lab.run.env.store.propose(batch).await.expect("commit");
    let refused = revert(lab, lost).await;
    refused.assert_problem(404, "dhcp.scope.not_found");
    assert_eq!(refused.body["params"]["prefix"], SCOPES[0]);

    let body = json!({ "cidr": SCOPES[0] }).to_string();
    let created = lab.run.person("POST", "/prefixes", Some(&body)).await;
    created.assert_status(201);
    let id = accepted(lab, &revert(lab, lost).await).await;
    let job = failed.drive(id).await;
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(
        job.error.as_ref().map(|error| error.code.as_ref()),
        Some("dhcp.scope.not_found")
    );
    let body = json!({ "prefix": created.body["item"]["id"] }).to_string();
    let scope = lab.run.person("POST", "/dhcp/scopes", Some(&body)).await;
    scope.assert_problem(409, "migrate.takeover.running");
    assert_eq!(scope.body["params"]["reason"], "silencing");
    assert_eq!(failed.states().await, [TakeoverState::Silencing; 2]);
}

/// A window of which one rollback failed and one succeeded: the `silencing` scope is off and
/// refuses even to be switched off, while the other one is switched on and off as any scope.
#[tokio::test]
async fn a_half_rolled_back_window_holds_only_its_silencing_scope() {
    let failed = failed(&[0]).await;
    let lab = &failed.lab;
    let person = lab.person_ctx().await;
    (lab.engine.cancel(failed.jobs[1], &person).await).expect("cancel");
    let job = failed.drive(failed.jobs[1]).await;
    assert_eq!(job.state, JobState::Canceled, "{:?}", job.error);
    let states = [TakeoverState::Silencing, TakeoverState::RolledBack];
    assert_eq!(failed.states().await, states);

    let path = |k: usize| format!("/dhcp/scopes/{}", lab.prefixes[k]);
    let switch = async |k: usize, on: bool| {
        let body = json!({ "enabled": on }).to_string();
        lab.run.person("PATCH", &path(k), Some(&body)).await
    };
    let scope = lab.run.person("GET", &path(0), None).await;
    assert_eq!(scope.body["enabled"], false, "{}", scope.text);
    for on in [true, false] {
        let refused = switch(0, on).await;
        refused.assert_problem(409, "migrate.takeover.running");
        assert_eq!(refused.body["params"]["reason"], "silencing");
        switch(1, on).await.assert_status(200);
    }
}

/// A scope whose row is no longer `silencing` when the restore runs (restored before) is not
/// restored again: the job succeeds and writes nothing.
#[tokio::test]
async fn a_row_restored_before_is_not_restored_again() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    for (k, job) in failed.jobs.iter().enumerate() {
        // Fabricated: the row taken to `rolled_back` as an earlier restore leaves it.
        let at = failed.silencing_at;
        put_row_at(lab, *job, k, TakeoverState::RolledBack, at).await;
    }
    let before = written(lab).await;
    let audits = lab.run.audited(TAKEOVER_RESTORE.as_str()).await.len();
    let job = failed.drive(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(written(lab).await, before, "nothing written");
    let after = lab.run.audited(TAKEOVER_RESTORE.as_str()).await.len();
    assert_eq!(after, audits, "no restore batch");
}

/// The process dies between two restore batches; after the restart the engine runs the step
/// again, and every image is restored and every row taken to `rolled_back` exactly once.
#[tokio::test]
async fn a_restore_cut_between_two_batches_finishes_once_after_a_restart() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    let gate = Gate::over(lab, Mode::Hold(1));
    let dying = engine_over(lab, Arc::clone(&gate) as Arc<dyn Store>);
    tokio::select! {
        driven = dying.drive_once(id) => panic!("the step ended before the cut: {driven:?}"),
        () = gate.held.notified() => {}
    }
    drop(dying);
    assert_eq!(
        lab.run.audited(TAKEOVER_RESTORE.as_str()).await.len(),
        1,
        "one batch landed"
    );
    assert_ne!(
        failed.images().await,
        Vec::new(),
        "images left for the rerun"
    );
    let restarted = engine_over(lab, lab.run.env.store.clone());
    let job = restarted.drive_once(id).await.expect("driven");
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    failed.assert_restored().await;
}

/// A store that refuses every restore batch until the step's time is up: the step fails, the
/// job rolls back, the rows stay `silencing` with every image kept; a new revert then
/// restores from the images left.
#[tokio::test]
async fn a_restore_refused_until_its_deadline_keeps_everything_for_the_next_revert() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let images = failed.images().await;
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    let gate = Gate::over(
        lab,
        Mode::Refuse(StoreError::NoQuorum, Duration::from_secs(600)),
    );
    let refused = engine_over(lab, Arc::clone(&gate) as Arc<dyn Store>);
    let job = refused.drive_once(id).await.expect("driven");
    assert_eq!(job.state, JobState::RolledBack);
    assert!(job.error.is_some(), "the step's error");
    assert_eq!(
        failed.states().await,
        [TakeoverState::Silencing, TakeoverState::Silencing]
    );
    assert_eq!(failed.images().await, images, "every image kept");
    gate.set(Mode::Open);
    let next = accepted(lab, &revert(lab, failed.jobs[1]).await).await;
    assert_ne!(next, id);
    let job = failed.drive(next).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    failed.assert_restored().await;
}

/// `rows` without the record sets and name owners of `zone`.
fn without_zone(rows: Rows, zone: ZoneId) -> Rows {
    let of_zone = |table: &str, key: &[u8]| {
        if table == RRSETS.name().as_str() {
            RRSETS.decode_key(key).is_ok_and(|key| key.zone == zone)
        } else if table == NAME_OWNERS.name().as_str() {
            NAME_OWNERS
                .decode_key(key)
                .is_ok_and(|key| key.zone == zone)
        } else {
            false
        }
    };
    (rows.into_iter())
        .filter(|(table, key, _)| !of_zone(table, key))
        .collect()
}

/// The values of `context` in the restore audits.
async fn restore_context(lab: &Lab, context: &str) -> Vec<String> {
    (lab.run.audited(TAKEOVER_RESTORE.as_str()).await.iter())
        .filter_map(|record| record.draft.details.context.get(context).cloned())
        .collect()
}

/// A person deleted the window's forward or reverse zone after the failure: the restore
/// drops the images of that zone's records, lists their names as left and names the zone
/// in its audit, gives back every lease and the other zones' records, ends every row
/// `rolled_back` and succeeds; nothing of the deleted zone is written back.
#[tokio::test]
async fn a_restore_after_a_zone_was_deleted_restores_the_rest_and_succeeds() {
    let names = [format!("pc-01.{}", ZONES[0]), format!("110.{}", ZONES[2])];
    for (index, name) in [(0, &names[0]), (2, &names[1])] {
        let failed = failed(&[0, 1]).await;
        let lab = &failed.lab;
        let zone = lab.run.zones[index].clone();
        let deleted = (lab.run)
            .person("DELETE", &format!("/dns/zones/{zone}"), None)
            .await;
        deleted.assert_status(204);
        let zone: ZoneId = zone.parse().expect("a zone id");
        let records = (failed.images().await.into_iter())
            .filter(|(kind, key, _)| {
                matches!(kind, ImageKind::RrSet)
                    && RRSETS.decode_key(key).is_ok_and(|key| key.zone == zone)
            })
            .count();
        assert_ne!(records, 0, "setup: images of the zone's records");
        let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
        let job = failed.drive(id).await;
        assert_eq!(job.state, JobState::Succeeded, "{zone}: {:?}", job.error);
        assert_eq!(failed.images().await, Vec::new(), "{zone}: no image left");
        assert_eq!(
            failed.states().await,
            [TakeoverState::RolledBack, TakeoverState::RolledBack],
            "{zone}"
        );
        let after = data(lab).await;
        assert_eq!(after, without_zone(failed.before.clone(), zone), "{zone}");
        let left = restore_context(lab, "left").await;
        assert!(
            left.iter().any(|left| left.contains(name.as_str())),
            "{zone}: {left:?}"
        );
        let gone = restore_context(lab, "zones_gone").await;
        assert!(gone.contains(&zone.to_string()), "{zone}: {gone:?}");
    }
}

/// While Windows stays silent, the failed window is reported `stuck`; after the restore it is
/// reported `rolled_back`.
#[tokio::test]
async fn the_both_silent_finding_moves_from_stuck_to_rolled_back() {
    let failed = failed(&[0, 1]).await;
    let lab = &failed.lab;
    let after = tenko_core::migrate::BOTH_SILENT_AFTER_SECS;
    lab.clock.advance(Duration::from_secs(u64::from(after) + 1));
    let cases_now = || async {
        let findings = lab.service.findings().await.expect("the findings");
        (findings.into_iter())
            .filter(|finding| finding.code == TAKEOVER_BOTH_SILENT)
            .map(|finding| finding.case)
            .collect::<Vec<_>>()
    };
    let before = cases_now().await;
    assert!(
        !before.is_empty() && before.iter().all(|case| *case == Some(cases::STUCK)),
        "{before:?}"
    );
    let id = accepted(lab, &revert(lab, failed.jobs[0]).await).await;
    let job = failed.drive(id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    let after = cases_now().await;
    assert!(
        !after.is_empty() && after.iter().all(|case| *case == Some(cases::ROLLED_BACK)),
        "{after:?}"
    );
}

// ---------------------------------------------------------------------------------------
// The hold of an open restore job.

/// An open restore job holds the scopes it targets as any takeover job does: the scope is
/// held `job` and a person's change is refused; once the job is final the scope is free.
#[tokio::test]
async fn an_open_restore_job_holds_its_scope_until_it_ends() {
    let lab = lab().await;
    let person = lab.person_ctx().await;
    let targets = vec![ObjectRef::from(lab.prefixes[0])];
    // Fabricated: an open restore job, not submitted by a revert.
    let open = lab.manual_job(RESTORE, &person, targets).await;
    assert_eq!(held(&lab, 0).await, Some("job"));
    assert_eq!(
        change_scope(&lab, 0).await,
        Err((
            "migrate.takeover.running".to_owned(),
            Some("job".to_owned())
        ))
    );
    lab.force_state(open, JobState::Succeeded).await;
    assert_eq!(held(&lab, 0).await, None);
    assert_eq!(change_scope(&lab, 0).await, Ok(()));
}

/// A run's start whose plan holds a scope of an open restore job is refused 409
/// `migrate.takeover.running`, `reason=job`, the job named; nothing is started.
#[tokio::test]
async fn an_open_restore_job_refuses_a_start_on_its_scope() {
    let lab = lab().await;
    let person = lab.person_ctx().await;
    let targets = vec![ObjectRef::from(lab.prefixes[1])];
    // Fabricated: an open restore job, not submitted by a revert.
    let open = lab.manual_job(RESTORE, &person, targets).await;
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(409, "migrate.takeover.running");
    assert_eq!(reply.body["params"]["reason"], "job", "{}", reply.text);
    assert_eq!(
        reply.body["params"]["job"],
        open.to_string(),
        "{}",
        reply.text
    );
    assert_eq!(lab.run.window_jobs().await, Vec::<JobId>::new());
    assert_eq!(lab.run.revision().await, before);
}
