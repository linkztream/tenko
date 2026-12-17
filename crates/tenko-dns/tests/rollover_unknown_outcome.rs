//! A key rollover step whose own write answers with an unknown outcome and lands: the
//! rerun of the step ends right (the zone is served and signed as the landed write says),
//! and the engine runs the step again.
//!
//! A Raft store with a write timeout of 1 s; its test hook `HOLD_APPLY` (a file in its data
//! directory) holds every apply, so a write held across the timeout answers `Timeout` and
//! lands once the file is gone. The publish and activate rows call the step handler twice,
//! as the engine's rerun does; the retire row runs the whole rollover job on the engine.

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tenko_core::{
    JobId, RequestCtx, SystemComponent,
    dns::{
        DnsName, DnssecAlgorithm, DnssecMode, DnssecPolicy, KeyRole, KeyState, Origin, RecordData,
        RrSet, Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneId, ZoneKind, tables::RRSETS,
    },
    testing::wait_until_async,
};
use tenko_dns::{
    dnssec::{Signer, SignerConfig, Trigger, rollover},
    zone::{
        ImportStaging, NewZone, ZoneChange, ZoneConfig, ZoneJobs, ZoneService,
        records::{Change, Op},
    },
};
use tenko_jobs::{
    EngineConfig, Job, JobEngine, JobError, JobSpec, JobState, StepContext, StepError, StepHandler,
    StepKind, StepOutcome, StepPreview,
};
use tenko_store::{
    KeyRange, ReadView, ReadViewExt as _, Store, StoreError, WriteBatch,
    raft::{RaftStore, RaftStoreConfig},
    test_hooks::HOLD_APPLY,
};
use tenko_vault::{KekProvider, KekRing, MemKek, StoreVault};

const APEX: &str = "example.test";
/// A guard against a hang only: a rollover with TTLs of a second takes a few seconds.
const WAIT: Duration = Duration::from_secs(120);

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

/// The engine, set once its handlers (which need the signer) exist.
#[derive(Default)]
struct LateEngine(OnceLock<Arc<JobEngine>>);

#[async_trait::async_trait]
impl ZoneJobs for LateEngine {
    async fn run_inline(&self, spec: JobSpec, cx: &RequestCtx) -> Result<Job, JobError> {
        self.0.get().expect("engine").run_inline(spec, cx).await
    }

    async fn submit(&self, spec: JobSpec, cx: &RequestCtx) -> Result<JobId, JobError> {
        self.0.get().expect("engine").submit(spec, cx).await
    }

    async fn submit_as(
        &self,
        spec: JobSpec,
        cx: &RequestCtx,
        writes: WriteBatch,
        id: JobId,
    ) -> Result<JobId, JobError> {
        self.0
            .get()
            .expect("engine")
            .submit_as(spec, cx, writes, id)
            .await
    }
}

/// A test hook's file, removed when dropped: also when a test fails, since a held apply
/// would keep the runtime from closing.
struct Hook(PathBuf);

impl Hook {
    fn hold(store: &RaftStore) -> Self {
        let path = store.config().data_dir.join(HOLD_APPLY);
        fs::write(&path, b"").expect("hold the applies");
        Self(path)
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A rollover step whose first `execute` runs with the apply held: its write answers
/// `Timeout` and lands when the call returns.
struct HeldOnce {
    inner: Arc<dyn StepHandler>,
    store: RaftStore,
    armed: AtomicBool,
}

#[async_trait::async_trait]
impl StepHandler for HeldOnce {
    fn kind(&self) -> StepKind {
        self.inner.kind()
    }

    fn idempotent(&self) -> bool {
        self.inner.idempotent()
    }

    async fn preview(&self, params: &[u8], view: &dyn ReadView) -> Result<StepPreview, StepError> {
        self.inner.preview(params, view).await
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let hook = self
            .armed
            .swap(false, Ordering::SeqCst)
            .then(|| Hook::hold(&self.store));
        let outcome = self.inner.execute(params, cx).await;
        drop(hook);
        outcome
    }

    async fn compensate(
        &self,
        params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        self.inner.compensate(params, output, cx).await
    }
}

struct Setup {
    store: RaftStore,
    zones: Arc<ZoneService>,
    signer: Arc<Signer>,
    engine: Arc<JobEngine>,
    zone: ZoneId,
}

/// A zone signed online (ECDSA, a KSK and a ZSK) on a Raft store, with an engine whose
/// rollover step `held` (if any) holds the apply on its first run.
async fn setup(held: Option<&str>) -> Setup {
    let mut config = RaftStoreConfig::new(PathBuf::from("unused"));
    config.fsync_probe_samples = 0;
    // test-lint: allow deadline the store's write timeout under test, not a wait of the test
    config.write_timeout = Duration::from_secs(1);
    let store = RaftStore::open_temp(config).await.expect("open");
    let shared: Arc<dyn Store> = Arc::new(store.clone());
    let kek: Arc<dyn KekProvider> = Arc::new(MemKek::generate("mem-1"));
    let vault: Arc<dyn tenko_vault::Vault> = Arc::new(
        StoreVault::open(Arc::clone(&shared), KekRing::new(kek))
            .await
            .expect("vault"),
    );
    let late = Arc::new(LateEngine::default());
    let staging = Arc::new(ImportStaging::default());
    let zones = ZoneService::new(
        Arc::clone(&shared),
        Arc::clone(&late) as Arc<dyn ZoneJobs>,
        Some(Arc::clone(&vault)),
        Arc::clone(&staging),
        ZoneConfig::default(),
    );
    let signer = Signer::new(Arc::clone(&zones), vault, SignerConfig::default());
    let mut engine = JobEngine::new(Arc::clone(&shared), EngineConfig::default());
    for handler in tenko_dns::zone::step_handlers(&staging) {
        engine.register(handler);
    }
    for handler in rollover::step_handlers(&signer) {
        if Some(handler.kind().as_ref()) == held {
            engine.register(Arc::new(HeldOnce {
                inner: handler,
                store: store.clone(),
                armed: AtomicBool::new(true),
            }));
        } else {
            engine.register(handler);
        }
    }
    let engine = Arc::new(engine);
    assert!(late.0.set(Arc::clone(&engine)).is_ok());
    let zone = signed_zone(&zones, &signer).await;
    Setup {
        store,
        zones,
        signer,
        engine,
        zone,
    }
}

async fn signed_zone(zones: &Arc<ZoneService>, signer: &Arc<Signer>) -> ZoneId {
    let server = format!("ns1.{APEX}");
    let mut soa = SoaDefaults::new(name(&server), name(&format!("hostmaster.{APEX}")));
    soa.ttl = 1;
    soa.minimum = 1;
    let id = zones
        .create(
            &cx(),
            NewZone {
                name: name(APEX),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa,
                name_servers: vec![name(&server)],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: tenko_core::dns::UpdatePolicy::default(),
                dnssec: DnssecPolicy::default(),
                source: None,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("zone")
        .zone
        .id;
    let records = |owner: &str, address: &str| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: Rtype::A,
        ttl: Some(1),
        records: vec![RecordData::A {
            address: address.parse().expect("address"),
        }],
        take_over: false,
        origin: Origin::Manual,
    };
    zones
        .change_records(
            &cx(),
            id,
            &[
                records(&server, "192.0.2.1"),
                records("www.example.test", "192.0.2.10"),
            ],
            false,
        )
        .await
        .expect("records");
    zones
        .update(
            &cx(),
            id,
            ZoneChange {
                dnssec: Some(DnssecPolicy {
                    mode: DnssecMode::Online,
                    algorithm: DnssecAlgorithm::EcdsaP256Sha256,
                    ..DnssecPolicy::default()
                }),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("policy");
    signer.sync(id, Trigger::full(false)).await.expect("signed");
    id
}

impl Setup {
    async fn rows(&self) -> Vec<RrSet> {
        let view = self.zones.view(None).await.expect("view");
        view.scan_typed(
            &RRSETS,
            KeyRange::prefix(tenko_core::codec::key::encode_key(&self.zone)),
            usize::MAX,
            false,
        )
        .expect("rows")
        .into_iter()
        .map(|(_, row, _)| row)
        .collect()
    }

    /// The tags of the zone's keys in `state` of `role`.
    async fn tags(&self, role: KeyRole, state: KeyState) -> Vec<u16> {
        let view = self.zones.view(None).await.expect("view");
        let (sign, _) = ZoneService::sign_state(view.as_ref(), self.zone)
            .expect("read")
            .expect("state");
        sign.keys
            .iter()
            .filter(|key| key.role == role && key.state == state)
            .map(|key| key.key_tag)
            .collect()
    }

    /// Waits until every logged entry is applied (the held write has landed).
    async fn landed(&self) {
        wait_until_async("the held write lands", async || {
            let metrics = self.store.raft().metrics().borrow().clone();
            metrics.last_applied.map(|id| id.index) >= metrics.last_log_index
        })
        .await;
    }

    fn handler(&self, kind: &str) -> Arc<dyn StepHandler> {
        rollover::step_handlers(&self.signer)
            .into_iter()
            .find(|handler| handler.kind().as_ref() == kind)
            .expect("a rollover step")
    }

    /// Runs the step of `kind` of a ZSK rollover as attempt `attempt` of job `job`.
    async fn run(&self, kind: &str, job: JobId, attempt: u32) -> Result<StepOutcome, StepError> {
        let zone = ZoneService::zone(
            self.zones.view(None).await.expect("view").as_ref(),
            self.zone,
        )
        .expect("zone")
        .zone;
        let spec = rollover::job_spec(&zone, KeyRole::Zsk);
        let (index, step) = spec
            .steps
            .iter()
            .enumerate()
            .find(|(_, step)| step.kind.as_ref() == kind)
            .expect("the step in the job");
        let cx = StepContext {
            job,
            step: u16::try_from(index).expect("index"),
            attempt,
            request: cx(),
            store: Arc::new(self.store.clone()),
            deadline: None,
        };
        self.handler(kind).execute(&step.params.0, &cx).await
    }

    /// As [`Setup::run`], with the apply held: the step's write answers `Timeout` and lands.
    async fn run_held(&self, kind: &str, job: JobId) {
        let hook = Hook::hold(&self.store);
        let outcome = tokio::time::timeout(WAIT, self.run(kind, job, 1))
            .await
            .expect("the step answers");
        drop(hook);
        assert!(
            matches!(outcome, Err(StepError::Store(StoreError::Timeout))),
            "{outcome:?}"
        );
        self.landed().await;
    }
}

/// The key tag of a DNSKEY's record data (RFC 4034, appendix B).
fn key_tag(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (index, byte) in bytes.iter().enumerate() {
        sum += if index % 2 == 0 {
            u32::from(*byte) << 8
        } else {
            u32::from(*byte)
        };
    }
    sum += (sum >> 16) & 0xffff;
    u16::try_from(sum & 0xffff).expect("tag")
}

fn served_dnskeys(rows: &[RrSet]) -> Vec<u16> {
    rows.iter()
        .filter(|row| row.rtype == Rtype::DNSKEY)
        .flat_map(|row| row.rdata.iter())
        .map(|rdata| key_tag(rdata.as_bytes()))
        .collect()
}

/// The key tags of the RRSIGs over the zone's data: every type but DNSKEY, CDS and CDNSKEY,
/// which the KSK signs (type covered, then the key tag at offset 16; RFC 4034, section 3.1,
/// and RFC 7344, section 4.1).
fn data_signers(rows: &[RrSet]) -> Vec<u16> {
    let mut tags: Vec<u16> = rows
        .iter()
        .filter(|row| row.rtype == Rtype::RRSIG)
        .flat_map(|row| row.rdata.iter())
        .map(tenko_core::dns::Rdata::as_bytes)
        .filter(|bytes| !matches!(u16::from_be_bytes([bytes[0], bytes[1]]), 48 | 59 | 60))
        .map(|bytes| u16::from_be_bytes([bytes[16], bytes[17]]))
        .collect();
    tags.sort_unstable();
    tags.dedup();
    tags
}

/// The publish step's write answers `Timeout` and lands; its rerun finds the key
/// published and ends with the zone served with it in the DNSKEY set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publish_rerun_after_a_landed_write_serves_the_new_key() {
    let setup = setup(None).await;
    let job = JobId::generate();
    setup.run_held(rollover::PUBLISH_STEP, job).await;
    let published = setup.tags(KeyRole::Zsk, KeyState::Published).await;
    assert_eq!(published.len(), 1, "the held write landed");
    let rerun = setup.run(rollover::PUBLISH_STEP, job, 2).await;
    assert!(matches!(rerun, Ok(StepOutcome::Done { .. })), "{rerun:?}");
    let served = served_dnskeys(&setup.rows().await);
    assert!(
        served.contains(&published[0]),
        "the DNSKEY set {served:?} holds the published key {}",
        published[0]
    );
}

/// The activate step's write answers `Timeout` and lands; its rerun finds the key
/// active and the old one retired, and ends with the zone signed by the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activate_rerun_after_a_landed_write_signs_with_the_new_key() {
    let setup = setup(None).await;
    // The zone's rollover is this job's, as the product starts it; its runner stays off.
    let job = setup
        .zones
        .start_rollover(&cx(), setup.zone, KeyRole::Zsk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Zsk)
        })
        .await
        .expect("rollover");
    let published = setup.run(rollover::PUBLISH_STEP, job, 1).await;
    assert!(
        matches!(published, Ok(StepOutcome::Done { .. })),
        "{published:?}"
    );
    setup.run_held(rollover::ACTIVATE_STEP, job).await;
    let active = setup.tags(KeyRole::Zsk, KeyState::Active).await;
    assert_eq!(active.len(), 1, "the held write landed");
    let rerun = setup.run(rollover::ACTIVATE_STEP, job, 2).await;
    assert!(matches!(rerun, Ok(StepOutcome::Done { .. })), "{rerun:?}");
    assert_eq!(
        data_signers(&setup.rows().await),
        active,
        "the zone's data is signed by the new key"
    );
}

/// The retire step's write answers `Timeout` and lands: the engine runs it again and
/// the rollover succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retire_whose_write_landed_is_run_again_and_the_rollover_succeeds() {
    let setup = setup(Some(rollover::RETIRE_STEP)).await;
    let _runner = setup.engine.start().expect("runner");
    let job = setup
        .zones
        .start_rollover(&cx(), setup.zone, KeyRole::Zsk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Zsk)
        })
        .await
        .expect("rollover");
    let ended = wait_until_async("the rollover ends", async || {
        setup
            .engine
            .job(job)
            .await
            .ok()
            .filter(|job| job.state.is_terminal())
    })
    .await;
    assert_eq!(ended.state, JobState::Succeeded, "{ended:#?}");
    assert!(
        setup.tags(KeyRole::Zsk, KeyState::Retired).await.is_empty(),
        "the old key is gone"
    );
}
