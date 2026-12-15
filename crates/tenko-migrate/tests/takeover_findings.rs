//! The takeover findings (WP14.2, package T4f-a) as the frozen contract states them, one test
//! per row: `migrate.takeover.both_silent` (rows B1-B10), `migrate.mirror.scope_active`
//! (A1-A6), `migrate.takeover.not_stopped` (N1, N2), the gauge and the shape of a finding
//! (O3, O5, O6) and the failure rows F1-F8. The status route's params and levels (O1, O2) are
//! tested in `tenko-api` (`routes/migrate_tests.rs`), the finding index's identity (O4) in
//! `tenko-ipam` (`tests/takeover_finding_id.rs`).
//!
//! The tests drive the real store, the real job engine with the takeover job's own step
//! handlers, the real notice, silence call and rollback, the real mirror service with its
//! pushes, and one mock clock: the rows are written the way production writes them. The DHCP
//! role is a test `DhcpStatus` the test sets. Where the writer of a state is not built yet,
//! a helper named `fabricate_*` writes it directly, and the test's doc line says so: a
//! `Failed` job of a `silencing` row (B3), a deleted or corrupt job record (B5 `unknown`), a
//! revert job (B6, N2: T4d is not built), a `reverted` row (B7), rows of two windows (O6), a
//! store whose reads fail (F8), and a mirror row removed as a delete under the override
//! leaves it (B10: the override is package a2).
//!
//! Not tested here (lab only): T39a, T43, T43r, T44r-b of the lab README; A2's "unless
//! Windows' authorization stops it"; the failover claim behind "every" (K10); the role's
//! start time (L-1).
//!
//! Documentation addresses (RFC 5737; RFC 2544 for the window's scopes) and names
//! (`example.test`).

#![allow(clippy::result_large_err)]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use tenko_auth::{settings::Profile, testing::TestEnv};
use tenko_core::{
    AuthStrength, CodedError, DelegationId, JobId, MirrorId, NodeId, ObjectRef, PrefixId,
    Principal, RequestCtx, Revision, SessionId, TakeoverId, TenantId, Timestamp, UserId, VrfId,
    codec::to_cbor,
    dhcp::{BindingState, DdnsPolicy, Scope, tables::SCOPES},
    dns::{DnsName, SerialPolicy, SoaDefaults, ZoneId, ZoneKind},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    ir::{
        MirrorSnapshot,
        dhcp::{IrBinding, IrRange},
    },
    metrics::{Registry, encode},
    migrate::{
        Takeover, TakeoverState, findings,
        plan::TakeoverPlan,
        run::{RunMirror, Sitting, WindowMirror},
        tables::{MIRRORS, RUN_PLANS, RUNS, TAKEOVERS},
    },
    serde_util::HexBytes,
};
use tenko_dhcp::role::DhcpStatus;
use tenko_dns::zone::{NewZone, ZoneConfig, ZoneService};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};
use tenko_jobs::{
    Clock as _, EngineConfig, Job, JobEngine, JobKind, JobState, MockClock, StepState,
    tables::JOBS, testing,
};
use tenko_migrate::{
    mirror::{
        Evidence, Finding, MirrorPatch, MirrorService, PushFact, RoleStatus, body,
        findings::cases,
        service::{Decoded, NewMirror, register_metrics},
    },
    takeover::{
        images::Writer,
        job::{self, Params, TakeoverSteps},
        revert::REVERT_JOB,
        silence::{Notice, Silence},
    },
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, MemStore, ReadConsistency, ReadView,
    ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};

const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");
const DOMAIN: &str = "corp.example.test";
const REVERSE: &str = "18.198.in-addr.arpa";
/// The scope lease time of the fixture: eight days, far above every bound.
const LONG: u32 = 691_200;

const BS: &str = findings::TAKEOVER_BOTH_SILENT;
const SA: &str = findings::MIRROR_SCOPE_ACTIVE;
const NS: &str = findings::TAKEOVER_NOT_STOPPED;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("a name")
}

/// Scope `k` of the window: `198.18.k.0/24`.
fn net(k: u16) -> Ipv4Net {
    let k = u8::try_from(k).expect("at most 256 scopes");
    Ipv4Net::new(Ipv4Addr::new(198, 18, k, 0), 24).expect("net")
}

fn scope(k: u16) -> IpNet {
    net(k).into()
}

fn addr(k: u16, host: u8) -> Ipv4Addr {
    let octets = net(k).network().octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], host)
}

fn secs(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).expect("time")
}

fn back(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_sub(Duration::from_secs(secs)).expect("time")
}

/// Mirror `m`'s interface outside the window's scopes, on or off.
fn binding(m: usize, bound: bool) -> IrBinding {
    let last = 21 + u8::try_from(m).expect("two mirrors");
    IrBinding {
        address: IpAddr::from([192, 0, 2, last]),
        bound,
    }
}

/// Mirror `m`'s interface inside scope 0, on or off.
fn inside(m: usize, bound: bool) -> IrBinding {
    let last = 1 + u8::try_from(m).expect("two mirrors");
    IrBinding {
        address: IpAddr::V4(addr(0, last)),
        bound,
    }
}

/// The report of a DHCP role on node 1 that serves (or not) the image at `revision`, started
/// at `started`.
fn status(serving: bool, revision: Revision, started: Timestamp) -> DhcpStatus {
    let none = [
        (BindingState::Free, 0),
        (BindingState::Active, 0),
        (BindingState::Expired, 0),
        (BindingState::Released, 0),
        (BindingState::Abandoned, 0),
        (BindingState::Reset, 0),
        (BindingState::Backup, 0),
    ];
    DhcpStatus {
        node: NodeId(1),
        serving,
        accepting: true,
        refusal: None,
        derived: None,
        probe: false,
        probe_expected: false,
        listeners: Vec::new(),
        scopes: 1,
        leases: none,
        last_commit: None,
        revision,
        lag: 0,
        started,
        installs: 0,
        proxies: Vec::new(),
        listeners6: Vec::new(),
        scopes6: 0,
        leases6: none,
        ra: tenko_dhcp::ra::RaReport::default(),
        server_duid: None,
        relays: tenko_dhcp::relay::RelayReport::default(),
        limits: tenko_dhcp::limits::LimitReport::default(),
    }
}

/// A role that serves every revision and started long ago.
fn serving() -> DhcpStatus {
    status(true, Revision(u64::MAX), Timestamp::UNIX_EPOCH)
}

/// The tenko-auth clock of the mirror service, reading the engine's mock clock.
#[derive(Debug)]
struct Shared(MockClock);

impl tenko_auth::clock::Clock for Shared {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

/// A store whose reads fail once armed (F8, O3: the findings read fails).
struct Failing {
    inner: Arc<dyn Store>,
    fail: AtomicBool,
}

#[async_trait::async_trait]
impl Store for Failing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::NoQuorum);
        }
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

/// The window's run row with `RunWindow.jobs`, as the start route of T5 will write it.
#[derive(Serialize)]
struct RunRow<'a> {
    id: DelegationId,
    domain: &'a DnsName,
    created_at: Timestamp,
    sittings: &'a [Sitting],
    mirrors: &'a [RunMirror],
    window: WindowRow<'a>,
}

#[derive(Serialize)]
struct WindowRow<'a> {
    started_by: &'a str,
    started_at: Timestamp,
    mirrors: &'a [WindowMirror],
    jobs: &'a [JobId],
}

/// How a test's window is built.
#[derive(Clone, Copy)]
struct Setup {
    scopes: u16,
    paired: bool,
    /// Each server also has an interface inside scope 0 ([`inside`]).
    inside: bool,
    /// The mirror service reads the DHCP role's status (a node with the role).
    role: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            scopes: 1,
            paired: false,
            inside: false,
            role: true,
        }
    }
}

struct Lab {
    env: TestEnv,
    admin: RequestCtx,
    clock: MockClock,
    store: Arc<MemStore>,
    service: Arc<MirrorService>,
    engine: JobEngine,
    writer: Writer,
    silence: OnceLock<Silence>,
    run: DelegationId,
    mirrors: Vec<(MirrorId, RequestCtx)>,
    sequences: Vec<AtomicU64>,
    prefixes: Vec<PrefixId>,
    jobs: Vec<JobId>,
    setup: Setup,
    /// What the DHCP role reports.
    role: Arc<Mutex<Option<DhcpStatus>>>,
    /// The start of the current mirror service (its `with_clock`).
    started: Timestamp,
    /// Per mirror, the latest push the current service accepted.
    pushed: Mutex<BTreeMap<usize, PushFact>>,
}

/// A mirror service over `store` on `clock`, reading `role` when the node runs the role.
fn service_over(
    store: Arc<dyn Store>,
    env: &TestEnv,
    clock: &MockClock,
    role: Option<&Arc<Mutex<Option<DhcpStatus>>>>,
) -> Arc<MirrorService> {
    let service = MirrorService::new(store, Arc::clone(&env.service))
        .with_clock(Arc::new(Shared(clock.clone())));
    Arc::new(match role {
        Some(role) => {
            let role = Arc::clone(role);
            let read: RoleStatus =
                Arc::new(move || role.lock().unwrap_or_else(PoisonError::into_inner).clone());
            service.with_role(read)
        }
        None => service,
    })
}

impl Lab {
    /// The window of `setup`, every job waiting at step 4.
    async fn new(setup: Setup) -> Self {
        let mut lab = Self::prepare(setup).await;
        lab.start().await;
        lab
    }

    /// Everything before the jobs: the mirrors with one push each, the prefixes and scopes
    /// switched off, the zones the run flipped, the run and its plan with the window bound.
    async fn prepare(setup: Setup) -> Self {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let clock = MockClock::default();
        let store = Arc::clone(&env.store);
        let role = Arc::new(Mutex::new(Some(serving())));
        let service = service_over(store.clone(), &env, &clock, setup.role.then_some(&role));
        let run = DelegationId::generate();
        let run_ctx = RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Password,
            delegation: Some(run),
        })
        .at(clock.now());
        let zones = ZoneService::with_direct_jobs(store.clone(), None, ZoneConfig::default());
        zone(&zones, &run_ctx, DOMAIN).await;
        zone(&zones, &run_ctx, REVERSE).await;
        let mut writer = Writer::new(store.clone() as Arc<dyn Store>, zones);
        writer.clock = Arc::new(clock.clone());
        let engine = JobEngine::with_clock(
            store.clone(),
            EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        let started = clock.now();
        let mut lab = Self {
            env,
            admin,
            clock,
            store,
            service,
            engine,
            writer,
            silence: OnceLock::new(),
            run,
            mirrors: Vec::new(),
            sequences: Vec::new(),
            prefixes: Vec::new(),
            jobs: Vec::new(),
            setup,
            role,
            started,
            pushed: Mutex::new(BTreeMap::new()),
        };
        lab.engine = lab.engine_on(&lab.service);
        for server in ["dhcp1", "dhcp2"]
            .into_iter()
            .take(if setup.paired { 2 } else { 1 })
        {
            let created = lab.create(server).await;
            lab.mirrors.push(created);
            lab.sequences.push(AtomicU64::new(0));
        }
        if setup.paired {
            let pair = MirrorPatch {
                partner: Some(Some(lab.mirrors[1].0)),
                ..MirrorPatch::default()
            };
            lab.service
                .update(&lab.admin, lab.mirrors[0].0, pair)
                .await
                .expect("paired");
        }
        lab.put_scopes(&run_ctx).await;
        lab.serving().await;
        lab.write_run(&[]).await;
        lab
    }

    /// The window's jobs, one per scope, driven to step 4.
    async fn start(&mut self) {
        let starts: BTreeMap<MirrorId, u64> = (self.mirrors.iter().zip(&self.sequences))
            .map(|((id, _), seq)| (*id, seq.load(Ordering::SeqCst)))
            .collect();
        let mut jobs = Vec::new();
        for k in 0..self.setup.scopes {
            let params = Params {
                run: self.run,
                mirror: self.mirrors[0].0,
                scope: scope(k),
                starts: starts.clone(),
            };
            let view = self.view().await;
            let spec = job::spec(
                view.as_ref(),
                &params,
                self.prefixes[usize::from(k)],
                Duration::from_secs(3_600),
            )
            .expect("spec");
            jobs.push(
                self.engine
                    .submit(spec, &self.cx())
                    .await
                    .expect("submitted"),
            );
        }
        self.jobs = jobs;
        self.write_run(&self.jobs.clone()).await;
        // Step 2 and 3 wait for a push after the start.
        self.serving().await;
        for id in &self.jobs {
            let job = self.engine.drive_once(*id).await.expect("driven");
            assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
        }
    }

    /// An engine on the lab's store and clock with the takeover job's handlers over `service`.
    fn engine_on(&self, service: &Arc<MirrorService>) -> JobEngine {
        let mut engine = JobEngine::with_clock(
            self.store.clone(),
            EngineConfig::default(),
            Arc::new(self.clock.clone()),
        );
        let held = Arc::clone(service);
        let steps = Arc::new(TakeoverSteps {
            writer: self.writer.clone(),
            newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
            check: job::check_with(
                Arc::clone(service),
                self.store.clone(),
                Arc::new(|_, _| None),
                3_600,
                NodeId(1),
            ),
            poll: Duration::from_millis(10),
        });
        for handler in steps.handlers() {
            engine.register(handler);
        }
        engine
    }

    /// A process restart: the mirror service's memory, the engine and the package's memory
    /// are new; the store stays, and the role reports what the test sets.
    fn restart(&mut self) {
        self.service = self.second_service();
        self.engine = self.engine_on(&self.service);
        self.silence = OnceLock::new();
        self.started = self.clock.now();
        self.pushed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Another mirror service over the same store, clock and role (another controller, or
    /// this one after a restart).
    fn second_service(&self) -> Arc<MirrorService> {
        service_over(
            self.store.clone(),
            &self.env,
            &self.clock,
            self.setup.role.then_some(&self.role),
        )
    }

    fn silence_calls(&self) -> &Silence {
        self.silence.get_or_init(|| {
            Silence::new(
                self.engine.clone(),
                Arc::clone(&self.service),
                self.writer.clone(),
            )
        })
    }

    fn cx(&self) -> RequestCtx {
        self.admin.clone().at(self.clock.now())
    }

    async fn notice(&self) -> Result<Notice, CodedError> {
        self.silence_calls().notice(&self.cx(), self.run).await
    }

    async fn silence(&self) -> Result<(), CodedError> {
        self.silence_calls().silence(&self.cx(), self.run).await
    }

    fn later(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    fn at(&self, at: Timestamp) {
        self.clock.set(at);
    }

    fn set_role(&self, role: Option<DhcpStatus>) {
        *self.role.lock().unwrap_or_else(PoisonError::into_inner) = role;
    }

    async fn create(&self, server: &str) -> (MirrorId, RequestCtx) {
        let new = NewMirror {
            name: server.to_owned(),
            kind: tenko_core::ir::SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: Some(300),
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (item, _) = self.service.create(&self.admin, new).await.expect("mirror");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        (item.mirror.id, pusher)
    }

    async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::for_request(&self.admin);
        put(&mut batch);
        self.store.propose(batch).await.expect("written");
    }

    /// The scopes' prefixes in the default tenant and VRF, and Tenko's scopes, switched off
    /// and not authoritative.
    async fn put_scopes(&mut self, by: &RequestCtx) {
        let (tenant, vrf) = (TenantId::generate(), VrfId::generate());
        let stamp = Stamp::new(self.clock.now(), by.principal.clone());
        let mut rows = Vec::new();
        for k in 0..self.setup.scopes {
            let id = PrefixId::generate();
            self.prefixes.push(id);
            let prefix = Prefix {
                id,
                vrf,
                cidr: scope(k),
                role: PrefixRole::Network,
                status: Status::Active,
                vlan: None,
                site: None,
                alarm: None,
                alloc: AllocPolicy::Lowest,
                dns_reverse: None,
                meta: Meta::new(stamp.clone()),
            };
            let row = Scope {
                prefix: id,
                enabled: false,
                lease: None,
                authoritative: Some(false),
                server_id: None,
                ddns: DdnsPolicy::default(),
                shared_network: None,
                restricted: false,
                classes: Vec::new(),
                description: None,
                v6: None,
                created: stamp.clone(),
                updated: stamp.clone(),
            };
            rows.push((prefix, row));
        }
        self.write(|batch| {
            let default = "default".to_owned();
            batch
                .put_typed(&TENANT_NAMES, &default, &tenant)
                .expect("tenant");
            batch
                .put_typed(&VRF_NAMES, &(tenant, default), &vrf)
                .expect("vrf");
            for (prefix, row) in &rows {
                batch
                    .put_typed(&PREFIXES, &prefix.id, prefix)
                    .expect("prefix");
                batch
                    .put_typed(&PREFIX_CIDRS, &(vrf, prefix.cidr), &prefix.id)
                    .expect("index");
                batch.put_typed(&SCOPES, &prefix.id, row).expect("scope");
            }
        })
        .await;
    }

    /// The run, its plan of the window's scopes and its window bound to each mirror's
    /// stored configuration, listing `jobs`.
    async fn write_run(&self, jobs: &[JobId]) {
        let mut plan: TakeoverPlan =
            serde_json::from_value(tenko_auth::testing::approval::plan()).expect("plan");
        plan.scopes = (0..self.setup.scopes).map(net).collect();
        let mut window = Vec::new();
        let mut members = Vec::new();
        for (m, (id, _)) in self.mirrors.iter().enumerate() {
            let hash = self
                .service
                .snapshot(*id)
                .await
                .expect("stored")
                .hash
                .clone();
            window.push(WindowMirror { mirror: *id, hash });
            let server = format!("dhcp{}.{DOMAIN}", m + 1);
            members.push(RunMirror {
                server: server.parse().expect("fqdn"),
                mirror: *id,
            });
        }
        let row = RunRow {
            id: self.run,
            domain: &name(DOMAIN),
            created_at: self.clock.now(),
            sittings: &[],
            mirrors: &members,
            window: WindowRow {
                started_by: "admin",
                started_at: self.clock.now(),
                mirrors: &window,
                jobs,
            },
        };
        let bytes = to_cbor(&row).expect("run row");
        let run = self.run;
        self.write(|batch| {
            batch.put(RUNS.name().clone(), RUNS.key(&run), bytes);
            batch.put_typed(&RUN_PLANS, &run, &plan).expect("plan");
        })
        .await;
    }

    /// The run closed: its `migrate.runs` row is gone.
    async fn close_run(&self) {
        let run = self.run;
        self.write(|batch| {
            batch.delete_typed(&RUNS, &run);
        })
        .await;
    }

    /// Mirror `m`'s push of Windows' configuration with `bindings`, read now.
    fn snapshot(&self, m: usize, bindings: Option<Vec<IrBinding>>) -> Decoded {
        let mut snapshot: MirrorSnapshot =
            body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
        let dhcp = &mut snapshot.dhcp;
        dhcp.server_options.clear();
        dhcp.policies.clear();
        dhcp.filters.clear();
        dhcp.failover.clear();
        dhcp.classes.clear();
        dhcp.superscopes.clear();
        let template = dhcp.scopes[0].clone();
        dhcp.scopes = (0..self.setup.scopes)
            .map(|k| tenko_core::ir::dhcp::IrScope {
                cidr: scope(k),
                lease_secs: Some(LONG),
                ranges: vec![IrRange {
                    first: addr(k, 100).into(),
                    last: addr(k, 199).into(),
                }],
                exclusions: Vec::new(),
                reservations: Vec::new(),
                options: Vec::new(),
                ..template.clone()
            })
            .collect();
        dhcp.leases.clear();
        dhcp.bindings = bindings;
        snapshot.losses.entries.clear();
        snapshot.sequence = self.sequences[m].fetch_add(1, Ordering::SeqCst) + 1;
        snapshot.taken_at = self.clock.now();
        snapshot.source.server = format!("dhcp{}.{DOMAIN}", m + 1);
        Decoded::of(snapshot).expect("decoded")
    }

    /// Mirror `m` pushes now through `service` with its token `pusher`, as the push route
    /// hands it over.
    async fn push_through(
        &self,
        service: &MirrorService,
        m: usize,
        pusher: &RequestCtx,
        bindings: Option<Vec<IrBinding>>,
    ) -> PushFact {
        let decoded = self.snapshot(m, bindings.clone());
        let sequence = self.sequences[m].load(Ordering::SeqCst);
        let id = self.mirrors[m].0;
        (service.push(pusher, id, decoded, ()).await).expect("accepted");
        PushFact {
            sequence,
            received: self.clock.now(),
            bindings,
        }
    }

    async fn push(&self, m: usize, bindings: Option<Vec<IrBinding>>) {
        let pusher = self.mirrors[m].1.clone();
        let fact = self.push_through(&self.service, m, &pusher, bindings).await;
        self.pushed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(m, fact);
    }

    /// Mirror `m`'s interfaces, every one `bound` or not.
    fn bindings(&self, m: usize, bound: bool) -> Vec<IrBinding> {
        if self.setup.inside {
            vec![inside(m, bound), binding(m, bound)]
        } else {
            vec![binding(m, bound)]
        }
    }

    /// A push of every mirror while Windows serves: its interfaces bound.
    async fn serving(&self) {
        for m in 0..self.mirrors.len() {
            self.push(m, Some(self.bindings(m, true))).await;
        }
    }

    /// One second later, a push of mirror `m` with its interfaces off.
    async fn quiet_one(&self, m: usize) {
        self.later(1);
        self.push(m, Some(self.bindings(m, false))).await;
    }

    /// One second later, a quiet push of every mirror.
    async fn quiet(&self) {
        for m in 0..self.mirrors.len() {
            self.quiet_one(m).await;
        }
    }

    /// One second later, a push of every mirror with its interfaces bound again.
    async fn restored(&self) {
        for m in 0..self.mirrors.len() {
            self.later(1);
            self.push(m, Some(self.bindings(m, true))).await;
        }
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn drive(&self) {
        for id in &self.jobs {
            self.engine.drive_once(*id).await.expect("driven");
        }
    }

    /// The takeover row of the job of scope `k`.
    async fn row(&self, k: usize) -> Takeover {
        let id = TakeoverId::for_job(self.jobs[k]);
        let view = self.view().await;
        let (row, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("a row");
        row
    }

    async fn put_row(&self, row: &Takeover) {
        self.write(|batch| {
            batch.put_typed(&TAKEOVERS, &row.id, row).expect("row");
        })
        .await;
    }

    async fn job_record(&self, k: usize) -> Job {
        let view = self.view().await;
        let (job, _) = (view.get_typed(&JOBS, &self.jobs[k]).expect("read")).expect("a job");
        job
    }

    async fn put_job(&self, job: &Job) {
        self.write(|batch| {
            batch.put_typed(&JOBS, &job.id, job).expect("job");
        })
        .await;
    }

    /// Tenko's scope `k` with its revision.
    async fn scope_row(&self, k: usize) -> (Scope, Revision) {
        let view = self.view().await;
        (view.get_typed(&SCOPES, &self.prefixes[k]).expect("read")).expect("scope")
    }

    /// A person disables Tenko's scope `k` now.
    async fn disable_scope(&self, k: usize) {
        let (mut row, _) = self.scope_row(k).await;
        row.enabled = false;
        row.updated = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let prefix = self.prefixes[k];
        self.write(|batch| {
            batch.put_typed(&SCOPES, &prefix, &row).expect("scope");
        })
        .await;
    }

    /// The notice, two quiet pushes and the commit; the row's `committed_at`.
    async fn committed(&self) -> Timestamp {
        self.notice().await.expect("noticed");
        self.quiet().await;
        self.quiet().await;
        self.silence().await.expect("committed");
        let row = self.row(0).await;
        assert_eq!(row.state, TakeoverState::Done, "setup: committed");
        row.committed_at.expect("setup: committed_at")
    }

    async fn findings_of(service: &MirrorService) -> Vec<Finding> {
        service.findings().await.expect("findings")
    }

    async fn findings(&self) -> Vec<Finding> {
        Self::findings_of(&self.service).await
    }

    /// The findings of `code` and `case`.
    async fn case(&self, code: &str, case: Option<&str>) -> Vec<Finding> {
        only(self.findings().await, code, case)
    }

    /// The findings of `code`, any case.
    async fn code(&self, code: &str) -> Vec<Finding> {
        (self.findings().await.into_iter())
            .filter(|finding| finding.code == code)
            .collect()
    }

    /// What this service holds of mirror `m`.
    fn evidence(&self, m: usize) -> Evidence {
        Evidence {
            mirror: self.mirrors[m].0,
            name: format!("dhcp{}", m + 1),
            push: self
                .pushed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&m)
                .cloned(),
            since: self.started,
        }
    }

    /// A finding of `code` and `case` over every scope of the window and mirror 0, with this
    /// service's evidence of it; the rest none.
    fn expected(&self, code: &'static str, case: Option<&'static str>) -> Finding {
        Finding {
            code,
            case,
            severity: None,
            mirrors: vec![(self.mirrors[0].0, "dhcp1".to_owned())],
            scopes: (0..self.setup.scopes).map(scope).collect(),
            takeovers: self
                .jobs
                .iter()
                .map(|job| TakeoverId::for_job(*job))
                .collect(),
            evidence: vec![self.evidence(0)],
            silent_since: None,
            raised_at: None,
            deadline: None,
        }
    }

    /// The gauge `tenko_migrate_findings{code}` after a metrics round of `service`.
    async fn gauge(service: &MirrorService, registry: &Registry, code: &str) -> Option<f64> {
        let _ = service.refresh_metrics().await;
        gauge_line(registry, code)
    }
}

fn gauge_line(registry: &Registry, code: &str) -> Option<f64> {
    let mut text = String::new();
    encode(&registry.snapshot(), &mut text);
    let head = format!("tenko_migrate_findings{{code=\"{code}\"}} ");
    text.lines()
        .find_map(|line| line.strip_prefix(&head))
        .map(|value| value.trim().parse().expect("a number"))
}

/// The findings of `code` and `case` among `found`, their lists sorted.
fn only(found: Vec<Finding>, code: &str, case: Option<&str>) -> Vec<Finding> {
    found
        .into_iter()
        .filter(|finding| finding.code == code && finding.case == case)
        .map(sorted)
        .collect()
}

fn sorted(mut finding: Finding) -> Finding {
    finding.mirrors.sort();
    finding.scopes.sort();
    finding.takeovers.sort();
    finding.evidence.sort_by_key(|evidence| evidence.mirror);
    finding
}

/// A primary zone at `apex`, created by the run's session.
async fn zone(zones: &ZoneService, by: &RequestCtx, apex: &str) -> ZoneId {
    let new = NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(
            name("tenko.corp.example.test"),
            name("hostmaster.example.test"),
        ),
        name_servers: vec![name("tenko.corp.example.test")],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    };
    zones.create(by, new).await.expect("zone").zone.id
}

// ---------------------------------------------------------------------------------------
// Fabricated states: the writers are not built (contract section 11.2).

/// Fabricated (B3): the job of scope `k` ends `Failed` while its row stays `silencing`, as
/// a failed restore leaves it.
async fn fabricate_failed_job(lab: &Lab, k: usize) {
    let mut job = lab.job_record(k).await;
    job.state = JobState::Failed;
    job.finished = Some(lab.clock.now());
    lab.put_job(&job).await;
}

/// Fabricated (B6, N2; T4d is not built): a revert job of scope 0 that has not run, with the
/// scope as its target.
async fn fabricate_revert(lab: &Lab) -> JobId {
    let mut spec = testing::spec(vec![testing::manual("jobs.test.reconfigure", None, None)]);
    spec.kind = JobKind::from_static(REVERT_JOB);
    spec.targets = vec![ObjectRef::from(lab.prefixes[0])];
    let id = lab.engine.submit(spec, &lab.cx()).await.expect("submitted");
    let job = lab.engine.job(id).await.expect("job");
    assert!(
        !matches!(
            job.state,
            JobState::Succeeded | JobState::Failed | JobState::RolledBack | JobState::Canceled
        ),
        "setup: the revert is open"
    );
    id
}

/// Fabricated (B7; T4d is not built): the committed row of scope 0 becomes `reverted` now,
/// and its scope is off.
async fn fabricate_reverted(lab: &Lab) -> Timestamp {
    let mut row = lab.row(0).await;
    row.state = TakeoverState::Reverted;
    row.at = lab.clock.now();
    lab.put_row(&row).await;
    lab.disable_scope(0).await;
    row.at
}

/// Fabricated (B10; the override is package a2): mirror `m`'s row removed, as a delete under
/// the override leaves the store. The row only: what the delete does besides is not judged.
async fn fabricate_mirror_gone(lab: &Lab, m: usize) {
    let id = lab.mirrors[m].0;
    lab.write(|batch| {
        batch.delete_typed(&MIRRORS, &id);
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// both_silent

/// Row B1: a `silencing` row whose job waits, Tenko's scope off, 120 s after the notice and
/// no restore: `both_silent` case `window`, `review` until the deadline D, `error` from D,
/// `deadline` = D, `silent_since` = S; every other optional field omitted (O5).
#[tokio::test]
async fn b1_window_is_review_until_the_deadline_then_error() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    let s = notice.silencing_at;
    let expected = Finding {
        severity: Some("review"),
        silent_since: Some(s),
        deadline: Some(notice.deadline),
        ..lab.expected(BS, Some(cases::WINDOW))
    };
    lab.at(secs(s, 120));
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        std::slice::from_ref(&expected)
    );
    lab.at(back(notice.deadline, 1));
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        std::slice::from_ref(&expected)
    );
    lab.at(notice.deadline);
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        [Finding {
            severity: Some("error"),
            ..expected
        }]
    );
}

/// Row B2: the job asked to cancel while the row is still `silencing`: case `rolling_back`,
/// an error from S + 120 s, before the deadline.
#[tokio::test]
async fn b2_rolling_back_is_an_error_before_the_deadline() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.later(1);
    lab.engine
        .cancel(lab.jobs[0], &lab.cx())
        .await
        .expect("cancel");
    assert_eq!(lab.row(0).await.state, TakeoverState::Silencing, "setup");
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(
        lab.case(BS, Some(cases::ROLLING_BACK)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(notice.silencing_at),
            ..lab.expected(BS, Some(cases::ROLLING_BACK))
        }]
    );
    assert_eq!(lab.case(BS, Some(cases::WINDOW)).await, []);
}

/// Row B3, fabricated (a `Failed` job record written directly): a `silencing` row whose job
/// is final: case `stuck`, an error, and it stays after the run closes.
#[tokio::test]
async fn b3_a_stuck_row_stays_after_the_run_closes() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    fabricate_failed_job(&lab, 0).await;
    lab.at(secs(notice.silencing_at, 120));
    let expected = Finding {
        severity: Some("error"),
        silent_since: Some(notice.silencing_at),
        ..lab.expected(BS, Some(cases::STUCK))
    };
    assert_eq!(
        lab.case(BS, Some(cases::STUCK)).await,
        std::slice::from_ref(&expected)
    );
    lab.close_run().await;
    assert_eq!(lab.case(BS, Some(cases::STUCK)).await, [expected]);
}

/// Row B4: a window rolled back through a real cancel: case `rolled_back`, an error from
/// S + 120 s; a push after the rollback with the interface bound again ends it.
#[tokio::test]
async fn b4_rolled_back_until_a_restored_push() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.later(1);
    lab.engine
        .cancel(lab.jobs[0], &lab.cx())
        .await
        .expect("cancel");
    lab.drive().await;
    assert_eq!(lab.row(0).await.state, TakeoverState::RolledBack, "setup");
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(
        lab.case(BS, Some(cases::ROLLED_BACK)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(notice.silencing_at),
            ..lab.expected(BS, Some(cases::ROLLED_BACK))
        }]
    );
    lab.restored().await;
    assert_eq!(lab.code(BS).await, []);
}

/// Rows B5 and O5: after the commit a person disables Tenko's scope: case `scope_off`, an
/// error, `silent_since` = the commit, `raised_at` = the scope row's change when that is
/// later than S + 120 s.
#[tokio::test]
async fn b5_scope_off_after_the_commit() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 300));
    lab.disable_scope(0).await;
    assert_eq!(
        lab.case(BS, Some(cases::SCOPE_OFF)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(committed),
            raised_at: Some(secs(committed, 300)),
            ..lab.expected(BS, Some(cases::SCOPE_OFF))
        }]
    );
}

/// Row B5: the run closed after the commit (`R.run` set, its row gone) ends `scope_off`.
#[tokio::test]
async fn b5_ends_when_the_run_is_closed() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.disable_scope(0).await;
    lab.at(secs(committed, 120));
    assert_eq!(lab.case(BS, Some(cases::SCOPE_OFF)).await.len(), 1);
    lab.close_run().await;
    assert_eq!(lab.code(BS).await, []);
}

/// Row B5: after the commit the role does not serve the scope (no status, not serving, or an
/// image older than the scope row): case `not_serving`, an error.
#[tokio::test]
async fn b5_not_serving_after_the_commit() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 120));
    let (_, scope_rev) = lab.scope_row(0).await;
    let expected = Finding {
        severity: Some("error"),
        silent_since: Some(committed),
        ..lab.expected(BS, Some(cases::NOT_SERVING))
    };
    for (what, role) in [
        ("no status", None),
        (
            "not serving",
            Some(status(false, Revision(u64::MAX), Timestamp::UNIX_EPOCH)),
        ),
        (
            "an older image",
            Some(status(
                true,
                Revision(scope_rev.get() - 1),
                Timestamp::UNIX_EPOCH,
            )),
        ),
    ] {
        lab.set_role(role);
        assert_eq!(
            lab.case(BS, Some(cases::NOT_SERVING)).await,
            std::slice::from_ref(&expected),
            "{what}"
        );
    }
    lab.set_role(Some(status(true, scope_rev, Timestamp::UNIX_EPOCH)));
    assert_eq!(lab.code(BS).await, [], "the image of the scope row serves");
}

/// Row B5, fabricated (the job record deleted, made unreadable, or its step-1 output made
/// unreadable): case `unknown`, an error.
#[tokio::test]
async fn b5_unknown_when_the_job_record_cannot_be_read() {
    for how in ["deleted", "corrupt", "step 1 output"] {
        let lab = Lab::new(Setup::default()).await;
        let committed = lab.committed().await;
        let id = lab.jobs[0];
        match how {
            "deleted" => {
                lab.write(|batch| {
                    batch.delete_typed(&JOBS, &id);
                })
                .await;
            }
            "corrupt" => {
                lab.write(|batch| {
                    batch.put(
                        JOBS.name().clone(),
                        JOBS.key(&id),
                        Bytes::from_static(&[0xff, 0x00]),
                    );
                })
                .await;
            }
            _ => {
                let mut job = lab.job_record(0).await;
                job.steps[0].output = Some(HexBytes(vec![0xff, 0x00]));
                lab.put_job(&job).await;
            }
        }
        lab.at(secs(committed, 120));
        assert_eq!(
            lab.case(BS, Some(cases::UNKNOWN)).await,
            [Finding {
                severity: Some("error"),
                silent_since: Some(committed),
                ..lab.expected(BS, Some(cases::UNKNOWN))
            }],
            "{how}"
        );
    }
}

/// Row B6, fabricated (a revert job submitted with the scope as its target; T4d is not
/// built): a committed row with an open revert and the scope off: case `reverting`, an
/// error; the revert's disable step has not finished, so S is the commit.
#[tokio::test]
async fn b6_reverting_while_a_revert_is_open() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    fabricate_revert(&lab).await;
    lab.disable_scope(0).await;
    lab.at(secs(committed, 120));
    assert_eq!(
        lab.case(BS, Some(cases::REVERTING)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(committed),
            ..lab.expected(BS, Some(cases::REVERTING))
        }]
    );
    assert_eq!(lab.case(BS, Some(cases::SCOPE_OFF)).await, []);
}

/// Row B7, fabricated (the row written `reverted` directly): case `reverted`, an error from
/// its `at` + 120 s.
#[tokio::test]
async fn b7_reverted_row() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 1_000));
    let reverted = fabricate_reverted(&lab).await;
    lab.at(secs(reverted, 119));
    assert_eq!(lab.code(BS).await, [], "not long yet");
    lab.at(secs(reverted, 120));
    assert_eq!(
        lab.case(BS, Some(cases::REVERTED)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(reverted),
            ..lab.expected(BS, Some(cases::REVERTED))
        }]
    );
}

/// Row B8 (green on the stub by design: it says "no finding"): Tenko's side off for less than
/// 120 s raises nothing.
#[tokio::test]
async fn b8_nothing_before_120_s() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.at(secs(notice.silencing_at, 119));
    assert_eq!(lab.code(BS).await, []);
}

/// Row B9 (green on the stub by design): Tenko serves, or its role is not judged (no role on
/// the node, or one started less than 120 s ago): no `both_silent`, however long.
#[tokio::test]
async fn b9_nothing_while_tenko_serves_or_is_not_judged() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 3_600));
    assert_eq!(lab.code(BS).await, [], "serves");
    lab.set_role(Some(status(
        false,
        Revision(u64::MAX),
        secs(committed, 3_600 - 119),
    )));
    assert_eq!(lab.code(BS).await, [], "a role started 119 s ago");

    let lab = Lab::new(Setup {
        role: false,
        ..Setup::default()
    })
    .await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 3_600));
    assert_eq!(lab.code(BS).await, [], "no role on the node");
}

/// Row B10, fabricated (the mirror's row removed, as a delete under the override leaves
/// it): with no mirror row left, B1, B2 and B5 stay, with no mirror named.
#[tokio::test]
async fn b10_no_mirror_left_keeps_b1_b2_and_b5() {
    for case in [cases::WINDOW, cases::ROLLING_BACK, cases::SCOPE_OFF] {
        let lab = Lab::new(Setup::default()).await;
        let s = if case == cases::SCOPE_OFF {
            let committed = lab.committed().await;
            lab.disable_scope(0).await;
            committed
        } else {
            let notice = lab.notice().await.expect("noticed");
            if case == cases::ROLLING_BACK {
                lab.engine
                    .cancel(lab.jobs[0], &lab.cx())
                    .await
                    .expect("cancel");
            }
            notice.silencing_at
        };
        fabricate_mirror_gone(&lab, 0).await;
        lab.at(secs(s, 120));
        let found = lab.case(BS, Some(case)).await;
        assert_eq!(found.len(), 1, "{case}: {found:?}");
        assert_eq!(
            (
                found[0].mirrors.as_slice(),
                found[0].evidence.as_slice(),
                found[0].silent_since
            ),
            ([].as_slice(), [].as_slice(), Some(s)),
            "{case}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// scope_active

/// Row A1: during the window a quiet push, then a push with the interface bound again:
/// `scope_active` case `window` naming the mirror, and no `both_silent`.
#[tokio::test]
async fn a1_windows_answers_again_while_the_window_is_open() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.restored().await;
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(
        lab.case(SA, Some(cases::WINDOW)).await,
        [lab.expected(SA, Some(cases::WINDOW))]
    );
    assert_eq!(lab.code(BS).await, []);
}

/// Row A2: Tenko serves and a push after the commit shows the interface bound: `scope_active`
/// case `two_answer` naming the mirror with its push.
#[tokio::test]
async fn a2_two_answer_when_tenko_serves_and_an_interface_is_bound() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
    // Its next push without the binding ends it.
    lab.quiet_one(0).await;
    assert_eq!(lab.code(SA).await, []);
}

/// Row A2 (`bound_for` line 2): a server with an interface inside the scope answers it when
/// that interface is bound, whatever its other interfaces; not when only another one is.
#[tokio::test]
async fn a2_the_interface_inside_the_scope_decides() {
    let lab = Lab::new(Setup {
        inside: true,
        ..Setup::default()
    })
    .await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![inside(0, true), binding(0, false)]))
        .await;
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
    lab.later(10);
    lab.push(0, Some(vec![inside(0, false), binding(0, true)]))
        .await;
    assert_eq!(lab.case(SA, Some(cases::TWO_ANSWER)).await, []);
}

/// Row A3: Tenko serves and a push after the commit could not read the bindings:
/// `scope_active` case `unread`; a push that reads them ends it.
#[tokio::test]
async fn a3_unread_when_tenko_serves_and_the_bindings_were_not_read() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, None).await;
    assert_eq!(
        lab.case(SA, Some(cases::UNREAD)).await,
        [lab.expected(SA, Some(cases::UNREAD))]
    );
    lab.quiet_one(0).await;
    assert_eq!(lab.code(SA).await, []);
}

/// Row A4: while Tenko's side is off, an unread or bound push without the restore raises no
/// `scope_active`: it is `both_silent`'s evidence.
#[tokio::test]
async fn a4_an_unread_or_bound_push_while_tenko_is_off_is_evidence() {
    for bindings in [None, Some(vec![binding(0, true)])] {
        let lab = Lab::new(Setup::default()).await;
        let notice = lab.notice().await.expect("noticed");
        lab.later(1);
        lab.push(0, bindings.clone()).await;
        lab.at(secs(notice.silencing_at, 120));
        let found = lab.case(BS, Some(cases::WINDOW)).await;
        assert_eq!(found.len(), 1, "{bindings:?}: {found:?}");
        assert_eq!(found[0].evidence, [lab.evidence(0)], "{bindings:?}");
        assert_eq!(lab.code(SA).await, [], "{bindings:?}");
    }
}

/// Row A5 (green on the stub by design): a restore after a rolled-back window raises
/// nothing: no `scope_active`, no `both_silent`.
#[tokio::test]
async fn a5_a_restore_after_the_window_raises_nothing() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.engine
        .cancel(lab.jobs[0], &lab.cx())
        .await
        .expect("cancel");
    lab.drive().await;
    assert_eq!(lab.row(0).await.state, TakeoverState::RolledBack, "setup");
    lab.restored().await;
    lab.at(secs(notice.silencing_at, 600));
    assert_eq!(lab.code(SA).await, []);
    assert_eq!(lab.code(BS).await, []);
}

/// Row A6: a restart of the node forgets the pushes: `two_answer` ends until the mirror's
/// next push, and never by age alone.
#[tokio::test]
async fn a6_a_restart_ends_the_push_findings_until_the_next_push() {
    let mut lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    lab.at(secs(committed, 86_400));
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))],
        "a day later it still stands"
    );
    lab.restart();
    assert_eq!(lab.code(SA).await, []);
    lab.later(10);
    lab.push(0, Some(vec![binding(0, true)])).await;
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
}

// ---------------------------------------------------------------------------------------
// not_stopped

/// Row N1: a push received more than 600 s after the commit, even a quiet one, raises
/// `not_stopped` naming the mirror; one at 600 s does not; it does not end by age.
#[tokio::test]
async fn n1_a_push_more_than_600_s_after_the_commit() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 600));
    lab.push(0, Some(vec![binding(0, false)])).await;
    assert_eq!(lab.code(NS).await, [], "at 600 s");
    lab.at(secs(committed, 601));
    lab.push(0, Some(vec![binding(0, false)])).await;
    assert_eq!(lab.case(NS, None).await, [lab.expected(NS, None)]);
    assert_eq!(lab.code(SA).await, [], "a quiet push answers nothing");
    lab.at(secs(committed, 86_400));
    assert_eq!(lab.case(NS, None).await, [lab.expected(NS, None)]);
}

/// Row N2 (green on the stub by design), fabricated revert: with a revert open, a late push
/// raises no `not_stopped`.
#[tokio::test]
async fn n2_no_not_stopped_while_a_revert_is_open() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    fabricate_revert(&lab).await;
    lab.at(secs(committed, 601));
    lab.push(0, Some(vec![binding(0, false)])).await;
    assert_eq!(lab.code(NS).await, []);
}

// ---------------------------------------------------------------------------------------
// Output

/// Row O3: the gauge `tenko_migrate_findings{code}`, one series per code: the takeover codes
/// count distinct scopes, the mirror codes distinct mirrors, a code without a finding is 0.
#[tokio::test]
async fn o3_the_gauge_counts_scopes_and_mirrors() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let registry = Registry::new();
    register_metrics(&registry);
    let notice = lab.notice().await.expect("noticed");
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(
        Lab::gauge(&lab.service, &registry, BS).await,
        Some(2.0),
        "two scopes"
    );
    for code in findings::ALL.into_iter().filter(|code| *code != BS) {
        assert_eq!(gauge_line(&registry, code), Some(0.0), "{code}");
    }
    // One mirror answers both scopes again: one mirror.
    lab.quiet().await;
    lab.restored().await;
    assert_eq!(Lab::gauge(&lab.service, &registry, SA).await, Some(1.0));
    assert_eq!(gauge_line(&registry, BS), Some(0.0));
}

/// Row O5: `raised_at` on `scope_off` is S + 120 s when the scope row changed before then.
#[tokio::test]
async fn o5_raised_at_is_s_plus_120_s_for_an_earlier_change() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.disable_scope(0).await;
    lab.at(secs(committed, 500));
    let found = lab.case(BS, Some(cases::SCOPE_OFF)).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].raised_at, Some(secs(committed, 120)));
}

/// Row O6, fabricated (one row's notice and job deadline moved earlier, as rows of two
/// windows): one finding over both rows carries the least D, the least S and `error` once
/// any row is an error.
#[tokio::test]
async fn o6_one_finding_over_rows_of_several_windows() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let notice = lab.notice().await.expect("noticed");
    let (s, d) = (back(notice.silencing_at, 50), back(notice.deadline, 100));
    let mut row = lab.row(1).await;
    row.silencing_at = Some(s);
    lab.put_row(&row).await;
    let mut job = lab.job_record(1).await;
    match &mut job.steps[3].state {
        StepState::WaitingForManual { deadline, .. } => *deadline = Some(d),
        other => panic!("setup: step 4 waits, not {other:?}"),
    }
    lab.put_job(&job).await;
    let expected = Finding {
        severity: Some("review"),
        silent_since: Some(s),
        deadline: Some(d),
        ..lab.expected(BS, Some(cases::WINDOW))
    };
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        std::slice::from_ref(&expected)
    );
    lab.at(d);
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        [Finding {
            severity: Some("error"),
            ..expected
        }]
    );
}

// ---------------------------------------------------------------------------------------
// Failure and restart

/// Row F1: after a restart the `both_silent` rows return at the first read, with the same
/// `silent_since` and no push on this node since the start; `not_serving` waits while the
/// restarted role is not judged.
#[tokio::test]
async fn f1_a_restart_brings_both_silent_back() {
    let mut lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.at(secs(notice.silencing_at, 200));
    lab.restart();
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await,
        [Finding {
            severity: Some("review"),
            silent_since: Some(notice.silencing_at),
            deadline: Some(notice.deadline),
            ..lab.expected(BS, Some(cases::WINDOW))
        }]
    );
    assert_eq!(lab.evidence(0).push, None, "setup: nothing pushed since");

    let mut lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.set_role(Some(status(
        false,
        Revision(u64::MAX),
        Timestamp::UNIX_EPOCH,
    )));
    lab.at(secs(committed, 500));
    lab.restart();
    let restarted = lab.clock.now();
    lab.set_role(Some(status(false, Revision(u64::MAX), restarted)));
    assert_eq!(
        lab.code(BS).await,
        [],
        "the restarted role is not judged yet"
    );
    lab.at(secs(restarted, 120));
    assert_eq!(
        lab.case(BS, Some(cases::NOT_SERVING)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(committed),
            ..lab.expected(BS, Some(cases::NOT_SERVING))
        }]
    );
}

/// Row F2: a restart forgets the restoring push: `rolled_back` returns with no push on this
/// node since the start, until the next restoring push.
#[tokio::test]
async fn f2_a_restart_forgets_the_restore_until_the_next_push() {
    let mut lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.engine
        .cancel(lab.jobs[0], &lab.cx())
        .await
        .expect("cancel");
    lab.drive().await;
    lab.restored().await;
    lab.at(secs(notice.silencing_at, 300));
    assert_eq!(lab.code(BS).await, [], "setup: restored");
    lab.restart();
    assert_eq!(
        lab.case(BS, Some(cases::ROLLED_BACK)).await,
        [Finding {
            severity: Some("error"),
            silent_since: Some(notice.silencing_at),
            ..lab.expected(BS, Some(cases::ROLLED_BACK))
        }]
    );
    lab.restored().await;
    assert_eq!(lab.code(BS).await, []);
}

/// Row F3: two controllers judge their own memory: the one that took the push names the
/// mirror, the other does not.
#[tokio::test]
async fn f3_each_controller_judges_its_own_memory() {
    let lab = Lab::new(Setup::default()).await;
    let other = lab.second_service();
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
    assert_eq!(
        only(Lab::findings_of(&other).await, SA, Some(cases::TWO_ANSWER)),
        []
    );
}

/// Row F4: a clock set back behind S, or a held clock, does not delay `both_silent`.
#[tokio::test]
async fn f4_a_clock_step_back_does_not_delay_both_silent() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    let s = notice.silencing_at;
    lab.at(back(s, 60));
    assert_eq!(
        lab.case(BS, Some(cases::WINDOW)).await.len(),
        1,
        "a clock behind S"
    );
    lab.at(secs(s, 30));
    let held = tenko_core::clock::testing::hold_jump(-3_600_000, s);
    let found = lab.case(BS, Some(cases::WINDOW)).await;
    drop(held);
    assert_eq!(found.len(), 1, "a held clock");
}

/// Row F5: a token change keeps the evidence; the next accepted push replaces it.
#[tokio::test]
async fn f5_a_token_change_keeps_the_evidence() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    let terms = tenko_auth::service::MirrorTokenTerms {
        expires_in_days: Some(30),
        source_prefixes: Vec::new(),
    };
    let (item, token) = lab
        .service
        .replace_token(&lab.admin, lab.mirrors[0].0, &terms)
        .await
        .expect("replaced");
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
    let pusher = RequestCtx::new(Principal::Token {
        id: token.info.id,
        owner: item.mirror.account,
    });
    lab.later(10);
    lab.push_through(&lab.service, 0, &pusher, Some(vec![binding(0, false)]))
        .await;
    assert_eq!(lab.code(SA).await, []);
}

/// Row F6: a disabled mirror keeps its evidence and stays named.
#[tokio::test]
async fn f6_a_disabled_mirror_keeps_its_evidence() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    let off = MirrorPatch {
        enabled: Some(false),
        ..MirrorPatch::default()
    };
    lab.service
        .update(&lab.admin, lab.mirrors[0].0, off)
        .await
        .expect("disabled");
    assert_eq!(
        lab.case(SA, Some(cases::TWO_ANSWER)).await,
        [lab.expected(SA, Some(cases::TWO_ANSWER))]
    );
}

/// Row F7: the mirror's delete drops its evidence with it.
#[tokio::test]
async fn f7_a_delete_drops_the_evidence() {
    let lab = Lab::new(Setup::default()).await;
    let committed = lab.committed().await;
    lab.at(secs(committed, 10));
    lab.push(0, Some(vec![binding(0, true)])).await;
    assert_eq!(lab.case(SA, Some(cases::TWO_ANSWER)).await.len(), 1);
    lab.service
        .delete(&lab.admin, lab.mirrors[0].0)
        .await
        .expect("deleted");
    assert_eq!(lab.code(SA).await, []);
}

/// Rows F8 and O3, fabricated (a store whose reads fail): when the findings cannot be read,
/// the gauge keeps its values.
#[tokio::test]
async fn f8_a_failed_read_keeps_the_gauge() {
    let lab = Lab::new(Setup::default()).await;
    let failing = Arc::new(Failing {
        inner: lab.store.clone(),
        fail: AtomicBool::new(false),
    });
    let service = service_over(failing.clone(), &lab.env, &lab.clock, Some(&lab.role));
    let registry = Registry::new();
    register_metrics(&registry);
    let notice = lab.notice().await.expect("noticed");
    lab.at(secs(notice.silencing_at, 120));
    assert_eq!(Lab::gauge(&service, &registry, BS).await, Some(1.0));
    failing.fail.store(true, Ordering::SeqCst);
    lab.at(secs(notice.silencing_at, 600));
    assert_eq!(Lab::gauge(&service, &registry, BS).await, Some(1.0));
}
