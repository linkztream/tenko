//! The delete refusal of a mirror a takeover still needs (WP14.2, package T4f-a2) as the
//! frozen contract states it, one test per row at least: the plain delete's refusal (G1), its
//! batch expecting what it judged (G2), the notice rewriting the window's mirror rows so that a
//! notice and a delete exclude each other (G2b), the audited override (G3), the end of the
//! takeover findings once the last mirror is gone (G8), the rows K14 and K23, and a failed
//! delete batch. The route rows (G1 over HTTP, G3 to G7) are tested in `tenko-api`
//! (`routes/migrate_tests.rs`, `routes/tests/mirrors.rs`, and the inline tests of
//! `routes/migrate.rs`), and the allow-list's refusal of the override in `tenko-auth`
//! (`delegation.rs`).
//!
//! The tests drive the real store, the real job engine with the takeover job's own step
//! handlers, the real notice, silence call and rollback, the real mirror service with its
//! pushes, and one mock clock. The mirror service writes through [`Probe`], which lets another
//! write land between a read and the commit that follows it; the races run in both orders
//! that way, never with sleeps. Where the writer of a state is not built yet, a helper named
//! `fabricate_*` writes it directly: a `Failed` job of a `silencing` row (stuck), a revert job
//! (T4d is not built), a `reverted` row.
//!
//! Row G0 is a proof, not a test. Row G1's order of `reason` is `not_judged`, `evidence`,
//! `stale` (contract revision 5.4.1).
//!
//! Documentation addresses (RFC 5737; RFC 2544 for the window's scopes) and names
//! (`example.test`).

#![allow(clippy::result_large_err)]

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use tenko_auth::{settings::Profile, testing::TestEnv};
use tenko_core::{
    AuthStrength, Coded as _, CodedError, DelegationId, JobId, MirrorId, NodeId, ObjectRef,
    PrefixId, Principal, RequestCtx, Revision, SessionId, TakeoverId, TenantId, Timestamp, UserId,
    VrfId,
    codec::to_cbor,
    dhcp::{BindingState, DdnsPolicy, LeaseTimes, Scope, tables::SCOPES},
    dns::{DnsName, SerialPolicy, SoaDefaults, ZoneId, ZoneKind},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    ir::{
        MirrorSnapshot,
        dhcp::{IrBinding, IrRange},
    },
    migrate::{
        Takeover, TakeoverState,
        audit::MIRROR_DELETE,
        codes, findings,
        plan::TakeoverPlan,
        run::{RunMirror, Sitting, WindowMirror},
        tables::{MIRRORS, RUN_PLANS, RUNS, TAKEOVERS},
    },
};
use tenko_dhcp::{
    role::DhcpStatus, server::ListenerInfo, v4::engine::ListenMode, v6::server::Listener6Info,
};
use tenko_dns::zone::{NewZone, ZoneConfig, ZoneService};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};
use tenko_jobs::{
    Clock as _, EngineConfig, Job, JobEngine, JobKind, JobState, MockClock, tables::JOBS, testing,
};
use tenko_migrate::{
    mirror::{
        Finding, MirrorError, MirrorPatch, MirrorService, RoleStatus, body,
        findings::cases,
        service::{Decoded, NewMirror},
    },
    takeover::{
        images::Writer,
        job::{self, Params, TakeoverSteps},
        revert::REVERT_JOB,
        silence::{Notice, Silence},
    },
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, Mutation, Precondition,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter,
    WriteBatch, tables::AUDIT,
};

const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");
const DOMAIN: &str = "corp.example.test";
const REVERSE: &str = "18.198.in-addr.arpa";
/// The scope lease time of the fixture: eight days, far above every bound.
const LONG: u32 = 691_200;

const BS: &str = findings::TAKEOVER_BOTH_SILENT;
const UNRESTORED: &str = codes::MIRROR_UNRESTORED;
/// The refusal of a window whose jobs, rows or mirrors are not where the notice needs them.
const STATE: &str = codes::TAKEOVER_STATE;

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

/// Windows' one range of scope `k`.
fn range(k: u16) -> IrRange {
    IrRange {
        first: addr(k, 100).into(),
        last: addr(k, 199).into(),
    }
}

fn secs(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).expect("time")
}

/// Mirror `m`'s interface outside the window's scopes, on or off.
fn binding(m: usize, bound: bool) -> IrBinding {
    let last = 21 + u8::try_from(m).expect("two mirrors");
    IrBinding {
        address: IpAddr::from([192, 0, 2, last]),
        bound,
    }
}

/// The report of a DHCP role on node 1 that serves (or not) every revision, started long ago.
fn status(serving: bool) -> DhcpStatus {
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
        listeners: if serving {
            vec![ListenerInfo {
                address: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 67),
                mode: ListenMode::Direct,
                interface: None,
                workers: 1,
                link_layer: false,
            }]
        } else {
            Vec::new()
        },
        scopes: 1,
        leases: none,
        last_commit: None,
        revision: Revision(u64::MAX),
        lag: 0,
        started: Timestamp::UNIX_EPOCH,
        installs: 0,
        proxies: Vec::new(),
        listeners6: Vec::new(),
        scopes6: 0,
        leases6: none,
        ra: tenko_dhcp::ra::RaReport::default(),
        server_duid: None,
        relays: tenko_dhcp::relay::RelayReport::default(),
        limits: tenko_dhcp::limits::LimitReport::default(),
        lagging: None,
    }
}

/// The report of a role with a DHCPv6 listener alone: `serving`, and no DHCPv4 client gets
/// an address.
fn dhcpv6_only() -> DhcpStatus {
    DhcpStatus {
        listeners: Vec::new(),
        listeners6: vec![Listener6Info {
            address: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 547, 0, 0),
            mode: ListenMode::Relay,
            interface: None,
            workers: 1,
        }],
        ..status(true)
    }
}

/// The tenko-auth clock of the mirror service, reading the engine's mock clock.
#[derive(Debug)]
struct Shared(MockClock);

impl tenko_auth::clock::Clock for Shared {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The mirror service's store: each proposal first runs the next queued hook, the other
/// write that lands between the service's read and its commit; once armed, the next proposal
/// fails as the store would. It counts the proposals and keeps the last batch.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    hooks: Mutex<VecDeque<Hook>>,
    fail: AtomicBool,
    proposals: AtomicUsize,
    last: Mutex<Option<WriteBatch>>,
}

impl Probe {
    /// Lands `hook` before the next proposal.
    fn before_next(&self, hook: Hook) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(hook);
    }
}

#[async_trait::async_trait]
impl Store for Probe {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.proposals.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(batch.clone());
        let hook = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        if let Some(hook) = hook {
            hook.await;
        }
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Timeout);
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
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
    /// The mirror service reads the DHCP role's status (a node with the role).
    role: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            scopes: 1,
            paired: false,
            role: true,
        }
    }
}

mod as_prepared;

struct Lab {
    /// Kept alive for the store and the service it installed.
    _env: TestEnv,
    admin: RequestCtx,
    clock: MockClock,
    store: Arc<MemStore>,
    probe: Arc<Probe>,
    /// The mirror service, over [`Probe`].
    service: Arc<MirrorService>,
    /// The engine, over the store itself.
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
}

impl Lab {
    /// The window of `setup`, every job waiting at step 4, no notice yet.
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
        let probe = Arc::new(Probe {
            inner: (*store).clone(),
            ..Probe::default()
        });
        let role = Arc::new(Mutex::new(Some(status(true))));
        let mut service = MirrorService::new(
            Arc::clone(&probe) as Arc<dyn Store>,
            Arc::clone(&env.service),
        )
        .with_clock(Arc::new(Shared(clock.clone())));
        if setup.role {
            let role = Arc::clone(&role);
            let read: RoleStatus =
                Arc::new(move || role.lock().unwrap_or_else(PoisonError::into_inner).clone());
            service = service.with_role(read);
        }
        let service = Arc::new(service);
        let run = DelegationId::generate();
        let run_ctx = RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Password,
            delegation: Some(run),
        })
        .at(clock.now());
        let zones = ZoneService::with_direct_jobs(store.clone(), None, ZoneConfig::default());
        let forward = zone(&zones, &run_ctx, DOMAIN).await;
        zone(&zones, &run_ctx, REVERSE).await;
        let mut writer = Writer::new(store.clone() as Arc<dyn Store>, zones);
        writer.clock = Arc::new(clock.clone());
        let engine = JobEngine::with_clock(
            store.clone(),
            EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        let mut lab = Self {
            _env: env,
            admin,
            clock,
            store,
            probe,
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
        };
        lab.engine = lab.engine_on();
        for server in ["dhcp1", "dhcp2"]
            .into_iter()
            .take(if setup.paired { 2 } else { 1 })
        {
            let created = lab.create(server).await;
            lab.mirrors.push(created);
            lab.sequences.push(AtomicU64::new(0));
        }
        if setup.paired {
            lab.pair(Some(lab.mirrors[1].0)).await;
        }
        lab.put_scopes(&run_ctx, forward).await;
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

    /// An engine on the lab's store and clock with the takeover job's handlers.
    fn engine_on(&self) -> JobEngine {
        let mut engine = JobEngine::with_clock(
            self.store.clone(),
            EngineConfig::default(),
            Arc::new(self.clock.clone()),
        );
        let held = Arc::clone(&self.service);
        let steps = Arc::new(TakeoverSteps {
            writer: self.writer.clone(),
            newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
            check: job::check_with(
                Arc::clone(&self.service),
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

    /// The notice and the silence call over the lab's engine.
    fn silence_calls(&self) -> &Silence {
        self.silence.get_or_init(|| self.calls())
    }

    /// A new notice and silence call over the lab's engine, for a hook to own.
    fn calls(&self) -> Silence {
        Silence::new(
            self.engine.clone(),
            Arc::clone(&self.service),
            self.writer.clone(),
        )
    }

    /// A notice and silence call whose engine commits through [`Probe`].
    fn probed_calls(&self) -> Silence {
        let engine = JobEngine::with_clock(
            Arc::clone(&self.probe) as Arc<dyn Store>,
            EngineConfig::default(),
            Arc::new(self.clock.clone()),
        );
        Silence::new(engine, Arc::clone(&self.service), self.writer.clone())
    }

    fn cx(&self) -> RequestCtx {
        self.admin.clone().at(self.clock.now())
    }

    async fn notice(&self) -> Result<Notice, CodedError> {
        self.silence_calls().notice(&self.cx(), self.run).await
    }

    async fn silence(&self) -> Result<(), CodedError> {
        self.silence_calls()
            .silence(&self.cx(), self.run, None)
            .await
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

    /// Mirror 0's partner, set or ended by an administrator.
    async fn pair(&self, partner: Option<MirrorId>) {
        let patch = MirrorPatch {
            partner: Some(partner),
            ..MirrorPatch::default()
        };
        (self.service.update(&self.admin, self.mirrors[0].0, patch))
            .await
            .expect("paired");
    }

    async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::for_request(&self.admin);
        put(&mut batch);
        self.store.propose(batch).await.expect("written");
    }

    /// The scopes' prefixes in the default tenant and VRF, and Tenko's scopes, switched off
    /// and not authoritative.
    async fn put_scopes(&mut self, by: &RequestCtx, forward: ZoneId) {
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
                lease: Some(LeaseTimes::fixed(LONG)),
                authoritative: Some(false),
                server_id: None,
                ddns: DdnsPolicy {
                    enabled: true,
                    forward_zone: Some(forward),
                    ..DdnsPolicy::default()
                },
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
            for (k, (prefix, row)) in (0..).zip(&rows) {
                as_prepared::stage(batch, prefix.id, &[range(k)], &[], &stamp);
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
                ranges: vec![range(k)],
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

    async fn push(&self, m: usize, bindings: Option<Vec<IrBinding>>) {
        let decoded = self.snapshot(m, bindings);
        let (id, pusher) = &self.mirrors[m];
        (self.service.push(pusher, *id, decoded, ()).await).expect("accepted");
    }

    /// A push of every mirror while Windows serves: its interface bound.
    async fn serving(&self) {
        for m in 0..self.mirrors.len() {
            self.push(m, Some(vec![binding(m, true)])).await;
        }
    }

    /// One second later, a quiet push of every mirror.
    async fn quiet(&self) {
        for m in 0..self.mirrors.len() {
            self.later(1);
            self.push(m, Some(vec![binding(m, false)])).await;
        }
    }

    /// One second later, a push of mirror `m` with its interface bound again; its time.
    async fn restored_one(&self, m: usize) -> Timestamp {
        self.later(1);
        self.push(m, Some(vec![binding(m, true)])).await;
        self.clock.now()
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn revision(&self) -> Revision {
        self.view().await.revision()
    }

    async fn drive(&self) {
        for id in &self.jobs {
            self.engine.drive_once(*id).await.expect("driven");
        }
    }

    /// Every takeover row of the window, by its job.
    fn takeovers(&self) -> Vec<TakeoverId> {
        (self.jobs.iter())
            .map(|job| TakeoverId::for_job(*job))
            .collect()
    }

    /// The takeover row of the job of scope `k`.
    async fn row(&self, k: usize) -> Option<Takeover> {
        let id = TakeoverId::for_job(self.jobs[k]);
        let view = self.view().await;
        (view.get_typed(&TAKEOVERS, &id).expect("read")).map(|(row, _)| row)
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

    /// Whether mirror `m`'s row exists.
    async fn exists(&self, m: usize) -> bool {
        let view = self.view().await;
        (view.get_typed(&MIRRORS, &self.mirrors[m].0).expect("read")).is_some()
    }

    /// Mirror `m`'s row as stored, with its revision.
    async fn mirror_row(&self, m: usize) -> (Vec<u8>, Revision) {
        let view = self.view().await;
        let row = (view.get(MIRRORS.name(), &MIRRORS.key(&self.mirrors[m].0)))
            .expect("read")
            .expect("the mirror row");
        (row.value.to_vec(), row.revision)
    }

    /// Mirror `m`'s own freshness limit, `Mirror::stale_after_secs()`.
    async fn stale_after(&self, m: usize) -> u64 {
        let view = self.view().await;
        let (mirror, _) =
            (view.get_typed(&MIRRORS, &self.mirrors[m].0).expect("read")).expect("a mirror");
        mirror.stale_after_secs()
    }

    /// Mirror `m`'s row's last accepted sequence.
    async fn last_sequence(&self, m: usize) -> Option<u64> {
        let view = self.view().await;
        let (mirror, _) =
            (view.get_typed(&MIRRORS, &self.mirrors[m].0).expect("read")).expect("a mirror");
        mirror.last_sequence
    }

    /// A person disables Tenko's scope `k` now.
    async fn disable_scope(&self, k: usize) {
        write_scope(&self.store, &self.admin, self.prefixes[k], |row| {
            row.enabled = false;
        })
        .await;
    }

    /// The notice, a quiet push and a real cancel and rollback; the notice.
    async fn rolled_back(&self) -> Notice {
        let notice = self.notice().await.expect("noticed");
        self.quiet().await;
        for id in &self.jobs {
            self.engine.cancel(*id, &self.cx()).await.expect("cancel");
        }
        self.drive().await;
        assert_eq!(
            self.row(0).await.map(|row| row.state),
            Some(TakeoverState::RolledBack),
            "setup"
        );
        notice
    }

    /// The notice, two quiet pushes and the commit; the row's `committed_at`. Tenko's scope
    /// is on and the role serves it.
    async fn committed(&self) -> Timestamp {
        self.notice().await.expect("noticed");
        self.quiet().await;
        self.quiet().await;
        self.silence().await.expect("committed");
        let row = self.row(0).await.expect("a row");
        assert_eq!(row.state, TakeoverState::Done, "setup: committed");
        row.committed_at.expect("setup: committed_at")
    }

    /// The plain delete of mirror `m`.
    async fn delete(&self, m: usize) -> Result<(), MirrorError> {
        self.service.delete(&self.cx(), self.mirrors[m].0).await
    }

    /// The override of mirror `m` with `reason`.
    async fn overriding(&self, m: usize, reason: &str) -> Result<(), MirrorError> {
        (self.service)
            .delete_overriding(&self.cx(), self.mirrors[m].0, reason)
            .await
    }

    /// The findings of `code` and `case`.
    async fn case(&self, code: &str, case: Option<&str>) -> Vec<Finding> {
        (self.service.findings().await.expect("findings"))
            .into_iter()
            .filter(|finding| finding.code == code && finding.case == case)
            .collect()
    }

    /// The records of `migrate.mirror.delete`: each one's context, with its revision.
    async fn deletes(&self) -> Vec<(BTreeMap<String, String>, Revision)> {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.action.as_str() == MIRROR_DELETE.as_str())
            .map(|(_, record, revision)| (record.draft.details.context, revision))
            .collect()
    }
}

/// Changes Tenko's scope row `prefix` by `change` now, as a person's edit.
async fn write_scope(
    store: &MemStore,
    by: &RequestCtx,
    prefix: PrefixId,
    change: impl FnOnce(&mut Scope),
) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (mut row, _) = (view.get_typed(&SCOPES, &prefix).expect("read")).expect("scope");
    change(&mut row);
    let mut batch = WriteBatch::for_request(by);
    batch.put_typed(&SCOPES, &prefix, &row).expect("scope");
    store.propose(batch).await.expect("written");
}

/// Changes the takeover row `id` by `change`.
async fn write_row(
    store: &MemStore,
    by: &RequestCtx,
    id: TakeoverId,
    change: impl FnOnce(&mut Takeover),
) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (mut row, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("a row");
    change(&mut row);
    let mut batch = WriteBatch::for_request(by);
    batch.put_typed(&TAKEOVERS, &id, &row).expect("row");
    store.propose(batch).await.expect("written");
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

/// The refusal of a delete, as the route answers it.
fn refusal(result: Result<(), MirrorError>) -> CodedError {
    result.expect_err("refused").to_coded_error()
}

/// The items of a comma-separated param, sorted.
fn listed(text: &str) -> BTreeSet<String> {
    text.split(',')
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `error` is G1's refusal for `reason`, naming `rows` and `scopes`, and its detail names the
/// override action.
#[track_caller]
fn assert_unrestored(error: &CodedError, reason: &str, rows: &[TakeoverId], scopes: &[IpNet]) {
    assert_eq!(
        (error.code.as_ref(), error.status),
        (UNRESTORED, 409),
        "{error:?}"
    );
    let param = |key: &str| error.params.get(key).cloned().unwrap_or_default();
    assert_eq!(param("reason"), reason, "{error:?}");
    assert_eq!(
        listed(&param("takeovers")),
        rows.iter().map(ToString::to_string).collect(),
        "{error:?}"
    );
    assert_eq!(
        listed(&param("scopes")),
        scopes.iter().map(ToString::to_string).collect(),
        "{error:?}"
    );
    assert_eq!(param("count"), rows.len().to_string(), "{error:?}");
    assert!(
        error.detail.contains("POST")
            && error.detail.contains("/migrate/mirrors/")
            && error.detail.contains("/delete"),
        "the detail names the override action: {}",
        error.detail
    );
}

// ---------------------------------------------------------------------------------------
// Fabricated states: the writers are not built (contract section 11.2).

/// Fabricated (stuck): the job of scope `k` ends `Failed` while its row stays `silencing`.
async fn fabricate_failed_job(lab: &Lab, k: usize) {
    let mut job = lab.job_record(k).await;
    job.state = JobState::Failed;
    job.finished = Some(lab.clock.now());
    lab.put_job(&job).await;
}

/// Fabricated (reverting; T4d is not built): a revert job of scope 0 that has not run.
async fn fabricate_revert(lab: &Lab) {
    let mut spec = testing::spec(vec![testing::manual("jobs.test.reconfigure", None, None)]);
    spec.kind = JobKind::from_static(REVERT_JOB);
    spec.targets = vec![ObjectRef::from(lab.prefixes[0])];
    lab.engine.submit(spec, &lab.cx()).await.expect("submitted");
}

/// Fabricated (reverted; T4d is not built): the committed row of scope 0 becomes `reverted`
/// now, and its scope is off; the row's `at`.
async fn fabricate_reverted(lab: &Lab) -> Timestamp {
    let at = lab.clock.now();
    write_row(&lab.store, &lab.admin, lab.takeovers()[0], |row| {
        row.state = TakeoverState::Reverted;
        row.at = at;
    })
    .await;
    lab.disable_scope(0).await;
    at
}

// ---------------------------------------------------------------------------------------
// G1: the plain delete refuses

/// Row G1: right after the notice, the window's mirror is refused by the plain delete:
/// 409 `migrate.mirror.unrestored` with `reason=evidence`, the row's scope and takeover, a
/// detail naming the override action; nothing is written, no audit record, the mirror stays.
/// No 120 s pass first: the gate has no onset.
#[tokio::test]
async fn g1_the_plain_delete_refuses_a_mirror_an_open_window_needs() {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    let before = lab.revision().await;
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
    assert_eq!(lab.revision().await, before, "nothing written");
    assert!(lab.exists(0).await);
    assert_eq!(lab.deletes().await, []);
}

/// Row G1: every state with Tenko's side off and no restoring push refuses the plain delete
/// with `reason=evidence`: a rolled-back window, a stuck row (fabricated: its job `Failed`), a
/// committed row whose scope a person disabled, and one the role does not serve, also while
/// it answers DHCPv6. The override with a reason deletes the mirror in each.
#[tokio::test]
async fn g1_every_unrestored_state_refuses_the_plain_delete() {
    for state in [
        "rolled_back",
        "stuck",
        "scope_off",
        "not_serving",
        "dhcpv6_only",
    ] {
        let lab = Lab::new(Setup::default()).await;
        match state {
            "rolled_back" => {
                lab.rolled_back().await;
            }
            "stuck" => {
                lab.notice().await.expect("noticed");
                fabricate_failed_job(&lab, 0).await;
            }
            "scope_off" => {
                lab.committed().await;
                lab.disable_scope(0).await;
            }
            "dhcpv6_only" => {
                lab.committed().await;
                lab.set_role(Some(dhcpv6_only()));
            }
            _ => {
                lab.committed().await;
                lab.set_role(Some(status(false)));
            }
        }
        let error = refusal(lab.delete(0).await);
        assert_eq!(error.code, UNRESTORED, "{state}: {error:?}");
        assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
        assert!(lab.exists(0).await, "{state}");
        lab.overriding(0, "retired").await.expect("overridden");
        assert!(!lab.exists(0).await, "{state}, overridden");
    }
}

/// Row G1 ("an unrestored row of `id`", m in M*(R)): the partner of a pair is refused as the
/// window's own mirror is.
#[tokio::test]
async fn g1_the_partner_of_the_window_mirror_is_refused_too() {
    let lab = Lab::new(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    let error = refusal(lab.delete(1).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
    assert!(lab.exists(1).await);
}

/// Row G1: every unrestored row of the mirror is named, with their scopes and their count.
#[tokio::test]
async fn g1_names_every_unrestored_row_of_the_mirror() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0), scope(1)]);
}

/// Row G1, `reason=stale`: the latest push restores the row but is older than the mirror's
/// freshness limit: params `received` (its time) and `mirror` (the mirror's name), and the
/// detail says the exporter must push again. At the limit itself the push is fresh, and the
/// delete passes.
#[tokio::test]
async fn g1_stale_when_the_restoring_push_is_older_than_the_freshness_limit() {
    let lab = Lab::new(Setup::default()).await;
    lab.rolled_back().await;
    let received = lab.restored_one(0).await;
    let limit = lab.stale_after(0).await;
    lab.at(secs(received, limit + 1));
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "stale", &lab.takeovers(), &[scope(0)]);
    assert_eq!(
        (
            error.params.get("received").map(String::as_str),
            error.params.get("mirror").map(String::as_str)
        ),
        (Some(received.to_string().as_str()), Some("dhcp1")),
        "{error:?}"
    );
    assert!(error.detail.contains("push"), "{}", error.detail);
    lab.at(secs(received, limit));
    lab.delete(0).await.expect("a fresh restore passes");
    assert!(!lab.exists(0).await);
}

/// Row G1, the order of `reason`: `evidence` before `stale`. One mirror of a pair restored the
/// row with a push now too old, the other never did: `evidence`.
#[tokio::test]
async fn g1_evidence_comes_before_stale() {
    let lab = Lab::new(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    lab.rolled_back().await;
    let received = lab.restored_one(0).await;
    let limit = lab.stale_after(0).await;
    lab.at(secs(received, limit + 1));
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
    // Both restored, the first one's push too old: `stale`.
    lab.restored_one(1).await;
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "stale", &lab.takeovers(), &[scope(0)]);
}

/// Row G1, the order of `reason` (revision 5.4.1): `not_judged` comes first. On a node
/// without the DHCP role a committed row is not judged, and although no push restores it the
/// refusal is `not_judged`.
#[tokio::test]
async fn g1_not_judged_comes_before_evidence() {
    let lab = Lab::new(Setup {
        role: false,
        ..Setup::default()
    })
    .await;
    lab.committed().await;
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "not_judged", &lab.takeovers(), &[scope(0)]);
}

/// Row G1, the order of `reason` across rows (green on today's delete; a guard): two
/// unrestored rows with different reasons give `not_judged` in either order. On a node
/// without the DHCP role a committed scope that is on is not judged, and the scope a person
/// switched off is judged `evidence` (no push restores it); the gate reads the rows by scope,
/// so switching off scope 0, then scope 1, puts the `evidence` row first, then last.
#[tokio::test]
async fn g1_not_judged_wins_over_evidence_in_either_order_of_the_rows() {
    for off in [0, 1] {
        let lab = Lab::new(Setup {
            scopes: 2,
            role: false,
            ..Setup::default()
        })
        .await;
        lab.committed().await;
        lab.disable_scope(off).await;
        let error = refusal(lab.delete(0).await);
        assert_unrestored(
            &error,
            "not_judged",
            &lab.takeovers(),
            &[scope(0), scope(1)],
        );
        assert!(lab.exists(0).await, "scope {off} off");
    }
}

/// Row G1, its other side (green on today's delete; a guard): Tenko serving the scope, a
/// rolled-back window restored by a fresh push, and a mirror no takeover names are deleted
/// by the plain delete.
#[tokio::test]
async fn g1_a_mirror_with_no_unrestored_row_is_deleted() {
    let lab = Lab::new(Setup::default()).await;
    lab.committed().await;
    lab.delete(0).await.expect("Tenko serves");

    let lab = Lab::new(Setup::default()).await;
    lab.rolled_back().await;
    lab.restored_one(0).await;
    lab.delete(0).await.expect("restored");

    let lab = Lab::prepare(Setup::default()).await;
    lab.delete(0).await.expect("no takeover");
    assert_eq!(lab.deletes().await.len(), 1);
}

// ---------------------------------------------------------------------------------------
// G2: the delete's batch expects what it judged

/// Row G2, the scope row of R: a person disables Tenko's scope after a commit. Before the
/// delete: G1. Between the delete's read and its commit: the batch fails, the next attempt
/// judges again and answers G1; the mirror stays.
#[tokio::test]
async fn g2_a_scope_disabled_during_the_delete_fails_its_batch() {
    for between in [false, true] {
        let lab = Lab::new(Setup::default()).await;
        lab.committed().await;
        let (store, by, prefix) = (Arc::clone(&lab.store), lab.cx(), lab.prefixes[0]);
        let disable = async move {
            write_scope(&store, &by, prefix, |row| row.enabled = false).await;
        };
        if between {
            lab.probe.before_next(Box::pin(disable));
        } else {
            disable.await;
        }
        let error = refusal(lab.delete(0).await);
        assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
        assert!(lab.exists(0).await, "between: {between}");
    }
}

/// Row G2, a takeover row R judged: a rolled-back window that a fresh push restored, and its
/// row then names one more interface to restore (fabricated change of the row). Before the
/// delete: G1. Between the read and the commit: the batch fails, and G1 on the next attempt.
#[tokio::test]
async fn g2_a_takeover_row_changed_during_the_delete_fails_its_batch() {
    for between in [false, true] {
        let lab = Lab::new(Setup::default()).await;
        lab.rolled_back().await;
        lab.restored_one(0).await;
        let (store, by, id, mirror) = (
            Arc::clone(&lab.store),
            lab.cx(),
            lab.takeovers()[0],
            lab.mirrors[0].0,
        );
        let change = async move {
            write_row(&store, &by, id, |row| {
                let other = IrBinding {
                    address: IpAddr::from([192, 0, 2, 99]),
                    bound: true,
                };
                row.restore.insert(mirror, vec![binding(0, true), other]);
            })
            .await;
        };
        if between {
            lab.probe.before_next(Box::pin(change));
        } else {
            change.await;
        }
        let error = refusal(lab.delete(0).await);
        assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
        assert!(lab.exists(0).await, "between: {between}");
    }
}

/// Row G2, a mirror row in M*(R): a pair whose rolled-back window both mirrors restored, no
/// longer paired by their rows (so the delete of one does not write the other), and an
/// administrator then shortens the second mirror's interval so that its restoring push is
/// older than its freshness limit. Before the delete: G1 `stale`. Between the read and the
/// commit: the batch fails, and G1 on the next attempt.
#[tokio::test]
async fn g2_a_partner_row_changed_during_the_delete_fails_its_batch() {
    for between in [false, true] {
        let lab = Lab::new(Setup {
            paired: true,
            ..Setup::default()
        })
        .await;
        lab.rolled_back().await;
        lab.restored_one(0).await;
        lab.restored_one(1).await;
        lab.pair(None).await;
        lab.later(100);
        let (service, by, partner) = (Arc::clone(&lab.service), lab.cx(), lab.mirrors[1].0);
        let shorten = async move {
            let patch = MirrorPatch {
                interval_secs: Some(10),
                ..MirrorPatch::default()
            };
            service.update(&by, partner, patch).await.expect("updated");
        };
        if between {
            lab.probe.before_next(Box::pin(shorten));
        } else {
            shorten.await;
        }
        let error = refusal(lab.delete(0).await);
        assert!(
            lab.stale_after(1).await < 100,
            "setup: the push is now too old"
        );
        assert_unrestored(&error, "stale", &lab.takeovers(), &[scope(0)]);
        assert!(lab.exists(0).await, "between: {between}");
    }
}

/// Row G2: a row that changes under every attempt ends in 409 `migrate.mirror.conflict` after
/// `ATTEMPTS`, the mirror kept. The change is a person's edit of Tenko's scope description,
/// which leaves the row restored.
#[tokio::test]
async fn g2_a_row_changing_under_every_attempt_ends_in_a_conflict() {
    let lab = Lab::new(Setup::default()).await;
    lab.committed().await;
    for n in 0..tenko_migrate::mirror::service::ATTEMPTS {
        let (store, by, prefix) = (Arc::clone(&lab.store), lab.cx(), lab.prefixes[0]);
        lab.probe.before_next(Box::pin(async move {
            write_scope(&store, &by, prefix, |row| {
                row.description = Some(format!("edit {n}"));
            })
            .await;
        }));
    }
    let error = refusal(lab.delete(0).await);
    assert_eq!(
        (error.code.as_ref(), error.status),
        (codes::MIRROR_CONFLICT, 409),
        "{error:?}"
    );
    assert!(lab.exists(0).await);
}

/// Row G2 (green on today's delete; a guard): the job records are read but not expected, so a
/// job record written between the delete's read and its commit does not fail the batch.
#[tokio::test]
async fn g2_a_job_record_written_during_the_delete_does_not_fail_its_batch() {
    let lab = Lab::new(Setup::default()).await;
    lab.committed().await;
    let job = lab.job_record(0).await;
    let (store, by) = (Arc::clone(&lab.store), lab.cx());
    lab.probe.before_next(Box::pin(async move {
        let mut batch = WriteBatch::for_request(&by);
        batch.put_typed(&JOBS, &job.id, &job).expect("job");
        store.propose(batch).await.expect("written");
    }));
    let before = lab.probe.proposals.load(Ordering::SeqCst);
    lab.delete(0).await.expect("deleted");
    assert_eq!(lab.probe.proposals.load(Ordering::SeqCst) - before, 1);
}

// ---------------------------------------------------------------------------------------
// G2b: a notice and a delete exclude each other

/// Row G2b: the notice's batch rewrites every mirror row of the window unchanged, so each
/// carries the revision of the notice's rows.
#[tokio::test]
async fn g2b_the_notice_rewrites_every_mirror_row_of_the_window_unchanged() {
    let lab = Lab::new(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    let before = [lab.mirror_row(0).await, lab.mirror_row(1).await];
    lab.notice().await.expect("noticed");
    let view = lab.view().await;
    let row = (view.get(TAKEOVERS.name(), &TAKEOVERS.key(&lab.takeovers()[0])))
        .expect("read")
        .expect("the takeover row");
    for (m, (bytes, revision)) in before.into_iter().enumerate() {
        let (after, written) = lab.mirror_row(m).await;
        assert_eq!(after, bytes, "mirror {m}: unchanged");
        assert!(written.get() > revision.get(), "mirror {m}: written again");
        assert_eq!(written, row.revision, "mirror {m}: in the notice's batch");
    }
}

/// Row G2b, "once per batch": two new rows of one notice share the window's mirror, and the
/// notice's batch puts that mirror's row once and expects the revision it read once.
#[tokio::test]
async fn g2b_the_notice_writes_a_shared_mirror_row_once_per_batch() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let (_, read) = lab.mirror_row(0).await;
    lab.probed_calls()
        .notice(&lab.cx(), lab.run)
        .await
        .expect("noticed");
    let batch = (lab
        .probe
        .last
        .lock()
        .unwrap_or_else(PoisonError::into_inner))
    .clone()
    .expect("the notice's batch");
    let key = MIRRORS.key(&lab.mirrors[0].0);
    let puts = (batch.mutations.iter())
        .filter(|mutation| {
            matches!(mutation, Mutation::Put { table, key: put, .. }
                if table == MIRRORS.name() && *put == key)
        })
        .count();
    let expects: Vec<Option<Revision>> = (batch.preconditions.iter())
        .filter_map(|precondition| match precondition {
            Precondition::Version {
                table,
                key: expected,
                expect,
            } if table == MIRRORS.name() && *expected == key => Some(*expect),
            _ => None,
        })
        .collect();
    assert_eq!((puts, expects), (1, vec![Some(read)]));
}

/// Row G2b, delete first: a delete that commits between the notice's read and its commit
/// makes the notice answer 409 `migrate.takeover.state` `reason=changed` with nothing
/// silenced; called again, the notice is refused as for a mirror that is gone.
#[tokio::test]
async fn g2b_a_delete_inside_the_notice_refuses_the_notice() {
    let lab = Lab::new(Setup::default()).await;
    let (service, by, mirror) = (Arc::clone(&lab.service), lab.cx(), lab.mirrors[0].0);
    lab.probe.before_next(Box::pin(async move {
        service.delete(&by, mirror).await.expect("no row yet");
    }));
    let error = lab
        .probed_calls()
        .notice(&lab.cx(), lab.run)
        .await
        .expect_err("refused");
    assert_eq!(
        (error.code.as_ref(), error.status),
        (STATE, 409),
        "{error:?}"
    );
    assert_eq!(
        error.params.get("reason").map(String::as_str),
        Some("changed")
    );
    assert!(lab.row(0).await.is_none(), "nothing silenced");
    assert!(!lab.exists(0).await);
    let again = lab.notice().await.expect_err("refused");
    assert_eq!(
        (
            again.code.as_ref(),
            again.params.get("state").map(String::as_str)
        ),
        (STATE, Some("mirror_gone")),
        "{again:?}"
    );
}

/// Row G2b, delete first (green today; a guard): a delete committed before the notice reads
/// makes the notice refuse as for a mirror that is gone; nothing silenced.
#[tokio::test]
async fn g2b_a_delete_before_the_notice_refuses_it_as_a_mirror_gone() {
    let lab = Lab::new(Setup::default()).await;
    lab.delete(0).await.expect("no row yet");
    let error = lab.notice().await.expect_err("refused");
    assert_eq!(
        (
            error.code.as_ref(),
            error.params.get("state").map(String::as_str)
        ),
        (STATE, Some("mirror_gone")),
        "{error:?}"
    );
    assert!(lab.row(0).await.is_none());
}

/// Row G2b, notice first: a notice that commits between the delete's read and its commit
/// fails the delete's batch; the next attempt judges the new `silencing` row and answers G1.
#[tokio::test]
async fn g2b_a_notice_inside_the_delete_makes_the_delete_judge_again() {
    let lab = Lab::new(Setup::default()).await;
    let (calls, by, run) = (lab.calls(), lab.cx(), lab.run);
    lab.probe.before_next(Box::pin(async move {
        calls.notice(&by, run).await.expect("noticed");
    }));
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
    assert!(lab.exists(0).await);
    assert_eq!(
        lab.row(0).await.map(|row| row.state),
        Some(TakeoverState::Silencing)
    );
}

/// Row G2b, a push at the same moment: a push that writes the mirror row between the notice's
/// read and its commit loses nothing; the notice answers 409 `migrate.takeover.state`
/// `reason=changed`, writes nothing, and may be called again.
#[tokio::test]
async fn g2b_a_push_inside_the_notice_loses_nothing_and_the_notice_answers_changed() {
    let lab = Lab::new(Setup::default()).await;
    // The push writes the row only once the row's freshness is due.
    let due = {
        let view = lab.view().await;
        let (mirror, _) =
            (view.get_typed(&MIRRORS, &lab.mirrors[0].0).expect("read")).expect("a mirror");
        mirror.freshness_write_secs()
    };
    lab.later(due);
    let decoded = lab.snapshot(0, Some(vec![binding(0, true)]));
    let sequence_before = lab.sequences[0].load(Ordering::SeqCst);
    let (service, (id, pusher)) = (Arc::clone(&lab.service), lab.mirrors[0].clone());
    lab.probe.before_next(Box::pin(async move {
        service
            .push(&pusher, id, decoded, ())
            .await
            .expect("accepted");
    }));
    let error = lab
        .probed_calls()
        .notice(&lab.cx(), lab.run)
        .await
        .expect_err("refused");
    assert_eq!(
        (error.code.as_ref(), error.status),
        (STATE, 409),
        "{error:?}"
    );
    assert_eq!(
        error.params.get("reason").map(String::as_str),
        Some("changed")
    );
    assert!(lab.row(0).await.is_none(), "nothing written");
    assert_eq!(
        lab.last_sequence(0).await,
        Some(sequence_before),
        "the push is kept"
    );
    lab.notice().await.expect("the notice called again");
}

/// Row G2b, a push at the same moment (green today; a guard): a notice that commits between a
/// push's read and its commit makes the push try again, and it is accepted.
#[tokio::test]
async fn g2b_a_notice_inside_a_push_makes_the_push_try_again() {
    let lab = Lab::new(Setup::default()).await;
    let due = {
        let view = lab.view().await;
        let (mirror, _) =
            (view.get_typed(&MIRRORS, &lab.mirrors[0].0).expect("read")).expect("a mirror");
        mirror.freshness_write_secs()
    };
    lab.later(due);
    let (calls, by, run) = (lab.calls(), lab.cx(), lab.run);
    lab.probe.before_next(Box::pin(async move {
        calls.notice(&by, run).await.expect("noticed");
    }));
    lab.push(0, Some(vec![binding(0, false)])).await;
    assert_eq!(
        lab.last_sequence(0).await,
        Some(lab.sequences[0].load(Ordering::SeqCst))
    );
    assert_eq!(
        lab.row(0).await.map(|row| row.state),
        Some(TakeoverState::Silencing)
    );
}

// ---------------------------------------------------------------------------------------
// G3: the override

/// Row G3: the override deletes a mirror an open window needs, in one batch with one audit
/// record `migrate.mirror.delete` whose context `override` is the reason and `unrestored`
/// names the takeovers the plain delete would have refused for.
#[tokio::test]
async fn g3_the_override_deletes_and_audits_why_in_the_same_batch() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    let before = lab.revision().await;
    lab.overriding(0, "the server was rebuilt")
        .await
        .expect("deleted");
    assert!(!lab.exists(0).await);
    let after = lab.revision().await;
    assert_eq!(after.get(), before.get() + 1, "one batch");
    let deletes = lab.deletes().await;
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    let (context, revision) = &deletes[0];
    assert_eq!(*revision, after, "the record is in the delete's batch");
    assert_eq!(
        context.get("override").map(String::as_str),
        Some("the server was rebuilt")
    );
    assert_eq!(
        listed(context.get("unrestored").map_or("", String::as_str)),
        lab.takeovers().iter().map(ToString::to_string).collect()
    );
}

/// Row G3: an override where the plain delete would not have refused records the reason and
/// no takeover (`unrestored` empty: the key absent or an empty value).
#[tokio::test]
async fn g3_an_override_with_nothing_unrestored_names_no_takeover() {
    let lab = Lab::prepare(Setup::default()).await;
    lab.overriding(0, "retired").await.expect("deleted");
    let deletes = lab.deletes().await;
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    let context = &deletes[0].0;
    assert_eq!(context.get("override").map(String::as_str), Some("retired"));
    assert_eq!(context.get("unrestored").map_or("", String::as_str), "");
}

/// Row G3 (green today; a guard): the override of a mirror that does not exist answers 404
/// `migrate.mirror.not_found`.
#[tokio::test]
async fn g3_the_override_of_no_mirror_is_not_found() {
    let lab = Lab::prepare(Setup::default()).await;
    let error = lab
        .service
        .delete_overriding(&lab.cx(), MirrorId::generate(), "gone")
        .await
        .expect_err("refused")
        .to_coded_error();
    assert_eq!(
        (error.code.as_ref(), error.status),
        (codes::MIRROR_NOT_FOUND, 404)
    );
}

// ---------------------------------------------------------------------------------------
// G8: the findings after the last mirror is gone

/// Row G8 through G3: an override that deletes the row's last mirror ends `stuck` (B3,
/// fabricated `Failed` job), `rolled_back` (B4), `reverting` (B6, fabricated revert) and
/// `reverted` (B7, fabricated row).
#[tokio::test]
async fn g8_an_audited_delete_of_the_last_mirror_ends_b3_b4_b6_b7() {
    for case in [
        cases::STUCK,
        cases::ROLLED_BACK,
        cases::REVERTING,
        cases::REVERTED,
    ] {
        let lab = Lab::new(Setup::default()).await;
        let s = match case {
            c if c == cases::STUCK => {
                let notice = lab.notice().await.expect("noticed");
                fabricate_failed_job(&lab, 0).await;
                notice.silencing_at
            }
            c if c == cases::ROLLED_BACK => lab.rolled_back().await.silencing_at,
            c if c == cases::REVERTING => {
                let committed = lab.committed().await;
                fabricate_revert(&lab).await;
                lab.disable_scope(0).await;
                committed
            }
            _ => {
                let committed = lab.committed().await;
                lab.at(secs(committed, 1_000));
                fabricate_reverted(&lab).await
            }
        };
        lab.at(secs(s, 120));
        assert_eq!(lab.case(BS, Some(case)).await.len(), 1, "setup: {case}");
        lab.overriding(0, "Windows is gone").await.expect("deleted");
        assert_eq!(lab.case(BS, Some(case)).await, [], "{case}");
    }
}

/// Row G8 through G2: a rolled-back window that a fresh push restored lets the plain delete
/// pass; with its last mirror gone the row raises no `rolled_back` afterwards.
#[tokio::test]
async fn g8_a_proven_delete_of_the_last_mirror_keeps_b4_ended() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.rolled_back().await;
    lab.restored_one(0).await;
    lab.delete(0).await.expect("restored");
    lab.at(secs(notice.silencing_at, 600));
    assert_eq!(lab.case(BS, Some(cases::ROLLED_BACK)).await, []);
}

/// Row G8's other side and B10 (green today; a guard): an override that deletes the last
/// mirror keeps `window` (B1), `rolling_back` (B2) and `scope_off` (B5).
#[tokio::test]
async fn g8_b1_b2_b5_stay_after_the_override() {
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
        lab.overriding(0, "Windows is gone").await.expect("deleted");
        lab.at(secs(s, 120));
        assert_eq!(lab.case(BS, Some(case)).await.len(), 1, "{case}");
    }
}

// ---------------------------------------------------------------------------------------
// K23, K14, and a failed delete batch

/// Row K23: a restoring push older than the freshness limit refuses the plain delete; an
/// administrator raises the mirror's interval, the push counts as fresh again, and the plain
/// delete passes without the override.
#[tokio::test]
async fn k23_a_raised_interval_makes_an_old_restore_fresh_again() {
    let lab = Lab::new(Setup::default()).await;
    lab.rolled_back().await;
    let received = lab.restored_one(0).await;
    let limit = lab.stale_after(0).await;
    lab.at(secs(received, limit + 1));
    assert_eq!(refusal(lab.delete(0).await).code, UNRESTORED);
    let patch = MirrorPatch {
        interval_secs: Some(3_600),
        ..MirrorPatch::default()
    };
    (lab.service.update(&lab.cx(), lab.mirrors[0].0, patch))
        .await
        .expect("updated");
    lab.delete(0).await.expect("fresh again");
    assert!(!lab.exists(0).await);
}

/// Row K14 and the failure row of a push during the delete (green today; a guard): memory is
/// not fenced. The DHCP role stops serving between the delete's judgment and its commit; the
/// delete passes on what it read.
#[tokio::test]
async fn k14_a_role_change_during_the_delete_is_not_seen() {
    let lab = Lab::new(Setup::default()).await;
    lab.committed().await;
    let role = Arc::clone(&lab.role);
    lab.probe.before_next(Box::pin(async move {
        *role.lock().unwrap_or_else(PoisonError::into_inner) = Some(status(false));
    }));
    lab.delete(0).await.expect("judged while the role served");
    assert!(!lab.exists(0).await);
}

/// The failure row of a failed delete batch: a delete whose batch fails writes nothing; the
/// next attempt judges again, here a scope disabled meanwhile, and answers G1.
#[tokio::test]
async fn a_failed_delete_batch_writes_nothing_and_the_rerun_judges_again() {
    let lab = Lab::new(Setup::default()).await;
    lab.committed().await;
    let before = lab.revision().await;
    lab.probe.fail.store(true, Ordering::SeqCst);
    let error = refusal(lab.delete(0).await);
    assert_ne!(error.code, UNRESTORED, "{error:?}");
    assert_eq!(lab.revision().await, before, "nothing written");
    assert!(lab.exists(0).await);
    lab.disable_scope(0).await;
    let error = refusal(lab.delete(0).await);
    assert_unrestored(&error, "evidence", &lab.takeovers(), &[scope(0)]);
}
