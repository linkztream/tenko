//! The start of a run's takeover window and the run's view of it (WP14.2 T5, package P3) as
//! the frozen contract states them: the start over the real store, the real job engine with
//! the takeover job's handlers and the real mirror service with its pushes; the view over
//! records written directly. The package ships no route; its functions are called directly.
//! Documentation addresses (RFC 2544 for the scopes) and names (`example.test`).
//!
//! | # | Given | Action | Expected |
//! |---|---|---|---|
//! | 1 | scope 0 held only by the second mirror, scope 1 by both; the second mirror pushed twice | start | job 0 names the second mirror, job 1 the first; `starts` = each mirror's newest sequence |
//! | 2 | no window mirror holds scope 1 | start | 404 `migrate.mirror.scope_not_found`, `mirror` = the first, `scope`; nothing submitted |
//! | 3 | no push held by this node | start | 409 `migrate.takeover.not_fresh`; nothing submitted |
//! | 4 | an open job of another run on scope 0 / governing row `silencing` / `done` | start | 409 `migrate.takeover.running` with `reason` (`job` with `job`) |
//! | 5 | governing row `reverted` | start | accepted |
//! | 6 | an open job of the window itself | `window_conflict` | none; outside `own_jobs`: `job` |
//! | 7 | no Tenko scope of scope 0 | start | 404 `dhcp.scope.not_found`, `prefix` |
//! | 8 | Tenko's scope 0 on | start | 409 `migrate.takeover.scope_enabled`, `scope` |
//! | 9 | the request carries an idempotency key | start | accepted; no `jobs.idempotency` row |
//! | 10 | three scopes | start | three jobs, the run row lists them in plan order, one `jobs.job.submit` audit each, 202 (`submitted` 3) |
//! | 11 | scope 0 switched on after the precheck, before its submit | start | the submit loses on the scope's revision; the next round refuses `scope_enabled`; no job |
//! | 12 | a person's enable of scope 0 through `update_scope` that read before the start and proposes after it | the enable | loses on the scope's revision, then 409 `migrate.takeover.running`; the scope stays off |
//! | 13 | the window replaced after the first submit | start | 409 `auth.conflict`; one job, listed |
//! | 14 | the run row written before the second and the third submit | start | two lost rounds, then every scope has one job |
//! | 15 | the run row written before the second, third and fourth submit | start | 409 `auth.conflict` after three; the first job stays listed |
//! | 16 | any start | each submit | `START_LOCK` is held; a second run's start after the first sees its job (`job`) |
//! | 16b | the node's start gate refuses | start | its refusal, asked under `START_LOCK`; nothing submitted |
//! | 16c | the start gate refuses; the plan has no scope / every scope has a job / one of two has none | start | 200 (`submitted` 0) with the window's jobs, the gate not asked; the same; its refusal, nothing submitted |
//! | 16d | the first submit loses, so the run is read again | start | the start gate is asked once |
//! | 17 | every scope has a job, one canceled | start again | 200 (`submitted` 0), the same jobs; none started again |
//! | 18 | a started job | read its spec | timeout = `WAIT_SECS + ADOPT_SECS + ADOPT_WINDOW_SECS + DECIDE_SECS + SILENCE_BUDGET_MAX` |
//! | 19 | the second submit fails (no quorum) | start, start again | the store's code; then one job per scope |
//! | 19b | the first submit commits but answers no quorum | start, start again | the store's code; then that job listed, one job per scope |
//! | 19c | a window job without a record, or whose record does not decode | start | 409 `migrate.takeover.state`, `reason` `missing`; nothing submitted |
//! | 20 | the run closed before the first submit | start | 404 `migrate.run.not_found`; no job, no run row |
//! | 21 | 256 scopes | start | 256 batches, 256 entries |
//! | 22 | a run without a window | view | `takeover` empty, `skipped` none |
//! | 23 | a started job | view | queued, step 0, no deadline, no row, scope off, no answer |
//! | 24 | step states and job states | view | `step` = the first step not done; none once final; `deadline` = first start + timeout; row and counts |
//! | 25 | a `done` row; lease rows of two nodes, at and after commit + 60 s, inside and outside the scope, a RELEASE and a DECLINE later | view | the greatest `cltt` of an `Active` row of this node later than commit + 60 s, inside the scope; none without `committed_at` |
//! | 26 | a /16 scope with 20,000 lease rows beside another of 20,000 | view, counted | the rows read |
//! | 27 | a window job without a record | view | `missing`, every other field none |
//! | 27b | a record or an adoption output that does not decode, an adoption done without output | view | one warning each; the record `missing`, `by_code` none, the rest shown |
//! | 28 | two jobs past step index 2, one before | view | `jobs_done` 2, `total`, `by_code` summed |
//! | 29 | causes absent, a position too high, not ascending, an item under no code | view | `by_code` none, `total` kept |
//! | 30 | items with a repeat and an item of two codes | `skipped_with_causes` | positions in the order of `skipped`, under each code |
//! | 31 | 20,000 lease items and 20,000 names | `skipped_with_causes`, the job record proposed, view | 20,000 positions under each code; the store's batch limit passed; `by_code` 20,000 each |

#![allow(clippy::result_large_err)]

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net};
use tenko_auth::{settings::Profile, testing::TestEnv};
use tenko_core::{
    CodedError, DelegationId, IdempotencyKey, JobId, MessageKey, MirrorId, NodeId, ObjectRef,
    PrefixId, Principal, RequestCtx, Revision, TenantId, Timestamp, UserId, VrfId,
    codec::{from_cbor, to_cbor},
    dhcp::{
        BindingState, DdnsPolicy, LeaseEventKind, Scope,
        tables::{LEASES, SCOPES},
    },
    dns::DnsName,
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    ir::{MirrorSnapshot, dhcp::IrRange},
    migrate::{
        SkippedItem, Takeover, TakeoverCounts, TakeoverId, TakeoverState, WAIT_SECS,
        jobs::TAKEOVER,
        plan::TakeoverPlan,
        run::{RunMirror, RunRecord, RunWindow, WindowMirror},
        tables::{RUN_PLANS, RUNS, TAKEOVERS},
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    config::{ConfigService, scopes::ScopeChange},
    lease::PendingChange,
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};
use tenko_jobs::{
    Clock as _, EngineConfig, Job, JobEngine, JobKind, JobSpec, JobState, MockClock, StepRecord,
    StepSpec, StepState,
    tables::{IDEMPOTENCY, JOBS},
};
use tenko_migrate::{
    mirror::{MirrorService, body, service::Decoded},
    takeover::{
        images::Writer,
        job::{self, ADOPT_SECS, Adopted, Params, TakeoverSteps, skipped_with_causes},
        silence::SILENCE_BUDGET_MAX,
        start::{
            ADOPT_WINDOW_SECS, DECIDE_SECS, Entry, START_LOCK, Started, plan_start, run_view,
            window_conflict,
        },
    },
};
use tenko_store::{
    ChangeStream, CoalescerConfig, Committed, DerivedIndex, KeyRange, Leadership, MemStore,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, TableName,
    Versioned, WatchFilter, WriteBatch, tables::AUDIT,
};

const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");
const DOMAIN: &str = "corp.example.test";
const CONFLICT: &str = "auth.conflict";
const NODE: NodeId = NodeId(1);

/// Scope `k`: `198.18.k.0/24`.
fn net(k: u16) -> Ipv4Net {
    let k = u8::try_from(k).expect("at most 256 scopes");
    Ipv4Net::new(Ipv4Addr::new(198, 18, k, 0), 24).expect("net")
}

fn secs(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).expect("time")
}

/// The code and params of a refusal.
fn refusal<T: std::fmt::Debug>(
    result: Result<T, CodedError>,
) -> (String, BTreeMap<String, String>) {
    let error = result.expect_err("refused");
    (error.code.to_string(), error.params)
}

/// The tenko-auth clock of the mirror service, reading the engine's mock clock.
#[derive(Debug)]
struct Shared(MockClock);

impl tenko_auth::clock::Clock for Shared {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

type Hook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// The engine's store: counts its proposals from 1, runs a hook before or after a numbered
/// one, fails a numbered one with no quorum before (`fail`) or after (`lost`) its commit, and
/// notes whether `START_LOCK` was held.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    proposals: AtomicUsize,
    before: Mutex<BTreeMap<usize, Hook>>,
    after: Mutex<BTreeMap<usize, Hook>>,
    fail: Mutex<BTreeSet<usize>>,
    lost: Mutex<BTreeSet<usize>>,
    locked: Mutex<Vec<bool>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[async_trait::async_trait]
impl Store for Probe {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let n = self.proposals.fetch_add(1, Ordering::SeqCst) + 1;
        lock(&self.locked).push(START_LOCK.try_lock().is_err());
        let before = lock(&self.before).remove(&n);
        if let Some(hook) = before {
            hook().await;
        }
        if lock(&self.fail).contains(&n) {
            return Err(StoreError::NoQuorum);
        }
        let result = self.inner.propose(batch).await;
        let after = lock(&self.after).remove(&n);
        if let Some(hook) = after {
            hook().await;
        }
        if lock(&self.lost).contains(&n) {
            result?;
            return Err(StoreError::NoQuorum);
        }
        result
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

/// Which mirror's snapshot holds which scope.
type Holds = fn(usize, u16) -> bool;

/// Mirrors with their pushes, the scopes' prefixes and Tenko's scopes switched off, the run
/// and its plan with the window bound and no job yet.
struct World {
    env: TestEnv,
    admin: RequestCtx,
    clock: MockClock,
    store: Arc<MemStore>,
    probe: Arc<Probe>,
    service: Arc<MirrorService>,
    engine: JobEngine,
    run: DelegationId,
    mirrors: Vec<(MirrorId, RequestCtx)>,
    sequences: Vec<AtomicU64>,
    prefixes: Vec<PrefixId>,
    scopes: u16,
    holds: Holds,
}

impl World {
    async fn new(scopes: u16, mirrors: usize, holds: Holds) -> Self {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let clock = MockClock::default();
        let store = Arc::clone(&env.store);
        let service = Arc::new(
            MirrorService::new(store.clone(), Arc::clone(&env.service))
                .with_clock(Arc::new(Shared(clock.clone()))),
        );
        let probe = Arc::new(Probe {
            inner: (*store).clone(),
            ..Probe::default()
        });
        let zones = ZoneService::with_direct_jobs(store.clone(), None, ZoneConfig::default());
        let mut writer = Writer::new(store.clone(), zones);
        writer.clock = Arc::new(clock.clone());
        let mut engine = JobEngine::with_clock(
            Arc::clone(&probe) as Arc<dyn Store>,
            EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        let held = Arc::clone(&service);
        let steps = Arc::new(TakeoverSteps {
            writer,
            newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
            check: job::check_with(
                Arc::clone(&service),
                store.clone(),
                Arc::new(|_, _| None),
                3_600,
                NODE,
            ),
            poll: Duration::from_millis(10),
        });
        for handler in steps.handlers() {
            engine.register(handler);
        }
        let mut world = Self {
            env,
            admin,
            clock,
            store,
            probe,
            service,
            engine,
            run: DelegationId::generate(),
            mirrors: Vec::new(),
            sequences: Vec::new(),
            prefixes: Vec::new(),
            scopes,
            holds,
        };
        for m in 0..mirrors {
            let created = world.create(&format!("dhcp{}", m + 1)).await;
            world.mirrors.push(created);
            world.sequences.push(AtomicU64::new(0));
        }
        world.put_scopes().await;
        for m in 0..mirrors {
            world.push(m).await;
        }
        world.write_run(world.run).await;
        world
    }

    fn cx(&self) -> RequestCtx {
        self.admin.clone().at(self.clock.now())
    }

    async fn start(&self) -> Result<Started, CodedError> {
        plan_start(&self.engine, &self.service, &self.cx(), self.run).await
    }

    async fn create(&self, server: &str) -> (MirrorId, RequestCtx) {
        let new = tenko_migrate::mirror::service::NewMirror {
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
        write(&self.store, &self.admin, put).await;
    }

    async fn put_scopes(&mut self) {
        let (tenant, vrf) = (TenantId::generate(), VrfId::generate());
        let stamp = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let mut rows = Vec::new();
        for k in 0..self.scopes {
            let id = PrefixId::generate();
            self.prefixes.push(id);
            rows.push((prefix(id, vrf, net(k), &stamp), scope(id, &stamp)));
        }
        for chunk in rows.chunks(64) {
            self.write(|batch| {
                let default = "default".to_owned();
                batch
                    .put_typed(&TENANT_NAMES, &default, &tenant)
                    .expect("tenant");
                batch
                    .put_typed(&VRF_NAMES, &(tenant, default), &vrf)
                    .expect("vrf");
                for (prefix, scope) in chunk {
                    batch
                        .put_typed(&PREFIXES, &prefix.id, prefix)
                        .expect("prefix");
                    batch
                        .put_typed(&PREFIX_CIDRS, &(vrf, prefix.cidr), &prefix.id)
                        .expect("index");
                    batch.put_typed(&SCOPES, &prefix.id, scope).expect("scope");
                }
            })
            .await;
        }
    }

    /// Mirror `m`'s push of the scopes `holds` gives it.
    async fn push(&self, m: usize) {
        let mut snapshot: MirrorSnapshot =
            body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
        let dhcp = &mut snapshot.dhcp;
        dhcp.server_options.clear();
        dhcp.policies.clear();
        dhcp.filters.clear();
        dhcp.failover.clear();
        dhcp.classes.clear();
        dhcp.superscopes.clear();
        dhcp.leases.clear();
        let template = dhcp.scopes[0].clone();
        dhcp.scopes = (0..self.scopes)
            .filter(|k| (self.holds)(m, *k))
            .map(|k| {
                let first = net(k).network().octets();
                tenko_core::ir::dhcp::IrScope {
                    cidr: net(k).into(),
                    ranges: vec![IrRange {
                        first: Ipv4Addr::new(first[0], first[1], first[2], 100).into(),
                        last: Ipv4Addr::new(first[0], first[1], first[2], 199).into(),
                    }],
                    exclusions: Vec::new(),
                    reservations: Vec::new(),
                    options: Vec::new(),
                    ..template.clone()
                }
            })
            .collect();
        snapshot.losses.entries.clear();
        snapshot.sequence = self.sequences[m].fetch_add(1, Ordering::SeqCst) + 1;
        snapshot.taken_at = self.clock.now();
        snapshot.source.server = format!("dhcp{}.{DOMAIN}", m + 1);
        let decoded = Decoded::of(snapshot).expect("decoded");
        let (id, pusher) = &self.mirrors[m];
        (self.service.push(pusher, *id, decoded, ()).await).expect("accepted");
    }

    /// Run `id` with this world's plan and its window bound to each mirror's stored push.
    async fn write_run(&self, id: DelegationId) {
        let mut plan: TakeoverPlan =
            serde_json::from_value(tenko_auth::testing::approval::plan()).expect("plan");
        plan.scopes = (0..self.scopes).map(net).collect();
        let (mut window, mut members) = (Vec::new(), Vec::new());
        for (m, (mirror, _)) in self.mirrors.iter().enumerate() {
            let hash = self
                .service
                .snapshot(*mirror)
                .await
                .expect("stored")
                .hash
                .clone();
            window.push(WindowMirror {
                mirror: *mirror,
                hash,
            });
            let server = format!("dhcp{}.{DOMAIN}", m + 1);
            members.push(RunMirror {
                server: server.parse().expect("fqdn"),
                mirror: *mirror,
            });
        }
        let record = RunRecord {
            id,
            domain: DnsName::new(DOMAIN).expect("name"),
            created_at: self.clock.now(),
            sittings: Vec::new(),
            mirrors: members,
            window: Some(RunWindow {
                started_by: "admin".to_owned(),
                started_at: self.clock.now(),
                mirrors: window,
                jobs: Vec::new(),
            }),
        };
        self.write(|batch| {
            batch.put_typed(&RUNS, &id, &record).expect("run");
            batch.put_typed(&RUN_PLANS, &id, &plan).expect("plan");
        })
        .await;
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn record(&self) -> RunRecord {
        let view = self.view().await;
        view.get_typed(&RUNS, &self.run)
            .expect("read")
            .expect("run")
            .0
    }

    async fn window_jobs(&self) -> Vec<JobId> {
        self.record().await.window.expect("window").jobs
    }

    /// Every job record, by scope.
    async fn jobs_by_scope(&self) -> BTreeMap<IpNet, Vec<JobId>> {
        let view = self.view().await;
        let mut by = BTreeMap::<IpNet, Vec<JobId>>::new();
        for (id, job, _) in view
            .scan_typed(&JOBS, KeyRange::all(), usize::MAX, false)
            .expect("jobs")
        {
            by.entry(params(&job).scope).or_default().push(id);
        }
        by
    }

    async fn set_scope(&self, k: usize, change: impl FnOnce(&mut Scope)) {
        let id = self.prefixes[k];
        let view = self.view().await;
        let (mut row, _) = view.get_typed(&SCOPES, &id).expect("read").expect("scope");
        change(&mut row);
        self.write(|batch| {
            batch.put_typed(&SCOPES, &id, &row).expect("scope");
        })
        .await;
    }

    /// A hook that changes the run row by `change` (a new revision even when unchanged).
    fn touch(&self, change: fn(&mut RunRecord)) -> Hook {
        let (store, admin, run) = (Arc::clone(&self.store), self.admin.clone(), self.run);
        Box::new(move || {
            Box::pin(async move {
                let view = store.read(ReadConsistency::Local).await.expect("view");
                let (mut record, _) = view.get_typed(&RUNS, &run).expect("read").expect("run");
                change(&mut record);
                write(&store, &admin, |batch| {
                    batch.put_typed(&RUNS, &run, &record).expect("run");
                })
                .await;
            })
        })
    }

    fn before(&self, n: usize, hook: Hook) {
        lock(&self.probe.before).insert(n, hook);
    }

    async fn takeover_row(&self, k: usize, state: TakeoverState) {
        let row = takeover(
            JobId::generate(),
            net(u16::try_from(k).expect("k")),
            state,
            None,
        );
        self.write(|batch| {
            batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
        })
        .await;
    }
}

async fn write(store: &MemStore, by: &RequestCtx, put: impl FnOnce(&mut WriteBatch)) {
    let mut batch = WriteBatch::for_request(by);
    put(&mut batch);
    store.propose(batch).await.expect("written");
}

fn prefix(id: PrefixId, vrf: VrfId, cidr: Ipv4Net, stamp: &Stamp) -> Prefix {
    Prefix {
        id,
        vrf,
        cidr: cidr.into(),
        role: PrefixRole::Network,
        status: Status::Active,
        vlan: None,
        site: None,
        alarm: None,
        alloc: AllocPolicy::Lowest,
        dns_reverse: None,
        meta: Meta::new(stamp.clone()),
    }
}

fn scope(id: PrefixId, stamp: &Stamp) -> Scope {
    Scope {
        prefix: id,
        enabled: false,
        lease: None,
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy {
            enabled: true,
            ..DdnsPolicy::default()
        },
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: stamp.clone(),
        updated: stamp.clone(),
    }
}

fn takeover(
    job: JobId,
    scope: Ipv4Net,
    state: TakeoverState,
    committed_at: Option<Timestamp>,
) -> Takeover {
    Takeover {
        id: TakeoverId::for_job(job),
        mirror: MirrorId::generate(),
        scope: scope.into(),
        sequence: 1,
        state,
        counts: TakeoverCounts {
            leases_adopted: 7,
            ..TakeoverCounts::default()
        },
        partner: None,
        job,
        at: Timestamp::UNIX_EPOCH,
        by: UserId::generate(),
        run: None,
        silencing_at: None,
        restore: BTreeMap::new(),
        committed_at,
        final_seq: BTreeMap::new(),
    }
}

fn params(job: &Job) -> Params {
    from_cbor(&job.spec.steps[0].params.0).expect("params")
}

fn all(_: usize, _: u16) -> bool {
    true
}

// ---------------------------------------------------------------------------------------
// The start.

/// One job per scope, listed in plan order in the run row, one submit audit each.
#[tokio::test]
async fn a_start_submits_one_job_per_scope_listed_in_the_run_row() {
    let world = World::new(3, 1, all).await;
    let started = world.start().await.expect("started");
    assert_eq!(started.submitted, 3, "202: jobs were submitted");
    let scopes: Vec<IpNet> = started.jobs.iter().map(|entry| entry.scope).collect();
    assert_eq!(
        scopes,
        (0..3).map(|k| IpNet::V4(net(k))).collect::<Vec<_>>()
    );
    let listed: Vec<JobId> = started.jobs.iter().map(|entry| entry.job).collect();
    assert_eq!(
        world.window_jobs().await,
        listed,
        "the run row lists every job"
    );
    let by = world.jobs_by_scope().await;
    assert!(
        by.values().all(|jobs| jobs.len() == 1) && by.len() == 3,
        "{by:?}"
    );
    let view = world.view().await;
    let audits = (view
        .scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
        .expect("audit"))
    .into_iter()
    .filter(|(_, record, _)| record.draft.action.as_str() == "jobs.job.submit")
    .count();
    assert_eq!(audits, 3);
}

/// A start of a window whose scopes all have a job submits nothing; a canceled job is
/// never started again.
#[tokio::test]
async fn a_repeated_start_answers_the_recorded_jobs_and_starts_none_again() {
    let world = World::new(2, 1, all).await;
    let first = world.start().await.expect("started");
    world
        .engine
        .cancel(first.jobs[0].job, &world.cx())
        .await
        .expect("canceled");
    let again = world.start().await.expect("answered");
    assert_eq!(again.submitted, 0, "200: nothing submitted");
    assert_eq!(again.jobs, first.jobs);
    assert_eq!(
        world.probe.proposals.load(Ordering::SeqCst),
        3,
        "two submits and the cancel"
    );
}

/// The job's timeout is the sum of the public constants.
#[tokio::test]
async fn a_started_job_times_out_after_the_window_s_whole_span() {
    let world = World::new(1, 1, all).await;
    let started = world.start().await.expect("started");
    let job = world.engine.job(started.jobs[0].job).await.expect("job");
    let sum =
        u64::from(WAIT_SECS) + ADOPT_SECS + ADOPT_WINDOW_SECS + DECIDE_SECS + SILENCE_BUDGET_MAX;
    assert_eq!(job.spec.timeout, Duration::from_secs(sum));
}

/// The first window mirror that holds the scope; `starts` from each mirror's newest push.
#[tokio::test]
async fn a_job_names_the_first_window_mirror_that_holds_its_scope() {
    let world = World::new(2, 2, |m, k| m == 1 || k == 1).await;
    world.push(1).await;
    world.write_run(world.run).await;
    let started = world.start().await.expect("started");
    let (first, second) = (world.mirrors[0].0, world.mirrors[1].0);
    let mut seen = Vec::new();
    for entry in &started.jobs {
        let job = world.engine.job(entry.job).await.expect("job");
        let params = params(&job);
        assert_eq!(params.starts, BTreeMap::from([(first, 1), (second, 2)]));
        seen.push(params.mirror);
    }
    assert_eq!(
        seen,
        vec![second, first],
        "scope 0 only in the second, scope 1 in both"
    );
}

/// No window mirror holds the scope.
#[tokio::test]
async fn a_scope_no_window_mirror_holds_is_refused() {
    let world = World::new(2, 2, |_, k| k != 1).await;
    let (code, params) = refusal(world.start().await);
    assert_eq!(code, "migrate.mirror.scope_not_found");
    assert_eq!(params.get("mirror"), Some(&world.mirrors[0].0.to_string()));
    assert_eq!(params.get("scope"), Some(&net(1).to_string()));
    assert_eq!(
        world.probe.proposals.load(Ordering::SeqCst),
        0,
        "nothing submitted"
    );
}

/// The window rule's refusal passes through.
#[tokio::test]
async fn a_window_without_a_push_held_here_is_refused() {
    let world = World::new(1, 1, all).await;
    let cold = Arc::new(MirrorService::new(
        world.store.clone(),
        Arc::clone(&world.env.service),
    ));
    let (code, _) = refusal(plan_start(&world.engine, &cold, &world.cx(), world.run).await);
    assert_eq!(code, "migrate.takeover.not_fresh");
    assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 0);
}

/// The node's gate is asked once, under `START_LOCK`, in the view that shows a scope left to
/// start; its refusal passes through as it is and nothing is submitted.
#[tokio::test]
async fn the_start_gate_is_asked_under_the_start_lock_and_its_refusal_submits_nothing() {
    let world = World::new(1, 1, all).await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&asked);
    let gated = Arc::new(
        MirrorService::new(world.store.clone(), Arc::clone(&world.env.service)).with_start_gate(
            Arc::new(move |_| {
                lock(&noted).push(START_LOCK.try_lock().is_err());
                Err(
                    CodedError::new("migrate.takeover.running", 409, "the node says no")
                        .with_param("reason", "module"),
                )
            }),
        ),
    );
    let (code, params) = refusal(plan_start(&world.engine, &gated, &world.cx(), world.run).await);
    assert_eq!(code, "migrate.takeover.running");
    assert_eq!(params.get("reason").map(String::as_str), Some("module"));
    assert_eq!(*lock(&asked), vec![true]);
    assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 0);
    assert_eq!(world.window_jobs().await, Vec::<JobId>::new());
}

/// The gate judges a start only while a scope is left to start: a plan without a scope and a
/// window whose scopes all have a job are answered without it, also on a node that would
/// refuse. With one scope of two left it refuses, and nothing more is submitted.
#[tokio::test]
async fn the_start_gate_is_asked_only_while_a_scope_is_left_to_start() {
    for (scopes, failed, questions) in [(0, None, 0), (2, None, 0), (2, Some(2), 1)] {
        let world = World::new(scopes, 1, all).await;
        lock(&world.probe.fail).extend(failed);
        let first = world.start().await;
        assert_eq!(first.is_err(), failed.is_some(), "{first:?}");
        let jobs = world.window_jobs().await;
        assert_eq!(jobs.len(), usize::from(scopes) - failed.iter().count());
        let submits = world.probe.proposals.load(Ordering::SeqCst);

        let asked = Arc::new(AtomicUsize::new(0));
        let noted = Arc::clone(&asked);
        let gated = Arc::new(
            MirrorService::new(world.store.clone(), Arc::clone(&world.env.service))
                .with_start_gate(Arc::new(move |_| {
                    noted.fetch_add(1, Ordering::SeqCst);
                    let detail = "the node says no";
                    Err(CodedError::new("migrate.takeover.running", 409, detail))
                })),
        );
        let again = plan_start(&world.engine, &gated, &world.cx(), world.run).await;
        if questions == 0 {
            let again = again.expect("answered");
            let listed: Vec<JobId> = again.jobs.iter().map(|entry| entry.job).collect();
            assert_eq!((again.submitted, &listed), (0, &jobs), "{scopes} scopes");
        } else {
            assert_eq!(refusal(again).0, "migrate.takeover.running");
        }
        assert_eq!(asked.load(Ordering::SeqCst), questions, "{scopes} scopes");
        assert_eq!(world.probe.proposals.load(Ordering::SeqCst), submits);
        assert_eq!(world.window_jobs().await, jobs);
    }
}

/// A start whose submit loses reads the run again and does not ask the gate again.
#[tokio::test]
async fn a_start_that_reads_the_run_again_asks_the_start_gate_once() {
    let mut world = World::new(1, 1, all).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let noted = Arc::clone(&asked);
    world.service = Arc::new(
        MirrorService::new(world.store.clone(), Arc::clone(&world.env.service))
            .with_clock(Arc::new(Shared(world.clock.clone())))
            .with_start_gate(Arc::new(move |_| {
                noted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })),
    );
    world.push(0).await;
    world.before(1, world.touch(|_| {}));
    assert_eq!(world.start().await.expect("started").submitted, 1);
    assert_eq!(
        world.probe.proposals.load(Ordering::SeqCst),
        2,
        "the first submit lost"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A second run's start after the first sees the first's open job.
#[tokio::test]
async fn an_open_job_of_another_run_on_the_scope_refuses_the_start() {
    let world = World::new(1, 1, all).await;
    let other = DelegationId::generate();
    world.write_run(other).await;
    let first = plan_start(&world.engine, &world.service, &world.cx(), other)
        .await
        .expect("started");
    let (code, params) = refusal(world.start().await);
    assert_eq!(code, "migrate.takeover.running");
    assert_eq!(params.get("reason").map(String::as_str), Some("job"));
    assert_eq!(params.get("job"), Some(&first.jobs[0].job.to_string()));
    assert_eq!(params.get("scope"), Some(&net(0).to_string()));
}

/// `silencing` and `done` refuse, `reverted` starts.
#[tokio::test]
async fn a_governing_row_silencing_or_done_refuses_and_reverted_starts() {
    for (state, reason) in [
        (TakeoverState::Silencing, Some("silencing")),
        (TakeoverState::Done, Some("done")),
        (TakeoverState::Reverted, None),
    ] {
        let world = World::new(1, 1, all).await;
        world.takeover_row(0, state).await;
        let result = world.start().await;
        match reason {
            Some(reason) => {
                let (code, params) = refusal(result);
                assert_eq!(code, "migrate.takeover.running", "{state:?}");
                assert_eq!(params.get("reason").map(String::as_str), Some(reason));
                assert!(!params.contains_key("job"));
            }
            None => assert_eq!(result.expect("started").submitted, 1),
        }
    }
}

/// The window's own open job is no conflict of `window_conflict`; outside `own_jobs` it is.
#[tokio::test]
async fn the_window_s_own_open_job_is_no_conflict() {
    let world = World::new(1, 1, all).await;
    let started = world.start().await.expect("started");
    let view = world.view().await;
    let scope = (world.prefixes[0], IpNet::V4(net(0)));
    let own = [started.jobs[0].job];
    assert_eq!(
        window_conflict(view.as_ref(), scope, &own).expect("read"),
        None
    );
    let found = window_conflict(view.as_ref(), scope, &[])
        .expect("read")
        .expect("a conflict");
    assert_eq!((found.reason, found.job), ("job", Some(own[0])));
}

/// No Tenko scope; Tenko's scope switched on.
#[tokio::test]
async fn a_missing_or_enabled_tenko_scope_is_refused() {
    let world = World::new(1, 1, all).await;
    world.set_scope(0, |scope| scope.enabled = true).await;
    let (code, params) = refusal(world.start().await);
    assert_eq!(code, "migrate.takeover.scope_enabled");
    assert_eq!(params.get("scope"), Some(&net(0).to_string()));
    let id = world.prefixes[0];
    world
        .write(|batch| {
            batch.delete(SCOPES.name().clone(), SCOPES.key(&id));
        })
        .await;
    let (code, params) = refusal(world.start().await);
    assert_eq!(code, "dhcp.scope.not_found");
    assert_eq!(params.get("prefix"), Some(&net(0).to_string()));
    assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 0);
}

/// Row 8b: a scope of another VRF switched on at, around or inside scope 0 answers its
/// addresses: the start is refused as for Tenko's own scope, naming no other network; the
/// same scope off, or its prefix deleted, refuses nothing.
#[tokio::test]
async fn a_scope_of_another_vrf_answering_the_network_refuses_the_start() {
    let n = net(0);
    let around = Ipv4Net::new(n.network(), 23).expect("net");
    let inner = Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 128), 25).expect("net");
    for other in [around, n, inner] {
        let world = World::new(1, 1, all).await;
        let stamp = Stamp::new(world.clock.now(), world.admin.principal.clone());
        let id = PrefixId::generate();
        let row = prefix(id, VrfId::generate(), other, &stamp);
        let on = Scope {
            enabled: true,
            ..scope(id, &stamp)
        };
        world
            .write(|batch| {
                batch.put_typed(&PREFIXES, &id, &row).expect("prefix");
                batch.put_typed(&SCOPES, &id, &on).expect("scope");
            })
            .await;
        let error = world.start().await.expect_err("on");
        assert_eq!(
            error.code.as_ref(),
            "migrate.takeover.scope_enabled",
            "{other}"
        );
        assert_eq!(error.params.get("scope"), Some(&n.to_string()), "{other}");
        assert_eq!(error.params.len(), 1, "{other}: {:?}", error.params);
        if other != n {
            assert!(
                !error.detail.contains(&other.to_string()),
                "{}",
                error.detail
            );
        }
        assert!(
            error.detail.contains("GET /api/v1/dhcp/scopes "),
            "{}",
            error.detail
        );
        assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 0, "{other}");
        // Off, then on with its prefix deleted: not served.
        world
            .write(|batch| {
                batch
                    .put_typed(&SCOPES, &id, &scope(id, &stamp))
                    .expect("scope");
            })
            .await;
        let mut gone = row.clone();
        gone.meta.deleted = Some(stamp.clone());
        let world2 = World::new(1, 1, all).await;
        world2
            .write(|batch| {
                batch.put_typed(&PREFIXES, &id, &gone).expect("prefix");
                batch.put_typed(&SCOPES, &id, &on).expect("scope");
            })
            .await;
        for (what, w) in [("off", &world), ("deleted", &world2)] {
            let started = w
                .start()
                .await
                .unwrap_or_else(|e| panic!("{other} {what}: {e:?}"));
            assert_eq!(started.submitted, 1, "{other} {what}");
        }
    }
}

/// The request's idempotency key does not reach the submits.
#[tokio::test]
async fn a_start_with_an_idempotency_key_writes_no_idempotency_row() {
    let world = World::new(2, 1, all).await;
    let mut cx = world.cx();
    cx.idempotency = Some(IdempotencyKey::new("start-1").expect("key"));
    let started = plan_start(&world.engine, &world.service, &cx, world.run)
        .await
        .expect("started");
    assert_eq!(started.submitted, 2);
    let view = world.view().await;
    let rows = view.scan_typed(&IDEMPOTENCY, KeyRange::all(), 1, false);
    assert_eq!(rows.expect("read").len(), 0, "no idempotency row");
}

/// Each submit expects the scope row's revision of the precheck: a switch-on after
/// it loses the submit, and the next round refuses the scope.
#[tokio::test]
async fn a_scope_switched_on_after_the_precheck_is_not_started() {
    let world = World::new(1, 1, all).await;
    let (store, admin, id) = (
        Arc::clone(&world.store),
        world.admin.clone(),
        world.prefixes[0],
    );
    world.before(
        1,
        Box::new(move || {
            Box::pin(async move {
                let view = store.read(ReadConsistency::Local).await.expect("view");
                let (mut row, _) = view.get_typed(&SCOPES, &id).expect("read").expect("scope");
                row.enabled = true;
                write(&store, &admin, |batch| {
                    batch.put_typed(&SCOPES, &id, &row).expect("scope");
                })
                .await;
            })
        }),
    );
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, "migrate.takeover.scope_enabled");
    assert!(world.jobs_by_scope().await.is_empty(), "no job");
}

/// The start writes the scope row again, so a person's enable through `update_scope` that
/// read the scope before the start and proposes after it loses on the scope's revision; read
/// again, the start's job holds the scope, and the scope stays off.
#[tokio::test]
async fn a_stale_enable_after_the_start_is_refused() {
    let world = World::new(1, 1, all).await;
    let held = Arc::new(Probe {
        inner: (*world.store).clone(),
        ..Probe::default()
    });
    let (engine, service, cx, run) = (
        world.engine.clone(),
        Arc::clone(&world.service),
        world.cx(),
        world.run,
    );
    lock(&held.before).insert(
        1,
        Box::new(move || {
            Box::pin(async move {
                plan_start(&engine, &service, &cx, run)
                    .await
                    .expect("started");
            })
        }),
    );
    let config = ConfigService::with_direct_jobs(Arc::clone(&held) as Arc<dyn Store>);
    let enable = ScopeChange {
        enabled: Some(true),
        ..ScopeChange::default()
    };
    let refused = config
        .update_scope(&world.admin, world.prefixes[0], enable, None, true)
        .await
        .expect_err("refused");
    assert_eq!(refused.coded().code, "migrate.takeover.running");
    assert_eq!(
        world.window_jobs().await.len(),
        1,
        "the start went in first"
    );
    let view = world.view().await;
    let (now, _) = (view.get_typed(&SCOPES, &world.prefixes[0]))
        .expect("read")
        .expect("scope");
    assert!(!now.enabled, "the scope stays off");
}

/// The store commits a submit but answers an error: the start fails, and a start again
/// finds that job listed and starts only the rest.
#[tokio::test]
async fn a_submit_committed_behind_an_error_is_found_by_the_next_start() {
    let world = World::new(2, 1, all).await;
    lock(&world.probe.lost).insert(1);
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, "sys.store.no_quorum");
    let listed = world.window_jobs().await;
    assert_eq!(listed.len(), 1, "committed and listed");
    let started = world.start().await.expect("started");
    assert_eq!((started.submitted, started.jobs.len()), (1, 2));
    assert_eq!(started.jobs[0].job, listed[0]);
    let by = world.jobs_by_scope().await;
    assert!(
        by.len() == 2 && by.values().all(|jobs| jobs.len() == 1),
        "{by:?}"
    );
}

/// A window job without a record, or whose record does not decode: the start refuses and
/// submits nothing, since a guess could start a scope twice.
#[tokio::test]
async fn a_window_job_without_a_readable_record_refuses_the_start() {
    for garbled in [false, true] {
        let world = World::new(2, 1, all).await;
        let lost = JobId::generate();
        let mut record = world.record().await;
        record.window.as_mut().expect("window").jobs.push(lost);
        world
            .write(|batch| {
                batch.put_typed(&RUNS, &world.run, &record).expect("run");
                if garbled {
                    batch.put(JOBS.name().clone(), JOBS.key(&lost), vec![0xff, 0x00]);
                }
            })
            .await;
        let (code, params) = refusal(world.start().await);
        assert_eq!(code, "migrate.takeover.state", "garbled {garbled}");
        assert_eq!(params.get("reason").map(String::as_str), Some("missing"));
        assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 0);
    }
}

/// The window replaced after the first submit stops the start.
#[tokio::test]
async fn a_window_replaced_during_the_start_stops_it() {
    let world = World::new(3, 1, all).await;
    let replace = world.touch(|record| {
        let window = record.window.as_mut().expect("window");
        window.started_at = secs(window.started_at, 1);
    });
    lock(&world.probe.after).insert(1, replace);
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, CONFLICT);
    assert_eq!(
        world.probe.proposals.load(Ordering::SeqCst),
        1,
        "nothing more submitted"
    );
    assert_eq!(
        world.window_jobs().await.len(),
        1,
        "the first job stays listed"
    );
}

/// Two lost rounds, then every scope gets its one job.
#[tokio::test]
async fn two_lost_submits_are_retried_and_each_scope_gets_one_job() {
    let world = World::new(3, 1, all).await;
    world.before(2, world.touch(|_| {}));
    world.before(3, world.touch(|_| {}));
    let started = world.start().await.expect("started");
    assert_eq!(started.submitted, 3);
    let by = world.jobs_by_scope().await;
    assert!(
        by.len() == 3 && by.values().all(|jobs| jobs.len() == 1),
        "{by:?}"
    );
    assert_eq!(world.window_jobs().await.len(), 3);
}

/// The third lost round refuses; the jobs already submitted stay listed.
#[tokio::test]
async fn a_third_lost_submit_refuses_the_start() {
    let world = World::new(3, 1, all).await;
    for n in 2..=4 {
        world.before(n, world.touch(|_| {}));
    }
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, CONFLICT);
    assert_eq!(world.window_jobs().await.len(), 1);
    assert_eq!(world.jobs_by_scope().await.len(), 1);
}

/// Every submit of a start runs under `START_LOCK`.
#[tokio::test]
async fn every_submit_runs_under_the_start_lock() {
    let world = World::new(2, 1, all).await;
    world.start().await.expect("started");
    assert_eq!(*lock(&world.probe.locked), vec![true, true]);
}

/// A failed submit between two scopes; the start again converges.
#[tokio::test]
async fn a_start_again_after_a_failed_submit_gives_each_scope_one_job() {
    let world = World::new(3, 1, all).await;
    lock(&world.probe.fail).insert(2);
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, "sys.store.no_quorum");
    assert_eq!(world.window_jobs().await.len(), 1);
    let started = world.start().await.expect("started");
    assert_eq!((started.submitted, started.jobs.len()), (2, 3));
    let by = world.jobs_by_scope().await;
    assert!(
        by.len() == 3 && by.values().all(|jobs| jobs.len() == 1),
        "{by:?}"
    );
}

/// A run closed before the first submit: the start writes nothing back.
#[tokio::test]
async fn a_run_closed_during_the_start_gets_no_job() {
    let world = World::new(2, 1, all).await;
    let (store, admin, run) = (Arc::clone(&world.store), world.admin.clone(), world.run);
    world.before(
        1,
        Box::new(move || {
            Box::pin(async move {
                write(&store, &admin, |batch| {
                    batch.delete(RUNS.name().clone(), RUNS.key(&run));
                })
                .await;
            })
        }),
    );
    let (code, _) = refusal(world.start().await);
    assert_eq!(code, "migrate.run.not_found");
    let view = world.view().await;
    assert!(
        view.get_typed(&RUNS, &run).expect("read").is_none(),
        "no run row again"
    );
    assert!(world.jobs_by_scope().await.is_empty());
}

/// 256 scopes, 256 batches.
#[tokio::test]
async fn a_window_of_256_scopes_starts_in_256_batches() {
    let world = World::new(256, 1, all).await;
    let started = world.start().await.expect("started");
    assert_eq!((started.submitted, started.jobs.len()), (256, 256));
    assert_eq!(world.probe.proposals.load(Ordering::SeqCst), 256);
}

// ---------------------------------------------------------------------------------------
// The run's view and the causes of skipped items.

/// Before a start, and a started job.
#[tokio::test]
async fn the_view_of_a_started_job_before_it_runs() {
    let world = World::new(1, 1, all).await;
    let mut record = world.record().await;
    let empty = run_view(
        world.view().await.as_ref(),
        &RunRecord {
            window: None,
            ..record.clone()
        },
        NODE,
    )
    .expect("view");
    assert!(empty.takeover.is_empty() && empty.skipped.is_none());
    let started = world.start().await.expect("started");
    record = world.record().await;
    let view = run_view(world.view().await.as_ref(), &record, NODE).expect("view");
    let entry = &view.takeover[0];
    assert_eq!(
        (entry.job, entry.scope),
        (started.jobs[0].job, Some(IpNet::V4(net(0))))
    );
    assert_eq!(
        (entry.state, entry.step, entry.cancel_requested),
        (Some(JobState::Queued), Some(0), Some(false))
    );
    assert_eq!(
        (entry.deadline, entry.row_state, entry.scope_enabled),
        (None, None, Some(false))
    );
    assert_eq!((entry.error_code.as_ref(), entry.answered_at), (None, None));
    assert!(view.skipped.is_none());
}

const AT: Timestamp = Timestamp::UNIX_EPOCH;

/// A takeover job record of `scope` on `prefix` in `state`, its steps in `steps`.
fn job_record(
    id: JobId,
    scope: Ipv4Net,
    prefix: PrefixId,
    state: JobState,
    steps: [StepState; 4],
) -> Job {
    let params = Params {
        run: DelegationId::generate(),
        mirror: MirrorId::generate(),
        scope: scope.into(),
        starts: BTreeMap::new(),
    };
    let encoded = HexBytes(to_cbor(&params).expect("params").to_vec());
    let kinds = [
        job::CHECK,
        job::PUSH,
        job::ADOPT,
        tenko_jobs::TAKEOVER_SILENCE,
    ];
    Job {
        id,
        spec: JobSpec {
            kind: JobKind::from_static(TAKEOVER),
            title: MessageKey::from_static("jobs.title.migrate.takeover"),
            targets: vec![ObjectRef::from(prefix)],
            steps: (kinds.iter())
                .map(|kind| StepSpec {
                    kind: kind.clone(),
                    params: encoded.clone(),
                    timeout: None,
                })
                .collect(),
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        },
        state,
        steps: (kinds.into_iter().zip(steps).zip(0..))
            .map(|((kind, state), index)| StepRecord {
                index,
                kind,
                state,
                attempts: 0,
                started: None,
                finished: None,
                output: None,
            })
            .collect(),
        created: Stamp::new(AT, Principal::system(tenko_core::SystemComponent::Jobs)),
        started: None,
        runner: None,
        revision: Revision::default(),
        cancel_requested: None,
        error: None,
        finished: None,
    }
}

/// A store with the prefixes and scopes of `cidrs` in one VRF, switched off.
struct Rows {
    store: MemStore,
    vrf: VrfId,
    prefixes: Vec<PrefixId>,
}

impl Rows {
    async fn new(cidrs: &[Ipv4Net]) -> Self {
        let (store, vrf) = (MemStore::default(), VrfId::generate());
        let stamp = Stamp::new(AT, Principal::system(tenko_core::SystemComponent::Jobs));
        let prefixes: Vec<PrefixId> = cidrs.iter().map(|_| PrefixId::generate()).collect();
        let rows = Self {
            store,
            vrf,
            prefixes,
        };
        rows.put(|batch| {
            for (id, cidr) in rows.prefixes.iter().zip(cidrs) {
                batch
                    .put_typed(&PREFIXES, id, &prefix(*id, vrf, *cidr, &stamp))
                    .expect("prefix");
                batch
                    .put_typed(&SCOPES, id, &scope(*id, &stamp))
                    .expect("scope");
            }
        })
        .await;
        rows
    }

    async fn put(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::new(Principal::system(tenko_core::SystemComponent::Jobs), AT);
        put(&mut batch);
        self.store.propose(batch).await.expect("written");
    }

    async fn jobs(&self, jobs: &[Job]) -> RunRecord {
        self.put(|batch| {
            for job in jobs {
                batch.put_typed(&JOBS, &job.id, job).expect("job");
            }
        })
        .await;
        RunRecord {
            id: DelegationId::generate(),
            domain: DnsName::new(DOMAIN).expect("name"),
            created_at: AT,
            sittings: Vec::new(),
            mirrors: Vec::new(),
            window: Some(RunWindow {
                started_by: "admin".to_owned(),
                started_at: AT,
                mirrors: Vec::new(),
                jobs: jobs.iter().map(|job| job.id).collect(),
            }),
        }
    }

    async fn view(&self, record: &RunRecord) -> tenko_migrate::takeover::start::RunTakeover {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        run_view(view.as_ref(), record, NODE).expect("the run's view")
    }
}

fn manual() -> StepState {
    StepState::WaitingForManual {
        task: tenko_jobs::ManualTask {
            instruction: MessageKey::from_static("jobs.title.migrate.takeover"),
            args: BTreeMap::new(),
            undo: None,
        },
        deadline: None,
    }
}

/// `step`, `deadline`, the row and its counts, a scope row gone.
#[tokio::test]
async fn the_view_shows_the_first_step_not_done_until_the_job_is_final() {
    use StepState::{Compensated, Done, Pending, Running};
    let rows = Rows::new(&[net(0), net(1), net(2)]).await;
    let mut adopting = job_record(
        JobId::generate(),
        net(0),
        rows.prefixes[0],
        JobState::Running,
        [Done, Done, Running, Pending],
    );
    adopting.steps[0].started = Some(AT);
    let waiting = job_record(
        JobId::generate(),
        net(1),
        rows.prefixes[1],
        JobState::Waiting,
        [Done, Done, Done, manual()],
    );
    let rolled = job_record(
        JobId::generate(),
        net(2),
        rows.prefixes[2],
        JobState::RolledBack,
        [Compensated, Done, Done, Pending],
    );
    let row = takeover(waiting.id, net(1), TakeoverState::Silencing, None);
    let gone = rows.prefixes[2];
    rows.put(|batch| {
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
        batch.delete(SCOPES.name().clone(), SCOPES.key(&gone));
    })
    .await;
    let record = rows.jobs(&[adopting, waiting, rolled]).await;
    let view = rows.view(&record).await;
    let steps: Vec<Option<u16>> = view.takeover.iter().map(|entry| entry.step).collect();
    assert_eq!(steps, vec![Some(2), Some(3), None]);
    assert_eq!(view.takeover[0].deadline, Some(secs(AT, 3_600)));
    assert_eq!(view.takeover[1].deadline, None, "no first step start");
    assert_eq!(view.takeover[1].row_state, Some(TakeoverState::Silencing));
    assert_eq!(
        view.takeover[1].counts.map(|counts| counts.leases_adopted),
        Some(7)
    );
    assert_eq!(view.takeover[0].row_state, None);
    let enabled: Vec<Option<bool>> = view
        .takeover
        .iter()
        .map(|entry| entry.scope_enabled)
        .collect();
    assert_eq!(enabled, vec![Some(false), Some(false), None]);
}

/// A window job without a record.
#[tokio::test]
async fn a_window_job_without_a_record_is_shown_missing() {
    let rows = Rows::new(&[]).await;
    let mut record = rows.jobs(&[]).await;
    let id = JobId::generate();
    record.window.as_mut().expect("window").jobs.push(id);
    let view = rows.view(&record).await;
    assert_missing(&view.takeover[0], id);
}

/// `entry` is `missing` with `job` set and every other field none.
fn assert_missing(entry: &Entry, job: JobId) {
    let entry = serde_json::to_value(entry).expect("json");
    assert_eq!(entry["state"], "missing");
    assert_eq!(entry["job"], job.to_string());
    let others = entry
        .as_object()
        .expect("object")
        .iter()
        .filter(|(key, _)| !["state", "job"].contains(&key.as_str()));
    assert!(others.clone().all(|(_, value)| value.is_null()), "{entry}");
}

/// The warnings `run` logs on this thread.
fn warnings<T>(run: impl FnOnce() -> T) -> (T, usize) {
    struct Count(AtomicUsize);
    impl tracing::Subscriber for Count {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let dispatch = tracing::Dispatch::new(Count(AtomicUsize::new(0)));
    let out = tracing::dispatcher::with_default(&dispatch, run);
    let count = dispatch.downcast_ref::<Count>().expect("the counter");
    (out, count.0.load(Ordering::SeqCst))
}

/// A job record and adoption outputs that do not decode, and an adoption done without an
/// output: each is one warning; the record's entry is `missing`, `by_code` none, and the
/// rest of the view stands.
#[tokio::test]
async fn an_unreadable_record_or_output_shows_missing_with_a_warning() {
    let rows = Rows::new(&[net(0), net(1), net(2)]).await;
    let good = output(&[item("192.0.2.1", "migrate.skip.lease")]);
    let mut garbled = adopted_job(&rows, 1, &good);
    garbled.steps[2].output = Some(HexBytes(vec![0xff, 0x00]));
    let mut bare = adopted_job(&rows, 2, &good);
    bare.steps[2].output = None;
    let mut record = rows
        .jobs(&[adopted_job(&rows, 0, &good), garbled, bare])
        .await;
    let broken = JobId::generate();
    rows.put(|batch| {
        batch.put(JOBS.name().clone(), JOBS.key(&broken), vec![0xff, 0x00]);
    })
    .await;
    record.window.as_mut().expect("window").jobs.push(broken);
    let view = rows.store.read(ReadConsistency::Local).await.expect("view");
    let (shown, warned) = warnings(|| run_view(view.as_ref(), &record, NODE));
    let shown = shown.expect("the view stands");
    assert_eq!(warned, 3);
    assert_eq!(shown.takeover[1].state, Some(JobState::Waiting));
    assert_missing(&shown.takeover[3], broken);
    let skipped = shown.skipped.expect("past step index 2");
    assert_eq!((skipped.jobs_done, skipped.by_code), (3, None));
    assert_eq!(skipped.total, 1, "the items of the readable output");
}

/// The lease row of `addr` in scope `k` as the DHCP engine's change `kind` builds it
/// (`PendingChange`, as its grant, release and decline do; the packet path is not run),
/// written by `node` at `cltt`.
fn lease_row(
    rows: &Rows,
    k: usize,
    addr: Ipv4Addr,
    node: NodeId,
    (cltt, kind): (Timestamp, LeaseEventKind),
) -> (bytes::Bytes, Vec<u8>) {
    let octets = addr.octets();
    let (htype, chaddr, state, ends) = match kind {
        LeaseEventKind::Released => (1, &octets[..], BindingState::Released, cltt),
        LeaseEventKind::Declined => (0, &[][..], BindingState::Abandoned, secs(cltt, 3_600)),
        _ => (1, &octets[..], BindingState::Active, secs(cltt, 3_600)),
    };
    let change = PendingChange::new(
        kind,
        rows.vrf,
        rows.prefixes[k],
        addr,
        htype,
        chaddr,
        None,
        state,
        cltt,
        ends,
    );
    let row = change.to_lease(node, None);
    (
        LEASES.key(&(rows.vrf, addr)),
        to_cbor(&row).expect("lease").to_vec(),
    )
}

/// The greatest `cltt` of an `Active` row this node wrote in the scope later than the commit
/// + 60 s; a RELEASE and a DECLINE later still are no answer; no `committed_at`, no answer.
#[tokio::test]
async fn answered_at_is_this_node_s_newest_answer_after_the_commit() {
    use LeaseEventKind::{Declined, Granted, Released};
    use StepState::Done;
    let rows = Rows::new(&[net(0), net(1)]).await;
    let committed = secs(AT, 1_000);
    let done = job_record(
        JobId::generate(),
        net(0),
        rows.prefixes[0],
        JobState::Succeeded,
        [Done, Done, Done, Done],
    );
    let row = takeover(done.id, net(0), TakeoverState::Done, Some(committed));
    let at = |host: u8| Ipv4Addr::new(198, 18, 0, host);
    let after = |s: u64| secs(committed, s);
    let leases = [
        lease_row(&rows, 0, at(10), NODE, (after(60), Granted)),
        lease_row(&rows, 0, at(11), NODE, (after(61), Granted)),
        lease_row(&rows, 0, at(12), NodeId(2), (after(500), Granted)),
        lease_row(&rows, 0, at(13), NODE, (after(600), Released)),
        lease_row(&rows, 0, at(14), NODE, (after(700), Declined)),
        lease_row(
            &rows,
            1,
            Ipv4Addr::new(198, 18, 1, 10),
            NODE,
            (after(900), Granted),
        ),
    ];
    let record = rows.jobs(std::slice::from_ref(&done)).await;
    let before = rows.view(&record).await;
    assert_eq!(before.takeover[0].answered_at, None, "no row yet");
    rows.put(|batch| {
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
        for (key, value) in leases {
            batch.put(LEASES.name().clone(), key, value);
        }
    })
    .await;
    let view = rows.view(&record).await;
    assert_eq!(view.takeover[0].answered_at, Some(secs(committed, 61)));
    let unknown = takeover(done.id, net(0), TakeoverState::Done, None);
    rows.put(|batch| {
        batch
            .put_typed(&TAKEOVERS, &unknown.id, &unknown)
            .expect("row");
    })
    .await;
    assert_eq!(
        rows.view(&record).await.takeover[0].answered_at,
        None,
        "no commit time"
    );
    let silencing = takeover(done.id, net(0), TakeoverState::Silencing, Some(committed));
    rows.put(|batch| {
        batch
            .put_typed(&TAKEOVERS, &silencing.id, &silencing)
            .expect("row");
    })
    .await;
    assert_eq!(
        rows.view(&record).await.takeover[0].answered_at,
        None,
        "only a done row"
    );
}

/// A view that counts the rows it reads.
struct Counted {
    inner: Arc<dyn ReadView>,
    rows: AtomicUsize,
}

impl ReadView for Counted {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }

    fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError> {
        self.rows.fetch_add(1, Ordering::SeqCst);
        self.inner.get(table, key)
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(bytes::Bytes, Versioned)>, StoreError> {
        let rows = self.inner.scan(table, range, limit, reverse)?;
        self.rows.fetch_add(1 + rows.len(), Ordering::SeqCst);
        Ok(rows)
    }

    fn counter(&self, counter: &tenko_store::CounterKey) -> Result<u64, StoreError> {
        self.rows.fetch_add(1, Ordering::SeqCst);
        self.inner.counter(counter)
    }
}

/// The cost of `answered_at`: the rows one poll of a done /16 scope with 20,000 lease rows
/// reads, beside another /16 of 20,000 rows that it does not read.
#[tokio::test]
async fn answered_at_reads_only_the_scope_s_own_lease_rows() {
    use StepState::Done;
    let wide = |second: u8| Ipv4Net::new(Ipv4Addr::new(198, second, 0, 0), 16).expect("net");
    let rows = Rows::new(&[wide(18), wide(19)]).await;
    let committed = secs(AT, 1_000);
    let done = job_record(
        JobId::generate(),
        wide(18),
        rows.prefixes[0],
        JobState::Succeeded,
        [Done, Done, Done, Done],
    );
    let row = takeover(done.id, wide(18), TakeoverState::Done, Some(committed));
    rows.put(|batch| {
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
    })
    .await;
    for (k, second) in [(0, 18), (1, 19)] {
        for chunk in 0..4u16 {
            rows.put(|batch| {
                for n in chunk * 5_000..(chunk + 1) * 5_000 {
                    let [high, low] = (n + 256).to_be_bytes();
                    let (key, value) = lease_row(
                        &rows,
                        k,
                        Ipv4Addr::new(198, second, high, low),
                        NODE,
                        (secs(committed, 61), LeaseEventKind::Granted),
                    );
                    batch.put(LEASES.name().clone(), key, value);
                }
            })
            .await;
        }
    }
    let record = rows.jobs(std::slice::from_ref(&done)).await;
    let counted = Counted {
        inner: rows.store.read(ReadConsistency::Local).await.expect("view"),
        rows: AtomicUsize::new(0),
    };
    let view = run_view(&counted, &record, NODE).expect("view");
    assert_eq!(view.takeover[0].answered_at, Some(secs(committed, 61)));
    let read = counted.rows.into_inner();
    println!("rows read for one done scope of 20,000 leases: {read}");
    assert!((20_000..20_010).contains(&read), "read {read} rows");
}

/// Positions per skip code, as `Adopted.causes` holds them.
type Causes = BTreeMap<String, Vec<u32>>;

fn item(item: &str, code: &str) -> SkippedItem {
    SkippedItem {
        item: item.to_owned(),
        code: code.to_owned(),
    }
}

/// Positions in the order of `skipped`, ascending, an item of two codes under both.
#[test]
fn causes_hold_each_item_s_position_in_the_order_of_skipped() {
    let items = [
        item("c.example.test", "migrate.skip.owned_other"),
        item("192.0.2.9", "migrate.skip.lease"),
        item("a.example.test", "migrate.skip.owned_other"),
        item("a.example.test", "migrate.skip.ptr_listed"),
        item("192.0.2.9", "migrate.skip.lease"),
    ];
    let (skipped, causes) = skipped_with_causes(&items);
    let order: Vec<&str> = skipped.iter().map(String::as_str).collect();
    assert_eq!(order, ["192.0.2.9", "a.example.test", "c.example.test"]);
    assert_eq!(
        causes,
        BTreeMap::from([
            ("migrate.skip.lease".to_owned(), vec![0]),
            ("migrate.skip.owned_other".to_owned(), vec![1, 2]),
            ("migrate.skip.ptr_listed".to_owned(), vec![1]),
        ])
    );
}

/// The largest output of one scope, 20,000 items under each of two codes: its job record
/// goes in one batch past the store's own limit check (`MemStore` checks
/// `CoalescerConfig::max_batch_bytes`), and the view counts it.
#[tokio::test]
async fn the_largest_causes_fit_one_batch() {
    let mut items: Vec<SkippedItem> = (0..20_000u32)
        .map(|n| {
            item(
                &Ipv4Addr::from(0xC612_0000 + n).to_string(),
                "migrate.skip.lease",
            )
        })
        .collect();
    items.extend((0..20_000).map(|n| {
        item(
            &format!("host-{n:05}.corp.example.test"),
            "migrate.skip.ptr_listed",
        )
    }));
    let (skipped, causes) = skipped_with_causes(&items);
    assert_eq!(skipped.len(), 40_000);
    assert!(causes.values().all(|positions| positions.len() == 20_000));
    let mut seen: Vec<u32> = causes.values().flatten().copied().collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        (0..40_000).collect::<Vec<u32>>(),
        "every position once, inside `skipped`"
    );
    let output = Adopted {
        skipped,
        causes: Some(causes),
        ..Adopted::default()
    };
    let rows = Rows::new(&[net(0)]).await;
    let job = adopted_job(&rows, 0, &output);
    let mut batch = WriteBatch::new(Principal::system(tenko_core::SystemComponent::Jobs), AT);
    batch.put_typed(&JOBS, &job.id, &job).expect("job");
    let limit = CoalescerConfig::default().max_batch_bytes;
    println!(
        "the job record of 40,000 skipped items: {} B of {limit} B",
        batch.payload_size()
    );
    let record = rows.jobs(&[job]).await;
    let skipped = rows.view(&record).await.skipped.expect("past step index 2");
    let each = |code: &str| (code.to_owned(), 20_000);
    let codes = ["migrate.skip.lease", "migrate.skip.ptr_listed"];
    assert_eq!(skipped.by_code, Some(codes.map(each).into()));
}

/// A job past step index 2 whose output is `adopted`.
fn adopted_job(rows: &Rows, k: usize, adopted: &Adopted) -> Job {
    use StepState::Done;
    let mut job = job_record(
        JobId::generate(),
        net(u16::try_from(k).expect("k")),
        rows.prefixes[k],
        JobState::Waiting,
        [Done, Done, Done, manual()],
    );
    job.steps[2].output = Some(HexBytes(to_cbor(adopted).expect("output").to_vec()));
    job
}

fn output(items: &[SkippedItem]) -> Adopted {
    let (skipped, causes) = skipped_with_causes(items);
    Adopted {
        skipped,
        causes: Some(causes),
        ..Adopted::default()
    }
}

/// The jobs past step index 2, their items, the items per code.
#[tokio::test]
async fn skipped_counts_the_items_of_the_jobs_past_the_adoption() {
    use StepState::{Done, Running};
    let rows = Rows::new(&[net(0), net(1), net(2)]).await;
    let first = output(&[
        item("192.0.2.1", "migrate.skip.lease"),
        item("a.example.test", "migrate.skip.owned_other"),
        item("a.example.test", "migrate.skip.ptr_listed"),
    ]);
    let second = output(&[item("192.0.2.2", "migrate.skip.lease")]);
    let adopting = job_record(
        JobId::generate(),
        net(2),
        rows.prefixes[2],
        JobState::Running,
        [Done, Done, Running, StepState::Pending],
    );
    let record = rows
        .jobs(&[
            adopted_job(&rows, 0, &first),
            adopted_job(&rows, 1, &second),
            adopting,
        ])
        .await;
    let skipped = rows
        .view(&record)
        .await
        .skipped
        .expect("two jobs past step index 2");
    assert_eq!((skipped.jobs_done, skipped.total), (2, 3));
    let by_code = BTreeMap::from([
        ("migrate.skip.lease".to_owned(), 2),
        ("migrate.skip.owned_other".to_owned(), 1),
        ("migrate.skip.ptr_listed".to_owned(), 1),
    ]);
    assert_eq!(skipped.by_code, Some(by_code));
}

/// Causes absent or breaking their rule show as missing, never as zero.
#[tokio::test]
async fn causes_absent_or_broken_show_the_codes_as_missing() {
    let items = [
        item("192.0.2.1", "migrate.skip.lease"),
        item("192.0.2.2", "migrate.skip.lease"),
    ];
    let good = output(&items);
    let broken: [fn(&mut Causes); 4] = [
        |causes| causes.clear(),
        |causes| {
            causes.insert("migrate.skip.lease".to_owned(), vec![0, 2]);
        },
        |causes| {
            causes.insert("migrate.skip.lease".to_owned(), vec![1, 0]);
        },
        |causes| {
            causes.insert("migrate.skip.lease".to_owned(), vec![1]);
        },
    ];
    let mut cases: Vec<Adopted> = vec![Adopted {
        causes: None,
        ..good.clone()
    }];
    for change in broken {
        let mut adopted = good.clone();
        change(adopted.causes.as_mut().expect("causes"));
        cases.push(adopted);
    }
    for (n, adopted) in cases.iter().enumerate() {
        let rows = Rows::new(&[net(0), net(1)]).await;
        let record = rows
            .jobs(&[adopted_job(&rows, 0, adopted), adopted_job(&rows, 1, &good)])
            .await;
        let skipped = rows.view(&record).await.skipped.expect("past step index 2");
        assert_eq!((skipped.total, skipped.by_code), (4, None), "case {n}");
    }
}

/// An open restore job on the scope's prefix (fabricated: a person's job with one manual
/// step) refuses the start as any open job of the holding kinds does.
#[tokio::test]
async fn an_open_restore_job_on_the_scope_refuses_the_start() {
    let world = World::new(1, 1, all).await;
    let task = tenko_jobs::ManualTask {
        instruction: MessageKey::from_static("migrate.test.step"),
        args: BTreeMap::new(),
        undo: None,
    };
    let spec = JobSpec {
        kind: JobKind::from_static(tenko_core::migrate::jobs::RESTORE),
        title: MessageKey::from_static("migrate.test.title"),
        targets: vec![ObjectRef::from(world.prefixes[0])],
        steps: vec![tenko_jobs::ManualStep::spec(&task, None).expect("the task encodes")],
        timeout: Duration::from_secs(3_600),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    };
    let restore = world
        .engine
        .submit(spec, &world.cx())
        .await
        .expect("submitted");
    let (code, params) = refusal(world.start().await);
    assert_eq!(code, "migrate.takeover.running");
    assert_eq!(params.get("reason").map(String::as_str), Some("job"));
    assert_eq!(params.get("job"), Some(&restore.to_string()));
}

#[path = "takeover_start/answer_set.rs"]
mod answer_set;
