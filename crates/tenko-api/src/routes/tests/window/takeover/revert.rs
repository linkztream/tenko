//! The revert of a committed takeover window: a person's revert of a `done` row submits one
//! revert job over the whole window; its steps switch Tenko's scopes off, wait until the DHCP
//! role serves without them, and end every row `reverted`, from which on Tenko refuses to switch
//! them on. A person sends it last, when Windows serves. Written from the package's contract and
//! public shape, not from its code: against the revert route, the job records, the role status
//! the job reads and the store.
//!
//! The window is committed through the product's own calls: the run's mirror pushes Windows'
//! leases, the jobs adopt them, the notice and two quiet pushes let the silence commit. The
//! revert job is then driven by an engine of the test's own, over a store that can refuse, hold
//! or cut a batch that writes a given table. Rows written directly, not by the product, are
//! named fabricated where they are written. Documentation addresses only.
//!
//! One promise runs through every test: Tenko and Windows never both serve, and never neither
//! without a person being told. A row `reverted` has its scope off, since Windows serves by then;
//! a scope off under a row `done`, with Windows silent, is reported `both_silent`.

use std::{
    collections::BTreeSet,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use futures::future::BoxFuture;
use tenko_core::{
    Coded as _, DelegationId, TableName,
    dhcp::{BindingState, tables::SCOPES as DHCP_SCOPES},
    migrate::{
        codes::{TAKEOVER_RUNNING as RUNNING, TAKEOVER_STATE as STATE},
        findings::TAKEOVER_BOTH_SILENT,
        jobs::RESTORE,
    },
};
use tenko_dhcp::role::DhcpStatus;
use tenko_jobs::{StepHandler, StepState};
use tenko_migrate::{
    mirror::{findings::cases, service::RoleStatus},
    takeover::revert::{self, RevertSteps},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, Mutation, Precondition, StoreError,
    StoreStatus, WatchFilter,
};

use super::restore::{
    Rows, change_scope, data, held, push_leases_ending, record, revert, row, windows_records,
    writer_over,
};
use super::*;

/// Its steps, in their order.
const STEPS: [&str; 3] = [
    "migrate.takeover.revert.disable",
    "migrate.takeover.revert.applied",
    "migrate.takeover.revert.close",
];

/// The audit of each scope the revert switches off.
const SCOPE_REVERT: &str = "dhcp.scope.revert";

/// The steps' parameters: an empty map, `{}`, in CBOR.
const NO_PARAMS: [u8; 1] = [0xa0];

/// How far the tests move the clock while a step waits: under the applied step's 120 s.
const NUDGE_BUDGET: u64 = 90;

// ---------------------------------------------------------------------------------------
// The job's handlers and the role it reads.

/// The revert's handlers over `writer`, reading `role`, on the lab's clock, as the server
/// registers them with its job engine. The one place the tests meet the revert's code.
fn revert_handlers(
    lab: &Lab,
    writer: &Writer,
    role: Option<RoleStatus>,
) -> Vec<Arc<dyn StepHandler>> {
    let mut writer = writer.clone();
    writer.clock = Arc::new(lab.clock.clone());
    let steps = Arc::new(RevertSteps {
        writer,
        role,
        poll: Duration::from_millis(5),
    });
    steps.handlers()
}

/// The revert's handlers registered with the server's own engine (no role), which submits the
/// job of the route.
pub(super) fn wire(lab: &Lab) {
    let mut engine = lab.engine.clone();
    let writer = writer_over(lab, lab.run.env.store.clone());
    for handler in revert_handlers(lab, &writer, None) {
        engine.register(handler);
    }
}

/// An engine over `store` on the lab's clock with the revert's handlers reading `role`: a
/// process of its own.
fn engine_over(lab: &Lab, store: Arc<dyn Store>, role: Option<RoleStatus>) -> JobEngine {
    let mut engine = JobEngine::with_clock(
        Arc::clone(&store),
        EngineConfig::default(),
        Arc::new(lab.clock.clone()),
    );
    for handler in revert_handlers(lab, &writer_over(lab, store), role) {
        engine.register(handler);
    }
    engine
}

/// The DHCP role the job asks: nothing to report, or whether it serves and the revision of
/// its image. Each call is counted, and moves the clock by `step` when one is set.
struct Role {
    report: Mutex<Option<(bool, u64)>>,
    calls: AtomicUsize,
    clock: MockClock,
    step: Mutex<Duration>,
}

impl Role {
    fn new(lab: &Lab, report: Option<(bool, u64)>) -> Arc<Self> {
        Arc::new(Self {
            report: Mutex::new(report),
            calls: AtomicUsize::new(0),
            clock: lab.clock.clone(),
            step: Mutex::new(Duration::ZERO),
        })
    }

    fn set(&self, report: Option<(bool, u64)>) {
        *self.report.lock().unwrap_or_else(PoisonError::into_inner) = report;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// The closure the job reads.
    fn status(self: &Arc<Self>) -> RoleStatus {
        let role = Arc::clone(self);
        Arc::new(move || {
            role.calls.fetch_add(1, Ordering::SeqCst);
            let step = *role.step.lock().unwrap_or_else(PoisonError::into_inner);
            if !step.is_zero() {
                role.clock.advance(step);
            }
            let report = *role.report.lock().unwrap_or_else(PoisonError::into_inner);
            report.map(|(serving, revision)| status(serving, revision))
        })
    }
}

/// The role's report: serving or not, its image at `revision`.
fn status(serving: bool, revision: u64) -> DhcpStatus {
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
        node: tenko_core::NodeId(1),
        serving,
        accepting: true,
        refusal: None,
        derived: None,
        probe: false,
        probe_expected: false,
        listeners: Vec::new(),
        scopes: 2,
        leases: none,
        last_commit: None,
        revision: Revision(revision),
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
        heard: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------
// The store the job writes through.

/// A fabricated write run beside a batch.
type Hook = Arc<dyn Fn(Arc<dyn Store>) -> BoxFuture<'static, ()> + Send + Sync>;

/// What [`Faults`] does with a batch that writes its table.
#[derive(Clone)]
enum Act {
    Open,
    /// Refused that many times with the error, without landing; then open.
    Refuse(fn() -> StoreError, usize),
    /// Lands, then is answered with the error, once: an outcome the caller cannot know.
    Landed(fn() -> StoreError),
    /// Answered `Timeout` at once and kept; [`Faults::land_late`] proposes it later.
    Late,
    /// Held until [`Faults::release`], then proposed.
    Hold,
    /// Lands or not, then never answered: the process dies there.
    Die {
        land: bool,
    },
    /// Lands, then the hook writes before the answer, once.
    Then(Hook),
    /// The hook writes first, then it is proposed, once.
    Before(Hook),
}

/// The store of a test's engine or service: a batch that writes a row of `table` meets the
/// [`Act`]; every other batch reaches the store. The batches that met it are kept.
struct Faults {
    inner: Arc<dyn Store>,
    table: TableName,
    act: Mutex<Act>,
    met: Mutex<Vec<WriteBatch>>,
    late: Mutex<Vec<WriteBatch>>,
    held: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Faults {
    fn over(lab: &Lab, table: &TableName, act: Act) -> Arc<Self> {
        Self::on(lab.run.env.store.clone(), table, act)
    }

    fn on(inner: Arc<dyn Store>, table: &TableName, act: Act) -> Arc<Self> {
        Arc::new(Self {
            inner,
            table: table.clone(),
            act: Mutex::new(act),
            met: Mutex::new(Vec::new()),
            late: Mutex::new(Vec::new()),
            held: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    fn met(&self) -> Vec<WriteBatch> {
        self.met
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn release(&self) {
        self.release.notify_one();
    }

    /// Proposes the batches [`Act::Late`] kept, whatever the store answers them.
    async fn land_late(&self) {
        let late = std::mem::take(&mut *self.late.lock().unwrap_or_else(PoisonError::into_inner));
        assert!(!late.is_empty(), "a batch was kept");
        for batch in late {
            let _landed_or_refused = self.inner.propose(batch).await;
        }
    }

    fn writes_table(&self, batch: &WriteBatch) -> bool {
        batch.mutations.iter().any(|mutation| match mutation {
            Mutation::Put { table, .. } | Mutation::Delete { table, .. } => *table == self.table,
            Mutation::Bump { .. } => false,
        })
    }

    async fn propose_met(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        (self.met.lock().unwrap_or_else(PoisonError::into_inner)).push(batch.clone());
        let act = self
            .act
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match act {
            Act::Open => self.inner.propose(batch).await,
            Act::Refuse(error, times) => {
                let left = times.saturating_sub(1);
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = if left == 0 {
                    Act::Open
                } else {
                    Act::Refuse(error, left)
                };
                Err(error())
            }
            Act::Landed(error) => {
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Open;
                self.inner.propose(batch).await.expect("setup: landed");
                Err(error())
            }
            Act::Late => {
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Open;
                (self.late.lock().unwrap_or_else(PoisonError::into_inner)).push(batch);
                Err(StoreError::Timeout)
            }
            Act::Hold => {
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Open;
                self.held.notify_one();
                self.release.notified().await;
                self.inner.propose(batch).await
            }
            Act::Die { land } => {
                if land {
                    self.inner.propose(batch).await.expect("setup: landed");
                }
                self.held.notify_one();
                std::future::pending().await
            }
            Act::Then(hook) => {
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Open;
                let committed = self.inner.propose(batch).await;
                hook(Arc::clone(&self.inner)).await;
                committed
            }
            Act::Before(hook) => {
                *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Open;
                hook(Arc::clone(&self.inner)).await;
                self.inner.propose(batch).await
            }
        }
    }
}

/// A boxed future, as `async_trait` desugars the async methods of [`Store`].
type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

impl Store for Faults {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if self.writes_table(&batch) {
                self.propose_met(batch).await
            } else {
                self.inner.propose(batch).await
            }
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

fn precondition() -> StoreError {
    StoreError::PreconditionFailed(Vec::new())
}

fn timeout() -> StoreError {
    StoreError::Timeout
}

fn no_quorum() -> StoreError {
    StoreError::NoQuorum
}

fn shutting_down() -> StoreError {
    StoreError::ShuttingDown
}

fn scopes_table() -> TableName {
    DHCP_SCOPES.name().clone()
}

fn rows_table() -> TableName {
    TAKEOVERS.name().clone()
}

// ---------------------------------------------------------------------------------------
// The committed window.

/// A window of the plan's two scopes, committed: its jobs adopted Windows' leases and names,
/// every row is `done` and every scope on.
struct Window {
    lab: Lab,
    /// The window's jobs, in plan order.
    jobs: Vec<JobId>,
}

async fn committed() -> Window {
    let window = noticed_on(lab().await).await;
    window.commit().await;
    window
}

/// The window of [`committed`] on `lab` before its commit: every job waits at the silence,
/// noticed, with the two quiet pushes the silence needs.
async fn noticed_on(lab: Lab) -> Window {
    wire(&lab);
    windows_records(&lab).await;
    lab.started().await;
    // Every push carries the same lease ends: a later end would be a grant the silence refuses.
    let ends = lab.clock.now().checked_add(Duration::from_secs(691_200));
    let ends = ends.expect("a time");
    push_leases_ending(&lab, true, |_| ends).await;
    let jobs = lab.run.window_jobs().await;
    for id in &jobs {
        let job = lab.engine.drive_once(*id).await.expect("driven");
        assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
    }
    lab.script_op("notice", None).await.assert_status(200);
    push_leases_ending(&lab, false, |_| ends).await;
    push_leases_ending(&lab, false, |_| ends).await;
    Window { lab, jobs }
}

impl Window {
    /// The script's silence call, which commits the noticed window.
    async fn commit(&self) {
        let silence = self.lab.script_op("silence", Some("{}")).await;
        assert_eq!(silence.status, 200, "setup: {}", silence.text);
        assert_eq!(self.states().await, [TakeoverState::Done; 2], "setup");
        assert_eq!(self.enabled().await, [true; 2], "setup");
    }

    /// The rows' states, in plan order.
    async fn states(&self) -> Vec<TakeoverState> {
        let mut states = Vec::new();
        for job in &self.jobs {
            states.push(row(&self.lab, *job).await.0.state);
        }
        states
    }

    /// Plan scope `k`'s row with its revision.
    async fn scope(&self, k: usize) -> (tenko_core::dhcp::Scope, Revision) {
        let view = self.lab.run.view().await;
        (view
            .get_typed(&DHCP_SCOPES, &self.lab.prefixes[k])
            .expect("read"))
        .expect("the scope")
    }

    /// Whether each scope is on, in plan order.
    async fn enabled(&self) -> Vec<bool> {
        let mut enabled = Vec::new();
        for k in 0..self.jobs.len() {
            enabled.push(self.scope(k).await.0.enabled);
        }
        enabled
    }

    /// The highest revision of the scopes' rows.
    async fn scopes_revision(&self) -> Revision {
        let mut highest = Revision(0);
        for k in 0..self.jobs.len() {
            highest = highest.max(self.scope(k).await.1);
        }
        highest
    }

    /// The revert of the window as the route submits it, from the row of plan scope 0, by
    /// `engine`.
    async fn submit(&self, engine: &JobEngine) -> JobId {
        let view = self.lab.run.view().await;
        let id = TakeoverId::for_job(self.jobs[0]);
        let (takeover, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("the row");
        let spec = revert::spec(view.as_ref(), &takeover).expect("the spec");
        drop(view);
        let person = self.lab.person_ctx().await;
        engine.submit(spec, &person).await.expect("submitted")
    }

    /// The job `id` driven by `engine` until it ends.
    async fn finish(&self, engine: &JobEngine, id: JobId) -> tenko_jobs::Job {
        let job = tokio::time::timeout(Duration::from_secs(30), engine.drive_once(id)).await;
        let job = job.expect("the job ends").expect("driven");
        assert!(job.state.is_terminal(), "{:?}", job.state);
        job
    }

    /// Fabricated: the row of plan scope `k` changed by `change`.
    async fn put_row(&self, k: usize, change: impl FnOnce(&mut Takeover)) {
        let (mut takeover, _) = row(&self.lab, self.jobs[k]).await;
        change(&mut takeover);
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch
            .put_typed(&TAKEOVERS, &takeover.id, &takeover)
            .expect("encode");
        self.lab.run.env.store.propose(batch).await.expect("commit");
    }

    /// Fabricated: plan scope `k`'s prefix moved to `203.0.113.0/24` while its row is `done`.
    async fn renumber(&self, k: usize) {
        use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES};
        let view = self.lab.run.view().await;
        let id = self.lab.prefixes[k];
        let (mut prefix, _) = (view.get_typed(&PREFIXES, &id).expect("read")).expect("prefix");
        drop(view);
        let old = prefix.cidr;
        prefix.cidr = "203.0.113.0/24".parse().expect("a network");
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch.put_typed(&PREFIXES, &id, &prefix).expect("encode");
        batch.delete_typed(&PREFIX_CIDRS, &(prefix.vrf, old));
        batch
            .put_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr), &id)
            .expect("encode");
        self.lab.run.env.store.propose(batch).await.expect("commit");
    }

    /// The store's revision.
    fn revision(&self) -> Revision {
        self.lab.run.env.store.status().revision
    }

    /// The revert jobs in the store.
    async fn revert_jobs(&self) -> Vec<tenko_jobs::Job> {
        (self.lab.jobs().await.into_iter())
            .filter(|job| job.spec.kind.as_str() == REVERT)
            .collect()
    }

    /// The `dhcp.scope.revert` audits written.
    async fn revert_audits(&self) -> usize {
        self.lab.run.audited(SCOPE_REVERT).await.len()
    }

    /// Never both: Windows serves the scope of a row `reverted`, so Tenko's scope is off.
    async fn assert_never_both(&self) {
        for (k, (state, on)) in (self.states().await.into_iter())
            .zip(self.enabled().await)
            .enumerate()
        {
            assert!(
                !(state == TakeoverState::Reverted && on),
                "scope {k} is on under a reverted row"
            );
        }
    }

    /// Tenko still serves the whole window: every row `done`, every scope on, no scope
    /// switched off by a revert.
    async fn assert_tenko_serves(&self) {
        assert_eq!(self.states().await, [TakeoverState::Done; 2]);
        assert_eq!(self.enabled().await, [true; 2]);
        assert_eq!(self.revert_audits().await, 0, "no scope reverted");
    }

    /// The revert done: every row `reverted`, every scope off.
    async fn assert_reverted(&self) {
        assert_eq!(self.states().await, [TakeoverState::Reverted; 2]);
        assert_eq!(self.enabled().await, [false; 2]);
    }

    /// Neither serves and a person is told: every row `done`, every scope off, and once the
    /// grace has passed with Windows silent, each row is reported `both_silent`.
    async fn assert_neither_and_told(&self) {
        assert_eq!(
            self.states().await,
            [TakeoverState::Done; 2],
            "never reverted"
        );
        assert_eq!(self.enabled().await, [false; 2], "the disable stays");
        let found = self.both_silent().await;
        assert!(
            !found.is_empty() && !found.contains(&Some(cases::REVERTED)),
            "{found:?}"
        );
    }

    /// The cases of the `both_silent` findings after the grace.
    async fn both_silent(&self) -> Vec<Option<&'static str>> {
        let after = u64::from(tenko_core::migrate::BOTH_SILENT_AFTER_SECS);
        self.lab.clock.advance(Duration::from_secs(after + 1));
        let findings = self.lab.service.findings().await.expect("the findings");
        (findings.into_iter())
            .filter(|finding| finding.code == TAKEOVER_BOTH_SILENT)
            .map(|finding| finding.case)
            .collect()
    }
}

/// The revert job a route answered 202 with, checked against its record.
pub(super) async fn submitted(lab: &Lab, reply: &Reply) -> JobId {
    reply.assert_status(202);
    let id = reply.body["job"]
        .as_str()
        .expect("the job")
        .parse()
        .expect("a job id");
    assert_eq!(
        record(lab, id).await.spec.kind.as_str(),
        REVERT,
        "{}",
        reply.text
    );
    id
}

/// A refusal's code and `reason`.
fn refused(reply: &Reply, status: u16, code: &str, reason: &str) {
    reply.assert_problem(status, code);
    assert_eq!(reply.body["params"]["reason"], reason, "{}", reply.text);
}

/// A job's error: its code and `reason`.
fn error_of(job: &tenko_jobs::Job) -> (String, Option<String>) {
    let error = job.error.as_ref().expect("the job's error");
    (error.code.to_string(), error.params.get("reason").cloned())
}

/// The batches of `faults` that wrote `key` of its table, with the value written.
fn puts_of(batches: &[WriteBatch], key: &[u8]) -> Vec<bytes::Bytes> {
    (batches.iter())
        .flat_map(|batch| batch.mutations.iter())
        .filter_map(|mutation| match mutation {
            Mutation::Put {
                key: put, value, ..
            } if put[..] == key[..] => Some(value.clone()),
            _ => None,
        })
        .collect()
}

/// Whether `batch` expects `key` of `table` at `revision`.
fn expects(batch: &WriteBatch, table: &TableName, key: &[u8], revision: Revision) -> bool {
    batch.preconditions.iter().any(|precondition| {
        matches!(precondition, Precondition::Version { table: t, key: k, expect }
            if t == table && k[..] == key[..] && *expect == Some(revision))
    })
}

/// Waits for `driver` to end, moving the clock as [`nudge`] does, and answers its job.
async fn join(
    lab: &Lab,
    budget: &AtomicU64,
    driver: tokio::task::JoinHandle<Result<tenko_jobs::Job, tenko_jobs::JobError>>,
) -> tenko_jobs::Job {
    tenko_core::testing::wait_until_async("the driver ends", async || {
        nudge(lab, budget);
        driver.is_finished()
    })
    .await;
    driver.await.expect("joined").expect("driven")
}

/// Moves the lab's clock by one second while `budget` lasts: a step that waits on the
/// engine's clock looks again.
fn nudge(lab: &Lab, budget: &AtomicU64) {
    let left = budget.load(Ordering::SeqCst);
    if left > 0 {
        budget.store(left - 1, Ordering::SeqCst);
        lab.clock.advance(Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------------------------------
// The route.

/// A person's revert of a committed window starts one revert job: its steps are the disable,
/// the applied and the close, each with the parameters `{}`, and it targets every scope and
/// zone the window's jobs targeted. It switches nothing off by itself.
#[tokio::test]
async fn a_committed_windows_revert_starts_one_job_over_every_scope_and_zone_of_the_window() {
    let window = committed().await;
    let lab = &window.lab;
    let id = submitted(lab, &revert(lab, window.jobs[1]).await).await;
    let job = record(lab, id).await;
    let steps: Vec<&str> = job.spec.steps.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(steps, STEPS);
    for step in &job.spec.steps {
        assert_eq!(step.params.0, NO_PARAMS, "{}", step.kind);
    }
    let mut union = BTreeSet::new();
    for window_job in &window.jobs {
        union.extend(record(lab, *window_job).await.spec.targets);
    }
    let targets: BTreeSet<_> = job.spec.targets.iter().copied().collect();
    assert_eq!(targets, union);
    assert_eq!(targets.len(), job.spec.targets.len(), "each target once");
    assert_eq!(window.revert_jobs().await.len(), 1);
    assert_eq!(window.states().await, [TakeoverState::Done; 2]);
    assert_eq!(window.enabled().await, [true; 2]);
}

/// A window whose rows are all `reverted`, or all `rolled_back`, is refused 409
/// `migrate.takeover.state`, and nothing is written.
#[tokio::test]
async fn a_window_reverted_or_rolled_back_already_is_refused_and_nothing_is_written() {
    for state in [TakeoverState::Reverted, TakeoverState::RolledBack] {
        let window = committed().await;
        for k in 0..2 {
            window.put_row(k, |row| row.state = state).await;
        }
        let before = window.revision();
        let reply = revert(&window.lab, window.jobs[0]).await;
        reply.assert_problem(409, STATE);
        assert_eq!(window.revision(), before, "{state:?}");
        assert_eq!(window.revert_jobs().await.len(), 0, "{state:?}");
    }
}

/// An open revert job of the window refuses a second revert 409 `migrate.takeover.running`,
/// `reason=job`, naming the open job; so does an open restore job on a scope of the window.
/// Nothing is written.
#[tokio::test]
async fn an_open_revert_or_restore_job_on_the_window_refuses_the_revert() {
    let window = committed().await;
    let lab = &window.lab;
    let first = submitted(lab, &revert(lab, window.jobs[1]).await).await;
    let before = window.revision();
    let reply = revert(lab, window.jobs[0]).await;
    refused(&reply, 409, RUNNING, "job");
    assert_eq!(
        reply.body["params"]["job"],
        first.to_string(),
        "{}",
        reply.text
    );
    assert_eq!(window.revision(), before);

    let window = committed().await;
    let lab = &window.lab;
    let person = lab.person_ctx().await;
    let targets = vec![ObjectRef::from(lab.prefixes[1])];
    // Fabricated: an open restore job on plan scope 1.
    let open = lab.manual_job(RESTORE, &person, targets).await;
    let before = window.revision();
    let reply = revert(lab, window.jobs[0]).await;
    refused(&reply, 409, RUNNING, "job");
    assert_eq!(
        reply.body["params"]["job"],
        open.to_string(),
        "{}",
        reply.text
    );
    assert_eq!(window.revision(), before);
    assert_eq!(window.revert_jobs().await.len(), 0);
}

/// A window whose rows mix `done` with another state is refused 409 `migrate.takeover.state`,
/// `reason=window`, and nothing is written.
#[tokio::test]
async fn a_window_of_done_mixed_with_another_state_is_refused_as_window() {
    for other in [TakeoverState::Reverted, TakeoverState::Silencing] {
        let window = committed().await;
        // Fabricated: plan scope 1's row in another state.
        window.put_row(1, |row| row.state = other).await;
        let before = window.revision();
        let reply = revert(&window.lab, window.jobs[0]).await;
        refused(&reply, 409, STATE, "window");
        assert_eq!(window.revision(), before, "{other:?}");
    }
}

/// A scope of the window whose prefix no longer has the row's network (renumbered while
/// `done`) refuses the revert of either row 409 `migrate.takeover.state`, `reason=renumbered`,
/// naming the row's scope; nothing is written.
#[tokio::test]
async fn a_renumbered_scope_refuses_the_revert_naming_it() {
    let window = committed().await;
    window.renumber(0).await;
    let before = window.revision();
    for k in 0..2 {
        let reply = revert(&window.lab, window.jobs[k]).await;
        refused(&reply, 409, STATE, "renumbered");
        assert_eq!(reply.body["params"]["scope"], SCOPES[0], "{}", reply.text);
    }
    assert_eq!(window.revision(), before);
}

/// An open revert job counts as a job of the window's run: `run_of` names the run, and the
/// run's close is refused naming the job.
#[tokio::test]
async fn an_open_revert_job_counts_as_its_runs_and_keeps_the_run_open() {
    let window = committed().await;
    let lab = &window.lab;
    let id = submitted(lab, &revert(lab, window.jobs[0]).await).await;
    let view = lab.run.view().await;
    let job = record(lab, id).await;
    let run: Option<DelegationId> = revert::run_of(view.as_ref(), &job).expect("read");
    assert_eq!(run, Some(lab.run.run));
    drop(view);
    let path = format!("/migrate/runs/{}/close", lab.run.run);
    let reply = lab.run.person("POST", &path, None).await;
    reply.assert_problem(409, "migrate.run.busy");
    let jobs = reply.body["params"]["jobs"].as_str().unwrap_or_default();
    assert!(
        jobs.split(',').any(|job| job == id.to_string()),
        "{}",
        reply.text
    );
}

// ---------------------------------------------------------------------------------------
// The window read again by every step.

/// The window broken between the submit and the disable (a row without its run, a row in
/// another state) fails the job `migrate.takeover.state`, `reason=window`; Tenko still serves.
#[tokio::test]
async fn a_window_broken_before_the_disable_fails_the_job_and_leaves_tenko_serving() {
    for cause in ["run", "state"] {
        let window = committed().await;
        let lab = &window.lab;
        let engine = engine_over(lab, lab.run.env.store.clone(), None);
        let id = window.submit(&engine).await;
        // Fabricated: plan scope 1's row without its run, or `silencing`.
        window
            .put_row(1, |row| match cause {
                "run" => row.run = None,
                _ => row.state = TakeoverState::Silencing,
            })
            .await;
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::RolledBack, "{cause}");
        assert_eq!(
            error_of(&job),
            (STATE.to_owned(), Some("window".to_owned()))
        );
        assert_eq!(window.enabled().await, [true; 2], "{cause}");
        assert_eq!(row(lab, window.jobs[0]).await.0.state, TakeoverState::Done);
        assert_eq!(window.revert_audits().await, 0, "{cause}");
        window.assert_never_both().await;
    }
}

/// A scope of the window switched on after the disable fails the applied step
/// `migrate.takeover.state`, `reason=window`; no row becomes `reverted`.
#[tokio::test]
async fn a_scope_switched_on_after_the_disable_fails_the_applied_step_as_window() {
    let window = committed().await;
    let lab = &window.lab;
    let prefix = lab.prefixes[0];
    // Fabricated: plan scope 0 switched on right after the disable landed.
    let hook: Hook = Arc::new(move |store: Arc<dyn Store>| -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let view = store.read(ReadConsistency::Local).await.expect("a view");
            let (mut scope, _) =
                (view.get_typed(&DHCP_SCOPES, &prefix).expect("read")).expect("the scope");
            drop(view);
            scope.enabled = true;
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
            batch
                .put_typed(&DHCP_SCOPES, &prefix, &scope)
                .expect("encode");
            store.propose(batch).await.expect("commit");
        })
    });
    let faults = Faults::over(lab, &scopes_table(), Act::Then(hook));
    let engine = engine_over(lab, faults, None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(
        error_of(&job),
        (STATE.to_owned(), Some("window".to_owned()))
    );
    assert_eq!(window.states().await, [TakeoverState::Done; 2]);
    window.assert_never_both().await;
}

/// A scope renumbered after the submit fails the job `migrate.takeover.state`,
/// `reason=renumbered`, before anything is switched off.
#[tokio::test]
async fn a_scope_renumbered_after_the_submit_fails_the_job_and_writes_nothing() {
    let window = committed().await;
    let lab = &window.lab;
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    window.renumber(1).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(
        error_of(&job),
        (STATE.to_owned(), Some("renumbered".to_owned()))
    );
    window.assert_tenko_serves().await;
}

// ---------------------------------------------------------------------------------------
// The disable.

/// The disable is one batch: every scope of the window written off, its `updated` stamped,
/// each expecting the revision read, also the scope a person had switched off already, with
/// one `dhcp.scope.revert` audit per scope.
#[tokio::test]
async fn the_disable_writes_every_window_scope_off_in_one_batch_also_one_already_off() {
    let window = committed().await;
    let lab = &window.lab;
    assert_eq!(change_scope(lab, 1).await, Ok(()), "setup: scope 1 off");
    let before = [window.scope(0).await, window.scope(1).await];
    lab.clock.advance(Duration::from_secs(5));
    let faults = Faults::over(lab, &scopes_table(), Act::Open);
    let engine = engine_over(lab, Arc::clone(&faults) as Arc<dyn Store>, None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    let batches = faults.met();
    assert_eq!(batches.len(), 1, "one batch writes the scopes");
    let batch = &batches[0];
    for (k, (scope, revision)) in before.iter().enumerate() {
        let key = DHCP_SCOPES.key(&lab.prefixes[k]);
        let puts = puts_of(&batches, &key);
        assert_eq!(puts.len(), 1, "scope {k} written once");
        let written: tenko_core::dhcp::Scope =
            tenko_core::codec::from_cbor(&puts[0]).expect("a scope");
        assert!(!written.enabled, "scope {k} off");
        assert_ne!(written.updated, scope.updated, "scope {k} stamped");
        assert!(
            expects(batch, DHCP_SCOPES.name(), &key, *revision),
            "scope {k} expected at its revision"
        );
        let (_, now) = window.scope(k).await;
        assert!(now > *revision, "scope {k} rewritten");
    }
    let audits = (batch.audit.iter())
        .filter(|draft| draft.action.as_str() == SCOPE_REVERT)
        .count();
    assert_eq!(audits, 2);
    assert_eq!(
        window.scope(0).await.1,
        window.scope(1).await.1,
        "one batch"
    );
}

/// A scope of the window whose row is gone is named in the disable's context `absent`; the
/// other scope is switched off. The audits of both name the run.
#[tokio::test]
async fn a_window_scope_without_its_row_is_named_absent_by_the_disable() {
    let window = committed().await;
    let lab = &window.lab;
    // Fabricated: plan scope 1's row deleted while its takeover is `done`.
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&DHCP_SCOPES, &lab.prefixes[1]);
    lab.run.env.store.propose(batch).await.expect("commit");
    let faults = Faults::over(lab, &scopes_table(), Act::Open);
    let engine = engine_over(lab, Arc::clone(&faults) as Arc<dyn Store>, None);
    let id = window.submit(&engine).await;
    window.finish(&engine, id).await;
    let batches = faults.met();
    assert_eq!(batches.len(), 1, "one batch writes the scopes");
    assert!(!window.scope(0).await.0.enabled, "scope 0 off");
    let named = [SCOPES[1].to_owned(), lab.prefixes[1].to_string()];
    let absent: Vec<&String> = (batches[0].audit.iter())
        .filter_map(|draft| draft.details.context.get("absent"))
        .collect();
    assert!(
        absent
            .iter()
            .any(|value| named.iter().any(|n| value.contains(n.as_str()))),
        "{absent:?}"
    );
    let run = lab.run.run.to_string();
    let runs = batches[0].audit.iter().filter(|draft| {
        draft.action.as_str() == SCOPE_REVERT && draft.details.context.get("run") == Some(&run)
    });
    assert_eq!(runs.count(), 2, "both audits name the run");
}

/// A person's enable decided on a view before the revert, its batch held until the revert's
/// applied step is done and then released, is refused on its precondition: the job succeeds
/// and the scope stays off under a `reverted` row.
#[tokio::test]
async fn a_persons_enable_decided_before_the_revert_is_refused_after_the_disable() {
    use tenko_dhcp::config::{ConfigLimits, ConfigService, WriteStep, scopes::ScopeChange};
    let window = committed().await;
    let lab = &window.lab;
    assert_eq!(change_scope(lab, 1).await, Ok(()), "setup: scope 1 off");
    let gate = Faults::over(lab, &scopes_table(), Act::Hold);
    let store = Arc::clone(&gate) as Arc<dyn Store>;
    let mut direct = tenko_ipam::jobs::DirectJobs::new(Arc::clone(&store));
    direct.register(Arc::new(WriteStep));
    let limits = ConfigLimits { max_attempts: 1 };
    let config = ConfigService::new(store, Arc::new(direct), limits);
    let person = lab.person_ctx().await;
    let prefix = lab.prefixes[1];
    let enable = tokio::spawn(async move {
        let change = ScopeChange {
            enabled: Some(true),
            ..ScopeChange::default()
        };
        config
            .update_scope(&person, prefix, change, None, true)
            .await
    });
    tokio::time::timeout(Duration::from_secs(30), gate.held.notified())
        .await
        .expect("the enable is held before its apply");
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    gate.release();
    let refused = enable.await.expect("the enable ran").expect_err("refused");
    assert_eq!(
        refused.to_coded_error().code.to_string(),
        "sys.store.precondition_failed"
    );
    window.assert_reverted().await;
}

/// A disable refused on a precondition or by the store, or whose outcome is unknown, landed or
/// not, is written again from a new view, up to three refusals (the engine's three reruns): the
/// job succeeds.
#[tokio::test]
async fn a_disable_refused_or_of_unknown_outcome_is_written_again_from_a_new_view() {
    let runs: [(&str, Act); 7] = [
        ("precondition", Act::Refuse(precondition, 1)),
        ("timeout, not landed", Act::Refuse(timeout, 1)),
        ("no quorum", Act::Refuse(no_quorum, 1)),
        ("shutting down", Act::Refuse(shutting_down, 1)),
        ("timeout, landed", Act::Landed(timeout)),
        ("no quorum, landed", Act::Landed(no_quorum)),
        ("three refusals", Act::Refuse(precondition, 3)),
    ];
    for (case, act) in runs {
        let window = committed().await;
        let lab = &window.lab;
        let faults = Faults::over(lab, &scopes_table(), act);
        let engine = engine_over(lab, faults, None);
        let id = window.submit(&engine).await;
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::Succeeded, "{case}: {:?}", job.error);
        window.assert_reverted().await;
    }
}

/// A disable answered `Timeout` that lands after the step wrote again: the job succeeds and
/// the late batch changes nothing that matters.
#[tokio::test]
async fn a_disable_that_lands_after_its_timeout_leaves_the_revert_done() {
    let window = committed().await;
    let lab = &window.lab;
    let faults = Faults::over(lab, &scopes_table(), Act::Late);
    let engine = engine_over(lab, Arc::clone(&faults) as Arc<dyn Store>, None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    faults.land_late().await;
    window.assert_reverted().await;
}

/// A disable refused four times, one more than the engine's three reruns, or every time fails
/// the job; the refused batches changed no scope, so Tenko still serves.
#[tokio::test]
async fn a_disable_refused_every_time_rolls_the_job_back_with_tenko_still_serving() {
    for refusals in [4, usize::MAX] {
        let window = committed().await;
        let lab = &window.lab;
        let faults = Faults::over(lab, &scopes_table(), Act::Refuse(precondition, refusals));
        let engine = engine_over(lab, faults, None);
        let id = window.submit(&engine).await;
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::RolledBack, "{refusals} refusals");
        window.assert_tenko_serves().await;
    }
}

// ---------------------------------------------------------------------------------------
// The applied step.

/// Without a role status the applied step is done at once and the revert ends.
#[tokio::test]
async fn without_a_role_status_the_applied_step_is_done_at_once() {
    let window = committed().await;
    let lab = &window.lab;
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    window.assert_reverted().await;
}

/// A role that does not serve ends the applied step: no image can offer the scopes.
#[tokio::test]
async fn a_role_that_does_not_serve_ends_the_applied_step() {
    let window = committed().await;
    let lab = &window.lab;
    let role = Role::new(lab, Some((false, 0)));
    let engine = engine_over(lab, lab.run.env.store.clone(), Some(role.status()));
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert!(role.calls() >= 1, "the role was asked");
    window.assert_reverted().await;
}

/// The applied step waits while the role reports nothing and while it serves an image older
/// than the disable; it ends once the role serves the revision of the disable, the highest of
/// the scopes' rows. Until then every row stays `done` with its scope off.
#[tokio::test]
async fn the_applied_step_waits_for_the_role_to_serve_the_revision_of_the_disable() {
    let window = committed().await;
    let lab = &window.lab;
    let role = Role::new(lab, None);
    let engine = engine_over(lab, lab.run.env.store.clone(), Some(role.status()));
    let id = window.submit(&engine).await;
    let driver = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.drive_once(id).await })
    };
    let budget = AtomicU64::new(NUDGE_BUDGET);
    let ended = async || record(lab, id).await.state.is_terminal();
    let asked = async |from: usize| {
        tenko_core::testing::wait_until_async("the role asked three more times", async || {
            nudge(lab, &budget);
            role.calls() >= from + 3 || ended().await
        })
        .await;
    };
    asked(0).await;
    assert!(!ended().await, "waits while the role reports nothing");
    assert_eq!(window.enabled().await, [false; 2], "the disable came first");
    assert_eq!(window.states().await, [TakeoverState::Done; 2]);
    let rd = window.scopes_revision().await;
    role.set(Some((true, rd.0 - 1)));
    asked(role.calls()).await;
    assert!(
        !ended().await,
        "waits while the image is older than the disable"
    );
    assert_eq!(window.states().await, [TakeoverState::Done; 2]);
    role.set(Some((true, rd.0)));
    tenko_core::testing::wait_until_async("the revert ends", async || {
        nudge(lab, &budget);
        ended().await
    })
    .await;
    let job = join(lab, &budget, driver).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    window.assert_reverted().await;
}

// ---------------------------------------------------------------------------------------
// The close.

/// The close is one batch: every row `done` becomes `reverted`, each expecting its revision,
/// with `at` the time the disable step finished, not the close's.
#[tokio::test]
async fn the_close_ends_every_row_reverted_in_one_batch_at_the_time_the_disable_finished() {
    let window = committed().await;
    let lab = &window.lab;
    let rows_before = [
        row(lab, window.jobs[0]).await,
        row(lab, window.jobs[1]).await,
    ];
    let view = lab.run.view().await;
    let revisions: Vec<Revision> = (window.jobs.iter())
        .map(|job| {
            let id = TakeoverId::for_job(*job);
            (view.get_typed(&TAKEOVERS, &id).expect("read"))
                .expect("the row")
                .1
        })
        .collect();
    drop(view);
    let role = Role::new(lab, Some((true, u64::MAX)));
    *role.step.lock().unwrap_or_else(PoisonError::into_inner) = Duration::from_secs(7);
    let faults = Faults::over(lab, &rows_table(), Act::Open);
    let store = Arc::clone(&faults) as Arc<dyn Store>;
    let engine = engine_over(lab, store, Some(role.status()));
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    let disabled = job.steps[0].finished.expect("the disable finished");
    let closed = job.steps[2].finished.expect("the close finished");
    assert!(disabled < closed, "the clock moved between them");
    let batches = faults.met();
    assert_eq!(batches.len(), 1, "one batch writes the rows");
    for (k, ((before, _), revision)) in rows_before.iter().zip(&revisions).enumerate() {
        let (after, _) = row(lab, window.jobs[k]).await;
        assert_eq!(after.state, TakeoverState::Reverted, "row {k}");
        assert_eq!(after.at, disabled, "row {k}: the disable's time");
        assert_eq!(after.committed_at, before.committed_at, "row {k}");
        let key = TAKEOVERS.key(&TakeoverId::for_job(window.jobs[k]));
        assert!(
            expects(&batches[0], TAKEOVERS.name(), &key, *revision),
            "row {k}"
        );
    }
    window.assert_reverted().await;
}

/// A close refused once, or of unknown outcome, landed or not, is written again: every row
/// ends `reverted` and the job succeeds.
#[tokio::test]
async fn a_close_refused_or_of_unknown_outcome_once_still_ends_every_row_reverted() {
    let runs: [(&str, Act); 3] = [
        ("precondition", Act::Refuse(precondition, 1)),
        ("timeout, not landed", Act::Refuse(timeout, 1)),
        ("timeout, landed", Act::Landed(timeout)),
    ];
    for (case, act) in runs {
        let window = committed().await;
        let lab = &window.lab;
        let faults = Faults::over(lab, &rows_table(), act);
        let engine = engine_over(lab, faults, None);
        let id = window.submit(&engine).await;
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::Succeeded, "{case}: {:?}", job.error);
        window.assert_reverted().await;
    }
}

/// A close that never lands rolls the job back with every row `done` (never `reverted` under a
/// rolled-back job) and the scopes off; with Windows silent, each row is reported.
#[tokio::test]
async fn a_close_that_never_lands_leaves_every_row_done_and_is_reported() {
    let window = committed().await;
    let lab = &window.lab;
    let faults = Faults::over(lab, &rows_table(), Act::Refuse(precondition, usize::MAX));
    let engine = engine_over(lab, faults, None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::RolledBack);
    window.assert_neither_and_told().await;
}

/// The revert leaves the leases, their client index, the record sets and the name owners as
/// the window left them.
#[tokio::test]
async fn the_revert_leaves_every_lease_and_name_as_it_was() {
    let window = committed().await;
    let lab = &window.lab;
    let before: Rows = data(lab).await;
    let leases = tenko_core::dhcp::tables::LEASES.name().to_string();
    assert!(
        before.iter().any(|(table, ..)| *table == leases),
        "setup: the window adopted leases"
    );
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(data(lab).await, before);
}

/// After the revert, Tenko's scopes off and Windows not yet back are reported `reverted`.
#[tokio::test]
async fn after_the_revert_the_silent_window_is_reported_reverted() {
    let window = committed().await;
    let lab = &window.lab;
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    window.finish(&engine, id).await;
    window.assert_reverted().await;
    let found = window.both_silent().await;
    assert!(
        !found.is_empty() && found.iter().all(|case| *case == Some(cases::REVERTED)),
        "{found:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Cancel and restart.

/// A cancel before the job starts ends it `canceled` with nothing switched off.
#[tokio::test]
async fn a_revert_canceled_before_it_starts_switches_nothing_off() {
    let window = committed().await;
    let lab = &window.lab;
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    let id = window.submit(&engine).await;
    engine
        .cancel(id, &lab.person_ctx().await)
        .await
        .expect("cancel");
    let job = window.finish(&engine, id).await;
    assert_eq!(job.state, JobState::Canceled);
    window.assert_tenko_serves().await;
}

/// A cancel while the disable is in flight, or while the applied step waits, ends the job
/// `canceled`: the disable's writes stay, every row stays `done`, and with Windows silent each
/// row is reported.
#[tokio::test]
async fn a_revert_canceled_after_its_disable_keeps_the_scopes_off_and_is_reported() {
    for at in ["disable", "applied"] {
        let window = committed().await;
        let lab = &window.lab;
        let role = Role::new(lab, None);
        let (store, faults): (Arc<dyn Store>, _) = if at == "disable" {
            let faults = Faults::over(lab, &scopes_table(), Act::Hold);
            (Arc::clone(&faults) as Arc<dyn Store>, Some(faults))
        } else {
            (lab.run.env.store.clone(), None)
        };
        let engine = engine_over(lab, store, Some(role.status()));
        let id = window.submit(&engine).await;
        let driver = {
            let engine = engine.clone();
            tokio::spawn(async move { engine.drive_once(id).await })
        };
        if let Some(faults) = &faults {
            tokio::time::timeout(Duration::from_secs(30), faults.held.notified())
                .await
                .expect("the disable is held");
        } else {
            tenko_core::testing::wait_until_async("the applied step asks the role", || async {
                role.calls() >= 1
            })
            .await;
        }
        engine
            .cancel(id, &lab.person_ctx().await)
            .await
            .expect("cancel");
        if let Some(faults) = &faults {
            faults.release();
        }
        // A step that waits for the role inside its call ends once the role serves.
        role.set(Some((true, u64::MAX)));
        join(lab, &AtomicU64::new(NUDGE_BUDGET), driver).await;
        let job = window.finish(&engine, id).await;
        assert_eq!(job.state, JobState::Canceled, "{at}");
        window.assert_neither_and_told().await;
    }
}

/// A process that dies just before or just after the disable or the close lands: after the
/// restart the step runs again and the revert ends as one that was never cut, the close
/// leaving a row already `reverted` as it is.
#[tokio::test]
async fn a_revert_cut_by_a_restart_runs_its_step_again_to_the_same_end() {
    for (table, land) in [
        (scopes_table(), false),
        (scopes_table(), true),
        (rows_table(), false),
        (rows_table(), true),
    ] {
        let window = committed().await;
        let lab = &window.lab;
        let faults = Faults::over(lab, &table, Act::Die { land });
        let dying = engine_over(lab, Arc::clone(&faults) as Arc<dyn Store>, None);
        let id = window.submit(&dying).await;
        tokio::select! {
            driven = dying.drive_once(id) => panic!("the step ended before the cut: {driven:?}"),
            () = faults.held.notified() => {}
        }
        drop(dying);
        let cut = [
            row(lab, window.jobs[0]).await.1,
            row(lab, window.jobs[1]).await.1,
        ];
        let restarted = engine_over(lab, lab.run.env.store.clone(), None);
        let job = window.finish(&restarted, id).await;
        assert_eq!(
            job.state,
            JobState::Succeeded,
            "{table} {land}: {:?}",
            job.error
        );
        window.assert_reverted().await;
        let disabled = job.steps[0].finished.expect("the disable finished");
        for (k, (job, cut)) in window.jobs.iter().zip(&cut).enumerate() {
            let (after, bytes) = row(lab, *job).await;
            assert_eq!(after.at, disabled, "{table} {land}: row {k}");
            if table == rows_table() && land {
                assert_eq!(bytes, *cut, "row {k} left as the cut close wrote it");
            }
        }
        let steps_done = (job.steps.iter())
            .filter(|step| matches!(step.state, StepState::Done))
            .count();
        assert_eq!(steps_done, 3, "{table} {land}");
    }
}

// ---------------------------------------------------------------------------------------
// The hold of an open revert job.

/// An open revert job holds every scope of the window: a person's edit, enable or delete of
/// one is refused 409 `migrate.takeover.running`, `reason=job`.
#[tokio::test]
async fn an_open_revert_job_holds_every_window_scope_against_a_persons_change() {
    use tenko_dhcp::config::scopes::ScopeChange;
    let window = committed().await;
    let lab = &window.lab;
    let engine = engine_over(lab, lab.run.env.store.clone(), None);
    window.submit(&engine).await;
    let config = dhcp_config(lab.run.env.store.clone());
    let person = lab.person_ctx().await;
    let held_by_job = || (RUNNING.to_owned(), Some("job".to_owned()));
    for k in 0..2 {
        assert_eq!(held(lab, k).await, Some("job"), "scope {k}");
        assert_eq!(change_scope(lab, k).await, Err(held_by_job()), "edit {k}");
        let enable = ScopeChange {
            enabled: Some(true),
            ..ScopeChange::default()
        };
        let enabled = config
            .update_scope(&person, lab.prefixes[k], enable, None, true)
            .await;
        let enabled = enabled.expect_err("refused").to_coded_error();
        let reason = enabled.params.get("reason").cloned();
        assert_eq!(
            (enabled.code.to_string(), reason),
            held_by_job(),
            "enable {k}"
        );
        let deleted = config.delete_scope(&person, lab.prefixes[k], None).await;
        let deleted = deleted.expect_err("refused").to_coded_error();
        let reason = deleted.params.get("reason").cloned();
        assert_eq!(
            (deleted.code.to_string(), reason),
            held_by_job(),
            "delete {k}"
        );
    }
    assert_eq!(window.enabled().await, [true; 2]);
}

mod commit;
mod expect_state;
mod words;
