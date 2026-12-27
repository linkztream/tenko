//! The bench of the tests of what the findings say when something cannot be read (issue
//! 152): one store double under the findings service and the routes, a second one under the
//! lease view, rows that do not decode, and the log lines and events of the test.
//!
//! The double ([`Rig`]) fails or panics a scan per table, has rows that are cut short, stops,
//! refuses to open a journal stream, ends one as lagged, and opens its views or gives its
//! changes later. Rows are written past it, so what a test arms never fails the setup. Every
//! time is the paused clock of tokio. "Bad" is a key or a value of the one byte `0xff`, which
//! nothing decodes.

use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError},
    time::Duration,
};

use axum::{
    Extension,
    body::{Body, to_bytes},
    http::Request,
};
use bytes::Bytes;
use futures::{FutureExt as _, Stream, StreamExt as _};
use serde_json::Value;
use tenko_core::{
    Action, Authorizer, CounterKey, Denied, DenyReason, JobId, MessageKey, NodeId, ObjectKind,
    ObjectRef, PrefixId, Principal, ProposalId, RequestCtx, Revision, ScopeFilter, ScopeRule,
    SiteId, SystemComponent, TableName, Timestamp, VrfId,
    audit::Digest,
    dhcp::{BindingState, ClientKey, DdnsState, Lease, tables::LEASES},
    ipam::Stamp,
    serde_util::HexBytes,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    alarm::{AlarmEvent, AlarmLevel},
    findings::{Finding, FindingQuery, FindingSource, FindingsConfig},
    observe::{ObserveConfig, dhcp::LeaseFacts, tables::FACTS},
    proposals::{
        IntentProposal, IntentProposalKind, IntentProposalState, ProposalSeverity, ProposalSubject,
        model::{OPEN_KEYS, PROPOSALS},
    },
    reconcile::{Reconciler, ReconcilerConfig},
    scope::ScopeIndex,
    tables::ALARMS,
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState, ManualTask, StepKind, StepRecord, StepSpec, StepState,
    tables::{BY_STATE, JOBS},
};
use tenko_store::{
    ChangeSet, ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, QuorumState,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreSafety, StoreStatus,
    Versioned, WatchError, WatchFilter, WriteBatch,
};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};
use tower::ServiceExt as _;

use crate::{API_BASE, dto::events::TopicSet, findings::FindingsService, state::AppState};

/// The finding that says that something could not be read: the marker.
pub(crate) const MARKER: &str = "health:59c82011958baea3cc0cc0b79429b271";
pub(crate) const BAD: [u8; 1] = [0xff];
/// Longer than any test: a view that opens, or a change that comes, never.
pub(crate) const NEVER: Duration = Duration::from_secs(365 * 86_400);

pub(crate) const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

pub(crate) const fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// Lets `time` of the paused clock pass. What the other tasks do at once is done when this
/// returns, also on blocking threads: the clock stands still while one runs.
pub(crate) async fn pass(time: Duration) {
    // test-lint: allow sleep every test of the bench has a paused clock
    tokio::time::sleep(time).await;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------
// The store double.

/// What a scan of a table does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Answers `sys.store.storage`.
    Disk,
    Panic,
}

struct Plan {
    faults: Vec<(TableName, Fault)>,
    /// The tables whose rows are cut short.
    short: Vec<TableName>,
    stopped: bool,
    no_watch: bool,
    /// No view opens before this time.
    opens: Instant,
    /// How long after its commit a change comes out of a stream.
    behind: Duration,
    safety: Option<StoreSafety>,
    quorum: Option<QuorumState>,
    /// The tables scanned and read by key, and the opened streams, with their times.
    scans: Vec<(TableName, Instant)>,
    gets: Vec<(TableName, Instant)>,
    watches: Vec<Instant>,
}

/// A store whose reads and streams a test decides. Clones share the plan.
#[derive(Clone)]
pub(crate) struct Rig {
    inner: Arc<dyn Store>,
    plan: Arc<Mutex<Plan>>,
    /// Counts the ends of the open streams as lagged.
    lags: Arc<watch::Sender<u64>>,
    /// Wakes the streams when `behind` changes.
    paced: Arc<watch::Sender<u64>>,
}

impl Rig {
    fn over(inner: Arc<dyn Store>) -> Self {
        Self {
            inner,
            plan: Arc::new(Mutex::new(Plan {
                faults: Vec::new(),
                short: Vec::new(),
                stopped: false,
                no_watch: false,
                opens: Instant::now(),
                behind: Duration::ZERO,
                safety: None,
                quorum: None,
                scans: Vec::new(),
                gets: Vec::new(),
                watches: Vec::new(),
            })),
            lags: Arc::new(watch::Sender::new(0)),
            paced: Arc::new(watch::Sender::new(0)),
        }
    }

    /// From now on a scan of `table` ends as `fault` says.
    pub(crate) fn fail(&self, table: &TableName, fault: Fault) {
        let mut plan = lock(&self.plan);
        plan.faults.retain(|(name, _)| name != table);
        plan.faults.push((table.clone(), fault));
    }

    /// From now on every scan is answered.
    pub(crate) fn heal(&self) {
        lock(&self.plan).faults.clear();
    }

    /// From now on a row of `table` that is read by key is shorter than the eight bytes of its
    /// revision, which the store on disk answers as a storage error.
    pub(crate) fn cut_short(&self, table: &TableName) {
        lock(&self.plan).short.push(table.clone());
    }

    /// The store stops on a storage failure: no view and no stream opens, and the open
    /// streams stay open and say nothing more.
    pub(crate) fn stop(&self) {
        lock(&self.plan).stopped = true;
    }

    /// What the disk guard reports.
    pub(crate) fn report(&self, safety: StoreSafety) {
        lock(&self.plan).safety = Some(safety);
    }

    /// What the store says of its quorum; it takes writes all the same.
    pub(crate) fn has_quorum(&self, quorum: QuorumState) {
        lock(&self.plan).quorum = Some(quorum);
    }

    /// From now on no journal stream opens.
    pub(crate) fn refuse_watch(&self) {
        lock(&self.plan).no_watch = true;
    }

    /// No view opens before `time` has passed.
    pub(crate) fn opens_after(&self, time: Duration) {
        lock(&self.plan).opens = Instant::now() + time;
    }

    /// From now on a change comes out of a stream `time` after its commit.
    pub(crate) fn behind(&self, time: Duration) {
        lock(&self.plan).behind = time;
        self.paced.send_modify(|count| *count += 1);
    }

    /// Ends the open streams as lagged. A change that is committed before the reader of the
    /// stream runs again lies in the gap.
    pub(crate) fn lag(&self) {
        self.lags.send_modify(|count| *count += 1);
    }

    /// The times at which `table` was scanned; scans at one time count once.
    pub(crate) fn scans(&self, table: &TableName) -> Vec<Instant> {
        Self::times(&lock(&self.plan).scans, table)
    }

    /// How often a row of `table` was read, by key or by a scan.
    pub(crate) fn reads(&self, table: &TableName) -> usize {
        let plan = lock(&self.plan);
        let of =
            |reads: &[(TableName, Instant)]| reads.iter().filter(|(name, _)| name == table).count();
        of(&plan.scans) + of(&plan.gets)
    }

    /// The times at which a stream was asked for.
    pub(crate) fn watches(&self) -> Vec<Instant> {
        lock(&self.plan).watches.clone()
    }

    fn times(reads: &[(TableName, Instant)], table: &TableName) -> Vec<Instant> {
        let mut times: Vec<Instant> = reads
            .iter()
            .filter(|(name, _)| name == table)
            .map(|(_, at)| *at)
            .collect();
        times.dedup();
        times
    }
}

struct RigView {
    inner: Arc<dyn ReadView>,
    plan: Arc<Mutex<Plan>>,
}

impl ReadView for RigView {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }

    fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError> {
        let short = {
            let mut plan = lock(&self.plan);
            plan.gets.push((table.clone(), Instant::now()));
            plan.short.contains(table)
        };
        match self.inner.get(table, key)? {
            Some(_) if short => Err(StoreError::Storage(
                "stored value is shorter than its revision".to_owned(),
            )),
            row => Ok(row),
        }
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(Bytes, Versioned)>, StoreError> {
        let fault = {
            let mut plan = lock(&self.plan);
            plan.scans.push((table.clone(), Instant::now()));
            plan.faults
                .iter()
                .find(|(name, _)| name == table)
                .map(|(_, fault)| *fault)
        };
        match fault {
            Some(Fault::Disk) => Err(StoreError::Storage("the test's disk".to_owned())),
            Some(Fault::Panic) => panic!("the test's scan of {table}"),
            None => self.inner.scan(table, range, limit, reverse),
        }
    }

    fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError> {
        self.inner.counter(counter)
    }
}

#[async_trait::async_trait]
impl Store for Rig {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        if lock(&self.plan).stopped {
            return Err(StoreError::Stopped);
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        let opens = lock(&self.plan).opens;
        // test-lint: allow sleep every test of the bench has a paused clock
        tokio::time::sleep_until(opens).await;
        if lock(&self.plan).stopped {
            return Err(StoreError::Stopped);
        }
        Ok(Arc::new(RigView {
            inner: self.inner.read(consistency).await?,
            plan: Arc::clone(&self.plan),
        }))
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        {
            let mut plan = lock(&self.plan);
            plan.watches.push(Instant::now());
            if plan.stopped {
                return Err(StoreError::Stopped);
            }
            if plan.no_watch {
                return Err(StoreError::Compacted {
                    oldest: Revision::ZERO,
                });
            }
        }
        // The pump notes when each change was committed, so a stream that is behind keeps the
        // pace of the writes.
        let mut changes = self.inner.watch(from, filter)?;
        let (sender, receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(change) = changes.next().await {
                if sender.send((Instant::now(), change)).is_err() {
                    return;
                }
            }
        });
        let state = (
            receiver,
            self.lags.subscribe(),
            self.paced.subscribe(),
            Arc::clone(&self.plan),
        );
        Ok(Box::pin(futures::stream::unfold(
            state,
            |(mut receiver, mut lags, mut paced, plan)| async move {
                let item = tokio::select! {
                    biased;
                    Ok(()) = lags.changed() => Err(WatchError::Lagged { last: Revision::ZERO }),
                    item = next_in_time(&mut receiver, &mut paced, &plan) => item?,
                };
                Some((item, (receiver, lags, paced, plan)))
            },
        )))
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        let status = self.inner.status();
        StoreStatus {
            quorum: lock(&self.plan).quorum.unwrap_or(status.quorum),
            ..status
        }
    }

    fn leadership(&self) -> watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }

    fn safety(&self) -> Option<StoreSafety> {
        lock(&self.plan).safety.clone()
    }
}

/// The next change, not before the stream's delay after its commit has passed.
async fn next_in_time(
    receiver: &mut mpsc::UnboundedReceiver<(Instant, Result<ChangeSet, WatchError>)>,
    paced: &mut watch::Receiver<u64>,
    plan: &Mutex<Plan>,
) -> Option<Result<ChangeSet, WatchError>> {
    let (committed, change) = receiver.recv().await?;
    loop {
        let due = committed + lock(plan).behind;
        tokio::select! {
            // test-lint: allow sleep every test of the bench has a paused clock
            () = tokio::time::sleep_until(due) => return Some(change),
            _ = paced.changed() => {}
        }
    }
}

// ---------------------------------------------------------------------------------------
// Who reads.

/// Reads the kinds it names, each in its scope, and nothing else.
pub(crate) struct Reads(pub(crate) Vec<(ObjectKind, ScopeFilter)>);

impl Reads {
    /// Reads everything of `kind`, and nothing else.
    pub(crate) fn all_of(kind: ObjectKind) -> Self {
        Self(vec![(kind, ScopeFilter::All)])
    }

    /// Reads what of `kind` lies in the network `prefix`, and nothing else.
    pub(crate) fn within(kind: ObjectKind, prefix: PrefixId) -> Self {
        let rule = ScopeRule::Prefix {
            id: prefix,
            subtree: true,
        };
        Self(vec![(kind, ScopeFilter::Only(vec![rule]))])
    }
}

impl Authorizer for Reads {
    fn check(
        &self,
        principal: &Principal,
        action: Action,
        object: &ObjectRef,
    ) -> Result<(), Denied> {
        let allowed = match self.scope(principal, action, object.kind) {
            ScopeFilter::All => true,
            // As the server's authorizer: a scoped reader reads the kind somewhere.
            ScopeFilter::Only(_) => object.id == tenko_auth::authz::ANYWHERE,
            ScopeFilter::Nothing => false,
        };
        if allowed {
            return Ok(());
        }
        Err(Denied {
            action,
            object: *object,
            reason: DenyReason::MissingPermission,
        })
    }

    fn scope(&self, _: &Principal, _: Action, kind: ObjectKind) -> ScopeFilter {
        self.0
            .iter()
            .find(|(own, _)| *own == kind)
            .map_or(ScopeFilter::Nothing, |(_, scope)| scope.clone())
    }
}

// ---------------------------------------------------------------------------------------
// The bench.

/// An answer of a route, and how long the caller waited for it.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Value,
    pub(crate) after: Duration,
}

impl Answer {
    /// The items of a page of findings.
    #[track_caller]
    pub(crate) fn items(&self) -> &[Value] {
        assert_eq!(self.status, 200, "{}", self.body);
        self.body["items"].as_array().expect("a page of findings")
    }

    /// The identifiers of the page's findings of `source`, the marker left out.
    #[track_caller]
    pub(crate) fn ids(&self, source: &str) -> Vec<&str> {
        let mut ids: Vec<&str> = self
            .items()
            .iter()
            .filter(|item| item["source"] == source && item["id"] != MARKER)
            .map(|item| item["id"].as_str().expect("an id"))
            .collect();
        ids.sort_unstable();
        ids
    }

    #[track_caller]
    pub(crate) fn is_marked(&self) -> bool {
        self.items().iter().any(|item| item["id"] == MARKER)
    }

    /// The answer is a problem with this status and code.
    #[track_caller]
    pub(crate) fn assert_problem(&self, status: u16, code: &str) {
        assert_eq!(
            (self.status, self.body["code"].as_str()),
            (status, Some(code)),
            "after {:?}: {}",
            self.after,
            self.body
        );
    }

    /// How many warnings of the status, or findings of the diagnostics, have `code`.
    #[track_caller]
    pub(crate) fn with_code<'a>(&'a self, list: &str, code: &str) -> Vec<&'a Value> {
        assert_eq!(self.status, 200, "{}", self.body);
        self.body[list]
            .as_array()
            .expect("a list")
            .iter()
            .filter(|item| item["code"] == code)
            .collect()
    }
}

/// How a bench differs from the usual one.
pub(crate) struct Setup {
    pub(crate) authorizer: Option<Reads>,
    pub(crate) config: FindingsConfig,
    /// The IPAM module runs, so the service reads the reconciliation view.
    pub(crate) view: bool,
    /// The service has a lease view with a follower, over a double of its own.
    pub(crate) leases: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            authorizer: None,
            config: FindingsConfig::default(),
            view: true,
            leases: false,
        }
    }
}

/// The API over one double, with the networks `192.0.2.0/24` and `198.51.100.0/24` and
/// without a finding. The findings service runs from [`Bench::start`].
pub(crate) struct Bench {
    /// The store of the findings service and of the routes.
    pub(crate) rig: Rig,
    /// The store of the lease view.
    pub(crate) lease_rig: Rig,
    /// The store under both.
    pub(crate) store: MemStore,
    pub(crate) state: AppState,
    pub(crate) findings: Arc<FindingsService>,
    pub(crate) ipam: Arc<IpamService>,
    pub(crate) network: PrefixId,
    pub(crate) other: PrefixId,
    pub(crate) site: SiteId,
    pub(crate) vrf: VrfId,
    scope: Arc<ScopeIndex>,
    leases: bool,
    stop: watch::Sender<bool>,
    /// Made with the bench, so a stop before the start is news to the service.
    stopped: watch::Receiver<bool>,
    started: OnceLock<Instant>,
}

impl Bench {
    pub(crate) async fn new() -> Self {
        Self::with(Setup::default()).await
    }

    /// A bench whose every caller has the rights of `reads`.
    pub(crate) async fn read_by(reads: Reads) -> Self {
        Self::with(Setup {
            authorizer: Some(reads),
            ..Setup::default()
        })
        .await
    }

    pub(crate) async fn with(setup: Setup) -> Self {
        let store = MemStore::default();
        let inner: Arc<dyn Store> = Arc::new(store.clone());
        let scope = Arc::new(ScopeIndex::new());
        inner
            .register_index(Arc::clone(&scope) as _)
            .expect("the anchors index");
        let ipam = IpamService::with_direct_jobs(Arc::clone(&inner)).expect("ipam");
        let (network, other, site) = (
            PrefixId::generate(),
            PrefixId::generate(),
            SiteId::generate(),
        );
        let command = |value: Value| -> IpamCommand {
            IpamCommand::CreatePrefix(serde_json::from_value(value).expect("prefix"))
        };
        ipam.execute(
            &[
                IpamCommand::CreateSite(
                    serde_json::from_value(serde_json::json!({ "id": site, "name": "site-1" }))
                        .expect("site"),
                ),
                command(serde_json::json!({
                    "id": network, "cidr": "192.0.2.0/24", "role": "network"
                })),
                command(serde_json::json!({
                    "id": other, "cidr": "198.51.100.0/24", "role": "network"
                })),
            ],
            &RequestCtx::system(SystemComponent::Api),
            &PlanOptions::default(),
        )
        .await
        .expect("the networks");
        let vrf = {
            let view = store.read(ReadConsistency::Local).await.expect("view");
            view.get_typed(&tenko_ipam::tables::PREFIXES, &network)
                .expect("read")
                .expect("the network")
                .0
                .vrf
        };
        let rig = Rig::over(Arc::clone(&inner));
        let mut state = AppState::new(Arc::new(rig.clone()));
        state.authorizer = setup.authorizer.map(|reads| Arc::new(reads) as _);
        let findings = FindingsService::new(
            Arc::new(rig.clone()),
            setup.config,
            setup.view,
            state.events().clone(),
        );
        let (stop, stopped) = watch::channel(false);
        Self {
            lease_rig: Rig::over(inner),
            rig,
            store,
            state,
            findings,
            ipam,
            network,
            other,
            site,
            vrf,
            scope,
            leases: setup.leases,
            stop,
            stopped,
            started: OnceLock::new(),
        }
    }

    /// From now on every caller has the rights of `reads`.
    pub(crate) fn read_as(&mut self, reads: Reads) {
        self.state.authorizer = Some(Arc::new(reads));
    }

    /// Starts the lease view's follower and the findings service, as the server does.
    pub(crate) fn start(&self) {
        self.started
            .set(Instant::now())
            .expect("a bench starts once");
        if self.leases {
            let leases = LeaseFacts::new(ObserveConfig::default());
            #[allow(clippy::default_trait_access)] // The token's crate is no dependency here.
            leases.spawn(Arc::new(self.lease_rig.clone()), Default::default());
            self.findings.set_leases(leases);
        }
        self.findings.spawn(self.stopped.clone());
    }

    /// Starts, and lets the first load end, which must be good.
    pub(crate) async fn start_loaded(&self) {
        self.start();
        pass(ms(10)).await;
        assert!(
            self.findings.index().revision() >= self.store.status().revision,
            "the first load is good"
        );
        assert!(!self.is_marked(), "and reads everything");
    }

    /// The node shuts down.
    pub(crate) fn shut_down(&self) {
        self.stop.send_replace(true);
    }

    /// The time since the start.
    pub(crate) fn now(&self) -> Duration {
        self.since_start(Instant::now())
    }

    fn since_start(&self, at: Instant) -> Duration {
        at - *self.started.get().expect("started")
    }

    /// Lets the time pass until `time` after the start.
    pub(crate) async fn at(&self, time: Duration) {
        // test-lint: allow sleep every test of the bench has a paused clock
        tokio::time::sleep_until(*self.started.get().expect("started") + time).await;
    }

    /// When the loads of the service began, after the start. A load alone scans the alarms.
    pub(crate) fn loads(&self) -> Vec<Duration> {
        let scans = self.rig.scans(ALARMS.name());
        scans.into_iter().map(|at| self.since_start(at)).collect()
    }

    /// Lets the time pass until `count` loads have begun, an hour at most.
    pub(crate) async fn loads_reach(&self, count: usize) {
        let limit = Instant::now() + secs(3_600);
        while self.loads().len() < count {
            assert!(
                Instant::now() < limit,
                "load {count} begins; the loads were at {:?}",
                self.loads()
            );
            pass(ms(100)).await;
        }
    }

    pub(crate) async fn get(&self, path: &str) -> Answer {
        let asked = Instant::now();
        let router = crate::api(self.state.clone())
            .0
            .layer(Extension(Arc::clone(&self.ipam)))
            .layer(Extension(Arc::clone(&self.scope)))
            .layer(Extension(Arc::clone(&self.findings)));
        let request = Request::get(format!("{API_BASE}{path}"))
            .body(Body::empty())
            .expect("request");
        let response = router.oneshot(request).await.expect("response");
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        Answer {
            status,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
            after: asked.elapsed(),
        }
    }

    /// The list, every finding on one page.
    pub(crate) async fn list(&self) -> Answer {
        self.get("/findings?limit=1000").await
    }

    /// Whether the index has the marker now, asked without a request.
    pub(crate) fn is_marked(&self) -> bool {
        self.findings.index().get(MARKER).is_some()
    }

    /// The findings of the reconciliation view in the index. The marker is none of them: it
    /// passes the filter of the source because it passes every filter except the severity.
    pub(crate) fn view_findings(&self) -> Vec<Finding> {
        let query = FindingQuery {
            sources: vec![FindingSource::Reconcile],
            limit: Some(1_000),
            ..FindingQuery::default()
        };
        let page = self.findings.index().list(&query, &|_| true);
        let mut items = page.expect("the list").items;
        items.retain(|finding| finding.id != MARKER);
        items
    }

    /// The events of the topic `findings` from now on.
    pub(crate) async fn events(&self) -> Events {
        let stream = crate::sse::event_stream(
            self.state.events(),
            &self.store,
            None,
            TopicSet::parse("findings").expect("the topic"),
            Principal::system(SystemComponent::Api),
            None,
        )
        .await
        .expect("a stream without a credential opens");
        Events(Box::pin(stream.map(|chunk| match chunk {
            Ok(bytes) => bytes,
            Err(never) => match never {},
        })))
    }

    // -----------------------------------------------------------------------------------
    // Rows, written past the double.

    pub(crate) async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Ipam), Timestamp::now());
        put(&mut batch);
        self.store.propose(batch).await.expect("written");
    }

    /// Writes a bad value at `key` of `table`.
    pub(crate) async fn spoil(&self, table: &TableName, key: impl AsRef<[u8]>) {
        self.write(|batch| {
            batch.put(table.clone(), key.as_ref().to_vec(), BAD.to_vec());
        })
        .await;
    }

    /// Writes an open proposal for the device `mac` at `ip`.
    pub(crate) async fn propose(&self, mac: &str, ip: &str) -> IntentProposal {
        let now = Timestamp::now();
        let proposal = IntentProposal {
            id: ProposalId::generate(),
            kind: IntentProposalKind::DiscoveredHost,
            rule: "ipam.reconcile.discovered_mac".to_owned(),
            key: format!("discovered_host/mac:{mac}"),
            subject: ProposalSubject {
                mac: Some(mac.parse().expect("mac")),
                ip: Some(ip.parse().expect("ip")),
                vrf: Some(self.vrf),
                prefix: Some(self.network),
                ..ProposalSubject::default()
            },
            severity: ProposalSeverity::Info,
            state: IntentProposalState::Open,
            summary: format!("{ip} for the test"),
            params: BTreeMap::new(),
            evidence: Vec::new(),
            commands: Vec::new(),
            choices: Vec::new(),
            fingerprint: Digest([1; 32]),
            created: now,
            updated: now,
            decided: None,
            reason: None,
            adopted_by: None,
            results: Vec::new(),
            superseded_by: None,
            adoption_error: None,
            revision: Revision::ZERO,
        };
        self.write(|batch| {
            batch
                .put_typed(&PROPOSALS, &proposal.id, &proposal)
                .expect("proposal");
            batch
                .put_typed(&OPEN_KEYS, &proposal.key, &proposal.id)
                .expect("key");
        })
        .await;
        proposal
    }

    /// Writes the critical alarm of the network `prefix`.
    pub(crate) async fn alarm(&self, prefix: PrefixId, cidr: &str) {
        let alarm = AlarmEvent {
            prefix,
            vrf: self.vrf,
            cidr: cidr.parse().expect("cidr"),
            level: AlarmLevel::Critical,
            previous: AlarmLevel::Normal,
            permille: 950,
            used: 242,
            reserved: 0,
            capacity: 254,
            warn_pct: Some(80),
            crit_pct: Some(90),
            at: Timestamp::now(),
        };
        self.write(|batch| {
            batch.put_typed(&ALARMS, &prefix, &alarm).expect("alarm");
        })
        .await;
    }

    /// Writes a job in `state` whose one step waits for a person.
    pub(crate) async fn job(&self, state: JobState) -> JobId {
        let (id, now) = (JobId::generate(), Timestamp::now());
        let kind = StepKind::from_static("jobs.test.hand_over");
        let task = ManualTask {
            instruction: MessageKey::from_static("jobs.test.hand_over"),
            args: BTreeMap::new(),
            undo: None,
        };
        let job = Job {
            id,
            spec: JobSpec {
                kind: JobKind::from_static("jobs.test.hand_over"),
                title: MessageKey::from_static("jobs.test.title"),
                targets: Vec::new(),
                steps: vec![StepSpec {
                    kind: kind.clone(),
                    params: HexBytes(vec![0xa0]),
                    timeout: None,
                }],
                timeout: secs(3_600),
                group: None,
                group_limit: None,
                idempotency: None,
                node: None,
            },
            state,
            steps: vec![StepRecord {
                index: 0,
                kind,
                state: if state == JobState::Waiting {
                    StepState::WaitingForManual {
                        task,
                        deadline: None,
                    }
                } else {
                    StepState::Done
                },
                attempts: 1,
                started: Some(now),
                finished: None,
                output: None,
            }],
            created: Stamp::new(now, Principal::system(SystemComponent::Jobs)),
            started: Some(now),
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        };
        self.write(|batch| {
            batch.put_typed(&JOBS, &id, &job).expect("job");
            batch
                .put_typed(&BY_STATE, &(state, id), &())
                .expect("state");
        })
        .await;
        id
    }

    /// Has a source see a device on the edge address `192.0.2.0`, which the reconciliation
    /// view lists as a scan artifact.
    pub(crate) async fn sight_artifact(&self) {
        let reconciler = Reconciler::new(Arc::clone(&self.ipam), ReconcilerConfig::default())
            .expect("reconciler");
        let now = Timestamp::now();
        let source = tenko_core::observe::ObservationSource::Probe {
            node: NodeId(7),
            method: tenko_core::observe::ProbeMethod::Arp,
        };
        reconciler
            .ingest(tenko_ipam::observe::IngestBatch {
                observations: vec![tenko_core::observe::Observation {
                    id: tenko_core::ObservationId::generate(),
                    source: source.clone(),
                    subject: tenko_core::observe::Observed::Address {
                        vrf: self.vrf,
                        ip: "192.0.2.0".parse().expect("ip"),
                        mac: Some("00:00:5e:00:53:02".parse().expect("mac")),
                    },
                    observed_at: now,
                    received_at: now,
                    expires_at: now.checked_add(secs(900)),
                }],
                source,
                complete: false,
                received_at: now,
            })
            .await
            .expect("ingest");
    }

    /// The key and the value of the first stored observation.
    pub(crate) async fn observation(&self) -> (Bytes, Bytes) {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let rows = view.scan(FACTS.name(), KeyRange::all(), 1, false);
        let (key, row) = rows.expect("scan").remove(0);
        (key, row.value)
    }

    /// Writes the active lease of `ip`, as a new transaction of its client.
    pub(crate) async fn lease(&self, ip: &str) {
        let now = Timestamp::now();
        let lease = Lease {
            addr: ip.parse().expect("ip"),
            vrf: self.vrf,
            scope: self.network,
            client: ClientKey {
                htype: 1,
                chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x77]),
                client_id: None,
            },
            state: BindingState::Active,
            cltt: now,
            ends: now.checked_add(secs(86_400)).expect("time"),
            tstp: None,
            tsfp: None,
            atsfp: None,
            node: NodeId(1),
            share: None,
            hostname: None,
            fqdn: None,
            fqdn_flags: None,
            ddns_policy: None,
            ddns: DdnsState::default(),
            fingerprint: None,
            relay: None,
            observed_at: None,
            granted: Some(now),
            adopted: None,
        };
        self.write(|batch| {
            batch
                .put_typed(&LEASES, &(lease.vrf, lease.addr), &lease)
                .expect("lease");
        })
        .await;
    }
}

/// The events of the topic `findings`.
pub(crate) struct Events(Pin<Box<dyn Stream<Item = Bytes> + Send>>);

impl Events {
    /// The data of the events since the last call, oldest first.
    pub(crate) fn new_ones(&mut self) -> Vec<Value> {
        let mut events = Vec::new();
        while let Some(Some(bytes)) = self.0.next().now_or_never() {
            let text = String::from_utf8(bytes.to_vec()).expect("UTF-8");
            let data = text.lines().filter_map(|line| line.strip_prefix("data: "));
            events.extend(data.map(|data| serde_json::from_str::<Value>(data).expect("JSON")));
        }
        events
    }
}

// ---------------------------------------------------------------------------------------
// The log.

struct Line {
    runtime: Option<tokio::runtime::Id>,
    level: tracing::Level,
    text: String,
}

/// The lines Tenko logs, of every thread of the process.
struct Lines(Arc<Mutex<Vec<Line>>>);

struct Text(String);

impl tracing::field::Visit for Text {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value}", field.name());
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("tenko")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = Text(event.metadata().target().to_owned());
        event.record(&mut text);
        lock(&self.0).push(Line {
            runtime: tokio::runtime::Handle::try_current()
                .ok()
                .map(|handle| handle.id()),
            level: *event.metadata().level(),
            text: text.0,
        });
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The log lines of this test: the ones of its runtime, whose blocking threads log too, which
/// a subscriber of the test's thread alone would miss.
pub(crate) struct Log(Arc<Mutex<Vec<Line>>>);

impl Log {
    pub(crate) fn open() -> Self {
        static LINES: OnceLock<Arc<Mutex<Vec<Line>>>> = OnceLock::new();
        let lines = LINES.get_or_init(|| {
            let lines = Arc::new(Mutex::new(Vec::new()));
            tracing::subscriber::set_global_default(Lines(Arc::clone(&lines)))
                .expect("the only subscriber of this test process");
            lines
        });
        Self(Arc::clone(lines))
    }

    /// The lines so far, at every level.
    pub(crate) fn all(&self) -> Vec<String> {
        self.of(|_| true)
    }

    /// The lines so far at `level`.
    pub(crate) fn at(&self, level: tracing::Level) -> Vec<String> {
        self.of(|own| own == level)
    }

    fn of(&self, keep: impl Fn(tracing::Level) -> bool) -> Vec<String> {
        let runtime = tokio::runtime::Handle::current().id();
        lock(&self.0)
            .iter()
            .filter(|line| line.runtime == Some(runtime) && keep(line.level))
            .map(|line| line.text.clone())
            .collect()
    }
}
