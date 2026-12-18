//! The takeover guards that need tenko-migrate (rows H1 and H12 of the takeover start
//! contract): a job whose spec `job::spec` built holds its scope, and the removal or the
//! rebuild of a run's scope is refused while a takeover holds it, before any of its
//! reservations is deleted or written, also when the start commits after the removal or the
//! prepare judged the scope. The tests drive the real mirror service, IPAM and DHCP
//! configuration services on the store of a test installation, with a run approved for the
//! reference plan. Job records and takeover rows are written directly. Documentation
//! addresses (RFC 5737), MACs (RFC 7042) and names (`example.test`).
//!
//! | Row | Given | Action | Expected |
//! |---|---|---|---|
//! | H1 | an open job whose spec `job::spec` built for the scope | `scope_held` | `job` |
//! | H1 | the same job final | `scope_held` | none |
//! | H12 | held (a `job::spec` job, a revert job, a `Reverted` row) | a person's `remove` | 409 `migrate.takeover.running`, `reason`, `scope`; store revision unchanged, the reservation stays |
//! | H12 | not held; held, then the job final | `remove` | removed, the reservation with it |
//! | H12 | held, a newer snapshot | a later sitting's `prepare` (the rebuild branch) | 409 as above; nothing written, the reservation stays |
//! | H12 | not held, a newer snapshot | the same rebuild | accepted |
//! | H19 | a `Reverted` or `Silencing` row of the network, no prefix of it | the first sitting's `prepare` | 409 as H10; nothing written, no prefix, range or scope |
//! | H19 | a `Done` or `RolledBack` row, no prefix | the same prepare | accepted |
//! | start between | a start commits between the plan and the commit of the removal's first reservation chunk | `remove` | 409 as above; no reservation deleted, the scope stays |
//! | start between | the removal's first chunk committed before the start, the second planned before it | `remove` | 409 as above; the second reservation and the scope stay |
//! | held | held; a newer snapshot whose only difference is a reservation | a later sitting's `prepare` | 409 as above; nothing written |
//! | not held | the same | the same | the reservation is written |

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use ipnet::IpNet;
use serde_json::{Value, json};
use tenko_auth::{
    clock::Clock,
    settings::Profile,
    testing::{TestEnv, approval},
};
use tenko_core::{
    Coded, Credentials, DelegationId, JobId, MirrorId, ObjectRef, PrefixId, Principal, RequestCtx,
    Revision, SessionId, SystemComponent, TakeoverId, Timestamp, UserId,
    auth::Delegated,
    dhcp::{LeaseTimes, tables::SCOPES},
    ir::SourceKindLabel,
    migrate::{
        Takeover, TakeoverCounts, TakeoverState,
        codes::TAKEOVER_RUNNING,
        jobs::{REVERT, TAKEOVER},
        tables::{RUNS, TAKEOVERS},
    },
};
use tenko_dhcp::config::{ConfigService, scope_held};
use tenko_ipam::{DirectJobs, IpamConfig, IpamService, reserve::WINDOWS_KEY_FORMAT, tables::HOSTS};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_migrate::{
    mirror::{
        MirrorError, MirrorService, body,
        service::{Decoded, NewMirror},
    },
    takeover::job::{self, Params},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
    ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
    format::{self, StoredFormat},
};

const CIDR: &str = "192.0.2.0/24";
/// The script's address: the only one its delegated session is accepted from.
const SCRIPT: &str = "192.0.2.40";
/// The reserved host every snapshot names.
const PRINTER: &str = "printer";
/// The reserved host a snapshot of two reservations names too.
const SCANNER: &str = "scanner";

fn cidr() -> IpNet {
    CIDR.parse().expect("cidr")
}

/// The reservations a push carries: the printer, then the scanner.
fn reservations(count: usize) -> Vec<Value> {
    [
        json!({ "ip": "192.0.2.150", "client": { "mac": "00:00:5e:00:53:02" }, "name": PRINTER }),
        json!({ "ip": "192.0.2.151", "client": { "mac": "00:00:5e:00:53:03" }, "name": SCANNER }),
    ]
    .into_iter()
    .take(count)
    .collect()
}

/// A snapshot of the plan's scope at `sequence` with the lease time `lease_secs`, one pool
/// and the first `count` of [`reservations`].
fn snapshot(sequence: u64, lease_secs: u64, count: usize) -> tenko_core::ir::MirrorSnapshot {
    let origin = json!({ "sheet": "Get-DhcpServerv4Scope", "column": "ScopeId=192.0.2.0" });
    let scope = json!({
        "cidr": CIDR, "name": "Office", "description": "pushed text", "active": true,
        "lease_secs": lease_secs,
        "ranges": [{ "first": "192.0.2.100", "last": "192.0.2.199" }],
        "exclusions": [],
        "reservations": reservations(count),
        "options": [],
        "restricted": false, "delay_ms": 0, "origin": origin
    });
    let envelope: Value = json!({
        "format": 1, "sequence": sequence, "taken_at": "2026-11-01T08:00:00Z",
        "source": {
            "kind": "windows-dhcp", "server": "dhcp1.corp.example.test",
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [], "scopes": [scope],
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": []
        },
        "losses": { "entries": [] }
    });
    body::decode(envelope.to_string().as_bytes(), false).expect("a snapshot")
}

/// A run approved for the reference plan, its mirror with one push, and the run's scope
/// prepared by its first sitting.
struct Lab {
    env: TestEnv,
    admin: RequestCtx,
    service: Arc<MirrorService>,
    ipam: Arc<IpamService>,
    config: Arc<ConfigService>,
    mirror: MirrorId,
    pusher: RequestCtx,
    run: DelegationId,
    prefix: PrefixId,
    /// The store under IPAM and the DHCP configuration.
    between: Arc<Between>,
    /// The reservations each push carries.
    count: usize,
}

impl Lab {
    /// The run, its mirror with one push, and the first sitting with its context, before
    /// the sitting prepares the scope: no prefix of the network exists yet.
    async fn pushed() -> (Self, Delegated, RequestCtx) {
        Self::pushed_with(1).await
    }

    /// [`Lab::pushed`] with pushes of `count` reservations.
    async fn pushed_with(count: usize) -> (Self, Delegated, RequestCtx) {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let store: Arc<dyn Store> = env.store.clone();
        set_format(&store).await;
        let source: IpAddr = SCRIPT.parse().expect("an address");
        let delegated = env
            .delegate_for(
                &admin,
                &approval::Script::default(),
                source,
                &approval::plan(),
            )
            .await
            .expect("a delegated session");
        let bearer = Credentials::Bearer(delegated.secret.expose().to_owned());
        let principal = env
            .service
            .authenticate_from(&bearer, Some(source), env.now())
            .await
            .expect("the session")
            .principal;
        let clock: Arc<dyn Clock> = env.clock.clone();
        let service = Arc::new(
            MirrorService::new(Arc::clone(&store), Arc::clone(&env.service)).with_clock(clock),
        );
        let new = NewMirror {
            name: "dhcp1".to_owned(),
            kind: SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: None,
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (item, _) = service.create(&admin, new).await.expect("a mirror");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        let between = Arc::new(Between {
            inner: (*env.store).clone(),
            armed: Mutex::new(None),
        });
        let writers: Arc<dyn Store> = between.clone();
        let lab = Self {
            ipam: IpamService::with_direct_jobs(Arc::clone(&writers)).expect("IPAM"),
            config: ConfigService::with_direct_jobs(writers),
            env,
            admin,
            service,
            mirror: item.mirror.id,
            pusher,
            run: delegated.delegation,
            prefix: PrefixId::generate(),
            between,
            count,
        };
        lab.push(1, 691_200).await;
        let sitting = lab.first_sitting().await;
        let run_cx = RequestCtx::new(principal).at(lab.env.now());
        (lab, sitting, run_cx)
    }

    async fn new() -> Self {
        Self::new_with(1).await
    }

    /// [`Lab::new`] with pushes of `count` reservations.
    async fn new_with(count: usize) -> Self {
        let (mut lab, sitting, run_cx) = Self::pushed_with(count).await;
        let prepared = lab
            .prepare_first(&sitting, &run_cx)
            .await
            .expect("prepared");
        lab.prefix = prepared;
        assert!(lab.reservation().await, "setup: the reservation is written");
        lab
    }

    /// The first sitting's prepare of the scope; answers its prefix.
    async fn prepare_first(
        &self,
        sitting: &Delegated,
        run_cx: &RequestCtx,
    ) -> Result<PrefixId, MirrorError> {
        let prepared = self.service.prepare(
            run_cx,
            (&*self.ipam, &*self.config),
            sitting,
            self.mirror,
            cidr(),
        );
        Ok(prepared.await?.prefix)
    }

    fn store(&self) -> Arc<dyn Store> {
        self.env.store.clone()
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        let read = self.env.store.read(ReadConsistency::Local);
        read.await.expect("a view")
    }

    fn revision(&self) -> Revision {
        self.env.store.status().revision
    }

    async fn push(&self, sequence: u64, lease_secs: u64) {
        // A later push waits out the mirror's push rate.
        if sequence > 1 {
            let later = self.env.now().checked_add(Duration::from_secs(700));
            self.env.clock.set(later.expect("time"));
        }
        self.service.admit(self.mirror).await.expect("admitted");
        let decoded = Decoded::of(snapshot(sequence, lease_secs, self.count)).expect("decoded");
        self.service
            .push(&self.pusher, self.mirror, decoded, ())
            .await
            .expect("pushed");
    }

    /// The run's first sitting, as the run row records it.
    async fn first_sitting(&self) -> Delegated {
        let view = self.view().await;
        let (record, _) = view
            .get_typed(&RUNS, &self.run)
            .expect("read")
            .expect("the run");
        let sitting = record.sittings.first().expect("a sitting");
        Delegated {
            id: self.run,
            approval: sitting.approval,
            approved_at: sitting.approved_at,
        }
    }

    /// A later sitting of the run, approved a day after everything the first one wrote, and
    /// the context of its session.
    async fn later_sitting(&self) -> (Delegated, RequestCtx) {
        let first = self.first_sitting().await;
        let at = Timestamp::now()
            .checked_add(Duration::from_secs(86_400))
            .expect("time");
        let sitting = Delegated {
            approved_at: at,
            ..first
        };
        let Principal::User { id, strength, .. } = self.run_principal().await else {
            panic!("the run acts as a user");
        };
        let cx = RequestCtx::new(Principal::User {
            id,
            session: SessionId::generate(),
            strength,
            delegation: Some(self.run),
        })
        .at(at);
        (sitting, cx)
    }

    /// The principal the run's first sitting wrote the prefix as.
    async fn run_principal(&self) -> Principal {
        let view = self.view().await;
        let (prefix, _) = view
            .get_typed(&tenko_ipam::tables::PREFIXES, &self.prefix)
            .expect("read")
            .expect("the prefix");
        prefix.meta.created.by
    }

    /// Whether the reserved host the snapshot names is still live.
    async fn reservation(&self) -> bool {
        let view = self.view().await;
        view.scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false)
            .expect("read")
            .into_iter()
            .any(|(_, host, _)| host.name.as_str() == PRINTER && !host.meta.is_deleted())
    }

    /// How many of the reserved hosts the snapshots name are live.
    async fn live_reservations(&self) -> usize {
        let view = self.view().await;
        view.scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false)
            .expect("read")
            .into_iter()
            .filter(|(_, host, _)| {
                [PRINTER, SCANNER].contains(&host.name.as_str()) && !host.meta.is_deleted()
            })
            .count()
    }

    /// The scope as stored, without its revision.
    async fn scope(&self) -> Option<tenko_core::dhcp::Scope> {
        let view = self.view().await;
        let found = view.get_typed(&SCOPES, &self.prefix).expect("read");
        found.map(|(scope, _)| scope)
    }

    async fn held(&self) -> Option<&'static str> {
        let view = self.view().await;
        scope_held(view.as_ref(), self.prefix, cidr()).expect("scope_held")
    }

    /// The spec of the scope's takeover job, as `job::spec` builds it.
    async fn spec(&self) -> JobSpec {
        let params = Params {
            run: self.run,
            mirror: self.mirror,
            scope: cidr(),
            starts: BTreeMap::new(),
        };
        let view = self.view().await;
        job::spec(
            view.as_ref(),
            &params,
            self.prefix,
            Duration::from_secs(3_600),
        )
        .expect("spec")
    }

    async fn remove(&self) -> Result<(), MirrorError> {
        self.service
            .remove(
                &self.admin,
                (&*self.ipam, &*self.config),
                (self.run, None),
                cidr(),
            )
            .await
    }

    /// The rebuild of the scope from a newer snapshot by a later sitting.
    async fn rebuild(&self) -> Result<(), MirrorError> {
        self.push(2, 86_400).await;
        let (sitting, cx) = self.later_sitting().await;
        self.service
            .prepare(
                &cx,
                (&*self.ipam, &*self.config),
                &sitting,
                self.mirror,
                cidr(),
            )
            .await
            .map(|_| ())
    }
}

async fn set_format(store: &Arc<dyn Store>) {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let expected = format::read_stored(view.as_ref()).expect("read");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    let record = StoredFormat {
        version: WINDOWS_KEY_FORMAT,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected.map(|(_, at)| at), &record).expect("stage");
    store.propose(batch).await.expect("the format record");
}

/// Writes a job record with `spec` in `state`, as a submission and its transitions leave it.
async fn put_job(store: &Arc<dyn Store>, spec: JobSpec, state: JobState) -> JobId {
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    let id = stage_job(&mut batch, spec, state);
    store.propose(batch).await.expect("the job");
    id
}

/// Stages the rows of a job record with `spec` in `state`; answers its id.
fn stage_job(batch: &mut WriteBatch, spec: JobSpec, state: JobState) -> JobId {
    let id = JobId::generate();
    let job = Job {
        id,
        spec,
        state,
        steps: Vec::new(),
        created: tenko_core::ipam::Stamp::new(
            Timestamp::now(),
            Principal::system(SystemComponent::Api),
        ),
        started: None,
        runner: None,
        revision: Revision::ZERO,
        cancel_requested: None,
        error: None,
        finished: None,
    };
    batch.put_typed(&JOBS, &id, &job).expect("job");
    batch
        .put_typed(&BY_STATE, &(state, id), &())
        .expect("state");
    for target in &job.spec.targets {
        batch
            .put_typed(&BY_TARGET, &(*target, id), &())
            .expect("target");
    }
    id
}

async fn set_job(store: &Arc<dyn Store>, id: JobId, state: JobState) {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let (mut job, _) = view.get_typed(&JOBS, &id).expect("read").expect("the job");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&BY_STATE, &(job.state, id));
    job.state = state;
    batch.put_typed(&JOBS, &id, &job).expect("job");
    batch
        .put_typed(&BY_STATE, &(state, id), &())
        .expect("state");
    store.propose(batch).await.expect("the state");
}

async fn put_row(store: &Arc<dyn Store>, job: JobId, state: TakeoverState) {
    let row = Takeover {
        id: TakeoverId::for_job(job),
        mirror: MirrorId::generate(),
        scope: cidr(),
        sequence: 1,
        state,
        counts: TakeoverCounts::default(),
        partner: None,
        job,
        at: Timestamp::now(),
        by: UserId::generate(),
        run: None,
        silencing_at: None,
        restore: BTreeMap::new(),
        committed_at: None,
        final_seq: BTreeMap::new(),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
    store.propose(batch).await.expect("the row");
}

/// What holds the scope in a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// An open (waiting) takeover job whose spec `job::spec` built.
    Takeover,
    /// An open revert job: kind revert, the takeover job's targets, no parameters.
    Revert,
    /// A `Reverted` row whose job succeeded.
    Reverted,
}

impl Hold {
    const EVERY: [Self; 3] = [Self::Takeover, Self::Revert, Self::Reverted];

    fn reason(self) -> &'static str {
        match self {
            Self::Takeover | Self::Revert => "job",
            Self::Reverted => "reverted",
        }
    }

    /// Holds the scope of `lab`; answers the hold's job.
    async fn apply(self, lab: &Lab) -> JobId {
        let mut spec = lab.spec().await;
        let state = match self {
            Self::Takeover => JobState::Waiting,
            Self::Revert => {
                spec.kind = JobKind::from_static(REVERT);
                for step in &mut spec.steps {
                    step.params = tenko_core::serde_util::HexBytes(Vec::new());
                }
                JobState::Waiting
            }
            Self::Reverted => JobState::Succeeded,
        };
        let job = put_job(&lab.store(), spec, state).await;
        if self == Self::Reverted {
            put_row(&lab.store(), job, TakeoverState::Reverted).await;
        }
        job
    }
}

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: Result<T, MirrorError>, hold: Hold, what: &str) {
    assert_refused_as(result, hold.reason(), &format!("{what} under {hold:?}"));
}

/// The refusal of a held scope: 409 `migrate.takeover.running` with `reason` and the scope's
/// network.
#[track_caller]
fn assert_refused_as<T: std::fmt::Debug>(result: Result<T, MirrorError>, reason: &str, what: &str) {
    let error = result.expect_err(what).to_coded_error();
    assert_eq!(
        (error.code.as_ref(), error.status),
        (TAKEOVER_RUNNING, 409),
        "{what}: {error:?}"
    );
    assert_eq!(
        error.params.get("reason").map(String::as_str),
        Some(reason),
        "{what}"
    );
    assert_eq!(
        error.params.get("scope").map(String::as_str),
        Some(CIDR),
        "{what}"
    );
}

// --- H1: the spec `job::spec` writes ---

#[tokio::test]
async fn a_takeover_job_from_job_spec_holds_its_scope_until_it_ends() {
    let lab = Lab::new().await;
    let spec = lab.spec().await;
    assert_eq!(spec.kind, JobKind::from_static(TAKEOVER));
    assert!(spec.targets.contains(&ObjectRef::from(lab.prefix)));
    let job = put_job(&lab.store(), spec, JobState::Waiting).await;
    assert_eq!(lab.held().await, Some("job"));
    set_job(&lab.store(), job, JobState::RolledBack).await;
    assert_eq!(lab.held().await, None, "a final job holds nothing");
}

// --- H12: the removal ---

#[tokio::test]
async fn a_held_scope_is_not_removed_and_keeps_its_reservations() {
    for hold in Hold::EVERY {
        let lab = Lab::new().await;
        hold.apply(&lab).await;
        let before = lab.revision();
        assert_refused(lab.remove().await, hold, "remove");
        assert_eq!(lab.revision(), before, "{hold:?}: nothing written");
        assert!(lab.reservation().await, "{hold:?}: the reservation stays");
    }
}

/// The neighbor: a scope not held, and a scope whose job ended, are removed with their
/// reservations. Regression guard, green on the inert shape.
#[tokio::test]
async fn a_scope_not_held_or_released_is_removed_with_its_reservations() {
    for released in [false, true] {
        let lab = Lab::new().await;
        if released {
            let job = Hold::Takeover.apply(&lab).await;
            set_job(&lab.store(), job, JobState::RolledBack).await;
            put_row(&lab.store(), job, TakeoverState::RolledBack).await;
        }
        lab.remove()
            .await
            .unwrap_or_else(|error| panic!("released {released}: {error:?}"));
        assert!(!lab.reservation().await, "released {released}");
        let view = lab.view().await;
        let scope = view.get_typed(&SCOPES, &lab.prefix).expect("read");
        assert!(scope.is_none(), "released {released}: the scope is gone");
    }
}

// --- H12: the rebuild branch of the prepare ---

#[tokio::test]
async fn a_held_scope_is_not_rebuilt_and_keeps_its_reservations() {
    for hold in Hold::EVERY {
        let lab = Lab::new().await;
        hold.apply(&lab).await;
        let (sitting, cx) = lab.later_sitting().await;
        lab.push(2, 86_400).await;
        let before = lab.revision();
        let result = lab
            .service
            .prepare(
                &cx,
                (&*lab.ipam, &*lab.config),
                &sitting,
                lab.mirror,
                cidr(),
            )
            .await;
        assert_refused(result, hold, "rebuild");
        assert_eq!(lab.revision(), before, "{hold:?}: nothing written");
        assert!(lab.reservation().await, "{hold:?}: the reservation stays");
    }
}

/// The neighbor: the same rebuild of a scope not held. Regression guard, green on the inert
/// shape.
#[tokio::test]
async fn a_scope_not_held_is_rebuilt() {
    let lab = Lab::new().await;
    lab.rebuild().await.expect("rebuilt");
    let view = lab.view().await;
    let rebuilt = (view.scan_typed(&SCOPES, KeyRange::all(), usize::MAX, false))
        .expect("read")
        .into_iter()
        .any(|(_, scope, _)| scope.lease == Some(LeaseTimes::fixed(86_400)));
    assert!(rebuilt, "the scope carries the newer lease time");
}

// --- H19: a fresh prepare of a network a row holds ---

/// Whether the store holds a live prefix of the network, a range or a scope.
async fn anything_prepared(lab: &Lab) -> (bool, usize, usize) {
    let view = lab.view().await;
    let prefixes = view.scan_typed(
        &tenko_ipam::tables::PREFIXES,
        KeyRange::all(),
        usize::MAX,
        false,
    );
    let prefix = (prefixes.expect("read").into_iter())
        .any(|(_, prefix, _)| prefix.cidr == cidr() && !prefix.meta.is_deleted());
    let ranges = view.scan_typed(
        &tenko_ipam::tables::RANGES,
        KeyRange::all(),
        usize::MAX,
        false,
    );
    let scopes = view.scan_typed(&SCOPES, KeyRange::all(), usize::MAX, false);
    (
        prefix,
        ranges.expect("read").len(),
        scopes.expect("read").len(),
    )
}

/// A `Reverted` or `Silencing` row of the network, and no prefix of it: the first sitting's
/// prepare is refused as a new scope of a held prefix is (H10), before IPAM writes the
/// prefix or its range.
#[tokio::test]
async fn a_network_a_row_holds_is_not_prepared_and_nothing_is_written() {
    for (state, reason) in [
        (TakeoverState::Reverted, "reverted"),
        (TakeoverState::Silencing, "silencing"),
    ] {
        let (lab, sitting, run_cx) = Lab::pushed().await;
        put_row(&lab.store(), JobId::generate(), state).await;
        assert_eq!(anything_prepared(&lab).await, (false, 0, 0), "{state:?}");
        let before = lab.revision();
        let result = lab.prepare_first(&sitting, &run_cx).await;
        assert_refused_as(result, reason, &format!("prepare under {state:?}"));
        assert_eq!(lab.revision(), before, "{state:?}: nothing written");
        assert_eq!(anything_prepared(&lab).await, (false, 0, 0), "{state:?}");
    }
}

/// The neighbor: a `Done` or `RolledBack` row of the network does not stop its prepare.
/// Regression guard, green before the prepare's own check.
#[tokio::test]
async fn a_network_whose_row_is_done_or_rolled_back_is_prepared() {
    for state in [TakeoverState::Done, TakeoverState::RolledBack] {
        let (lab, sitting, run_cx) = Lab::pushed().await;
        put_row(&lab.store(), JobId::generate(), state).await;
        let prefix = lab.prepare_first(&sitting, &run_cx).await;
        prefix.unwrap_or_else(|error| panic!("{state:?}: {error:?}"));
        assert!(anything_prepared(&lab).await.0, "{state:?}");
    }
}

// --- A write of the prepare that judged the hold before a start committed ---

/// The store of IPAM and the DHCP configuration in the lab: the test store, landing an armed
/// batch just before the `n`-th proposal after arming (a takeover start that commits between
/// a write's plan and its commit).
struct Between {
    inner: MemStore,
    armed: Mutex<Option<(usize, WriteBatch)>>,
}

impl Between {
    fn arm(&self, nth: usize, batch: WriteBatch) {
        *self.armed.lock().unwrap_or_else(PoisonError::into_inner) = Some((nth, batch));
    }
}

#[async_trait::async_trait]
impl Store for Between {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let landing = {
            let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
            match armed.take() {
                Some((1, other)) => Some(other),
                Some((n, other)) => {
                    *armed = Some((n - 1, other));
                    None
                }
                None => None,
            }
        };
        if let Some(other) = landing {
            self.inner.propose(other).await.expect("the start");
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

/// What a takeover start commits for the lab's scope: its queued job, as `job::spec` builds
/// it, and the scope row written again unchanged.
async fn start_batch(lab: &Lab) -> WriteBatch {
    let spec = lab.spec().await;
    let view = lab.view().await;
    let (scope, _) = (view.get_typed(&SCOPES, &lab.prefix))
        .expect("read")
        .expect("the scope");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    stage_job(&mut batch, spec, JobState::Queued);
    (batch.put_typed(&SCOPES, &lab.prefix, &scope)).expect("the scope");
    batch
}

/// A removal whose first reservation chunk was planned before a start committed: the chunk
/// plans again and is refused, no reservation is deleted and the scope stays.
#[tokio::test]
async fn a_removal_planned_before_a_start_deletes_no_reservation_after_it() {
    let lab = Lab::new().await;
    let scope = lab.scope().await;
    assert!(scope.is_some(), "setup: the scope");
    lab.between.arm(1, start_batch(&lab).await);
    assert_refused(lab.remove().await, Hold::Takeover, "remove");
    assert!(lab.reservation().await, "the reservation stays");
    assert_eq!(lab.scope().await, scope, "the scope stays");
}

/// A removal in two chunks, the first committed before a start and the second planned
/// before it: the second is refused, so the scope stays with fewer reservations.
#[tokio::test]
async fn a_removal_cut_by_a_start_keeps_the_scope_and_the_later_chunks() {
    let lab = Lab::new_with(2).await;
    assert_eq!(lab.live_reservations().await, 2, "setup: two reservations");
    let store: Arc<dyn Store> = lab.between.clone();
    let jobs = Arc::new(DirectJobs::new(Arc::clone(&store)));
    // One reservation's deletion per chunk.
    let config = IpamConfig {
        max_commands: 3,
        ..IpamConfig::default()
    };
    let ipam = IpamService::new(store, jobs, config).expect("IPAM");
    lab.between.arm(2, start_batch(&lab).await);
    let removed = lab
        .service
        .remove(&lab.admin, (&*ipam, &*lab.config), (lab.run, None), cidr())
        .await;
    assert_refused(removed, Hold::Takeover, "remove");
    assert_eq!(
        lab.live_reservations().await,
        1,
        "the first chunk's deletion stays"
    );
    assert!(lab.scope().await.is_some(), "the scope stays");
}

/// A later sitting's prepare whose only difference is a new reservation, while a job holds
/// the scope: refused as the rebuild is, and the reservation is not written.
#[tokio::test]
async fn a_held_scope_gets_no_reservation_from_a_prepare() {
    for hold in [Hold::Takeover, Hold::Revert] {
        let mut lab = Lab::new().await;
        lab.count = 2;
        lab.push(2, 691_200).await;
        hold.apply(&lab).await;
        let (sitting, cx) = lab.later_sitting().await;
        let before = lab.revision();
        let result = lab
            .service
            .prepare(
                &cx,
                (&*lab.ipam, &*lab.config),
                &sitting,
                lab.mirror,
                cidr(),
            )
            .await;
        assert_refused(result, hold, "prepare");
        assert_eq!(lab.revision(), before, "{hold:?}: nothing written");
        assert_eq!(
            lab.live_reservations().await,
            1,
            "{hold:?}: no new reservation"
        );
    }
}

/// The same prepare of a scope whose takeover stands at `Silencing` with no open job is
/// refused; after a revert it is written, since a new window is the way on from a revert.
#[tokio::test]
async fn a_reverted_scope_takes_a_prepare_s_reservation_and_a_silencing_one_does_not() {
    for (state, written) in [
        (TakeoverState::Silencing, false),
        (TakeoverState::Reverted, true),
    ] {
        let mut lab = Lab::new().await;
        lab.count = 2;
        lab.push(2, 691_200).await;
        let job = put_job(&lab.store(), lab.spec().await, JobState::Succeeded).await;
        put_row(&lab.store(), job, state).await;
        let (sitting, cx) = lab.later_sitting().await;
        let result = lab
            .service
            .prepare(
                &cx,
                (&*lab.ipam, &*lab.config),
                &sitting,
                lab.mirror,
                cidr(),
            )
            .await;
        if written {
            result.expect("prepared");
        } else {
            assert_refused_as(result, "silencing", "prepare");
        }
        assert_eq!(
            lab.live_reservations().await,
            if written { 2 } else { 1 },
            "{state:?}"
        );
    }
}

/// The neighbor: the same prepare of a scope nothing holds writes the new reservation.
/// Regression guard, green before the hold.
#[tokio::test]
async fn a_prepare_writes_a_new_reservation_of_a_scope_not_held() {
    let mut lab = Lab::new().await;
    lab.count = 2;
    lab.push(2, 691_200).await;
    let (sitting, cx) = lab.later_sitting().await;
    let prepared = lab.service.prepare(
        &cx,
        (&*lab.ipam, &*lab.config),
        &sitting,
        lab.mirror,
        cidr(),
    );
    prepared.await.expect("prepared");
    assert_eq!(
        lab.live_reservations().await,
        2,
        "the new reservation is written"
    );
}

#[path = "prepare_guard/answer_set.rs"]
mod answer_set;
