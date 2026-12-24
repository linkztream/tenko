//! The takeover window's routes as their three clients meet them (WP14.2 T5): the run's
//! delegated session, a person, and a session of another run. The start, the notice and the
//! silence of a run, a session's cancel of its run's jobs, the run's view of its
//! window, the revert shell, the removed per-scope stubs, the window's replacement and the
//! delegated list, over the served router with its allow-list.
//!
//! The window is built as the script and the person build it, through the routes: the run's
//! mirror pushes two scopes with one bound interface, the run creates and flips its zones,
//! prepares both scopes switched off, and a person binds the window. The server's wiring (the
//! takeover job's handlers, the silence calls) is the test's own: a server without it answers
//! the start, the notice and the silence with 501. The mirror service, the job engine and the
//! takeover's writer run on one mock clock, so a push is past the floor of the one before it.
//! Rows written directly, not by the product, are named fabricated where they are written.
//! Documentation addresses only.

use std::collections::BTreeMap;

use tenko_core::{
    Authorizer, Credentials, JobId, ObjectRef, PrefixId, RequestCtx, UserId,
    migrate::{
        Takeover, TakeoverCounts, TakeoverId, TakeoverState,
        jobs::{REVERT, TAKEOVER},
        tables::TAKEOVERS,
    },
};
use tenko_jobs::{
    Clock as _, EngineConfig, JobEngine, JobSpec, JobState, ManualStep, ManualTask, MockClock,
    tables::{BY_STATE, IDEMPOTENCY, JOBS},
};
use tenko_migrate::{
    mirror::MirrorService,
    takeover::{
        images::Writer,
        job::{self, Adopted, TakeoverSteps},
        silence::Silence,
    },
};
use tenko_store::KeyRange;

use super::super::zones::hold_copy;
use super::*;

/// The plan's two scopes, in plan order.
const SCOPES: [&str; 2] = ["192.0.2.0/24", "198.51.100.0/24"];

/// Their path segments.
const SEGMENTS: [&str; 2] = ["192.0.2.0%2F24", "198.51.100.0%2F24"];

/// The address of the mirrored server's one interface.
const BOUND: &str = "192.0.2.21";

/// The tenko-auth clock of the mirror service, reading the engine's mock clock.
#[derive(Debug)]
struct Shared(MockClock);

impl tenko_auth::clock::Clock for Shared {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

/// A snapshot's scope `cidr` with one pool, switched on at the source, whose names the source
/// writes in DNS.
fn source_scope(cidr: &str) -> Value {
    let net: ipnet::Ipv4Net = cidr.parse().expect("a network");
    let [a, b, c, _] = net.network().octets();
    let origin =
        json!({ "sheet": "Get-DhcpServerv4Scope", "column": format!("ScopeId={a}.{b}.{c}.0") });
    json!({
        "cidr": cidr, "name": format!("Net {c}"), "active": true, "lease_secs": 691_200,
        "ranges": [{ "first": format!("{a}.{b}.{c}.100"), "last": format!("{a}.{b}.{c}.199") }],
        "exclusions": [], "reservations": [], "options": [],
        "ddns": {
            "enabled": true, "reverse": true, "conflict": "protect",
            "client_may_update_a": false, "legacy_clients": true, "refuse_foreign": false
        },
        "restricted": false, "delay_ms": 0, "origin": origin
    })
}

/// The run's mirror's push at `sequence`, taken at `at`, with its interface `bound` or off.
fn push_body(sequence: u64, at: Timestamp, bound: bool) -> String {
    json!({
        "format": 1, "sequence": sequence, "taken_at": at,
        "source": {
            "kind": "windows-dhcp", "server": "dhcp1.corp.example.test",
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [],
            "scopes": SCOPES.map(source_scope),
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": [],
            "bindings": [{ "address": BOUND, "bound": bound }]
        },
        "losses": { "entries": [] }
    })
    .to_string()
}

/// Stores the data format record at `version`, as an installation holds it.
async fn set_format(env: &TestEnv, version: u32) {
    use tenko_store::format::{self, StoredFormat};
    let view = (env.store.read(ReadConsistency::Local).await).expect("a view");
    let expected = format::read_stored(view.as_ref()).expect("read");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    let record = StoredFormat {
        version,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected.map(|(_, at)| at), &record).expect("stage");
    env.store.propose(batch).await.expect("the format record");
}

/// How the test's server is wired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wiring {
    /// The takeover job's handlers registered and the silence calls added, as the wiring
    /// package does.
    Wired,
    /// A server before the wiring package: the job engine without the takeover's handlers and
    /// no silence calls.
    Unwired,
}

/// What the run is given before the test acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Mirror, pushes, zones and prepared scopes; no window.
    Prepared,
    /// The window bound by a person and the run's zones flipped.
    Bound,
}

/// A run of the reference plan with one DHCP server and two scopes, over a served router with
/// the takeover's services.
struct Lab {
    run: Ready,
    engine: JobEngine,
    clock: MockClock,
    sequence: std::sync::atomic::AtomicU64,
    /// Tenko's prefix of each plan scope, in plan order.
    prefixes: Vec<PrefixId>,
    /// The server's mirror service, which took the pushes.
    service: Arc<MirrorService>,
    /// The server's silence calls, when wired.
    silence: Option<Arc<Silence>>,
}

/// What [`served_with`] builds.
struct Served {
    env: TestEnv,
    admin: String,
    app: axum::Router,
    engine: JobEngine,
    service: Arc<MirrorService>,
    silence: Option<Arc<Silence>>,
}

/// Puts a test's own part around the server's.
type Wrap<T> = Box<dyn FnOnce(Arc<T>) -> Arc<T>>;

/// What a test puts between the served router and its authorizer, and between its job engine
/// and the store; by default nothing.
struct Seams {
    authorizer: Wrap<dyn Authorizer>,
    jobs: Wrap<dyn Store>,
}

impl Default for Seams {
    fn default() -> Self {
        Self {
            authorizer: Box::new(|inner| inner),
            jobs: Box::new(|inner| inner),
        }
    }
}

/// The served router of [`served`], with the zone service, the mirror service on `clock`, the
/// job engine (with the takeover's handlers when wired) and, when wired, the silence calls,
/// its authorizer and the engine's store through `seams`.
async fn served_with(wiring: Wiring, clock: &MockClock, seams: Seams) -> Served {
    use tenko_cluster::ca::{TlsMode, TlsPolicy, TlsService};
    let env = TestEnv::new().await;
    env.clock.set(Timestamp::now());
    let admin = env.setup(Profile::Home).await.expect("setup succeeds");
    let admin = admin.secret.expose().to_owned();
    set_format(&env, tenko_ipam::reserve::WINDOWS_KEY_FORMAT).await;
    let store: Arc<dyn Store> = env.store.clone();
    let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
    let mirrors = Arc::new(
        MirrorService::new(Arc::clone(&store), Arc::clone(&env.service))
            .with_clock(Arc::new(Shared(clock.clone()))),
    );
    let zones = ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default());
    let mut engine = JobEngine::with_clock(
        (seams.jobs)(Arc::clone(&store)),
        EngineConfig::default(),
        Arc::new(clock.clone()),
    );
    let mut writer = Writer::new(Arc::clone(&store), Arc::clone(&zones));
    writer.clock = Arc::new(clock.clone());
    if wiring == Wiring::Wired {
        let held = Arc::clone(&mirrors);
        let steps = Arc::new(TakeoverSteps {
            writer: writer.clone(),
            newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
            check: job::check_with(
                Arc::clone(&mirrors),
                Arc::clone(&store),
                Arc::new(|_, _| None),
                3_600,
                tenko_core::NodeId(1),
            ),
            poll: Duration::from_millis(10),
        });
        for handler in steps.handlers() {
            engine.register(handler);
        }
    }
    let mut state = crate::state::AppState::new(env.store.clone());
    let authenticator: Arc<dyn tenko_core::Authenticator> = env.service.clone();
    state.auth = Some(authenticator);
    state.authorizer = Some((seams.authorizer)(env.service.authorizer()));
    let http = crate::middleware::HttpConfig {
        rate_limit: crate::middleware::RateLimitConfig {
            enabled: false,
            ..crate::middleware::RateLimitConfig::default()
        },
        ..crate::middleware::HttpConfig::default()
    };
    let root = crate::routes::system::CaRootSource::new(
        TlsService::new(TlsMode::InternalCa, TlsPolicy::default()).expect("tls"),
        "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n",
        tenko_auth::encoding::hex_encode(&tenko_auth::testing::approval::ROOT_SHA256),
    );
    let mut app = crate::server::app(state, &http, &crate::ui::UiSource::Embedded)
        .expect("the application")
        .layer(Extension(ipam))
        .layer(Extension(dhcp_config(Arc::clone(&store))))
        .layer(Extension(Arc::clone(&mirrors)))
        .layer(Extension(zones))
        .layer(Extension(engine.clone()))
        .layer(Extension(Arc::new(root)))
        .layer(Extension(Arc::clone(&env.service)));
    let mut silence = None;
    if wiring == Wiring::Wired {
        let calls = Arc::new(Silence::new(engine.clone(), Arc::clone(&mirrors), writer));
        app = app.layer(Extension(Arc::clone(&calls)));
        silence = Some(calls);
    }
    Served {
        env,
        admin,
        app,
        engine,
        service: mirrors,
        silence,
    }
}

/// The window of a run whose plan `edit` changed, its server wired by `wiring`, built to
/// `stage`.
async fn lab_with(wiring: Wiring, stage: Stage, edit: impl FnOnce(&mut Value)) -> Lab {
    lab_over(wiring, stage, Seams::default(), edit).await
}

/// [`lab_with`], its server built through `seams`.
async fn lab_over(
    wiring: Wiring,
    stage: Stage,
    seams: Seams,
    edit: impl FnOnce(&mut Value),
) -> Lab {
    let clock = MockClock::new(Timestamp::now());
    let Served {
        env,
        admin,
        app,
        engine,
        service,
        silence,
    } = served_with(wiring, &clock, seams).await;
    let mut plan = tenko_auth::testing::approval::plan();
    (plan["dhcp_servers"].as_array_mut().expect("servers")).truncate(1);
    plan["scopes"] = json!(SCOPES);
    edit(&mut plan);
    let person = (env.ctx_for(&Credentials::Session(admin.clone())).await).expect("the person");
    let script = tenko_auth::testing::approval::Script::default();
    let source = SCRIPT.parse().expect("an address");
    let session = env.delegate_for(&person, &script, source, &plan).await;
    let session = session.expect("a delegated session");
    let secret = session.secret.expose().to_owned();
    let run = Ready {
        env,
        admin,
        app,
        run: session.delegation,
        secret,
        mirrors: Vec::new(),
        zones: Vec::new(),
    };
    let mut lab = Lab {
        run,
        engine,
        clock,
        sequence: std::sync::atomic::AtomicU64::new(0),
        prefixes: Vec::new(),
        service,
        silence,
    };
    let created = lab
        .run
        .script("POST", "/migrate/mirrors", Some(DHCP1))
        .await;
    created.assert_status(201);
    let text = |field: &Value| field.as_str().expect("a string").to_owned();
    let mirror = (
        text(&created.body["mirror"]["id"]),
        text(&created.body["token"]),
    );
    lab.run.mirrors.push(mirror);
    lab.push(true).await;
    for name in ZONES {
        let mut body: Value = serde_json::from_str(ZONE).expect("JSON");
        body["name"] = json!(name);
        let created = (lab
            .run
            .script("POST", "/dns/zones", Some(&body.to_string())))
        .await;
        created.assert_status(201);
        let id = created.body["id"].as_str().expect("an id").to_owned();
        hold_copy(&lab.run.env, &id).await;
        lab.run.zones.push(id);
    }
    for segment in SEGMENTS {
        let path = format!(
            "/migrate/mirrors/{}/scopes/{segment}/prepare",
            lab.run.mirrors[0].0
        );
        let prepared = lab.run.script("POST", &path, None).await;
        assert!(prepared.status.is_success(), "prepare: {}", prepared.text);
    }
    lab.prefixes = lab.scope_prefixes().await;
    lab.name_forward_zone().await;
    if stage == Stage::Bound {
        lab.bind().await;
        let soa =
            json!({ "mname": "tenko.corp.example.test", "rname": "hostmaster.corp.example.test" });
        let primary = json!({ "to": "primary", "soa": soa, "ns": ["tenko.corp.example.test"] });
        for id in lab.run.zones.clone() {
            let path = format!("/dns/zones/{id}/flip");
            let flipped = (lab.run.script("POST", &path, Some(&primary.to_string()))).await;
            assert!(flipped.status.is_success(), "flip: {}", flipped.text);
        }
    }
    lab
}

/// A wired server's run with its window bound.
async fn lab() -> Lab {
    lab_with(Wiring::Wired, Stage::Bound, |_| {}).await
}

impl Lab {
    /// The mirror's next push, past the floor of the one before it, with its interface
    /// `bound` or off.
    async fn push(&self, bound: bool) {
        self.clock.advance(Duration::from_secs(30));
        let sequence = 1 + (self.sequence).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.run
            .push(0, &push_body(sequence, self.clock.now(), bound))
            .await;
    }

    /// Two pushes with the interface off: the evidence the silence needs after the notice.
    async fn quiet(&self) {
        self.push(false).await;
        self.push(false).await;
    }

    /// A person binds the window to the hashes shown.
    async fn bind(&self) {
        let shown = self.run.shown().await;
        (self.run.bind(Cookie(&self.run.admin), &shown).await).assert_status(204);
    }

    /// Fabricated, as a person sets it after the prepare: the names of each plan scope go to
    /// the run's domain zone, or its clients would get none.
    async fn name_forward_zone(&self) {
        use tenko_core::{dhcp::tables::SCOPES as ROWS, dns::ZoneId};
        let zone: ZoneId = self.run.zones[0].parse().expect("a zone id");
        let view = self.run.view().await;
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        for prefix in &self.prefixes {
            let row = view.get_typed(&ROWS, prefix).expect("read");
            let (mut scope, _) = row.expect("the prepared scope");
            scope.ddns.forward_zone = Some(zone);
            batch.put_typed(&ROWS, prefix, &scope).expect("scope");
        }
        let written = self.run.env.store.propose(batch).await;
        written.expect("the forward zone");
    }

    /// Tenko's prefix of each plan scope, by its scope row, in plan order.
    async fn scope_prefixes(&self) -> Vec<PrefixId> {
        let view = self.run.view().await;
        let prefixes = view.scan_typed(
            &tenko_ipam::tables::PREFIXES,
            KeyRange::all(),
            usize::MAX,
            false,
        );
        let prefixes = prefixes.expect("the prefixes");
        SCOPES
            .iter()
            .map(|cidr| {
                (prefixes.iter())
                    .find(|(_, prefix, _)| prefix.cidr.to_string() == *cidr)
                    .map(|(id, _, _)| *id)
                    .expect("the prepared prefix")
            })
            .collect()
    }

    fn runs(&self, op: &str) -> String {
        format!("/migrate/runs/{}/{op}", self.run.run)
    }

    /// The run's session calls `op` of its run with `body`.
    async fn script_op(&self, op: &str, body: Option<&str>) -> Reply {
        self.run.script("POST", &self.runs(op), body).await
    }

    /// The person calls `op` of the run with `body`.
    async fn person_op(&self, op: &str, body: Option<&str>) -> Reply {
        self.run.person("POST", &self.runs(op), body).await
    }

    async fn start(&self) -> Reply {
        self.script_op("takeover", None).await
    }

    /// The run's view, as `credential` reads it.
    async fn read(&self, credential: Credential<'_>) -> Reply {
        let path = format!("/migrate/runs/{}", self.run.run);
        send(&self.run.app, from(SCRIPT, "GET", &path, credential, None)).await
    }

    /// The person's context, at the time of the API's requests.
    async fn person_ctx(&self) -> RequestCtx {
        let credentials = Credentials::Session(self.run.admin.clone());
        (self.run.env.ctx_for(&credentials).await).expect("the person")
    }

    /// The run's own session, as its requests carry it.
    async fn own(&self) -> RequestCtx {
        let bearer = Credentials::Bearer(self.run.secret.clone());
        let source = SCRIPT.parse().expect("an address");
        let session =
            (self.run.env.service).authenticate_from(&bearer, Some(source), Timestamp::now());
        let principal = session.await.expect("the session").principal;
        RequestCtx::new(principal)
            .at(Timestamp::now())
            .with_source_ip(source)
    }

    /// A context of a session of the delegated run `run`, as a job's `created` names it.
    fn session_of(run: tenko_core::DelegationId) -> RequestCtx {
        RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: tenko_core::SessionId::generate(),
            strength: tenko_core::AuthStrength::Password,
            delegation: Some(run),
        })
    }

    /// Every job record.
    async fn jobs(&self) -> Vec<tenko_jobs::Job> {
        let view = self.run.view().await;
        let jobs = view.scan_typed(&JOBS, KeyRange::all(), usize::MAX, false);
        (jobs.expect("the jobs").into_iter())
            .map(|(_, job, _)| job)
            .collect()
    }

    /// Every takeover row.
    async fn rows(&self) -> Vec<Takeover> {
        let view = self.run.view().await;
        let rows = view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false);
        (rows.expect("the rows").into_iter())
            .map(|(_, row, _)| row)
            .collect()
    }

    /// Nothing of a start, a notice or a silence is in the store: no job, no row, no window
    /// job, and the run row at `revision`.
    async fn assert_nothing_started(&self, revision: Revision) {
        assert_eq!(self.jobs().await.len(), 0, "no job record");
        assert_eq!(self.rows().await.len(), 0, "no takeover row");
        assert_eq!(self.run.window_jobs().await, Vec::<JobId>::new());
        assert_eq!(self.run.revision().await, revision, "the run row unchanged");
    }

    /// The window's jobs, started by the session: the start's answer.
    async fn started(&self) -> Reply {
        let started = self.start().await;
        started.assert_status(202);
        started
    }

    /// The window's jobs driven to step index 3 (the silence), past a push after the start.
    async fn at_the_silence(&self) {
        self.started().await;
        self.push(true).await;
        for id in self.run.window_jobs().await {
            let job = self.engine.drive_once(id).await.expect("driven");
            assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
        }
    }

    /// The window at the silence, noticed.
    async fn noticed(&self) -> Reply {
        self.at_the_silence().await;
        let notice = self.script_op("notice", None).await;
        notice.assert_status(200);
        notice
    }

    /// A fabricated takeover row of `job` for the plan scope `k` in `state`, of this run.
    async fn put_row(&self, job: JobId, k: usize, state: TakeoverState) {
        let row = Takeover {
            id: TakeoverId::for_job(job),
            mirror: self.run.mirrors[0].0.parse().expect("an id"),
            scope: SCOPES[k].parse().expect("a network"),
            sequence: 1,
            state,
            counts: TakeoverCounts::default(),
            partner: None,
            job,
            at: Timestamp::now(),
            by: UserId::generate(),
            run: Some(self.run.run),
            silencing_at: None,
            restore: BTreeMap::new(),
            committed_at: None,
            final_seq: BTreeMap::new(),
        };
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
        self.run.env.store.propose(batch).await.expect("commit");
    }

    /// Fabricated: the run row's window with `jobs` appended.
    async fn append_window_jobs(&self, jobs: &[JobId]) {
        let view = self.run.view().await;
        let (mut row, _) = (view.get_typed(&RUNS, &self.run.run).expect("read")).expect("the run");
        (row.window.as_mut().expect("the window").jobs).extend_from_slice(jobs);
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        batch.put_typed(&RUNS, &self.run.run, &row).expect("encode");
        self.run.env.store.propose(batch).await.expect("commit");
    }

    /// A fabricated job of `kind` by `cx` with one manual step, targeting `targets`.
    async fn manual_job(
        &self,
        kind: &'static str,
        cx: &RequestCtx,
        targets: Vec<ObjectRef>,
    ) -> JobId {
        let task = ManualTask {
            instruction: tenko_core::MessageKey::from_static("migrate.test.step"),
            args: BTreeMap::new(),
            undo: None,
        };
        let spec = JobSpec {
            kind: tenko_jobs::JobKind::from_static(kind),
            title: tenko_core::MessageKey::from_static("migrate.test.title"),
            targets,
            steps: vec![ManualStep::spec(&task, None).expect("task encodes")],
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        };
        self.engine.submit(spec, cx).await.expect("submit")
    }

    /// Fabricated: the record of `job` set to `state`, with its state index row.
    async fn force_state(&self, job: JobId, state: JobState) {
        let view = self.run.view().await;
        let (mut record, _) = (view.get_typed(&JOBS, &job).expect("read")).expect("the job");
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch.delete_typed(&BY_STATE, &(record.state, job));
        record.state = state;
        batch.put_typed(&JOBS, &job, &record).expect("encode");
        batch
            .put_typed(&BY_STATE, &(state, job), &())
            .expect("encode");
        self.run.env.store.propose(batch).await.expect("commit");
    }

    /// The person switches the plan scope `k` on or off through the DHCP configuration.
    async fn switch(&self, k: usize, enabled: bool) {
        use tenko_dhcp::config::scopes::ScopeChange;
        let config =
            tenko_dhcp::config::ConfigService::with_direct_jobs(self.run.env.store.clone());
        let change = ScopeChange {
            enabled: Some(enabled),
            ..ScopeChange::default()
        };
        let person = self.person_ctx().await;
        let updated = config.update_scope(&person, self.prefixes[k], change, None, true);
        updated.await.expect("switched");
    }
}

/// The 404 answer bodies of `replies` are one text, once each request's own id is taken out.
#[track_caller]
fn one_answer(replies: &[(Reply, String)], code: &str) {
    let texts: Vec<String> = replies
        .iter()
        .map(|(reply, id)| {
            reply.assert_problem(404, code);
            reply.text.replace(id.as_str(), "<id>")
        })
        .collect();
    assert!(texts.iter().all(|text| *text == texts[0]), "{texts:#?}");
}

/// The window helper itself, through the product's own calls and no new route: the start
/// submits a job per scope, the jobs reach the silence step, the notice and the silence
/// commit. A failure here is the helper's, not a route's.
#[tokio::test]
async fn the_window_helper_reaches_the_commit_through_the_products_own_calls() {
    use tenko_migrate::takeover::start::plan_start;
    let lab = lab().await;
    let own = lab.own().await;
    let started = plan_start(&lab.engine, &lab.service, &own, lab.run.run).await;
    assert_eq!(started.expect("started").submitted, 2);
    lab.push(true).await;
    for id in lab.run.window_jobs().await {
        let job = lab.engine.drive_once(id).await.expect("driven");
        assert_eq!(job.state, JobState::Waiting, "{:?}", job.error);
    }
    let silence = lab.silence.as_ref().expect("wired");
    silence.notice(&own, lab.run.run).await.expect("the notice");
    lab.quiet().await;
    silence
        .silence(&own, lab.run.run, None)
        .await
        .expect("the commit");
    let rows = lab.rows().await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|row| row.state == TakeoverState::Done),
        "{rows:?}"
    );
}

// ---------------------------------------------------------------------------------------
// The start.

/// Only the run's delegated session starts the window; a person, with every right, is
/// refused before anything is written.
#[tokio::test]
async fn a_person_cannot_start_the_window() {
    let lab = lab().await;
    let before = lab.run.revision().await;
    let reply = lab.person_op("takeover", None).await;
    reply.assert_problem(403, "migrate.run.session_only");
    lab.assert_nothing_started(before).await;
}

/// A session of one run gets the same 404 for the start, the notice and the silence
/// of another run that exists with a window, of a run that does not exist and of a value that
/// is no id; nothing is started anywhere.
#[tokio::test]
async fn a_session_learns_nothing_of_another_run() {
    let lab = lab().await;
    let mut plan = tenko_auth::testing::approval::plan();
    plan["domain"] = json!("other.example.test");
    let other = put_run(&lab.run.env, &plan).await;
    // Fabricated: the other run's window, so that it differs from a missing run in every way.
    let view = lab.run.view().await;
    let (mut row, _) = (view.get_typed(&RUNS, &other).expect("read")).expect("the run");
    row.window = Some(tenko_core::migrate::run::RunWindow {
        started_by: "admin".to_owned(),
        started_at: Timestamp::now(),
        mirrors: Vec::new(),
        jobs: Vec::new(),
    });
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch.put_typed(&RUNS, &other, &row).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    let before = lab.run.revision().await;
    for (op, body) in [
        ("takeover", None),
        ("notice", None),
        ("silence", Some("{}")),
    ] {
        let mut replies = Vec::new();
        for id in [
            other.to_string(),
            tenko_core::DelegationId::generate().to_string(),
            "not-a-run".to_owned(),
        ] {
            let path = format!("/migrate/runs/{id}/{op}");
            replies.push((lab.run.script("POST", &path, body).await, id));
        }
        one_answer(&replies, "migrate.run.not_found");
    }
    lab.assert_nothing_started(before).await;
}

/// Before a person bound the window the session's start, notice and silence are
/// refused with the reason `condition`.
#[tokio::test]
async fn before_the_window_the_session_is_refused_condition() {
    let lab = lab_with(Wiring::Wired, Stage::Prepared, |_| {}).await;
    let before = lab.run.revision().await;
    for (op, body) in [
        ("takeover", None),
        ("notice", None),
        ("silence", Some("{}")),
    ] {
        assert_refused(&lab.script_op(op, body).await, "condition");
    }
    lab.assert_nothing_started(before).await;
}

/// A plan without the takeover operation is refused with the reason `plan`.
#[tokio::test]
async fn a_plan_without_the_takeover_operation_is_refused_plan() {
    let lab = lab_with(Wiring::Wired, Stage::Bound, |plan| {
        let operations = plan["operations"].as_array_mut().expect("operations");
        operations.retain(|operation| operation != "takeover");
    })
    .await;
    let before = lab.run.revision().await;
    assert_refused(&lab.start().await, "plan");
    lab.assert_nothing_started(before).await;
}

/// The start answers 202 with one entry per plan scope in plan order, each the job the
/// run row lists; each job is a takeover job of the run's session, submitted once and audited.
#[tokio::test]
async fn a_start_answers_202_with_every_window_job() {
    let lab = lab().await;
    let started = lab.started().await;
    let listed = lab.run.window_jobs().await;
    let expected: Vec<Value> = SCOPES
        .iter()
        .zip(&listed)
        .map(|(scope, job)| json!({ "scope": scope, "job": job.to_string() }))
        .collect();
    assert_eq!(started.body["jobs"], json!(expected), "{}", started.text);
    let jobs = lab.jobs().await;
    assert_eq!(jobs.len(), 2);
    for job in &jobs {
        assert!(listed.contains(&job.id));
        assert_eq!(job.spec.kind.as_str(), TAKEOVER);
        assert_eq!(job.created.by.delegation(), Some(lab.run.run));
    }
    // The audit action is the engine's submit (the contract's `jobs.created` names none).
    assert_eq!(lab.run.audited("jobs.job.submit").await.len(), 2);
}

/// A start that finds a job already recorded for one scope and submits the other answers
/// 202 with both, in the window's order, not only the one it submitted.
#[tokio::test]
async fn a_start_lists_the_recorded_jobs_beside_those_it_submitted() {
    let lab = lab().await;
    // The first scope's job, made by the product's own spec as the run's session made it.
    let view = lab.run.view().await;
    let params = job::Params {
        run: lab.run.run,
        mirror: lab.run.mirrors[0].0.parse().expect("an id"),
        scope: SCOPES[0].parse().expect("a network"),
        starts: BTreeMap::from([(lab.run.mirrors[0].0.parse().expect("an id"), 1)]),
    };
    let spec = job::spec(
        view.as_ref(),
        &params,
        lab.prefixes[0],
        Duration::from_secs(3_600),
    );
    let first = (lab.engine)
        .submit(spec.expect("a spec"), &Lab::session_of(lab.run.run))
        .await
        .expect("submit");
    lab.append_window_jobs(&[first]).await;
    let started = lab.started().await;
    let listed = lab.run.window_jobs().await;
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0], first);
    let expected: Vec<Value> = SCOPES
        .iter()
        .zip(&listed)
        .map(|(scope, job)| json!({ "scope": scope, "job": job.to_string() }))
        .collect();
    assert_eq!(started.body["jobs"], json!(expected), "{}", started.text);
}

/// A second start submits nothing and answers 200 with the recorded jobs.
#[tokio::test]
async fn a_second_start_starts_no_scope_again() {
    let lab = lab().await;
    let first = lab.started().await;
    let again = lab.start().await;
    again.assert_status(200);
    assert_eq!(again.body, first.body);
    assert_eq!(lab.jobs().await.len(), 2, "no job submitted again");
}

/// A scope whose window job ended (canceled) is never started again in this window.
#[tokio::test]
async fn a_canceled_job_is_not_started_again() {
    let lab = lab().await;
    let first = lab.started().await;
    let jobs = lab.run.window_jobs().await;
    let person = lab.person_ctx().await;
    lab.engine.cancel(jobs[0], &person).await.expect("cancel");
    let again = lab.start().await;
    again.assert_status(200);
    assert_eq!(again.body, first.body);
    assert_eq!(lab.jobs().await.len(), 2);
    assert_eq!(lab.run.window_jobs().await, jobs);
}

/// A plan scope that no window mirror's snapshot holds is refused, naming the mirror and
/// the scope; nothing is submitted for any scope.
#[tokio::test]
async fn a_plan_scope_no_mirror_holds_is_refused() {
    let lab = lab().await;
    lab.run
        .replan_scopes(&["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"])
        .await;
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(404, "migrate.mirror.scope_not_found");
    assert_eq!(reply.body["params"]["mirror"], lab.run.mirrors[0].0);
    assert_eq!(reply.body["params"]["scope"], "203.0.113.0/24");
    lab.assert_nothing_started(before).await;
}

/// A push with another configuration than the window bound refuses the start with the
/// window rule's own code.
#[tokio::test]
async fn a_window_rule_refusal_passes_through_with_its_code() {
    let lab = lab().await;
    lab.clock.advance(Duration::from_secs(30));
    let mut changed: Value =
        serde_json::from_str(&push_body(2, lab.clock.now(), true)).expect("JSON");
    changed["dhcp"]["scopes"][0]["lease_secs"] = json!(3_600);
    lab.run.push(0, &changed.to_string()).await;
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(409, "migrate.run.binding");
    lab.assert_nothing_started(before).await;
}

/// A scope whose governing takeover row is `done` refuses the start with the reason and the
/// scope; nothing is submitted.
#[tokio::test]
async fn a_scope_with_a_done_row_is_refused_running_done() {
    let lab = lab().await;
    lab.put_row(JobId::generate(), 1, TakeoverState::Done).await;
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(409, "migrate.takeover.running");
    assert_eq!(reply.body["params"]["reason"], "done", "{}", reply.text);
    assert_eq!(reply.body["params"]["scope"], SCOPES[1]);
    assert_eq!(lab.jobs().await.len(), 0);
    assert_eq!(lab.run.revision().await, before);
}

/// A plan scope without a Tenko scope is refused, naming the prefix.
#[tokio::test]
async fn a_plan_scope_without_a_tenko_scope_is_refused() {
    let lab = lab().await;
    let path = format!("/migrate/runs/{}/scopes/{}", lab.run.run, SEGMENTS[1]);
    let removed = lab.run.person("DELETE", &path, None).await;
    assert!(removed.status.is_success(), "{}", removed.text);
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(404, "dhcp.scope.not_found");
    assert!(reply.body["params"]["prefix"].is_string(), "{}", reply.text);
    lab.assert_nothing_started(before).await;
}

/// A Tenko scope a person switched on is refused, naming the scope.
#[tokio::test]
async fn an_enabled_tenko_scope_is_refused() {
    let lab = lab().await;
    lab.switch(1, true).await;
    let before = lab.run.revision().await;
    let reply = lab.start().await;
    reply.assert_problem(409, "migrate.takeover.scope_enabled");
    assert_eq!(reply.body["params"]["scope"], SCOPES[1], "{}", reply.text);
    lab.assert_nothing_started(before).await;
}

/// The retries: a start with an `Idempotency-Key` writes no idempotency row of the
/// job engine; the same key again replays the first answer and submits nothing.
#[tokio::test]
async fn a_keyed_start_writes_no_job_key_and_its_replay_submits_nothing() {
    let lab = lab().await;
    let keyed = || {
        let mut request = from(
            SCRIPT,
            "POST",
            &lab.runs("takeover"),
            Bearer(&lab.run.secret),
            None,
        );
        let key = "0190d1c2-0000-7000-8000-0000000000a1";
        request
            .headers_mut()
            .insert("idempotency-key", key.parse().expect("a header"));
        request
    };
    let first = send(&lab.run.app, keyed()).await;
    first.assert_status(202);
    let view = lab.run.view().await;
    let rows = view.scan(IDEMPOTENCY.name(), KeyRange::all(), usize::MAX, false);
    assert_eq!(rows.expect("read").len(), 0, "no jobs.idempotency row");
    let replay = send(&lab.run.app, keyed()).await;
    replay.assert_status(202);
    assert_eq!(replay.header("idempotency-replayed"), Some("true"));
    assert_eq!(replay.body, first.body);
    assert_eq!(lab.jobs().await.len(), 2);
}

/// The retries: a first call with a key that was refused is not stored, so the same key
/// runs the handler again once the refusal's cause is gone.
#[tokio::test]
async fn a_refused_keyed_start_runs_again_with_the_same_key() {
    let lab = lab().await;
    lab.switch(0, true).await;
    let keyed = || {
        let mut request = from(
            SCRIPT,
            "POST",
            &lab.runs("takeover"),
            Bearer(&lab.run.secret),
            None,
        );
        let key = "0190d1c2-0000-7000-8000-0000000000b2";
        request
            .headers_mut()
            .insert("idempotency-key", key.parse().expect("a header"));
        request
    };
    send(&lab.run.app, keyed())
        .await
        .assert_problem(409, "migrate.takeover.scope_enabled");
    lab.switch(0, false).await;
    let second = send(&lab.run.app, keyed()).await;
    second.assert_status(202);
    assert_eq!(second.header("idempotency-replayed"), None);
    assert_eq!(lab.jobs().await.len(), 2);
}

/// A server without the wiring answers the start, the notice and the silence with 501
/// and submits and writes nothing, for the run's own session after the window.
#[tokio::test]
async fn without_the_wiring_start_notice_and_silence_answer_501() {
    let lab = lab_with(Wiring::Unwired, Stage::Bound, |_| {}).await;
    let before = lab.run.revision().await;
    for (op, body) in [
        ("takeover", None),
        ("notice", None),
        ("silence", Some("{}")),
    ] {
        lab.script_op(op, body)
            .await
            .assert_problem(501, "sys.not_implemented");
    }
    lab.assert_nothing_started(before).await;
}

// ---------------------------------------------------------------------------------------
// The notice and the silence.

/// A person sends neither the notice nor the silence.
#[tokio::test]
async fn a_person_cannot_send_the_notice_or_the_silence() {
    let lab = lab().await;
    lab.person_op("notice", None)
        .await
        .assert_problem(403, "migrate.run.session_only");
    lab.person_op("silence", Some("{}"))
        .await
        .assert_problem(403, "migrate.run.session_only");
    assert_eq!(lab.rows().await.len(), 0, "no row written");
}

/// A notice with a body is refused, so that what it asks for is never dropped in silence;
/// Windows is not told anything and no row is written.
#[tokio::test]
async fn a_notice_with_a_body_is_refused() {
    let lab = lab().await;
    lab.at_the_silence().await;
    let reply = lab
        .script_op("notice", Some(r#"{"note":"silence now"}"#))
        .await;
    reply.assert_problem(400, "sys.invalid_request");
    assert_eq!(lab.rows().await.len(), 0);
}

/// The safe reading: the notice takes no body at all, so an empty object is a body too.
#[tokio::test]
async fn a_notice_with_an_empty_object_is_refused() {
    let lab = lab().await;
    lab.at_the_silence().await;
    let reply = lab.script_op("notice", Some("{}")).await;
    reply.assert_problem(400, "sys.invalid_request");
    assert_eq!(lab.rows().await.len(), 0);
}

/// An accepted notice answers when it was accepted, the window's deadline, the budget
/// between them and the bindings a rollback restores; one `silencing` row per window job.
#[tokio::test]
async fn an_accepted_notice_answers_its_stored_values() {
    let lab = lab().await;
    let notice = lab.noticed().await;
    let body = &notice.body;
    let at: Timestamp = serde_json::from_value(body["silencing_at"].clone()).expect("silencing_at");
    let deadline: Timestamp = serde_json::from_value(body["deadline"].clone()).expect("deadline");
    let budget = body["budget_secs"].as_u64().expect("budget_secs");
    assert_eq!(
        at.checked_add(Duration::from_secs(budget)),
        Some(deadline),
        "{}",
        notice.text
    );
    let mirror = &lab.run.mirrors[0].0;
    assert_eq!(
        body["restore"][mirror.as_str()],
        json!([{ "address": BOUND, "bound": true }]),
        "{}",
        notice.text
    );
    let rows = lab.rows().await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.state == TakeoverState::Silencing));
}

/// The notice sent again answers the stored values.
#[tokio::test]
async fn a_second_notice_answers_the_stored_values() {
    let lab = lab().await;
    let first = lab.noticed().await;
    let again = lab.script_op("notice", None).await;
    again.assert_status(200);
    assert_eq!(again.body, first.body);
}

/// A refusal of the notice reaches the session with the call's own status, code and
/// params: here jobs that do not wait at the silence yet.
#[tokio::test]
async fn a_notice_refusal_passes_through_unchanged() {
    let lab = lab().await;
    lab.started().await;
    let reply = lab.script_op("notice", None).await;
    let direct = lab.silence.as_ref().expect("wired");
    let refused = direct
        .notice(&lab.own().await, lab.run.run)
        .await
        .expect_err("refused");
    reply.assert_problem(refused.status, refused.code.as_ref());
    let params: BTreeMap<String, String> =
        serde_json::from_value(reply.body["params"].clone()).expect("params");
    assert_eq!(params, refused.params);
    assert_eq!(lab.rows().await.len(), 0);
}

/// A silence `note` above 4,096 bytes, or a field the call does not know, is refused;
/// the window stays as the notice left it.
#[tokio::test]
async fn a_long_note_or_an_unknown_field_is_refused() {
    let lab = lab().await;
    lab.noticed().await;
    lab.quiet().await;
    for body in [
        json!({ "note": "n".repeat(4_097) }),
        json!({ "note": "ok", "force": true }),
    ] {
        let reply = lab.script_op("silence", Some(&body.to_string())).await;
        reply.assert_problem(400, "sys.invalid_request");
    }
    let rows = lab.rows().await;
    assert!(rows.iter().all(|row| row.state == TakeoverState::Silencing));
}

/// An accepted silence answers each window row, done, with its counts; the note, at its
/// largest, is in the silence's success audit only.
#[tokio::test]
async fn an_accepted_silence_answers_each_window_row() {
    let lab = lab().await;
    lab.noticed().await;
    lab.quiet().await;
    let note = "n".repeat(4_096);
    let reply = lab
        .script_op("silence", Some(&json!({ "note": note }).to_string()))
        .await;
    reply.assert_status(200);
    let jobs = lab.run.window_jobs().await;
    let takeovers = reply.body["takeovers"].as_array().expect("takeovers");
    assert_eq!(takeovers.len(), jobs.len(), "{}", reply.text);
    for (k, entry) in takeovers.iter().enumerate() {
        assert_eq!(entry["scope"], SCOPES[k], "{}", reply.text);
        assert_eq!(entry["id"], TakeoverId::for_job(jobs[k]).to_string());
        assert_eq!(entry["state"], "done");
        assert!(entry["counts"].is_object(), "{}", reply.text);
    }
    assert!(!reply.text.contains(&note), "the note is not answered");
    let audited = lab.run.audited("migrate.takeover.silence").await;
    let notes: Vec<_> = (audited.iter())
        .filter_map(|record| record.draft.details.context.get("note"))
        .collect();
    assert_eq!(notes, [&note]);
}

/// The silence sent again after the commit answers 200 with the done rows.
#[tokio::test]
async fn a_silence_after_the_commit_answers_the_done_rows() {
    let lab = lab().await;
    lab.noticed().await;
    lab.quiet().await;
    let first = lab.script_op("silence", Some("{}")).await;
    first.assert_status(200);
    let again = lab.script_op("silence", Some("{}")).await;
    again.assert_status(200);
    assert_eq!(again.body, first.body);
}

/// A refusal of the silence reaches the session with the call's own code: here a silence
/// before any notice.
#[tokio::test]
async fn a_silence_refusal_passes_through_unchanged() {
    let lab = lab().await;
    lab.at_the_silence().await;
    let reply = lab.script_op("silence", Some("{}")).await;
    let direct = lab.silence.as_ref().expect("wired");
    let refused = direct
        .silence(&lab.own().await, lab.run.run, None)
        .await
        .expect_err("refused");
    reply.assert_problem(refused.status, refused.code.as_ref());
    assert_eq!(lab.rows().await.len(), 0);
}

// ---------------------------------------------------------------------------------------
// The cancel.

/// The run's session cancels a takeover job of its run after the window.
#[tokio::test]
async fn the_session_cancels_a_takeover_job_of_its_run() {
    let lab = lab().await;
    let job = (lab.manual_job(TAKEOVER, &Lab::session_of(lab.run.run), Vec::new())).await;
    let reply = (lab.run.script("POST", &format!("/jobs/{job}/cancel"), None)).await;
    reply.assert_status(202);
    assert_eq!(reply.body["id"], job.to_string(), "{}", reply.text);
    let record = lab.engine.job(job).await.expect("the job");
    assert!(
        record.state == JobState::Canceled || record.cancel_requested.is_some(),
        "{:?}",
        record.state
    );
}

/// A session gets one and the same 404 for a takeover job of another run, a revert job of
/// its own run, a job of a person and no job; none of them is canceled.
#[tokio::test]
async fn a_session_cannot_cancel_or_see_a_job_that_is_not_its_runs_takeover() {
    let lab = lab().await;
    let other = Lab::session_of(tenko_core::DelegationId::generate());
    let own = Lab::session_of(lab.run.run);
    let person = lab.person_ctx().await;
    let jobs = [
        lab.manual_job("migrate.takeover", &other, Vec::new()).await,
        lab.manual_job(REVERT, &own, Vec::new()).await,
        lab.manual_job("migrate.takeover", &person, Vec::new())
            .await,
    ];
    let mut replies = Vec::new();
    for id in jobs.iter().copied().chain([JobId::generate()]) {
        let reply = (lab.run.script("POST", &format!("/jobs/{id}/cancel"), None)).await;
        replies.push((reply, id.to_string()));
    }
    one_answer(&replies, "jobs.not_found");
    for id in jobs {
        let record = lab.engine.job(id).await.expect("the job");
        assert_eq!(
            (record.state, record.cancel_requested),
            (JobState::Queued, None)
        );
    }
}

/// The session's cancel of a final job of its run is the engine's refusal.
#[tokio::test]
async fn a_cancel_of_a_final_job_is_an_invalid_transition() {
    let lab = lab().await;
    let job = lab
        .manual_job(
            "migrate.takeover",
            &Lab::session_of(lab.run.run),
            Vec::new(),
        )
        .await;
    lab.engine
        .cancel(job, &lab.person_ctx().await)
        .await
        .expect("cancel");
    assert_eq!(
        lab.engine.job(job).await.expect("the job").state,
        JobState::Canceled
    );
    let reply = (lab.run.script("POST", &format!("/jobs/{job}/cancel"), None)).await;
    reply.assert_problem(409, "jobs.invalid_transition");
}

/// A person's cancel is as before: any takeover job, whoever made it.
#[tokio::test]
async fn a_persons_cancel_is_unchanged() {
    let lab = lab().await;
    let job = lab
        .manual_job(
            "migrate.takeover",
            &Lab::session_of(lab.run.run),
            Vec::new(),
        )
        .await;
    let reply = lab
        .run
        .person("POST", &format!("/jobs/{job}/cancel"), None)
        .await;
    reply.assert_status(202);
    assert_eq!(reply.body["id"], job.to_string());
}

// ---------------------------------------------------------------------------------------
// The run's view.

/// Before a start the run's view holds an empty `takeover` and a null `skipped`, for the
/// person and the session alike, with the window's start time.
#[tokio::test]
async fn the_run_view_always_holds_takeover_and_skipped() {
    let lab = lab().await;
    for read in [
        lab.read(Cookie(&lab.run.admin)).await,
        lab.read(Bearer(&lab.run.secret)).await,
    ] {
        read.assert_status(200);
        assert_eq!(read.body["takeover"], json!([]), "{}", read.text);
        assert!(
            read.body.get("skipped").is_some_and(Value::is_null),
            "{}",
            read.text
        );
        assert!(
            read.body["window"]["started_at"].is_string(),
            "{}",
            read.text
        );
    }
}

/// Each window job is one entry, in the window's order, with every field; a queued job is
/// at step index 0 with no deadline, no row, its scope switched off.
#[tokio::test]
async fn each_window_job_is_one_entry_in_the_windows_order() {
    let lab = lab().await;
    lab.started().await;
    let jobs = lab.run.window_jobs().await;
    let read = lab.read(Bearer(&lab.run.secret)).await;
    read.assert_status(200);
    let entries = read.body["takeover"].as_array().expect("takeover");
    assert_eq!(entries.len(), jobs.len(), "{}", read.text);
    for (k, entry) in entries.iter().enumerate() {
        for field in [
            "scope",
            "job",
            "state",
            "step",
            "cancel_requested",
            "error_code",
            "deadline",
            "row_state",
            "counts",
            "scope_enabled",
            "answered_at",
        ] {
            assert!(entry.get(field).is_some(), "{field}: {entry}");
        }
        assert_eq!(entry["job"], jobs[k].to_string());
        assert_eq!(entry["scope"], SCOPES[k]);
        assert_eq!(entry["state"], "queued");
        assert_eq!(entry["step"], 0);
        assert_eq!(entry["cancel_requested"], false);
        assert_eq!(entry["scope_enabled"], false);
        for null in [
            "error_code",
            "deadline",
            "row_state",
            "counts",
            "answered_at",
        ] {
            assert!(entry[null].is_null(), "{null}: {entry}");
        }
    }
}

/// After the notice an entry shows its job's step index 3, its deadline and its row.
#[tokio::test]
async fn after_the_notice_an_entry_shows_its_step_deadline_and_row() {
    let lab = lab().await;
    lab.noticed().await;
    let read = lab.read(Bearer(&lab.run.secret)).await;
    for entry in read.body["takeover"].as_array().expect("takeover") {
        assert_eq!(entry["state"], "waiting", "{entry}");
        assert_eq!(entry["step"], 3, "{entry}");
        assert!(entry["deadline"].is_string(), "{entry}");
        assert_eq!(entry["row_state"], "silencing", "{entry}");
        assert!(entry["counts"].is_object(), "{entry}");
    }
}

/// A window job without a record is an entry `missing`, every field but its job null.
#[tokio::test]
async fn a_window_job_without_a_record_is_shown_missing() {
    let lab = lab().await;
    let gone = JobId::generate();
    lab.append_window_jobs(&[gone]).await;
    let read = lab.read(Cookie(&lab.run.admin)).await;
    read.assert_status(200);
    let entries = read.body["takeover"].as_array().expect("takeover");
    assert_eq!(entries.len(), 1, "{}", read.text);
    let entry = entries[0].as_object().expect("an entry");
    assert_eq!(entry["state"], "missing");
    for (field, value) in entry {
        if !matches!(field.as_str(), "state" | "job") {
            assert!(value.is_null(), "{field}: {value}");
        }
    }
}

/// Once the adoption (step index 2) is done, `skipped` counts the jobs past it and their
/// items per code.
#[tokio::test]
async fn skipped_counts_the_jobs_past_the_adoption() {
    let lab = lab().await;
    lab.at_the_silence().await;
    let read = lab.read(Bearer(&lab.run.secret)).await;
    let skipped = &read.body["skipped"];
    assert_eq!(skipped["jobs_done"], 2, "{}", read.text);
    assert_eq!(skipped["total"], 0, "{}", read.text);
    assert_eq!(skipped["by_code"], json!({}), "{}", read.text);
}

/// An adoption output without its causes shows `by_code` null: never zero, never "none
/// skipped".
#[tokio::test]
async fn an_output_without_causes_shows_by_code_null() {
    let lab = lab().await;
    lab.at_the_silence().await;
    // Fabricated: the first job's adoption output as a binary before the field wrote it.
    let job = lab.run.window_jobs().await[0];
    let view = lab.run.view().await;
    let (mut record, _) = (view.get_typed(&JOBS, &job).expect("read")).expect("the job");
    let output = record.steps[2]
        .output
        .as_mut()
        .expect("the adoption's output");
    let mut adopted: Adopted = tenko_core::codec::from_cbor(&output.0).expect("decoded");
    adopted.causes = None;
    output.0 = tenko_core::codec::to_cbor(&adopted)
        .expect("encoded")
        .to_vec();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&JOBS, &job, &record).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    let read = lab.read(Bearer(&lab.run.secret)).await;
    let skipped = &read.body["skipped"];
    assert_eq!(skipped["jobs_done"], 2, "{}", read.text);
    assert!(skipped["by_code"].is_null(), "{}", read.text);
}

// ---------------------------------------------------------------------------------------
// The revert shell, the removed stubs and the window's replacement.

/// The per-scope takeover and revert stubs are gone: a person's call is unrouted (404),
/// the session's is the 404 of a path no route ever had, and the document no longer names them.
#[tokio::test]
async fn the_per_scope_stubs_are_gone() {
    let lab = lab().await;
    let document = serde_json::to_value(crate::openapi()).expect("document");
    for op in ["takeover", "revert"] {
        let path = format!(
            "/migrate/mirrors/{}/scopes/{}/{op}",
            lab.run.mirrors[0].0, SEGMENTS[0]
        );
        lab.run.person("POST", &path, None).await.assert_status(404);
        // The session's answer is that of a path no route ever had.
        let never = format!(
            "/migrate/mirrors/{}/scopes/{}/never",
            lab.run.mirrors[0].0, SEGMENTS[0]
        );
        let unrouted = lab.run.script("POST", &never, None).await;
        let removed = lab.run.script("POST", &path, None).await;
        assert_eq!(
            (removed.status, removed.text.replace(op, "never")),
            (unrouted.status, unrouted.text),
            "{op}"
        );
        removed.assert_status(404);
        let template = format!("{API_BASE}/migrate/mirrors/{{id}}/scopes/{{cidr}}/{op}");
        assert!(document["paths"].get(&template).is_none(), "{template}");
    }
}

/// A fabricated `done` row of the run for the plan's first scope; its id.
async fn done_row(lab: &Lab) -> TakeoverId {
    let job = JobId::generate();
    lab.put_row(job, 0, TakeoverState::Done).await;
    TakeoverId::for_job(job)
}

/// The run's session reaches no revert.
#[tokio::test]
async fn a_session_cannot_revert() {
    let lab = lab().await;
    let id = done_row(&lab).await;
    let body = json!({ "confirm": lab.run.run, "expect_state": "done" }).to_string();
    let reply = (lab.run.script(
        "POST",
        &format!("/migrate/takeovers/{id}/revert"),
        Some(&body),
    ))
    .await;
    assert_refused(&reply, "unlisted");
}

/// A person without the write rights reaches no revert, with a valid body.
#[tokio::test]
async fn a_viewer_cannot_revert() {
    let lab = lab().await;
    let id = done_row(&lab).await;
    let created = lab
        .run
        .person(
            "POST",
            "/users",
            Some(&json!({ "name": "vera", "password": "482613", "roles": ["viewer"] }).to_string()),
        )
        .await;
    created.assert_status(201);
    let user: UserId = serde_json::from_value(created.body["id"].clone()).expect("an id");
    lab.run.env.accept_password(user).await;
    let login = json!({ "user_name": "vera", "password": "482613" }).to_string();
    let signed = send(
        &lab.run.app,
        from(
            SCRIPT,
            "POST",
            "/auth/login/password",
            Anonymous,
            Some(&login),
        ),
    )
    .await;
    signed.assert_status(200);
    let viewer = signed.session_secret();
    let body = json!({ "confirm": lab.run.run, "expect_state": "done" }).to_string();
    let path = format!("/migrate/takeovers/{id}/revert");
    let reply = send(
        &lab.run.app,
        from(SCRIPT, "POST", &path, Cookie(&viewer), Some(&body)),
    )
    .await;
    reply.assert_status(403);
}

/// A confirmation that is not the row's run, or none, is refused naming the field.
#[tokio::test]
async fn a_revert_confirmed_with_anything_but_the_rows_run_is_refused() {
    let lab = lab().await;
    let id = done_row(&lab).await;
    let path = format!("/migrate/takeovers/{id}/revert");
    for body in [
        json!({ "confirm": tenko_core::DelegationId::generate(), "expect_state": "done" }),
        json!({ "confirm": "", "expect_state": "done" }),
        json!({ "expect_state": "done" }),
    ] {
        let reply = lab.run.person("POST", &path, Some(&body.to_string())).await;
        reply.assert_problem(400, "sys.invalid_request");
        assert_eq!(reply.body["params"]["field"], "confirm", "{}", reply.text);
    }
}

/// A valid revert of a `done` row that was never noticed, so of no window, is refused 409
/// `migrate.takeover.state`, `reason=window`, and writes nothing.
#[tokio::test]
async fn a_valid_revert_of_a_row_of_no_window_is_refused_and_writes_nothing() {
    let lab = lab().await;
    let id = done_row(&lab).await;
    let revision = lab.run.env.store.status().revision;
    let body = json!({ "confirm": lab.run.run, "expect_state": "done" }).to_string();
    let path = format!("/migrate/takeovers/{id}/revert");
    let reply = lab.run.person("POST", &path, Some(&body)).await;
    reply.assert_problem(409, "migrate.takeover.state");
    assert_eq!(reply.body["params"]["reason"], "window", "{}", reply.text);
    assert_eq!(lab.run.env.store.status().revision, revision);
}

/// A window whose jobs all rolled back or were canceled is replaced by a person.
#[tokio::test]
async fn a_window_of_canceled_and_rolled_back_jobs_is_replaced() {
    let lab = lab().await;
    let own = Lab::session_of(lab.run.run);
    let canceled = lab.manual_job("migrate.takeover", &own, Vec::new()).await;
    lab.engine.cancel(canceled, &own).await.expect("cancel");
    let rolled = lab.manual_job("migrate.takeover", &own, Vec::new()).await;
    lab.force_state(rolled, JobState::RolledBack).await;
    lab.append_window_jobs(&[canceled, rolled]).await;
    let shown = lab.run.shown().await;
    (lab.run.bind(Cookie(&lab.run.admin), &shown).await).assert_status(204);
    assert_eq!(lab.run.window_jobs().await, Vec::<JobId>::new());
}

/// A window whose jobs are final and whose rows were all reverted or rolled back is
/// replaced: a succeeded job whose row is reverted counts as released.
#[tokio::test]
async fn a_window_whose_rows_were_reverted_is_replaced() {
    let lab = lab().await;
    let own = Lab::session_of(lab.run.run);
    let reverted = lab.manual_job("migrate.takeover", &own, Vec::new()).await;
    lab.force_state(reverted, JobState::Succeeded).await;
    lab.put_row(reverted, 0, TakeoverState::Reverted).await;
    let rolled = lab.manual_job("migrate.takeover", &own, Vec::new()).await;
    lab.force_state(rolled, JobState::RolledBack).await;
    lab.put_row(rolled, 1, TakeoverState::RolledBack).await;
    lab.append_window_jobs(&[reverted, rolled]).await;
    let shown = lab.run.shown().await;
    let reply = lab.run.bind(Cookie(&lab.run.admin), &shown).await;
    reply.assert_status(204);
    assert_eq!(lab.run.window_jobs().await, Vec::<JobId>::new());
}

/// A committed job (succeeded, its row done) or a failed job keeps the window, naming
/// the jobs; nothing is written.
#[tokio::test]
async fn a_committed_or_failed_job_keeps_the_window() {
    for (state, row) in [
        (JobState::Succeeded, Some(TakeoverState::Done)),
        (JobState::Failed, None),
    ] {
        let lab = lab().await;
        let own = Lab::session_of(lab.run.run);
        let job = lab.manual_job("migrate.takeover", &own, Vec::new()).await;
        lab.force_state(job, state).await;
        if let Some(row) = row {
            lab.put_row(job, 0, row).await;
        }
        lab.append_window_jobs(&[job]).await;
        let before = lab.run.revision().await;
        let shown = lab.run.shown().await;
        let reply = lab.run.bind(Cookie(&lab.run.admin), &shown).await;
        reply.assert_problem(409, "migrate.run.busy");
        assert_eq!(reply.body["params"]["jobs"], job.to_string(), "{state:?}");
        assert_eq!(lab.run.revision().await, before, "{state:?}");
    }
}

// ---------------------------------------------------------------------------------------
// The delegated list.

/// The start, the notice and the silence are listed after the window with the run as
/// their object; the cancel after the window with no object.
#[test]
fn the_window_routes_are_listed_after_the_window() {
    use tenko_auth::delegation::{Object, entry};
    for route in [
        "/migrate/runs/{id}/takeover",
        "/migrate/runs/{id}/notice",
        "/migrate/runs/{id}/silence",
    ] {
        let listed = entry("POST", route).unwrap_or_else(|| panic!("{route} is listed"));
        assert_eq!(listed.condition, Condition::AfterWindow, "{route}");
        assert!(
            matches!(listed.objects, [("id", Object::Run)]),
            "{route}: {:?}",
            listed.objects.len()
        );
    }
    let cancel = entry("POST", "/jobs/{id}/cancel").expect("the cancel is listed");
    assert_eq!(cancel.condition, Condition::AfterWindow);
    assert_eq!(cancel.objects.len(), 0);
}

/// The mirror's update and delete and the removal of a run scope stay within
/// five minutes of an approval.
#[test]
fn the_mirror_and_run_scope_writes_stay_within_the_approval() {
    use tenko_auth::delegation::entry;
    for (method, route) in [
        ("PATCH", "/migrate/mirrors/{id}"),
        ("DELETE", "/migrate/mirrors/{id}"),
        ("DELETE", "/migrate/runs/{id}/scopes/{cidr}"),
    ] {
        let listed = entry(method, route).unwrap_or_else(|| panic!("{method} {route}"));
        assert_eq!(
            listed.condition,
            Condition::WithinApproval,
            "{method} {route}"
        );
    }
}

/// Over HTTP: after the five minutes of its approval the session's mirror update is
/// refused `condition`.
#[tokio::test]
async fn after_the_approval_a_mirror_update_is_refused_condition() {
    let lab = lab().await;
    approve_at(&lab.run.env, &lab.run.secret, six_minutes_ago()).await;
    let path = format!("/migrate/mirrors/{}", lab.run.mirrors[0].0);
    let body = json!({ "partner": null }).to_string();
    assert_refused(
        &lab.run.script("PATCH", &path, Some(&body)).await,
        "condition",
    );
}

/// After the window the session prepares nothing: `condition`.
#[tokio::test]
async fn after_the_window_the_session_cannot_prepare() {
    let lab = lab().await;
    let path = format!(
        "/migrate/mirrors/{}/scopes/{}/prepare",
        lab.run.mirrors[0].0, SEGMENTS[0]
    );
    assert_refused(&lab.run.script("POST", &path, None).await, "condition");
    let listed =
        tenko_auth::delegation::entry("POST", "/migrate/mirrors/{id}/scopes/{cidr}/prepare");
    assert_eq!(listed.expect("listed").condition, Condition::BeforeWindow);
}

/// The job's own read, the takeover rows, the revert, a step's completion and the leases
/// stay off the list: `unlisted`, after the window too.
#[tokio::test]
async fn what_is_not_added_stays_unlisted() {
    let lab = lab().await;
    let job = (lab.manual_job(TAKEOVER, &Lab::session_of(lab.run.run), Vec::new())).await;
    let id = done_row(&lab).await;
    for (method, path) in [
        ("GET", format!("/jobs/{job}")),
        ("GET", "/migrate/takeovers".to_owned()),
        ("GET", format!("/migrate/takeovers/{id}")),
        ("POST", format!("/jobs/{job}/steps/0/complete")),
        ("GET", "/dhcp/leases".to_owned()),
    ] {
        let body = (method == "POST").then_some("{}");
        assert_refused(&lab.run.script(method, &path, body).await, "unlisted");
    }
    for (method, route) in [
        ("GET", "/jobs/{id}"),
        ("GET", "/migrate/takeovers"),
        ("GET", "/migrate/takeovers/{id}"),
        ("POST", "/migrate/takeovers/{id}/revert"),
        ("POST", "/jobs/{id}/steps/{index}/complete"),
        ("GET", "/dhcp/leases"),
    ] {
        assert!(
            tenko_auth::delegation::entry(method, route).is_none(),
            "{method} {route}"
        );
    }
}

impl Ready {
    /// Fabricated: the run's plan with the scopes `scopes`, the rest of the test plan of one
    /// DHCP server unchanged.
    async fn replan_scopes(&self, scopes: &[&str]) {
        let view = self.view().await;
        let plans = &tenko_core::migrate::tables::RUN_PLANS;
        let (mut plan, _) = (view.get_typed(plans, &self.run).expect("read")).expect("the plan");
        plan.scopes = scopes
            .iter()
            .map(|net| net.parse().expect("a network"))
            .collect();
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        batch.put_typed(plans, &self.run, &plan).expect("encode");
        self.env.store.propose(batch).await.expect("commit");
    }
}

mod audited;
mod reads;
mod restore;
mod revert;
