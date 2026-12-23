//! The calls of a takeover run's window over the served router (WP14.2): the start, the
//! silencing notice and the silence call are its delegated session's only, for its own run,
//! after a person started the window; the run's read shows the window's jobs; the session
//! cancels a takeover job of its run and nothing else. Without the takeover job's steps on the
//! node the three calls answer 501 and nothing starts. Documentation addresses only.

use std::time::Duration;

use tenko_core::{
    DelegationId, JobId, MirrorId, Principal, RequestCtx, SystemComponent, UserId,
    migrate::{
        Takeover, TakeoverCounts, TakeoverId, TakeoverState,
        codes::{RUN_NOT_FOUND, RUN_SESSION_ONLY, TAKEOVER_STATE},
        plan::{PlanOperation, TakeoverPlan},
        run::{RunWindow, WindowMirror},
        tables::{RUN_PLANS, RUNS, TAKEOVERS},
    },
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_ipam::reserve::WINDOWS_KEY_FORMAT;
use tenko_jobs::{
    EngineConfig, JobEngine, JobKind, ManualStep, ManualTask, SystemClock, tables::JOBS,
};
use tenko_migrate::{
    mirror::MirrorService,
    takeover::{
        images::Writer,
        job::{self, TakeoverSteps},
        silence::Silence,
    },
};
use tenko_store::{KeyRange, ReadConsistency, ReadView, ReadViewExt as _, WriteBatch};

use super::{
    prepare::{MIRROR_HOST, envelope, set_format},
    *,
};

/// Scope `k` of a plan of `n`: the reference plan's `192.0.2.0/24` alone, else
/// `198.18.k.0/24` (RFC 2544).
fn net(n: usize, k: usize) -> String {
    if n == 1 {
        "192.0.2.0/24".to_owned()
    } else {
        format!("198.18.{k}.0/24")
    }
}

/// Registers the restore's step and the revert's steps over `writer`, the revert's on a node
/// without a DHCP role.
fn way_out_steps(engine: &mut JobEngine, writer: &Writer) {
    engine.register(Arc::new(tenko_migrate::takeover::restore::RestoreStep {
        writer: writer.clone(),
    }));
    let revert = Arc::new(tenko_migrate::takeover::revert::RevertSteps {
        writer: writer.clone(),
        role: None,
        poll: Duration::from_millis(10),
    });
    for handler in revert.handlers() {
        engine.register(handler);
    }
}

/// A run of `n` plan scopes whose mirror pushed them, each prepared by its session, with no
/// window yet: `app` serves the takeover job's steps and the calls, `bare` is the served router
/// as it is without them.
struct World {
    env: TestEnv,
    admin: String,
    app: axum::Router,
    bare: axum::Router,
    secret: String,
    run: DelegationId,
    mirror: MirrorId,
    mirrors: Arc<MirrorService>,
    engine: JobEngine,
}

impl World {
    async fn new(n: usize) -> Self {
        Self::over(n, |authorizer| authorizer).await
    }

    /// As [`World::new`], with the server's authorizer passed through `over`.
    async fn over(
        n: usize,
        over: impl FnOnce(Arc<dyn tenko_core::Authorizer>) -> Arc<dyn tenko_core::Authorizer>,
    ) -> Self {
        let (env, admin, bare, mirrors) = served_parts_over(over).await;
        set_format(&env, WINDOWS_KEY_FORMAT).await;
        let mut plan = tenko_auth::testing::approval::plan();
        plan["scopes"] = (0..n).map(|k| json!(net(n, k))).collect();
        if n > 1 {
            // A plan names only the reverse zones of its own scopes.
            plan["zones"] = json!(["corp.example.test", "_msdcs.corp.example.test"]);
        }
        let credentials = tenko_core::Credentials::Session(admin.clone());
        let person = env.ctx_for(&credentials).await.expect("the administrator");
        let script = Script::default();
        let source = SCRIPT.parse().expect("an address");
        let session = env.delegate_for(&person, &script, source, &plan).await;
        let session = session.expect("a delegated session");
        let store: Arc<dyn Store> = env.store.clone();
        let zones =
            || ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default());
        let mut engine = JobEngine::with_clock(
            Arc::clone(&store),
            EngineConfig::default(),
            Arc::new(SystemClock),
        );
        let held = Arc::clone(&mirrors);
        let steps = Arc::new(TakeoverSteps {
            writer: Writer::new(Arc::clone(&store), zones()),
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
        let writer = Writer::new(Arc::clone(&store), zones());
        way_out_steps(&mut engine, &writer);
        let calls = Arc::new(Silence::new(engine.clone(), Arc::clone(&mirrors), writer));
        let app = (bare.clone())
            .layer(Extension(engine.clone()))
            .layer(Extension(calls));
        let mut world = Self {
            env,
            admin,
            app,
            bare,
            secret: session.secret.expose().to_owned(),
            run: session.delegation,
            mirror: MirrorId::generate(),
            mirrors,
            engine,
        };
        let created = world.script("POST", "/migrate/mirrors", Some(DHCP1)).await;
        created.assert_status(201);
        world.mirror = created.body["mirror"]["id"]
            .as_str()
            .expect("an id")
            .parse()
            .expect("a mirror id");
        let token = created.body["token"].as_str().expect("a token").to_owned();
        let pushed = envelope(1, |envelope| {
            envelope["taken_at"] = json!(Timestamp::now());
            let one = envelope["dhcp"]["scopes"][0].clone();
            let scopes: Vec<Value> = (0..n)
                .map(|k| {
                    let cidr = net(n, k);
                    let prefix = cidr.trim_end_matches(".0/24");
                    let mut scope = one.clone();
                    scope["cidr"] = json!(cidr);
                    scope["ranges"] =
                        json!([{ "first": format!("{prefix}.100"), "last": format!("{prefix}.199") }]);
                    scope["exclusions"] =
                        json!([{ "first": format!("{prefix}.100"), "last": format!("{prefix}.109") }]);
                    scope["options"] = json!([]);
                    scope
                })
                .collect();
            envelope["dhcp"]["scopes"] = json!(scopes);
        });
        let path = format!("/migrate/mirrors/{}/snapshot", world.mirror);
        let push = from(
            MIRROR_HOST,
            "PUT",
            &path,
            Bearer(&token),
            Some(&pushed.to_string()),
        );
        send(&world.app, push).await.assert_status(200);
        for k in 0..n {
            let cidr = net(n, k).replace('/', "%2F");
            let path = format!("/migrate/mirrors/{}/scopes/{cidr}/prepare", world.mirror);
            world.script("POST", &path, None).await.assert_status(200);
        }
        world
    }

    /// `method` on `path` through the run's delegated session, on `app`.
    async fn script_on(
        &self,
        app: &axum::Router,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Reply {
        send(app, from(SCRIPT, method, path, Bearer(&self.secret), body)).await
    }

    async fn script(&self, method: &str, path: &str, body: Option<&str>) -> Reply {
        self.script_on(&self.app, method, path, body).await
    }

    async fn person(&self, method: &str, path: &str, body: Option<&str>) -> Reply {
        send(
            &self.app,
            from(SCRIPT, method, path, Cookie(&self.admin), body),
        )
        .await
    }

    /// `/migrate/runs/{run}` and `call` after it.
    fn path(&self, call: &str) -> String {
        format!("/migrate/runs/{}{call}", self.run)
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        (self.env.store.read(ReadConsistency::Local).await).expect("a view")
    }

    async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        put(&mut batch);
        self.env.store.propose(batch).await.expect("commit");
    }

    /// A person's window over the mirror's stored push, written as the window's bind writes it.
    async fn open_window(&self) {
        let hash = (self
            .mirrors
            .snapshot(self.mirror)
            .await
            .expect("stored")
            .hash)
            .clone();
        let view = self.view().await;
        let (mut run, _) = (view.get_typed(&RUNS, &self.run).expect("read")).expect("the run");
        run.window = Some(RunWindow {
            started_by: "admin".to_owned(),
            started_at: Timestamp::now(),
            mirrors: vec![WindowMirror {
                mirror: self.mirror,
                hash,
            }],
            jobs: Vec::new(),
        });
        self.write(|batch| {
            batch.put_typed(&RUNS, &self.run, &run).expect("encode");
        })
        .await;
    }

    /// Rewrites the run's plan after `change`.
    async fn replan(&self, change: impl FnOnce(&mut TakeoverPlan)) {
        let view = self.view().await;
        let (mut plan, _) = (view.get_typed(&RUN_PLANS, &self.run).expect("read")).expect("plan");
        change(&mut plan);
        self.write(|batch| {
            batch
                .put_typed(&RUN_PLANS, &self.run, &plan)
                .expect("encode");
        })
        .await;
    }

    async fn job_count(&self) -> usize {
        let view = self.view().await;
        let jobs = view.scan_typed(&JOBS, KeyRange::all(), usize::MAX, false);
        jobs.expect("the jobs").len()
    }

    /// The `found` and `reason` of each refusal the allow-list audited, oldest first.
    async fn judged(&self) -> Vec<String> {
        let view = self.view().await;
        let audit = view.scan_typed(
            &tenko_store::tables::AUDIT,
            KeyRange::all(),
            usize::MAX,
            false,
        );
        (audit.expect("the audit").into_iter())
            .filter(|(_, record, _)| record.draft.action.as_str() == "auth.delegation.refuse")
            .map(|(_, record, _)| {
                let context = &record.draft.details.context;
                format!("{:?}{:?}", context.get("found"), context.get("reason"))
            })
            .collect()
    }

    /// Starts the window through the session; its 202 answer.
    async fn started(&self) -> Reply {
        self.open_window().await;
        let reply = self.script("POST", &self.path("/takeover"), None).await;
        reply.assert_status(202);
        reply
    }

    /// A job of `kind` that `by` submitted.
    async fn submit(&self, kind: &'static str, by: &RequestCtx) -> JobId {
        let task = ManualTask {
            instruction: tenko_core::MessageKey::from_static("migrate.test.step"),
            args: std::collections::BTreeMap::new(),
            undo: None,
        };
        let spec = tenko_jobs::JobSpec {
            kind: JobKind::from_static(kind),
            title: tenko_core::MessageKey::from_static("migrate.test.title"),
            targets: Vec::new(),
            steps: vec![ManualStep::spec(&task, None).expect("task encodes")],
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        };
        self.engine.submit(spec, by).await.expect("submit")
    }
}

/// A request context of a delegated session of `run`.
fn session_of(run: DelegationId) -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Password,
        delegation: Some(run),
    })
}

/// The served router without the takeover job's steps answers the three calls 501 and
/// starts nothing, for the session after its window started; a person is refused first. The
/// removed per-scope calls are not routed.
#[tokio::test]
async fn without_the_takeover_steps_the_window_calls_answer_501_and_start_nothing() {
    let world = World::new(1).await;
    world.open_window().await;
    for call in ["/takeover", "/notice", "/silence"] {
        let path = world.path(call);
        let reply = world.script_on(&world.bare, "POST", &path, None).await;
        reply.assert_problem(501, "sys.not_implemented");
        let person = from(SCRIPT, "POST", &path, Cookie(&world.admin), None);
        (send(&world.bare, person).await).assert_problem(403, RUN_SESSION_ONLY);
    }
    assert_eq!(world.job_count().await, 0, "nothing submitted");
    // The per-scope calls are gone, for the session as for a person.
    for call in ["takeover", "revert"] {
        let path = format!(
            "/migrate/mirrors/{}/scopes/192.0.2.0%2F24/{call}",
            world.mirror
        );
        let reply = world.script_on(&world.bare, "POST", &path, None).await;
        reply.assert_problem(404, "sys.route_not_found");
        let person = from(SCRIPT, "POST", &path, Cookie(&world.admin), None);
        (send(&world.bare, person).await).assert_problem(404, "sys.route_not_found");
    }
}

/// Before the window the allow-list refuses the calls and any
/// cancel (`condition`); a person is refused; a body is refused; a plan without the takeover
/// is refused; the first start answers 202 with its jobs, a repeat
/// 200 with the same jobs; the run's read shows them.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one run from before its window to its start"
)]
async fn a_session_starts_its_own_window_once_and_reads_it() {
    let world = World::new(1).await;
    let start = world.path("/takeover");
    // Before the window the allow-list refuses each call and the cancel of any job.
    for call in ["/takeover", "/notice", "/silence"] {
        let reply = world.script("POST", &world.path(call), None).await;
        assert_refused(&reply, "condition");
    }
    let cancel = format!("/jobs/{}/cancel", JobId::generate());
    assert_refused(&world.script("POST", &cancel, None).await, "condition");
    world.open_window().await;
    let read = world.script("GET", &world.path(""), None).await;
    read.assert_status(200);
    assert_eq!(
        (&read.body["takeover"], &read.body["skipped"]),
        (&json!([]), &Value::Null)
    );
    (world.person("POST", &start, None).await).assert_problem(403, RUN_SESSION_ONLY);
    let body = world.script("POST", &start, Some("{}")).await;
    body.assert_problem(400, "sys.invalid_request");
    world
        .replan(|plan| plan.operations.retain(|op| *op != PlanOperation::Takeover))
        .await;
    assert_refused(&world.script("POST", &start, None).await, "plan");
    world
        .replan(|plan| plan.operations.push(PlanOperation::Takeover))
        .await;
    assert_eq!(world.job_count().await, 0, "nothing submitted before");

    let first = world.script("POST", &start, None).await;
    first.assert_status(202);
    let jobs = first.body["jobs"].as_array().expect("the jobs").clone();
    assert_eq!(jobs.len(), 1, "{}", first.text);
    assert_eq!(jobs[0]["scope"], "192.0.2.0/24");
    let again = world.script("POST", &start, None).await;
    again.assert_status(200);
    assert_eq!(again.body, first.body);
    assert_eq!(world.job_count().await, 1);

    let read = world.script("GET", &world.path(""), None).await;
    read.assert_status(200);
    let entry = &read.body["takeover"][0];
    assert_eq!(entry["job"], jobs[0]["job"]);
    assert_eq!(entry["scope"], "192.0.2.0/24");
    assert_eq!(entry["state"], "queued");
    assert_eq!(entry["step"], 0);
    assert_eq!(entry["scope_enabled"], false);
    for field in [
        "row_state",
        "counts",
        "deadline",
        "answered_at",
        "error_code",
    ] {
        assert_eq!(entry[field], Value::Null, "{field}");
    }
    assert_eq!(read.body["skipped"], Value::Null);
    assert_eq!(read.body["plan"]["domain"], "corp.example.test");
}

/// Another run's window call is refused by the allow-list (its refusal audited as
/// `outside_run`, at most once a minute per session, so one session per call) with the 404 of
/// a missing run.
#[tokio::test]
async fn the_allow_list_refuses_another_runs_window_calls() {
    for call in ["takeover", "notice", "silence"] {
        let world = World::new(1).await;
        world.open_window().await;
        let other = put_run(&world.env, &other_plan()).await;
        let elsewhere = format!("/migrate/runs/{other}/{call}");
        let reply = world.script("POST", &elsewhere, None).await;
        reply.assert_problem(404, RUN_NOT_FOUND);
        let judged = world.judged().await;
        assert_eq!(judged, ["Some(\"outside_run\")None"], "{call}");
    }
}

/// A body on the notice and a note past its bound or an unknown field on the
/// silence call are refused 400; the calls' own refusals pass through unchanged.
#[tokio::test]
async fn the_notice_and_the_silence_call_bound_their_bodies_and_pass_refusals_through() {
    let world = World::new(1).await;
    world.started().await;
    let (notice, silence) = (world.path("/notice"), world.path("/silence"));
    (world.script("POST", &notice, Some("{}")).await).assert_problem(400, "sys.invalid_request");
    // The jobs are queued, not waiting at their silence step.
    (world.script("POST", &notice, None).await).assert_problem(409, TAKEOVER_STATE);
    let long = json!({ "note": "x".repeat(tenko_jobs::MAX_NOTE_BYTES + 1) }).to_string();
    let hidden = json!({ "note": "a\u{202e}b" }).to_string();
    for body in [r#"{"note":"ok","other":1}"#, &long, hidden.as_str()] {
        let reply = world.script("POST", &silence, Some(body)).await;
        reply.assert_problem(400, "sys.invalid_request");
        assert!(!reply.text.contains("xxxx"), "the note is not repeated");
    }
    let at_bound = json!({ "note": "x".repeat(tenko_jobs::MAX_NOTE_BYTES) }).to_string();
    for body in [None, Some(at_bound.as_str())] {
        let reply = world.script("POST", &silence, body).await;
        reply.assert_problem(409, TAKEOVER_STATE);
    }
}

/// The session cancels a takeover job of its own run (202); a job of another kind, of
/// another run, and a missing job answer the same 404; a person cancels as before.
#[tokio::test]
async fn the_session_cancels_a_takeover_job_of_its_own_run_only() {
    let world = World::new(1).await;
    let started = world.started().await;
    let own = started.body["jobs"][0]["job"]
        .as_str()
        .expect("a job")
        .to_owned();
    let theirs = world
        .submit(
            tenko_core::migrate::jobs::TAKEOVER,
            &session_of(DelegationId::generate()),
        )
        .await;
    let other_kind = world.submit("ipam.move", &session_of(world.run)).await;
    let missing = JobId::generate();
    let mut bodies = Vec::new();
    for job in [theirs, other_kind, missing] {
        let reply = world
            .script("POST", &format!("/jobs/{job}/cancel"), None)
            .await;
        reply.assert_problem(404, "jobs.not_found");
        bodies.push((
            reply.body["title"].clone(),
            reply.body["params"].as_object().map(serde_json::Map::len),
        ));
    }
    assert!(
        bodies.windows(2).all(|pair| pair[0] == pair[1]),
        "{bodies:?}"
    );
    let cancel = world
        .script("POST", &format!("/jobs/{own}/cancel"), None)
        .await;
    cancel.assert_status(202);
    assert_eq!(cancel.body["id"], own.as_str());
    let person = world
        .person("POST", &format!("/jobs/{theirs}/cancel"), None)
        .await;
    person.assert_status(202);
}

/// Once a person started the window, the session prepares nothing (403 `condition`).
#[tokio::test]
async fn the_session_prepares_before_the_window_only() {
    let world = World::new(1).await;
    world.open_window().await;
    let path = format!(
        "/migrate/mirrors/{}/scopes/192.0.2.0%2F24/prepare",
        world.mirror
    );
    assert_refused(&world.script("POST", &path, None).await, "condition");
}

/// The session does not reach the revert; a person's confirmation that is not the
/// record's run is refused 400 `confirm`; a valid one of a `done` record that was never
/// noticed, so of no window, answers 409 `migrate.takeover.state`, `reason=window`; no record
/// answers 404.
#[tokio::test]
async fn the_revert_checks_the_confirmation_and_refuses_a_record_of_no_window() {
    let world = World::new(1).await;
    let job = JobId::generate();
    let row = Takeover {
        id: TakeoverId::for_job(job),
        mirror: world.mirror,
        scope: "192.0.2.0/24".parse().expect("a network"),
        sequence: 1,
        state: TakeoverState::Done,
        counts: TakeoverCounts::default(),
        partner: None,
        job,
        at: Timestamp::now(),
        by: UserId::generate(),
        run: Some(world.run),
        silencing_at: None,
        restore: std::collections::BTreeMap::new(),
        committed_at: None,
        final_seq: std::collections::BTreeMap::new(),
    };
    world
        .write(|batch| {
            batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
        })
        .await;
    let path = format!("/migrate/takeovers/{}/revert", row.id);
    let confirm = |text: &str| json!({ "confirm": text, "expect_state": "done" }).to_string();
    let run = world.run.to_string();
    assert_refused(
        &world.script("POST", &path, Some(&confirm(&run))).await,
        "unlisted",
    );
    let wrong = world
        .person("POST", &path, Some(&confirm("another run")))
        .await;
    wrong.assert_problem(400, "sys.invalid_request");
    assert_eq!(wrong.body["params"]["field"], "confirm");
    // The confirmation is judged before the state, and the state is required.
    let both = json!({ "confirm": "another run", "expect_state": "silencing" }).to_string();
    let wrong = world.person("POST", &path, Some(&both)).await;
    wrong.assert_problem(400, "sys.invalid_request");
    assert_eq!(wrong.body["params"]["field"], "confirm");
    let without = json!({ "confirm": run }).to_string();
    let wrong = world.person("POST", &path, Some(&without)).await;
    wrong.assert_problem(400, "sys.invalid_request");
    assert_eq!(wrong.body["params"]["field"], "expect_state");
    let other = json!({ "confirm": run, "expect_state": "reverted" }).to_string();
    let wrong = world.person("POST", &path, Some(&other)).await;
    wrong.assert_problem(400, "sys.invalid_request");
    let refused = world.person("POST", &path, Some(&confirm(&run))).await;
    refused.assert_problem(409, TAKEOVER_STATE);
    assert_eq!(
        refused.body["params"]["reason"], "window",
        "{}",
        refused.body
    );
    let none = format!("/migrate/takeovers/{}/revert", JobId::generate());
    let missing = world.person("POST", &none, Some(&confirm(&run))).await;
    missing.assert_problem(404, "migrate.takeover.not_found");
}

/// The three window calls of a session whose run a person closed, and of one whose person's
/// account another administrator disabled, are refused without a session (401) and start
/// nothing.
#[tokio::test]
async fn the_window_calls_end_with_the_run_and_with_its_persons_account() {
    let calls = ["/takeover", "/notice", "/silence"];
    let closed = World::new(1).await;
    closed.open_window().await;
    let mirror = format!("/migrate/mirrors/{}", closed.mirror);
    (closed.person("DELETE", &mirror, None).await).assert_status(204);
    let close = closed.person("POST", &closed.path("/close"), None).await;
    close.assert_status(204);
    for call in calls {
        let reply = closed.script("POST", &closed.path(call), None).await;
        reply.assert_problem(401, "auth.unauthenticated");
    }
    assert_eq!(closed.job_count().await, 0, "nothing submitted");

    let disabled = World::new(1).await;
    disabled.open_window().await;
    let person = tenko_core::Credentials::Session(disabled.admin.clone());
    let person = disabled.env.ctx_for(&person).await.expect("the person");
    let other = disabled.env.add_admin("second", "a second password").await;
    let other = RequestCtx::new(Principal::User {
        id: other,
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Password,
        delegation: None,
    });
    let disable = tenko_auth::service::UserUpdate {
        disabled: Some(true),
        ..tenko_auth::service::UserUpdate::default()
    };
    let id = person.principal.user().expect("a user");
    let service = &disabled.env.service;
    (service.update_user(&other, id, &disable, None).await).expect("disabled");
    for call in calls {
        let reply = disabled.script("POST", &disabled.path(call), None).await;
        reply.assert_problem(401, "auth.unauthenticated");
    }
    assert_eq!(disabled.job_count().await, 0, "nothing submitted");
}

/// At the bound, a window of 256 scopes starts 256 jobs, and one read of the run shows
/// one entry per job (the read is the poller's whole cost: one view, the window's jobs, no
/// more).
#[tokio::test]
async fn a_window_of_256_scopes_starts_and_reads_256_entries() {
    let world = World::new(256).await;
    let started = world.started().await;
    assert_eq!(started.body["jobs"].as_array().map(Vec::len), Some(256));
    let read = world.script("GET", &world.path(""), None).await;
    read.assert_status(200);
    assert_eq!(read.body["takeover"].as_array().map(Vec::len), Some(256));
}

// The restore of a takeover whose rollback failed: the route's branch for a `silencing` record.

/// A fabricated takeover record of `world`'s run for scope `k` of two, in `state`, noticed at
/// `silencing_at`, of a job whose record is not written.
fn record(
    world: &World,
    k: usize,
    state: TakeoverState,
    silencing_at: Timestamp,
    run: DelegationId,
) -> Takeover {
    let job = JobId::generate();
    Takeover {
        id: TakeoverId::for_job(job),
        mirror: world.mirror,
        scope: net(2, k).parse().expect("a network"),
        sequence: 1,
        state,
        counts: TakeoverCounts::default(),
        partner: None,
        job,
        at: silencing_at,
        by: UserId::generate(),
        run: Some(run),
        silencing_at: Some(silencing_at),
        restore: std::collections::BTreeMap::new(),
        committed_at: None,
        final_seq: std::collections::BTreeMap::new(),
    }
}

impl World {
    async fn put_records(&self, rows: &[&Takeover]) {
        self.write(|batch| {
            for row in rows {
                batch.put_typed(&TAKEOVERS, &row.id, row).expect("encode");
            }
        })
        .await;
    }

    /// The default VRF's prefix of scope `k` of two.
    async fn prefix(&self, k: usize) -> tenko_core::ObjectRef {
        let view = self.view().await;
        let vrf = tenko_ipam::takeover::default_vrf(view.as_ref()).expect("read");
        let cidr: ipnet::IpNet = net(2, k).parse().expect("a network");
        let key = (vrf.expect("the default VRF"), cidr);
        let found = view.get_typed(&tenko_ipam::tables::PREFIX_CIDRS, &key);
        tenko_core::ObjectRef::from(found.expect("read").expect("a prefix").0)
    }

    /// A person's revert of `row` on `app`, the state reviewed the one of `row`, or `done`
    /// for a takeover that ended.
    async fn revert_on(&self, app: &axum::Router, row: &Takeover) -> Reply {
        let reviewed = match row.state {
            TakeoverState::Silencing => "silencing",
            _ => "done",
        };
        self.revert_as(app, row, reviewed).await
    }

    /// A person's revert of `row` on `app` with `expect_state` `reviewed`.
    async fn revert_as(&self, app: &axum::Router, row: &Takeover, reviewed: &str) -> Reply {
        let path = format!("/migrate/takeovers/{}/revert", row.id);
        let body = json!({ "confirm": self.run.to_string(), "expect_state": reviewed });
        let body = body.to_string();
        send(
            app,
            from(SCRIPT, "POST", &path, Cookie(&self.admin), Some(&body)),
        )
        .await
    }

    /// The targets of the job a 202 names.
    async fn targets_of(&self, reply: &Reply) -> Vec<tenko_core::ObjectRef> {
        reply.assert_status(202);
        let id: JobId = (reply.body["job"].as_str().expect("a job").parse()).expect("a job id");
        let view = self.view().await;
        let (job, _) = (view.get_typed(&JOBS, &id).expect("read")).expect("the job");
        assert_eq!(job.spec.kind.as_str(), "migrate.takeover.restore");
        job.spec.targets
    }
}

/// The window's `silencing` records, their jobs' records gone: one restore job whose targets
/// are each record's prefix of the default VRF.
#[tokio::test]
async fn a_silencing_record_starts_one_restore_job_for_its_window() {
    let world = World::new(2).await;
    let at = Timestamp::now();
    let (a, b) = (
        record(&world, 0, TakeoverState::Silencing, at, world.run),
        record(&world, 1, TakeoverState::Silencing, at, world.run),
    );
    world.put_records(&[&a, &b]).await;
    let mut targets = world
        .targets_of(&world.revert_on(&world.app, &a).await)
        .await;
    targets.sort();
    let mut expected = vec![world.prefix(0).await, world.prefix(1).await];
    expected.sort();
    assert_eq!(targets, expected);
}

/// Window 1 on scopes A and B committed and reverted; in window 2 A's record rolled back and
/// B's stays `silencing`. Beside them, fabricated: a `silencing` record of A of the same run
/// noticed at another time, and one of another run noticed at window 2's time. The revert of
/// B2 restores B alone and writes no other record.
#[tokio::test]
async fn the_window_is_the_records_of_the_run_noticed_at_the_same_time() {
    let world = World::new(2).await;
    let (one, two, other) = (
        Timestamp::now(),
        Timestamp::now()
            .checked_add(Duration::from_secs(600))
            .expect("later"),
        Timestamp::now()
            .checked_add(Duration::from_secs(60))
            .expect("later"),
    );
    let a1 = record(&world, 0, TakeoverState::Reverted, one, world.run);
    let b1 = record(&world, 1, TakeoverState::Reverted, one, world.run);
    let a2 = record(&world, 0, TakeoverState::RolledBack, two, world.run);
    let b2 = record(&world, 1, TakeoverState::Silencing, two, world.run);
    let earlier = record(&world, 0, TakeoverState::Silencing, other, world.run);
    let another = record(
        &world,
        0,
        TakeoverState::Silencing,
        two,
        DelegationId::generate(),
    );
    world
        .put_records(&[&a1, &b1, &a2, &b2, &earlier, &another])
        .await;
    let before = world.view().await;
    let reply = world.revert_on(&world.app, &b2).await;
    assert_eq!(world.targets_of(&reply).await, [world.prefix(1).await]);
    let after = world.view().await;
    for row in [&a1, &b1, &a2, &earlier, &another] {
        let read = |view: &Arc<dyn ReadView>| {
            let row = view.get(TAKEOVERS.name(), &TAKEOVERS.key(&row.id));
            row.expect("read").map(|row| row.revision)
        };
        assert_eq!(read(&before), read(&after));
    }
}

/// A job of the window not final, or an open job of a holding kind on a scope of the window:
/// 409 `migrate.takeover.running`, `reason=job`, the job; nothing is written.
#[tokio::test]
async fn an_open_job_on_the_window_refuses_the_restore_and_writes_nothing() {
    for case in ["window job", "holding job"] {
        let world = World::new(2).await;
        let at = Timestamp::now();
        let mut b = record(&world, 1, TakeoverState::Silencing, at, world.run);
        let admin = (world
            .env
            .ctx_for(&tenko_core::Credentials::Session(world.admin.clone())))
        .await
        .expect("the administrator");
        let open = if case == "window job" {
            let job = world
                .submit(tenko_core::migrate::jobs::TAKEOVER, &admin)
                .await;
            b.job = job;
            b.id = TakeoverId::for_job(job);
            job
        } else {
            let job = world
                .submit(tenko_core::migrate::jobs::RESTORE, &admin)
                .await;
            let mut held = (world.view().await.get_typed(&JOBS, &job))
                .expect("read")
                .expect("the job");
            // The job's target index row, as a submit with the prefix writes it.
            held.0.spec.targets = vec![world.prefix(1).await];
            let target = (held.0.spec.targets[0], job);
            world
                .write(|batch| {
                    batch.put_typed(&JOBS, &job, &held.0).expect("encode");
                    (batch.put_typed(&tenko_jobs::tables::BY_TARGET, &target, &()))
                        .expect("encode");
                })
                .await;
            job
        };
        world.put_records(&[&b]).await;
        let (jobs, revision) = (world.job_count().await, world.view().await.revision());
        let reply = world.revert_on(&world.app, &b).await;
        reply.assert_problem(409, "migrate.takeover.running");
        assert_eq!(reply.body["params"]["reason"], "job", "{case}");
        assert_eq!(reply.body["params"]["job"], open.to_string(), "{case}");
        assert_eq!(world.job_count().await, jobs, "{case}");
        assert_eq!(world.view().await.revision(), revision, "{case}");
    }
}

/// A job of the window not final whose record does not decode (fabricated): the codec error
/// passes as every guard's does; nothing is written.
#[tokio::test]
async fn an_open_window_job_that_does_not_decode_fails_the_restore() {
    let world = World::new(2).await;
    let b = record(
        &world,
        1,
        TakeoverState::Silencing,
        Timestamp::now(),
        world.run,
    );
    world.put_records(&[&b]).await;
    world
        .write(|batch| {
            batch.put(JOBS.name().clone(), JOBS.key(&b.job), vec![0xff]);
            let waiting = (tenko_jobs::JobState::Waiting, b.job);
            (batch.put_typed(&tenko_jobs::tables::BY_STATE, &waiting, &())).expect("encode");
        })
        .await;
    let revision = world.view().await.revision();
    let reply = world.revert_on(&world.app, &b).await;
    assert_eq!(reply.status, 500, "{}", reply.body);
    assert_eq!(reply.body["code"], "sys.store.codec");
    assert_eq!(world.view().await.revision(), revision);
}

/// Without the takeover job's steps on the node the restore answers 501 and starts nothing.
#[tokio::test]
async fn without_the_takeover_steps_a_silencing_record_answers_501() {
    let world = World::new(2).await;
    let b = record(
        &world,
        1,
        TakeoverState::Silencing,
        Timestamp::now(),
        world.run,
    );
    world.put_records(&[&b]).await;
    let jobs = world.job_count().await;
    let reply = world.revert_on(&world.bare, &b).await;
    reply.assert_problem(501, "sys.not_implemented");
    assert_eq!(world.job_count().await, jobs);
}

/// Fabricated: the server's authorizer, but `Update` on the objects in `denied` is out of
/// scope, as for a person whose grant covers every other scope.
struct Narrowed {
    inner: Arc<dyn tenko_core::Authorizer>,
    denied: Arc<std::sync::Mutex<Vec<tenko_core::ObjectRef>>>,
}

impl tenko_core::Authorizer for Narrowed {
    fn check(
        &self,
        principal: &Principal,
        action: tenko_core::Action,
        object: &tenko_core::ObjectRef,
    ) -> Result<(), tenko_core::Denied> {
        let denied = self
            .denied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if action == tenko_core::Action::Update && denied.contains(object) {
            return Err(tenko_core::Denied {
                action,
                object: *object,
                reason: tenko_core::DenyReason::OutOfScope,
            });
        }
        self.inner.check(principal, action, object)
    }

    fn scope(
        &self,
        principal: &Principal,
        action: tenko_core::Action,
        kind: tenko_core::ObjectKind,
    ) -> tenko_core::ScopeFilter {
        self.inner.scope(principal, action, kind)
    }
}

/// A person with `dhcp.write` on scope A of the window only reverts A's record: refused 403
/// as for a scope without rights, nothing written, and the answer names nothing of scope B,
/// also when B's job has not ended (409 without the check), B's network has no prefix (404
/// without it), or B is not a record of the window but a target of A's job. With the right
/// on B as well, the same request is accepted.
#[tokio::test]
async fn a_person_without_the_right_on_every_scope_of_the_window_is_refused() {
    for case in ["both silencing", "window job", "no prefix", "a target"] {
        let denied = Arc::new(std::sync::Mutex::new(Vec::new()));
        let held = Arc::clone(&denied);
        let world = World::over(2, move |inner| {
            Arc::new(Narrowed {
                inner,
                denied: held,
            })
        })
        .await;
        let at = Timestamp::now();
        let admin = (world
            .env
            .ctx_for(&tenko_core::Credentials::Session(world.admin.clone())))
        .await
        .expect("the administrator");
        // A's job ended and targeted A's prefix, so the record's own check is A's.
        let ended = world
            .submit(tenko_core::migrate::jobs::TAKEOVER, &admin)
            .await;
        world.engine.cancel(ended, &admin).await.expect("cancel");
        let job = world.engine.drive_once(ended).await.expect("driven");
        assert!(job.state.is_terminal(), "setup: {:?}", job.state);
        let mut job = (world.view().await.get_typed(&JOBS, &ended))
            .expect("read")
            .expect("the job")
            .0;
        job.spec.targets = vec![world.prefix(0).await];
        if case == "a target" {
            job.spec.targets.push(world.prefix(1).await);
        }
        world
            .write(|batch| {
                batch.put_typed(&JOBS, &ended, &job).expect("encode");
            })
            .await;
        let mut a = record(&world, 0, TakeoverState::Silencing, at, world.run);
        a.job = ended;
        a.id = TakeoverId::for_job(ended);
        let mut b = record(&world, 1, TakeoverState::Silencing, at, world.run);
        match case {
            "window job" => {
                let open = world
                    .submit(tenko_core::migrate::jobs::TAKEOVER, &admin)
                    .await;
                b.job = open;
                b.id = TakeoverId::for_job(open);
            }
            "no prefix" => b.scope = "203.0.113.0/24".parse().expect("a network"),
            _ => {}
        }
        if case == "a target" {
            world.put_records(&[&a]).await;
        } else {
            world.put_records(&[&a, &b]).await;
        }
        let prefix_b = world.prefix(1).await;
        let scope_b = tenko_core::ObjectRef::new(tenko_core::ObjectKind::DhcpScope, prefix_b.id);
        // A scope without a prefix is reached by no grant: only a global right covers it.
        let nowhere =
            tenko_core::ObjectRef::new(tenko_core::ObjectKind::DhcpScope, uuid::Uuid::nil());
        (denied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
        .extend([scope_b, nowhere]);
        let (jobs, revision) = (world.job_count().await, world.view().await.revision());
        let reply = world.revert_on(&world.app, &a).await;
        reply.assert_problem(403, "auth.out_of_scope");
        assert_eq!(world.job_count().await, jobs, "{case}: no job");
        assert_eq!(
            world.view().await.revision(),
            revision,
            "{case}: nothing written"
        );
        let text = reply.body.to_string();
        for named in [
            b.scope.to_string(),
            b.job.to_string(),
            prefix_b.id.to_string(),
        ] {
            assert!(!text.contains(&named), "{case}: {named} in {text}");
        }
        if case == "both silencing" {
            (denied
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner))
            .clear();
            let reply = world.revert_on(&world.app, &a).await;
            reply.assert_status(202);
        }
    }
}

/// Without the DHCP or the DNS module the answer to a restore or a revert says so: 501 with
/// `params.reason` `modules`. The restore needs them on and nothing else. For a committed
/// takeover the answer gives the order: Windows silent before the DHCP module lets Tenko answer
/// its scopes again, and the revert again only when Windows serves. A takeover that is over
/// answers as it does with them: turning them on would revert nothing. Nothing starts.
#[tokio::test]
async fn without_the_modules_the_answer_names_them() {
    let world = World::new(2).await;
    let jobs = world.job_count().await;
    for state in [
        TakeoverState::Silencing,
        TakeoverState::Done,
        TakeoverState::RolledBack,
        TakeoverState::Reverted,
    ] {
        let b = record(&world, 1, state, Timestamp::now(), world.run);
        world.put_records(&[&b]).await;
        let reply = world.revert_on(&world.bare, &b).await;
        let reason = if matches!(state, TakeoverState::Silencing | TakeoverState::Done) {
            reply.assert_problem(501, "sys.not_implemented");
            let says = if state == TakeoverState::Silencing {
                "the DHCP or the DNS module is off on this node: turn both on to revert the \
                 takeover"
            } else {
                "the DHCP or the DNS module is off on this node, and the revert needs both. With \
                 the DHCP module on, Tenko answers every scope that is switched on: if that \
                 module is off, first make every Windows server of those scopes silent. Then turn \
                 both modules on, go back by hand as the takeover script's README says (\"Going \
                 back by hand\"), and send the revert again only when Windows serves every scope \
                 of the window"
            };
            assert_eq!(reply.body["detail"], says);
            "modules"
        } else {
            reply.assert_problem(409, "migrate.takeover.state");
            state.as_str()
        };
        assert_eq!(reply.body["params"]["reason"], reason, "{}", reply.body);
    }
    assert_eq!(world.job_count().await, jobs);
}

impl World {
    /// A takeover job of scope `k` of two that ended, targeting its prefix: the job of a
    /// fabricated record.
    async fn ended(&self, k: usize) -> JobId {
        let admin = (self.env)
            .ctx_for(&tenko_core::Credentials::Session(self.admin.clone()))
            .await
            .expect("the administrator");
        let id = self
            .submit(tenko_core::migrate::jobs::TAKEOVER, &admin)
            .await;
        self.engine.cancel(id, &admin).await.expect("cancel");
        let job = self.engine.drive_once(id).await.expect("driven");
        assert!(job.state.is_terminal(), "setup: {:?}", job.state);
        let (mut job, _) = (self.view().await.get_typed(&JOBS, &id))
            .expect("read")
            .expect("the job");
        job.spec.targets = vec![self.prefix(k).await];
        self.write(|batch| {
            batch.put_typed(&JOBS, &id, &job).expect("encode");
        })
        .await;
        id
    }

    /// The fabricated records of a window of two scopes in `state`, each of an ended job.
    async fn window_in(&self, state: TakeoverState) -> [Takeover; 2] {
        let at = Timestamp::now();
        let mut rows = [0, 1].map(|k| record(self, k, state, at, self.run));
        for (k, row) in rows.iter_mut().enumerate() {
            row.job = self.ended(k).await;
            row.id = TakeoverId::for_job(row.job);
        }
        self.put_records(&[&rows[0], &rows[1]]).await;
        rows
    }

    async fn state_of(&self, row: &Takeover) -> TakeoverState {
        let found = self.view().await.get_typed(&TAKEOVERS, &row.id);
        found.expect("read").expect("the record").0.state
    }
}

/// A request whose `expect_state` is the other state starts nothing: 409
/// `migrate.takeover.state`, `reason=moved`, `row_state` the state that holds. A record that
/// ended answers so whatever was reviewed.
#[tokio::test]
async fn a_request_decided_on_another_state_starts_nothing() {
    for (state, reviewed, reason, row_state) in [
        (TakeoverState::Done, "silencing", "moved", Some("done")),
        (TakeoverState::Silencing, "done", "moved", Some("silencing")),
        (TakeoverState::Reverted, "silencing", "reverted", None),
        (TakeoverState::Reverted, "done", "reverted", None),
        (TakeoverState::RolledBack, "silencing", "rolled_back", None),
        (TakeoverState::RolledBack, "done", "rolled_back", None),
    ] {
        let what = format!("{state:?} reviewed as {reviewed}");
        let world = World::new(2).await;
        let [a, _] = world.window_in(state).await;
        let (jobs, revision) = (world.job_count().await, world.view().await.revision());
        let reply = world.revert_as(&world.app, &a, reviewed).await;
        reply.assert_problem(409, TAKEOVER_STATE);
        let params = &reply.body["params"];
        assert_eq!(params["reason"], reason, "{what}: {}", reply.body);
        assert_eq!(params["row_state"].as_str(), row_state, "{what}");
        assert_eq!(world.job_count().await, jobs, "{what}: no job");
        assert_eq!(world.view().await.revision(), revision, "{what}");
    }
}

/// The revert of a `done` record starts one revert job for its window, whose targets are
/// every target of the window's jobs; driven, it marks the window `reverted`. A second
/// request answers 409 `migrate.takeover.state`, `reason=reverted`, and starts nothing.
#[tokio::test]
async fn a_done_record_starts_one_revert_job_for_its_window() {
    let world = World::new(2).await;
    let [a, b] = world.window_in(TakeoverState::Done).await;
    let reply = world.revert_on(&world.app, &a).await;
    reply.assert_status(202);
    let id: JobId = (reply.body["job"].as_str().expect("a job").parse()).expect("a job id");
    let job = world.engine.drive_once(id).await.expect("driven");
    assert_eq!(job.spec.kind.as_str(), "migrate.takeover.revert");
    assert_eq!(
        job.spec.targets,
        [world.prefix(0).await, world.prefix(1).await]
    );
    assert_eq!(
        job.state,
        tenko_jobs::JobState::Succeeded,
        "{:?}",
        job.error
    );
    for row in [&a, &b] {
        assert_eq!(world.state_of(row).await, TakeoverState::Reverted);
    }
    let jobs = world.job_count().await;
    let reply = world.revert_on(&world.app, &b).await;
    reply.assert_problem(409, TAKEOVER_STATE);
    assert_eq!(reply.body["params"]["reason"], "reverted", "{}", reply.body);
    assert_eq!(world.job_count().await, jobs, "no job");
}

/// A person with `dhcp.write` on scope A only reverts A's `done` record: 403 as for a scope
/// without rights, nothing written, nothing of scope B named, also when B's prefix was renumbered
/// or an open job holds B; with the right on B the clean window's request is accepted, and the
/// other two answer their 409.
#[tokio::test]
async fn a_revert_needs_the_right_on_every_scope_of_the_window() {
    for case in ["clean", "renumbered", "held"] {
        let denied = Arc::new(std::sync::Mutex::new(Vec::new()));
        let held = Arc::clone(&denied);
        let world = World::over(2, move |inner| {
            Arc::new(Narrowed {
                inner,
                denied: held,
            })
        })
        .await;
        let [a, b] = world.window_in(TakeoverState::Done).await;
        let prefix_b = world.prefix(1).await;
        let scope_b = tenko_core::ObjectRef::new(tenko_core::ObjectKind::DhcpScope, prefix_b.id);
        (denied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
        .push(scope_b);
        let mut named = vec![
            b.scope.to_string(),
            b.job.to_string(),
            prefix_b.id.to_string(),
        ];
        match case {
            "renumbered" => world.renumber(prefix_b).await,
            "held" => named.push(world.hold(prefix_b).await.to_string()),
            _ => {}
        }
        let (jobs, revision) = (world.job_count().await, world.view().await.revision());
        // Without the right on the record's own scope the state reviewed is not judged.
        let own = world.revert_as(&world.app, &b, "silencing").await;
        own.assert_problem(403, "auth.out_of_scope");
        let reply = world.revert_on(&world.app, &a).await;
        reply.assert_problem(403, "auth.out_of_scope");
        assert_eq!(world.job_count().await, jobs, "{case}: no job");
        assert_eq!(
            world.view().await.revision(),
            revision,
            "{case}: nothing written"
        );
        let text = reply.body.to_string();
        for named in &named {
            assert!(!text.contains(named), "{case}: {named} in {text}");
        }
        // The control: without the denial the same window answers as it is.
        (denied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
        .clear();
        let reply = world.revert_on(&world.app, &a).await;
        match case {
            "renumbered" => {
                reply.assert_problem(409, TAKEOVER_STATE);
                assert_eq!(
                    reply.body["params"]["reason"], "renumbered",
                    "{}",
                    reply.body
                );
            }
            "held" => {
                reply.assert_problem(409, "migrate.takeover.running");
                assert_eq!(reply.body["params"]["reason"], "job", "{}", reply.body);
            }
            _ => {
                reply.assert_status(202);
            }
        }
    }
}

impl World {
    /// Fabricated: `prefix` moved to `203.0.113.0/24` while its takeover is `done`.
    async fn renumber(&self, prefix: tenko_core::ObjectRef) {
        use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES};
        let id = tenko_core::PrefixId::from_uuid(prefix.id);
        let (mut row, _) = (self.view().await.get_typed(&PREFIXES, &id))
            .expect("read")
            .expect("the prefix");
        let old = row.cidr;
        row.cidr = "203.0.113.0/24".parse().expect("a network");
        self.write(|batch| {
            batch.put_typed(&PREFIXES, &id, &row).expect("encode");
            batch.delete_typed(&PREFIX_CIDRS, &(row.vrf, old));
            (batch.put_typed(&PREFIX_CIDRS, &(row.vrf, row.cidr), &id)).expect("encode");
        })
        .await;
    }

    /// Fabricated: an open restore job that targets `prefix`, with its target index row.
    async fn hold(&self, prefix: tenko_core::ObjectRef) -> JobId {
        let admin = (self.env)
            .ctx_for(&tenko_core::Credentials::Session(self.admin.clone()))
            .await
            .expect("the administrator");
        let job = self
            .submit(tenko_core::migrate::jobs::RESTORE, &admin)
            .await;
        let (mut open, _) = (self.view().await.get_typed(&JOBS, &job))
            .expect("read")
            .expect("the job");
        open.spec.targets = vec![prefix];
        self.write(|batch| {
            batch.put_typed(&JOBS, &job, &open).expect("encode");
            let target = (prefix, job);
            (batch.put_typed(&tenko_jobs::tables::BY_TARGET, &target, &())).expect("encode");
        })
        .await;
        job
    }
}

/// Fabricated: the server's authorizer, telling when the route has judged the record's own
/// scope, after its read of the record and before the start lock.
struct Told {
    inner: Arc<dyn tenko_core::Authorizer>,
    judged: Arc<tokio::sync::Notify>,
}

impl tenko_core::Authorizer for Told {
    fn check(
        &self,
        principal: &Principal,
        action: tenko_core::Action,
        object: &tenko_core::ObjectRef,
    ) -> Result<(), tenko_core::Denied> {
        if object.kind == tenko_core::ObjectKind::DhcpScope {
            self.judged.notify_one();
        }
        self.inner.check(principal, action, object)
    }

    fn scope(
        &self,
        principal: &Principal,
        action: tenko_core::Action,
        kind: tenko_core::ObjectKind,
    ) -> tenko_core::ScopeFilter {
        self.inner.scope(principal, action, kind)
    }
}

/// A request that read the record `silencing`, whose window commits before the request gets
/// the start lock: 409 `migrate.takeover.state`, `reason=moved`; whose window rolls back: as the
/// revert of a rolled back takeover, `reason=rolled_back`; whose window is reverted by then:
/// `reason=reverted`. No job starts.
#[tokio::test]
async fn a_request_decided_on_a_silencing_record_never_reverts_the_committed_window() {
    for (now, reason) in [
        (TakeoverState::Done, "moved"),
        (TakeoverState::RolledBack, "rolled_back"),
        (TakeoverState::Reverted, "reverted"),
    ] {
        decided_on_silencing(now, reason).await;
    }
}

/// [`a_request_decided_on_a_silencing_record_never_reverts_the_committed_window`]: the window
/// moves to `now` while the request waits for the start lock.
async fn decided_on_silencing(now: TakeoverState, reason: &str) {
    let judged = Arc::new(tokio::sync::Notify::new());
    let told = Arc::clone(&judged);
    let world = World::over(2, move |inner| {
        Arc::new(Told {
            inner,
            judged: told,
        })
    })
    .await;
    let rows = world.window_in(TakeoverState::Silencing).await;
    let world = Arc::new(world);
    let start = tenko_migrate::takeover::start::START_LOCK.lock().await;
    // The setup judged no scope: the permit awaited below is the request's.
    assert!(!std::pin::pin!(judged.notified()).enable());
    let request = tokio::spawn({
        let (world, row) = (Arc::clone(&world), rows[0].clone());
        async move { world.revert_on(&world.app, &row).await }
    });
    judged.notified().await;
    // The window commits or rolls back while the request waits for the lock.
    let mut moved = rows.clone();
    for row in &mut moved {
        row.state = now;
    }
    world.put_records(&[&moved[0], &moved[1]]).await;
    let jobs = world.job_count().await;
    drop(start);
    let reply = request.await.expect("joined");
    reply.assert_problem(409, TAKEOVER_STATE);
    assert_eq!(reply.body["params"]["reason"], reason, "{}", reply.body);
    let row_state = (now == TakeoverState::Done).then_some("done");
    assert_eq!(reply.body["params"]["row_state"].as_str(), row_state);
    assert_eq!(world.job_count().await, jobs, "{reason}: no job");
}
