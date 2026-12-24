//! A takeover run's window over the served router (ADR 0038, plan section 2.16.5): a person
//! with a fresh sign-in binds it to the configurations they were shown, it is refused until
//! the run is ready, and once it is bound the run creates no mirror and no zone.

use tenko_core::{
    ApiTokenId, DelegationId, MirrorId, Principal, Revision, SystemComponent,
    migrate::{
        Mirror,
        tables::{MIRRORS, RUNS},
    },
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_store::{ReadConsistency, ReadView, ReadViewExt as _, WriteBatch};

use super::*;

/// The body the takeover script sends for a zone of its plan.
const ZONE: &str = include_str!("../fixtures/zone-create.json");

/// The plan's zones.
const ZONES: [&str; 3] = [
    "corp.example.test",
    "_msdcs.corp.example.test",
    "2.0.192.in-addr.arpa",
];

/// The mirror host of the test plan, the one address its mirror tokens are bound to.
const MIRROR_HOST: &str = "192.0.2.30";

/// The mirror creation of a delegated session for the plan's second DHCP server.
const DHCP2: &str = r#"{"name":"dhcp2.corp.example.test","kind":"windows-dhcp","source_prefixes":["192.0.2.30/32"]}"#;

/// A first snapshot of `server`, with a loss entry when `lossy`.
fn envelope(server: &str, lossy: bool) -> String {
    let losses = if lossy {
        json!([{ "location": { "sheet": "Get-DhcpServerv4Scope" }, "code": "import.cell.invalid_ip", "detail": "a value Tenko does not take" }])
    } else {
        json!([])
    };
    json!({
        "format": 1, "sequence": 1, "taken_at": "2026-11-01T08:00:00Z",
        "source": {
            "kind": "windows-dhcp", "server": server,
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [], "scopes": [],
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": []
        },
        "losses": { "entries": losses }
    })
    .to_string()
}

/// A run whose two mirrors pushed once and are paired, with its plan's zones.
struct Ready {
    env: TestEnv,
    admin: String,
    app: axum::Router,
    secret: String,
    run: DelegationId,
    /// Each mirror's id and token, in the plan's order.
    mirrors: Vec<(String, String)>,
    zones: Vec<String>,
}

/// With `lossy`, each mirror's push carries a loss entry; the plan keeps its first `servers`
/// DHCP servers.
async fn ready(lossy: bool, servers: usize) -> Ready {
    let (env, admin, app) = served().await;
    let store: Arc<dyn Store> = env.store.clone();
    let zones = ZoneService::with_direct_jobs(store, None, ZoneConfig::default());
    let app = app.layer(Extension(zones));
    let mut plan = tenko_auth::testing::approval::plan();
    (plan["dhcp_servers"].as_array_mut().expect("servers")).truncate(servers);
    let credentials = tenko_core::Credentials::Session(admin.clone());
    let person = env.ctx_for(&credentials).await.expect("the administrator");
    let source = SCRIPT.parse().expect("an address");
    let script = tenko_auth::testing::approval::Script::default();
    let session = env.delegate_for(&person, &script, source, &plan).await;
    let session = session.expect("a delegated session");
    let secret = session.secret.expose().to_owned();
    let mut ready = Ready {
        env,
        admin,
        app,
        run: session.delegation,
        secret,
        mirrors: Vec::new(),
        zones: Vec::new(),
    };
    for (body, server) in [
        (DHCP1, "dhcp1.corp.example.test"),
        (DHCP2, "dhcp2.corp.example.test"),
    ]
    .into_iter()
    .take(servers)
    {
        let created = ready.script("POST", "/migrate/mirrors", Some(body)).await;
        created.assert_status(201);
        let text = |field: &Value| field.as_str().expect("a string").to_owned();
        let mirror = (
            text(&created.body["mirror"]["id"]),
            text(&created.body["token"]),
        );
        ready.mirrors.push(mirror);
        ready
            .push(ready.mirrors.len() - 1, &envelope(server, lossy))
            .await;
    }
    if let [one, other] = ready.mirrors.as_slice() {
        let pair = json!({ "partner": other.0 }).to_string();
        let path = format!("/migrate/mirrors/{}", one.0);
        let paired = ready.script("PATCH", &path, Some(&pair)).await;
        paired.assert_status(200);
    }
    for name in ZONES {
        let mut body: Value = serde_json::from_str(ZONE).expect("JSON");
        body["name"] = json!(name);
        let created = (ready.script("POST", "/dns/zones", Some(&body.to_string()))).await;
        created.assert_status(201);
        let id = created.body["id"].as_str().expect("an id").to_owned();
        ready.zones.push(id);
    }
    ready
}

impl Ready {
    /// `method` on `path` through the run's delegated session.
    async fn script(&self, method: &str, path: &str, body: Option<&str>) -> Reply {
        let bearer = Bearer(&self.secret);
        send(&self.app, from(SCRIPT, method, path, bearer, body)).await
    }

    /// `method` on `path` through the person's session.
    async fn person(&self, method: &str, path: &str, body: Option<&str>) -> Reply {
        let cookie = Cookie(&self.admin);
        send(&self.app, from(SCRIPT, method, path, cookie, body)).await
    }

    /// Pushes `envelope` as the `index`th mirror's exporter does.
    async fn push(&self, index: usize, envelope: &str) {
        let (id, token) = &self.mirrors[index];
        let path = format!("/migrate/mirrors/{id}/snapshot");
        let push = from(MIRROR_HOST, "PUT", &path, Bearer(token), Some(envelope));
        send(&self.app, push).await.assert_status(200);
    }

    /// What the person is shown: each mirror's stored configuration hash.
    async fn shown(&self) -> Value {
        let mut mirrors = Vec::new();
        for (id, _) in &self.mirrors {
            let path = format!("/migrate/mirrors/{id}");
            let hash = self.person("GET", &path, None).await.body["last_hash"].clone();
            assert!(hash.is_string(), "{hash}");
            mirrors.push(json!({ "mirror": id, "hash": hash }));
        }
        json!({ "mirrors": mirrors })
    }

    async fn bind(&self, credential: Credential<'_>, body: &Value) -> Reply {
        let path = format!("/migrate/runs/{}/window", self.run);
        let request = from(SCRIPT, "POST", &path, credential, Some(&body.to_string()));
        send(&self.app, request).await
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        let read = self.env.store.read(ReadConsistency::Local);
        read.await.expect("a view")
    }

    /// The revision of the run's row.
    async fn revision(&self) -> Revision {
        let row = self.view().await.get_typed(&RUNS, &self.run).expect("read");
        row.expect("the run").1
    }

    /// Writes the `index`th mirror's row back after `change`.
    async fn rewrite(&self, index: usize, change: impl FnOnce(&mut Mirror)) {
        let id: MirrorId = self.mirrors[index].0.parse().expect("an id");
        let row = self.view().await.get_typed(&MIRRORS, &id).expect("read");
        let (mut mirror, _) = row.expect("the mirror");
        change(&mut mirror);
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        batch.put_typed(&MIRRORS, &id, &mirror).expect("encode");
        self.env.store.propose(batch).await.expect("commit");
    }

    /// The audit records of `action`.
    async fn audited(&self, action: &str) -> Vec<tenko_core::audit::AuditRecord> {
        let view = self.view().await;
        let audit = view.scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        );
        (audit.expect("the audit").into_iter())
            .filter(|(_, record, _)| record.draft.action.as_str() == action)
            .map(|(_, record, _)| record)
            .collect()
    }
}

/// A person binds the run's window to the hashes shown: the person's and the session's read of
/// the run show it, it is audited, a hash that is not the stored and newest one binds nothing,
/// and a later bind replaces it.
#[tokio::test]
async fn a_person_binds_the_runs_window_to_the_hashes_shown() {
    let run = ready(false, 2).await;
    let shown = run.shown().await;
    run.bind(Cookie(&run.admin), &shown)
        .await
        .assert_status(204);
    let path = format!("/migrate/runs/{}", run.run);
    for read in [
        run.person("GET", &path, None).await,
        run.script("GET", &path, None).await,
    ] {
        read.assert_status(200);
        let window = &read.body["window"];
        assert_eq!(window["mirrors"], shown["mirrors"], "{}", read.text);
        assert_eq!(window["started_by"], tenko_auth::testing::env::ADMIN);
        assert!(window["started_at"].is_string(), "{}", read.text);
    }
    let audited = run.audited("migrate.run.window").await;
    assert_eq!(audited.len(), 1);
    let context = &audited[0].draft.details.context;
    assert_eq!(context["run"], run.run.to_string());
    let first = &shown["mirrors"][0];
    let text = |value: &Value| value.as_str().expect("a string").to_owned();
    let named = format!("{}:{}", text(&first["mirror"]), text(&first["hash"]));
    assert!(context["mirrors"].contains(&named), "{context:?}");
    // Another stored configuration: the hashes shown no longer bind, nor does the stored one
    // while it is not the newest push's; the hashes shown bind again once it is back.
    let stored = std::sync::Mutex::new(None);
    run.rewrite(0, |mirror| {
        let other = tenko_core::serde_util::HexBytes(vec![9; 32]);
        *stored.lock().expect("a lock") = mirror.last_hash.replace(other);
    })
    .await;
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    reply.assert_problem(409, "migrate.run.binding");
    assert_eq!(reply.body["params"]["reason"], "hash", "{}", reply.text);
    let mut other = shown.clone();
    other["mirrors"][0]["hash"] = json!("09".repeat(32));
    let reply = run.bind(Cookie(&run.admin), &other).await;
    assert_eq!(reply.body["params"]["reason"], "hash", "{}", reply.text);
    let stored = stored.lock().expect("a lock").take();
    run.rewrite(0, |mirror| mirror.last_hash = stored).await;
    // A later bind replaces the window.
    run.bind(Cookie(&run.admin), &shown)
        .await
        .assert_status(204);
    assert_eq!(run.audited("migrate.run.window").await.len(), 2);
    let read = run.person("GET", &path, None).await;
    assert_eq!(read.body["window"]["mirrors"], shown["mirrors"]);
}

/// The window is refused until the run is ready, each refusal with what is not ready and
/// leaving the run as it was: a server without its run mirror, a hash that is not the stored
/// one, a mirror this controller holds no push of, the pair, a plan zone the run did not
/// create, the Hardened profile, open losses; a token, an old sign-in, the run's own session
/// and a run that does not exist.
#[tokio::test]
async fn the_window_is_refused_until_the_run_is_ready() {
    let run = ready(false, 2).await;
    let before = run.revision().await;
    let shown = run.shown().await;
    let refused = |reply: Reply, reason: &str, key: &str, name: &str| {
        reply.assert_problem(409, "migrate.run.binding");
        let params = &reply.body["params"];
        assert_eq!(params["reason"], reason, "{}", reply.text);
        assert_eq!(params[key], name, "{}", reply.text);
    };
    let (dhcp1, dhcp2) = ("dhcp1.corp.example.test", "dhcp2.corp.example.test");
    let mut other = shown.clone();
    other["mirrors"][1]["mirror"] = json!(MirrorId::generate());
    refused(
        run.bind(Cookie(&run.admin), &other).await,
        "missing",
        "server",
        dhcp2,
    );
    let mut wrong = shown.clone();
    wrong["mirrors"][0]["hash"] = json!("00".repeat(32));
    refused(
        run.bind(Cookie(&run.admin), &wrong).await,
        "hash",
        "server",
        dhcp1,
    );
    // No push of the mirror on this controller since its start: the token it took them with
    // is not the mirror's.
    let token = ApiTokenId::generate();
    let mut kept = None;
    run.rewrite(1, |mirror| {
        kept = Some(std::mem::replace(&mut mirror.token, token));
    })
    .await;
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    let detail = reply.body["detail"].as_str().expect("a detail").to_owned();
    assert!(detail.contains("one push interval"), "{detail}");
    refused(reply, "hash", "server", dhcp2);
    run.rewrite(1, |mirror| mirror.token = kept.expect("the token"))
        .await;
    run.rewrite(1, |mirror| mirror.partner = None).await;
    refused(
        run.bind(Cookie(&run.admin), &shown).await,
        "pair",
        "server",
        dhcp1,
    );
    let partner = run.mirrors[0].0.parse().expect("an id");
    run.rewrite(1, |mirror| mirror.partner = Some(partner))
        .await;
    let zone = format!("/dns/zones/{}", run.zones[2]);
    run.person("DELETE", &zone, None).await.assert_status(204);
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    refused(reply, "zones", "zone", "2.0.192.in-addr.arpa");
    // Open losses, of a run otherwise ready; those of the second server alone refuse as well.
    let lossy = ready(true, 2).await;
    for (server, (id, _)) in [dhcp1, dhcp2].into_iter().zip(&lossy.mirrors) {
        let reply = lossy.bind(Cookie(&lossy.admin), &lossy.shown().await).await;
        refused(reply, "losses", "server", server);
        let path = format!("/migrate/mirrors/{id}/losses");
        let report = lossy.person("GET", &path, None).await.body;
        let keys = json!([report["entries"][0]["key"]]);
        let ack = json!({ "sequence": report["sequence"], "keys": keys }).to_string();
        let path = format!("{path}/ack");
        let acked = lossy.person("POST", &path, Some(&ack)).await;
        acked.assert_status(200);
    }
    let bound = lossy.bind(Cookie(&lossy.admin), &lossy.shown().await).await;
    bound.assert_status(204);
    // Who may bind.
    let created = run
        .person(
            "POST",
            "/auth/tokens",
            Some(&json!({ "name": "window", "expires_in_days": 30 }).to_string()),
        )
        .await;
    created.assert_status(201);
    let token = created.body["token"].as_str().expect("a token").to_owned();
    let reply = run.bind(Bearer(&token), &shown).await;
    reply.assert_problem(403, "auth.forbidden");
    assert_refused(&run.bind(Bearer(&run.secret), &shown).await, "unlisted");
    let path = format!("/migrate/runs/{}/window", DelegationId::generate());
    let unknown = run.person("POST", &path, Some(&shown.to_string())).await;
    unknown.assert_problem(404, "migrate.run.not_found");
    let path = "/migrate/runs/not-an-id/window";
    let malformed = run.person("POST", path, Some(&shown.to_string())).await;
    malformed.assert_problem(400, "sys.invalid_request");
    signed_in_at(&run.env, &run.admin, six_minutes_ago()).await;
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    reply.assert_problem(403, "auth.step_up_required");
    assert_eq!(run.revision().await, before);
    assert_eq!(run.audited("migrate.run.window").await.len(), 0);
}

/// The body names the run's mirrors and nothing else: a field an entry does not know is
/// refused, an entry for another mirror or a second entry for one is `extra`, and a mirror a
/// person deleted after the look is `missing`; nothing is bound.
#[tokio::test]
async fn the_window_binds_the_runs_mirrors_and_nothing_else() {
    let run = ready(false, 2).await;
    let before = run.revision().await;
    let shown = run.shown().await;
    let mut unknown = shown.clone();
    unknown["mirrors"][0]["server"] = json!("dhcp1.corp.example.test");
    let reply = run.bind(Cookie(&run.admin), &unknown).await;
    reply.assert_problem(400, "sys.invalid_request");
    let first = shown["mirrors"][0].clone();
    let other = json!({ "mirror": MirrorId::generate(), "hash": first["hash"] });
    for extra in [other, first] {
        let mut body = shown.clone();
        (body["mirrors"].as_array_mut().expect("entries")).push(extra);
        let reply = run.bind(Cookie(&run.admin), &body).await;
        reply.assert_problem(409, "migrate.run.binding");
        assert_eq!(reply.body["params"]["reason"], "extra", "{}", reply.text);
        assert_eq!(reply.body["params"]["servers"], "2", "{}", reply.text);
    }
    let mirror = format!("/migrate/mirrors/{}", run.mirrors[1].0);
    run.person("DELETE", &mirror, None).await.assert_status(204);
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    reply.assert_problem(409, "migrate.run.binding");
    assert_eq!(reply.body["params"]["reason"], "missing", "{}", reply.text);
    assert_eq!(reply.body["params"]["server"], "dhcp2.corp.example.test");
    assert_eq!(run.revision().await, before);
}

/// A plan with one DHCP server binds its one mirror, with no pair to check.
#[tokio::test]
async fn a_plan_with_one_dhcp_server_binds_its_mirror() {
    let run = ready(false, 1).await;
    let shown = run.shown().await;
    run.bind(Cookie(&run.admin), &shown)
        .await
        .assert_status(204);
    let path = format!("/migrate/runs/{}", run.run);
    let read = run.person("GET", &path, None).await;
    assert_eq!(
        read.body["window"]["mirrors"], shown["mirrors"],
        "{}",
        read.text
    );
}

/// Once the window is bound, a later sitting creates no mirror, for a server whose mirror a
/// person deleted, and no zone, for a plan zone a person deleted: both 403 `condition`.
#[tokio::test]
async fn after_the_window_a_run_creates_no_mirror_and_no_zone() {
    let run = ready(false, 2).await;
    run.bind(Cookie(&run.admin), &run.shown().await)
        .await
        .assert_status(204);
    let mirror = format!("/migrate/mirrors/{}", run.mirrors[1].0);
    run.person("DELETE", &mirror, None).await.assert_status(204);
    let zone = format!("/dns/zones/{}", run.zones[2]);
    run.person("DELETE", &zone, None).await.assert_status(204);
    run.script("POST", "/auth/logout", None)
        .await
        .assert_status(204);
    let later = delegated(&run.env, &run.admin, "192.0.2.11").await;
    let bearer = Bearer(later.secret.expose());
    let create = |path: &str, body: &str| from("192.0.2.11", "POST", path, bearer, Some(body));
    let reply = send(&run.app, create("/migrate/mirrors", DHCP2)).await;
    assert_refused(&reply, "condition");
    let mut body: Value = serde_json::from_str(ZONE).expect("JSON");
    body["name"] = json!(ZONES[2]);
    let reply = send(&run.app, create("/dns/zones", &body.to_string())).await;
    assert_refused(&reply, "condition");
}

impl Ready {
    /// Binds the window to the hashes shown, then writes `jobs` into it as the takeover's
    /// start does; the hashes shown.
    async fn started(&self, jobs: &[tenko_core::JobId]) -> Value {
        let shown = self.shown().await;
        self.bind(Cookie(&self.admin), &shown)
            .await
            .assert_status(204);
        let view = self.view().await;
        let (mut row, _) = (view.get_typed(&RUNS, &self.run).expect("read")).expect("the run");
        row.window.as_mut().expect("the window").jobs = jobs.to_vec();
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        batch.put_typed(&RUNS, &self.run, &row).expect("encode");
        self.env.store.propose(batch).await.expect("commit");
        shown
    }

    /// Writes the takeover record of `job` in `state`.
    async fn record(&self, job: tenko_core::JobId, state: tenko_core::migrate::TakeoverState) {
        use tenko_core::migrate::{Takeover, TakeoverId, tables::TAKEOVERS};
        let row = Takeover {
            id: TakeoverId::for_job(job),
            mirror: self.mirrors[0].0.parse().expect("an id"),
            scope: "192.0.2.0/24".parse().expect("a network"),
            sequence: 1,
            state,
            counts: tenko_core::migrate::TakeoverCounts::default(),
            partner: None,
            job,
            at: Timestamp::now(),
            by: tenko_core::UserId::generate(),
            run: Some(self.run),
            silencing_at: None,
            restore: std::collections::BTreeMap::new(),
            committed_at: None,
            final_seq: std::collections::BTreeMap::new(),
        };
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
        self.env.store.propose(batch).await.expect("commit");
    }

    /// The jobs of the run's window.
    async fn window_jobs(&self) -> Vec<tenko_core::JobId> {
        let view = self.view().await;
        let (row, _) = (view.get_typed(&RUNS, &self.run).expect("read")).expect("the run");
        row.window.map(|window| window.jobs).unwrap_or_default()
    }
}

/// A window that holds the takeover's jobs is not bound again: the re-bind is refused as the
/// run's busy state (409 `migrate.run.busy`) and the run row, its jobs among it, is unchanged.
/// A listed job with no record counts as open.
#[tokio::test]
async fn a_window_holding_jobs_is_not_bound_again() {
    let run = ready(false, 2).await;
    let jobs = vec![tenko_core::JobId::generate()];
    let shown = run.started(&jobs).await;
    let before = run.revision().await;
    let reply = run.bind(Cookie(&run.admin), &shown).await;
    reply.assert_problem(409, tenko_core::migrate::codes::RUN_BUSY);
    assert_eq!(run.revision().await, before, "nothing written");
    assert_eq!(run.window_jobs().await, jobs);
}

/// A takeover job of the window, driven to `state` on the engine's own path: `Canceled` by a
/// cancel before it starts, `RolledBack` past its step's deadline, `Succeeded` by its
/// person's completion, `Waiting` at its step.
async fn job_in(
    engine: &tenko_jobs::JobEngine,
    clock: &tenko_jobs::MockClock,
    cx: &tenko_core::RequestCtx,
    state: tenko_jobs::JobState,
) -> tenko_core::JobId {
    use tenko_jobs::{JobState, ManualStep, ManualTask};
    let task = ManualTask {
        instruction: tenko_core::MessageKey::from_static("migrate.test.step"),
        args: std::collections::BTreeMap::new(),
        undo: None,
    };
    let timeout = (state == JobState::RolledBack).then_some(Duration::from_secs(60));
    let spec = tenko_jobs::JobSpec {
        kind: tenko_jobs::JobKind::from_static("migrate.takeover"),
        title: tenko_core::MessageKey::from_static("migrate.test.title"),
        targets: Vec::new(),
        steps: vec![ManualStep::spec(&task, timeout).expect("task encodes")],
        timeout: Duration::from_secs(3_600),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    };
    let id = engine.submit(spec, cx).await.expect("submit");
    if state == JobState::Canceled {
        engine.cancel(id, cx).await.expect("cancel");
    } else {
        engine.drive_once(id).await.expect("drive");
    }
    match state {
        JobState::RolledBack => clock.advance(Duration::from_secs(61)),
        JobState::Succeeded => (engine.complete_manual(id, 0, None, cx).await).expect("done"),
        _ => {}
    }
    let mut job = engine.job(id).await.expect("the job");
    for _ in 0..4 {
        if job.state == state {
            break;
        }
        job = engine.drive_once(id).await.expect("drive");
    }
    assert_eq!(job.state, state);
    id
}

/// After a rollback a person starts a new window: every job of the window rolled back,
/// canceled, or committed and reverted (its takeover record `reverted`) lets the re-bind
/// replace it (its jobs empty). A job not final, or one that committed and was not reverted
/// (`Succeeded` with its record `done`: Windows stays off, and the run's read is the script's
/// only sign of it), keeps the window: 409 `migrate.run.busy`, nothing written.
#[tokio::test]
async fn a_window_whose_jobs_all_rolled_back_is_bound_again() {
    use tenko_core::migrate::TakeoverState::{Done, Reverted};
    use tenko_jobs::JobState::{Canceled, RolledBack, Succeeded, Waiting};
    for (states, row, bound) in [
        ([RolledBack, Succeeded], None, false),
        ([RolledBack, Succeeded], Some(Done), false),
        ([RolledBack, Succeeded], Some(Reverted), true),
        ([RolledBack, Waiting], Some(Reverted), false),
        ([RolledBack, Canceled], None, true),
    ] {
        let run = ready(false, 2).await;
        let clock = tenko_jobs::MockClock::new(Timestamp::now());
        let engine = tenko_jobs::JobEngine::with_clock(
            run.env.store.clone(),
            tenko_jobs::EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        let person = (run
            .env
            .ctx_for(&tenko_core::Credentials::Session(run.admin.clone())))
        .await
        .expect("the administrator");
        let mut jobs = Vec::new();
        for state in states {
            jobs.push(job_in(&engine, &clock, &person, state).await);
        }
        if let Some(state) = row {
            run.record(jobs[1], state).await;
        }
        let shown = run.started(&jobs).await;
        let before = run.revision().await;
        let reply = run.bind(Cookie(&run.admin), &shown).await;
        if bound {
            reply.assert_status(204);
            assert_eq!(run.window_jobs().await, [], "{states:?} {row:?}");
        } else {
            reply.assert_problem(409, tenko_core::migrate::codes::RUN_BUSY);
            assert_eq!(
                run.revision().await,
                before,
                "{states:?} {row:?}: nothing written"
            );
            assert_eq!(run.window_jobs().await, jobs, "{states:?} {row:?}");
        }
    }
}

/// Moves the sign-in of the session `secret` to `at`.
async fn signed_in_at(env: &TestEnv, secret: &str, at: Timestamp) {
    use tenko_auth::model::SESSIONS;
    let view = (env.store.read(ReadConsistency::Local).await).expect("a view");
    let hash = tenko_auth::secret::hash_secret(secret);
    let (mut record, _) = (view.get_typed(&SESSIONS, &hash).expect("read")).expect("the session");
    record.authenticated_at = at;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch.put_typed(&SESSIONS, &hash, &record).expect("encode");
    env.store.propose(batch).await.expect("commit");
}

mod compare;
mod flip;
mod reads;
mod takeover;
