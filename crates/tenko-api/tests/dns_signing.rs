//! Who may change a zone's signing through the router: a changed `dnssec` policy needs
//! `dns.keys`, and the DS at the parent of a key rollover, and its undo task, are completed
//! through the jobs route by the job and the step only by a principal with `dns.keys` too.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use tenko_api::state::AppState;
use tenko_core::{
    Action, AuthStrength, Authorizer, Denied, DenyReason, JobId, MessageKey, ObjectKind, ObjectRef,
    Principal, ScopeFilter, SystemComponent,
    dns::{DnssecAlgorithm, KeyRole, KeyState, SignState, ZoneId, tables::SIGN_STATE},
    serde_util::HexBytes,
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_jobs::{
    DNSSEC_PARENT, EngineConfig, JobEngine, JobKind, JobSpec, JobState, ManualTask, MockClock,
    StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview, StepSpec,
};
use tenko_store::{
    KeyRange, MemStore, ReadConsistency, ReadView, ReadViewExt, Store, WriteBatch, tables::AUDIT,
};
use tower::ServiceExt;

const API: &str = "/api/v1";
const PROBLEM_JSON: &str = "application/problem+json";

struct Reply {
    status: StatusCode,
    content_type: String,
    etag: Option<String>,
    body: Value,
}

impl Reply {
    #[track_caller]
    fn assert_problem(&self, status: u16, code: &str) {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        assert_eq!(self.content_type, PROBLEM_JSON, "{}", self.body);
        assert_eq!(self.body["code"], code, "{}", self.body);
    }

    #[track_caller]
    fn assert_ok(&self) {
        assert_eq!(self.status, StatusCode::OK, "{}", self.body);
    }
}

/// The rights of the test's principal: every action, or every action but those on DNSSEC and
/// TSIG keys (an operator with `dns.write` and without `dns.keys`). It records what it was
/// asked.
struct Rights {
    keys: bool,
    step_up: bool,
    jobs: bool,
    asked: Mutex<Vec<(Action, ObjectKind)>>,
}

impl Rights {
    fn new(keys: bool) -> Arc<Self> {
        Arc::new(Self {
            keys,
            step_up: false,
            jobs: true,
            asked: Mutex::new(Vec::new()),
        })
    }

    /// Every action, but those on DNSSEC and TSIG keys only after a stronger sign-in.
    fn needing_step_up() -> Arc<Self> {
        Arc::new(Self {
            keys: true,
            step_up: true,
            jobs: true,
            asked: Mutex::new(Vec::new()),
        })
    }

    /// Every action but `Execute` on jobs: one who reads jobs and acts on no job.
    fn without_jobs(keys: bool) -> Arc<Self> {
        Arc::new(Self {
            keys,
            step_up: false,
            jobs: false,
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<(Action, ObjectKind)> {
        std::mem::take(&mut *self.asked.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Authorizer for Rights {
    fn check(&self, _: &Principal, action: Action, object: &ObjectRef) -> Result<(), Denied> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((action, object.kind));
        if object.kind == ObjectKind::Job && action == Action::Execute && !self.jobs {
            return Err(Denied {
                action,
                object: *object,
                reason: DenyReason::MissingPermission,
            });
        }
        if object.kind == ObjectKind::DnsKey && !self.keys {
            return Err(Denied {
                action,
                object: *object,
                reason: DenyReason::MissingPermission,
            });
        }
        if object.kind == ObjectKind::DnsKey && self.step_up {
            return Err(Denied {
                action,
                object: *object,
                reason: DenyReason::StepUpRequired {
                    required: AuthStrength::Passkey,
                },
            });
        }
        Ok(())
    }

    fn scope(&self, _: &Principal, _: Action, kind: ObjectKind) -> ScopeFilter {
        if kind == ObjectKind::DnsKey && !self.keys {
            ScopeFilter::Nothing
        } else {
            ScopeFilter::All
        }
    }
}

/// The parent step of a key rollover as the rollover's handler answers it: a task for a
/// person whose undo asks a person too.
struct Parent;

#[async_trait::async_trait]
impl StepHandler for Parent {
    fn kind(&self) -> StepKind {
        DNSSEC_PARENT
    }

    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, _: &[u8], _: &dyn ReadView) -> Result<StepPreview, StepError> {
        Ok(StepPreview {
            summary: MessageKey::from_static("dns.dnssec.parent_ds"),
            args: BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _: &[u8], _: &StepContext) -> Result<StepOutcome, StepError> {
        Ok(StepOutcome::Manual(ManualTask {
            instruction: MessageKey::from_static("dns.dnssec.parent_ds"),
            args: BTreeMap::new(),
            undo: Some(MessageKey::from_static("dns.dnssec.parent_ds_undo")),
        }))
    }

    async fn compensate(
        &self,
        _: &[u8],
        _: Option<&[u8]>,
        _: &StepContext,
    ) -> Result<(), StepError> {
        Ok(())
    }
}

struct Lab {
    store: Arc<MemStore>,
    vault: Arc<tenko_vault::MemVault>,
    engine: JobEngine,
    service: Arc<ZoneService>,
}

impl Lab {
    fn new() -> Self {
        let store = Arc::new(MemStore::default());
        let vault = Arc::new(tenko_vault::MemVault::with_store(Arc::clone(&store)));
        let service = ZoneService::with_direct_jobs(
            Arc::clone(&store) as Arc<dyn Store>,
            Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
            ZoneConfig::default(),
        );
        let mut engine = JobEngine::with_clock(
            Arc::clone(&store) as Arc<dyn Store>,
            EngineConfig::default(),
            Arc::new(MockClock::default()),
        );
        engine.register(Arc::new(Parent));
        Self {
            store,
            vault,
            engine,
            service,
        }
    }

    /// A lab whose rollovers run the real rollover steps over the real signer, through an
    /// engine the test drives.
    fn rolling() -> Self {
        let store = Arc::new(MemStore::default());
        let vault = Arc::new(tenko_vault::MemVault::with_store(Arc::clone(&store)));
        let signing = ZoneService::with_direct_jobs(
            Arc::clone(&store) as Arc<dyn Store>,
            Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
            ZoneConfig::default(),
        );
        let signer = tenko_dns::dnssec::Signer::new(
            signing,
            Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
            tenko_dns::dnssec::SignerConfig::default(),
        );
        let mut engine = JobEngine::new(
            Arc::clone(&store) as Arc<dyn Store>,
            EngineConfig::default(),
        );
        let staging = Arc::new(tenko_dns::zone::ImportStaging::default());
        for handler in tenko_dns::dnssec::rollover::step_handlers(&signer)
            .into_iter()
            .chain(tenko_dns::zone::step_handlers(&staging))
        {
            engine.register(handler);
        }
        let service = ZoneService::new(
            Arc::clone(&store) as Arc<dyn Store>,
            Arc::new(engine.clone()) as Arc<dyn tenko_dns::zone::ZoneJobs>,
            Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
            staging,
            ZoneConfig::default(),
        );
        Self {
            store,
            vault,
            engine,
            service,
        }
    }

    /// Gives `zone` an active CSK in its signing state, as the signer does when it signs.
    async fn sign(&self, zone: ZoneId, apex: &str) {
        let cx = tenko_core::RequestCtx::system(SystemComponent::Dns);
        let mut batch = WriteBatch::for_request(&cx);
        let key = tenko_dns::dnssec::keys::stage_new_key(
            self.vault.as_ref(),
            &mut batch,
            &cx,
            zone,
            &apex.parse().expect("apex"),
            KeyRole::Csk,
            DnssecAlgorithm::EcdsaP256Sha256,
            KeyState::Active,
            &[],
        )
        .expect("key");
        let state = SignState {
            zone,
            keys: vec![key],
            signed_serial: None,
            last_signed: None,
            next_resign: None,
            signed_revision: None,
            expires: None,
            rollover_job: None,
        };
        batch.put_typed(&SIGN_STATE, &zone, &state).expect("encode");
        self.store.propose(batch).await.expect("commit");
    }

    fn router(&self, rights: &Arc<Rights>) -> Router {
        let mut state = AppState::default();
        state.authorizer = Some(Arc::clone(rights) as Arc<dyn Authorizer>);
        let (router, _) = tenko_api::api(state);
        router
            .layer(axum::Extension(Arc::clone(&self.service)))
            .layer(axum::Extension(self.engine.clone()))
    }

    /// A rollover job of `zone` that waits for the DS at the parent, named by the zone's
    /// signing state as the signer's publish step names it.
    async fn waiting_rollover(&self, zone: ZoneId) -> JobId {
        let spec = JobSpec {
            kind: JobKind::from_static("dns.dnssec.rollover"),
            title: MessageKey::from_static("dns.job.dnssec_rollover"),
            targets: vec![ObjectRef::from(zone)],
            steps: vec![StepSpec {
                kind: DNSSEC_PARENT,
                params: HexBytes(Vec::new()),
                timeout: None,
            }],
            timeout: Duration::from_secs(90 * 86_400),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        };
        let cx = tenko_core::RequestCtx::system(SystemComponent::Dns);
        let job = self.engine.submit(spec, &cx).await.expect("submit");
        let ran = self.engine.drive_once(job).await.expect("drive");
        assert_eq!(ran.state, JobState::Waiting);
        self.name_rollover(zone, Some(job)).await;
        job
    }

    async fn name_rollover(&self, zone: ZoneId, job: Option<JobId>) {
        let state = SignState {
            zone,
            keys: Vec::new(),
            signed_serial: None,
            last_signed: None,
            next_resign: None,
            signed_revision: None,
            expires: None,
            rollover_job: job,
        };
        let mut batch = WriteBatch::new(
            Principal::system(SystemComponent::Dns),
            tenko_core::Timestamp::UNIX_EPOCH,
        );
        batch.put_typed(&SIGN_STATE, &zone, &state).expect("encode");
        self.store.propose(batch).await.expect("commit");
    }

    async fn job_state(&self, job: JobId) -> JobState {
        self.engine.job(job).await.expect("job").state
    }

    /// The contexts of every audit record that names `job`.
    async fn job_audits(&self, job: JobId) -> Vec<BTreeMap<String, String>> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&AUDIT, KeyRange::all(), 1_000, false)
            .expect("scan")
            .into_iter()
            .map(|(_, record, _)| record)
            .filter(|record| record.draft.objects.contains(&ObjectRef::from(job)))
            .map(|record| record.draft.details.context)
            .collect()
    }
}

async fn send(router: &Router, method: &str, path: &str, body: Option<Value>) -> Reply {
    let builder = Request::builder()
        .method(method)
        .uri(format!("{API}{path}"));
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    }
    .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().expect("text").to_owned())
        .unwrap_or_default();
    let etag = response
        .headers()
        .get(header::ETAG)
        .map(|value| value.to_str().expect("text").to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON")
    };
    Reply {
        status,
        content_type,
        etag,
        body,
    }
}

fn zone_body(name: &str) -> Value {
    json!({
        "name": name,
        "kind": "primary",
        "serial": "counter",
        "soa": {"mname": format!("ns1.{name}"), "rname": format!("hostmaster.{name}")},
        "name_servers": [format!("ns1.{name}")],
    })
}

/// Creates a zone and answers its id and its row as read.
async fn create(router: &Router, body: Value) -> (String, Reply) {
    let created = send(router, "POST", "/dns/zones", Some(body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().expect("id").to_owned();
    let read = send(router, "GET", &format!("/dns/zones/{id}"), None).await;
    read.assert_ok();
    (id, read)
}

fn online() -> Value {
    json!({"mode": "online", "algorithm": "ecdsa_p256_sha256"})
}

/// A person with `dns.write` only creates zones with or without signing, as before.
#[tokio::test]
async fn a_zone_without_the_key_right_is_created_with_or_without_signing() {
    let lab = Lab::new();
    let operator = Rights::new(false);
    let router = lab.router(&operator);
    let (_, plain) = create(&router, zone_body("plain.example.test")).await;
    assert_eq!(plain.body["dnssec"]["mode"], "off");
    let mut signed = zone_body("signed.example.test");
    signed["dnssec"] = online();
    let (_, signed) = create(&router, signed).await;
    assert_eq!(signed.body["dnssec"]["mode"], "online");
}

/// A changed `dnssec` without `dns.keys` is refused as the key routes refuse (403
/// `auth.forbidden`), whichever field changes, and the zone keeps its revision, its policy
/// and its keys.
#[tokio::test]
async fn a_changed_policy_without_the_key_right_is_forbidden_and_writes_nothing() {
    let lab = Lab::new();
    let operator = Rights::new(false);
    let router = lab.router(&operator);
    let mut body = zone_body("example.test");
    body["dnssec"] = online();
    let (id, before) = create(&router, body).await;
    lab.sign(id.parse().expect("zone id"), "example.test").await;
    let signing = format!("/dns/zones/{id}/dnssec");
    let keys = send(&router, "GET", &signing, None).await;
    keys.assert_ok();
    assert_eq!(
        keys.body["keys"].as_array().map(Vec::len),
        Some(1),
        "{}",
        keys.body
    );
    let stored = before.body["dnssec"].clone();
    let mut off = stored.clone();
    off["mode"] = json!("off");
    let mut validity = stored.clone();
    validity["signature_validity_days"] = json!(21);
    let mut csk = stored.clone();
    csk["csk"] = json!(true);
    for changed in [off, validity, csk, json!({"mode": "off"})] {
        operator.asked();
        send(
            &router,
            "PATCH",
            &format!("/dns/zones/{id}"),
            Some(json!({"dnssec": changed, "description": "changed"})),
        )
        .await
        .assert_problem(403, "auth.forbidden");
        assert_eq!(
            operator.asked(),
            [
                (Action::Update, ObjectKind::Zone),
                (Action::Execute, ObjectKind::DnsKey)
            ]
        );
        let after = send(&router, "GET", &format!("/dns/zones/{id}"), None).await;
        assert_eq!(after.etag, before.etag, "the revision is unchanged");
        assert_eq!(after.body["dnssec"], stored);
        assert_eq!(after.body["description"], before.body["description"]);
        let unchanged = send(&router, "GET", &signing, None).await;
        assert_eq!(unchanged.body, keys.body, "the keys are unchanged");
    }
}

/// A `dnssec` absent or equal to the stored policy asks nothing of the keys and the rest of
/// the change is written.
#[tokio::test]
async fn an_absent_or_equal_policy_needs_no_key_right() {
    let lab = Lab::new();
    let operator = Rights::new(false);
    let router = lab.router(&operator);
    let mut body = zone_body("example.test");
    body["dnssec"] = online();
    let (id, before) = create(&router, body).await;
    let stored = before.body["dnssec"].clone();
    for change in [
        json!({"description": "no policy"}),
        json!({"description": "the same policy", "dnssec": stored}),
    ] {
        operator.asked();
        let reply = send(
            &router,
            "PATCH",
            &format!("/dns/zones/{id}"),
            Some(change.clone()),
        )
        .await;
        reply.assert_ok();
        assert_eq!(reply.body["description"], change["description"]);
        assert_eq!(reply.body["dnssec"], stored);
        assert_eq!(operator.asked(), [(Action::Update, ObjectKind::Zone)]);
    }
}

/// With `dns.keys` a changed policy is written; the right asked is the one a rollover asks
/// (`Execute` on the keys), which a token with the right holds too.
#[tokio::test]
async fn a_changed_policy_with_the_key_right_is_written() {
    let lab = Lab::new();
    let administrator = Rights::new(true);
    let router = lab.router(&administrator);
    let (id, _) = create(&router, zone_body("example.test")).await;
    administrator.asked();
    let reply = send(
        &router,
        "PATCH",
        &format!("/dns/zones/{id}"),
        Some(json!({"dnssec": online()})),
    )
    .await;
    reply.assert_ok();
    assert_eq!(reply.body["dnssec"]["mode"], "online");
    assert_eq!(
        administrator.asked(),
        [
            (Action::Update, ObjectKind::Zone),
            (Action::Execute, ObjectKind::DnsKey)
        ]
    );
}

/// With both rights, a changed policy meets a running rollover: 409
/// `dns.dnssec.rollover_running` naming the job, and nothing is written. Once the job has
/// ended, the same change is written.
#[tokio::test]
async fn a_changed_policy_waits_for_a_running_rollover() {
    let lab = Lab::new();
    let administrator = Rights::new(true);
    let router = lab.router(&administrator);
    let mut body = zone_body("example.test");
    body["dnssec"] = online();
    let (id, before) = create(&router, body).await;
    let zone: ZoneId = id.parse().expect("zone id");
    let job = lab.waiting_rollover(zone).await;
    let reply = send(
        &router,
        "PATCH",
        &format!("/dns/zones/{id}"),
        Some(json!({"dnssec": {"mode": "off"}})),
    )
    .await;
    reply.assert_problem(409, "dns.dnssec.rollover_running");
    assert_eq!(reply.body["params"]["job"], job.to_string());
    assert_eq!(reply.body["params"]["zone"], "example.test");
    let after = send(&router, "GET", &format!("/dns/zones/{id}"), None).await;
    assert_eq!(after.etag, before.etag, "nothing written");
    let cx = tenko_core::RequestCtx::system(SystemComponent::Api);
    lab.engine.cancel(job, &cx).await.expect("cancel");
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::RollingBack, "the undo task waits");
    send(
        &router,
        "POST",
        &format!("/jobs/{job}/steps/0/complete"),
        None,
    )
    .await
    .assert_ok();
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Canceled);
    let reply = send(
        &router,
        "PATCH",
        &format!("/dns/zones/{id}"),
        Some(json!({"dnssec": {"mode": "off"}})),
    )
    .await;
    reply.assert_ok();
    assert_eq!(reply.body["dnssec"]["mode"], "off");
}

/// The jobs route refuses the parent step without `dns.keys` (`jobs.step.reserved`, as every
/// reserved step, with a detail that names the right) and leaves the job as it was; with the
/// right it completes the step and the rollover goes on.
#[tokio::test]
async fn the_jobs_route_completes_the_parent_step_only_with_the_key_right() {
    let lab = Lab::new();
    let operator = lab.router(&Rights::new(false));
    let administrator = lab.router(&Rights::new(true));
    let (id, _) = create(&administrator, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    let complete = format!("/jobs/{job}/steps/0/complete");
    let refused = send(&operator, "POST", &complete, None).await;
    refused.assert_problem(409, "jobs.step.reserved");
    let detail = refused.body["detail"].as_str().expect("detail");
    assert!(detail.contains("dns.keys"), "{detail}");
    assert_eq!(lab.job_state(job).await, JobState::Waiting);
    send(&administrator, "POST", &complete, None)
        .await
        .assert_ok();
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Succeeded);
}

/// A key holder who must sign in more strongly is asked for that by the jobs route, and not
/// told that the step needs a right; the job stays as it was.
#[tokio::test]
async fn the_jobs_route_asks_a_key_holder_for_a_stronger_sign_in() {
    let lab = Lab::new();
    let administrator = lab.router(&Rights::new(true));
    let stepping_up = lab.router(&Rights::needing_step_up());
    let (id, _) = create(&administrator, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    send(
        &stepping_up,
        "POST",
        &format!("/jobs/{job}/steps/0/complete"),
        None,
    )
    .await
    .assert_problem(403, "auth.step_up_required");
    assert_eq!(lab.job_state(job).await, JobState::Waiting);
}

/// The store's revision: a refusal that writes nothing leaves it as it was.
async fn store_revision(lab: &Lab) -> tenko_core::Revision {
    lab.store
        .read(ReadConsistency::Local)
        .await
        .expect("view")
        .revision()
}

/// The undo task of the parent step asks a key holder for a stronger sign-in as the forward
/// step does: 403 `auth.step_up_required`, the rollback still waits and nothing is written.
#[tokio::test]
async fn the_parent_undo_task_asks_a_key_holder_for_a_stronger_sign_in() {
    let lab = Lab::new();
    let administrator = lab.router(&Rights::new(true));
    let stepping_up = lab.router(&Rights::needing_step_up());
    let (id, _) = create(&administrator, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    rolling_back(&lab, job).await;
    let before = store_revision(&lab).await;
    send(
        &stepping_up,
        "POST",
        &format!("/jobs/{job}/steps/0/complete"),
        None,
    )
    .await
    .assert_problem(403, "auth.step_up_required");
    assert_eq!(lab.job_state(job).await, JobState::RollingBack);
    assert_eq!(store_revision(&lab).await, before, "nothing written");
}

/// The cancel of a key rollover asks a key holder for a stronger sign-in: 403
/// `auth.step_up_required`, no cancellation is requested and nothing is written.
#[tokio::test]
async fn canceling_a_rollover_asks_a_key_holder_for_a_stronger_sign_in() {
    let lab = Lab::new();
    let administrator = lab.router(&Rights::new(true));
    let stepping_up = lab.router(&Rights::needing_step_up());
    let (id, _) = create(&administrator, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    let before = store_revision(&lab).await;
    send(&stepping_up, "POST", &format!("/jobs/{job}/cancel"), None)
        .await
        .assert_problem(403, "auth.step_up_required");
    let after = lab.engine.job(job).await.expect("job");
    assert!(after.cancel_requested.is_none(), "{after:?}");
    assert_eq!(after.state, JobState::Waiting);
    assert_eq!(store_revision(&lab).await, before, "nothing written");
}

/// A parent step, or its undo task, that the zone no longer names (the zone was deleted, or
/// an older version cleared the signing state's job) is completed through the jobs route by a
/// person with `dns.keys`, with the note in the job's log and its audit record; without the
/// right it stays refused and the job as it was.
#[tokio::test]
async fn the_jobs_route_completes_a_parent_step_the_zone_no_longer_names() {
    let lab = Lab::new();
    let operator = lab.router(&Rights::new(false));
    let administrator = lab.router(&Rights::new(true));
    for (deleted, undo) in [(true, false), (false, false), (true, true), (false, true)] {
        let (id, _) = create(
            &administrator,
            zone_body(&format!("z-{deleted}-{undo}.example.test")),
        )
        .await;
        let zone: ZoneId = id.parse().expect("zone id");
        let job = lab.waiting_rollover(zone).await;
        if deleted {
            let gone = send(&administrator, "DELETE", &format!("/dns/zones/{id}"), None).await;
            assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
        } else {
            lab.name_rollover(zone, None).await;
        }
        let open = if undo {
            let cx = tenko_core::RequestCtx::system(SystemComponent::Api);
            lab.engine.cancel(job, &cx).await.expect("cancel");
            let rolling = lab.engine.drive_once(job).await.expect("drive");
            assert_eq!(rolling.state, JobState::RollingBack);
            JobState::RollingBack
        } else {
            JobState::Waiting
        };
        let complete = format!("/jobs/{job}/steps/0/complete");
        let note = format!("done at the parent: {deleted} {undo}");
        send(&operator, "POST", &complete, Some(json!({"note": note})))
            .await
            .assert_problem(409, "jobs.step.reserved");
        assert_eq!(lab.job_state(job).await, open, "{deleted} {undo}");
        send(
            &administrator,
            "POST",
            &complete,
            Some(json!({"note": note})),
        )
        .await
        .assert_ok();
        let detail = send(&administrator, "GET", &format!("/jobs/{job}"), None).await;
        detail.assert_ok();
        assert!(
            detail.body["transitions"]
                .as_array()
                .expect("transitions")
                .iter()
                .any(|row| row["note"].as_str() == Some(note.as_str())),
            "{}",
            detail.body
        );
        assert!(
            lab.job_audits(job)
                .await
                .iter()
                .any(|context| context.get("note") == Some(&note)),
            "the note is audited"
        );
        let ended = lab.engine.drive_once(job).await.expect("drive");
        let end = if undo {
            JobState::Canceled
        } else {
            JobState::Succeeded
        };
        assert_eq!(ended.state, end, "{deleted} {undo}");
    }
}

/// The jobs route needs `dns.keys` for the parent step: without it 409 `jobs.step.reserved`
/// after the right was asked; with it the step is done and the job goes on, with the note in
/// the job's transitions and its audit record.
#[tokio::test]
async fn the_jobs_route_needs_the_key_right_and_completes_the_step() {
    let lab = Lab::new();
    let operator = Rights::new(false);
    let router = lab.router(&operator);
    let (id, _) = create(&router, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    let complete = format!("/jobs/{job}/steps/0/complete");
    let note = json!({"note": "the DS is at the parent"});
    operator.asked();
    send(&router, "POST", &complete, Some(note.clone()))
        .await
        .assert_problem(409, "jobs.step.reserved");
    assert_eq!(
        operator.asked().last(),
        Some(&(Action::Execute, ObjectKind::DnsKey))
    );
    assert_eq!(lab.job_state(job).await, JobState::Waiting);
    let router = lab.router(&Rights::new(true));
    let reply = send(&router, "POST", &complete, Some(note)).await;
    reply.assert_ok();
    assert_eq!(reply.body["id"], job.to_string());
    assert_eq!(reply.body["steps_done"], 1);
    let detail = send(&router, "GET", &format!("/jobs/{job}"), None).await;
    detail.assert_ok();
    let notes: Vec<&str> = detail.body["transitions"]
        .as_array()
        .expect("transitions")
        .iter()
        .filter_map(|row| row["note"].as_str())
        .collect();
    assert_eq!(notes, ["the DS is at the parent"]);
    assert!(
        lab.job_audits(job)
            .await
            .iter()
            .any(|context| context.get("note").map(String::as_str)
                == Some("the DS is at the parent")),
        "the note is audited"
    );
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Succeeded);
}

/// A step that waits for a person through `jobs.manual`.
fn manual_step() -> StepSpec {
    let task = ManualTask {
        instruction: MessageKey::from_static("jobs.manual"),
        args: BTreeMap::new(),
        undo: None,
    };
    tenko_jobs::ManualStep::spec(&task, None).expect("the task encodes")
}

/// The parent step of a key rollover.
fn parent_step() -> StepSpec {
    StepSpec {
        kind: DNSSEC_PARENT,
        params: HexBytes(Vec::new()),
        timeout: None,
    }
}

/// A rollover job of `zone` with `steps`, driven until it waits at its first step.
async fn waiting_job(lab: &Lab, zone: ZoneId, steps: Vec<StepSpec>) -> JobId {
    let spec = JobSpec {
        kind: JobKind::from_static("dns.dnssec.rollover"),
        title: MessageKey::from_static("dns.job.dnssec_rollover"),
        targets: vec![ObjectRef::from(zone)],
        steps,
        timeout: Duration::from_secs(90 * 86_400),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    };
    let cx = tenko_core::RequestCtx::system(SystemComponent::Dns);
    let job = lab.engine.submit(spec, &cx).await.expect("submit");
    let ran = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ran.state, JobState::Waiting);
    job
}

/// A named job or step that does not wait for a person, through the jobs route (C3): without
/// Execute on the job 403 first; an unknown job 404 `jobs.not_found`; an index outside the job
/// 404 `jobs.step.not_found`; with `dns.keys` 409 `jobs.invalid_transition` for a parent step
/// not yet reached or done and for a job that ended; without it 409 `jobs.step.reserved`,
/// naming the right, for the parent step of a waiting job whatever the step's state, and
/// `jobs.invalid_transition` for a job that ended. No refusal writes anything.
#[tokio::test]
async fn the_jobs_route_answers_a_step_that_does_not_wait_by_the_right() {
    let lab = Lab::new();
    let administrator = lab.router(&Rights::new(true));
    let operator = lab.router(&Rights::new(false));
    let (id, _) = create(&administrator, zone_body("example.test")).await;
    let zone: ZoneId = id.parse().expect("zone id");
    let refused = |router: &Router, path: String, status: u16, code: &'static str| {
        let router = router.clone();
        let store = Arc::clone(&lab.store);
        async move {
            let revision = || async {
                store
                    .read(ReadConsistency::Local)
                    .await
                    .expect("view")
                    .revision()
            };
            let before = revision().await;
            let reply = send(&router, "POST", &path, None).await;
            reply.assert_problem(status, code);
            assert_eq!(revision().await, before, "{path}: nothing written");
            reply
        }
    };
    let reserved = |reply: Reply| {
        let detail = reply.body["detail"].as_str().expect("detail").to_owned();
        assert!(detail.contains("dns.keys"), "{detail}");
    };

    // The parent step is not reached yet: the job waits at a step before it.
    let job = waiting_job(&lab, zone, vec![manual_step(), parent_step()]).await;
    let parent = format!("/jobs/{job}/steps/1/complete");
    for keys in [true, false] {
        let bystander = lab.router(&Rights::without_jobs(keys));
        refused(&bystander, parent.clone(), 403, "auth.forbidden").await;
    }
    for router in [&administrator, &operator] {
        let missing = JobId::generate();
        let unknown = format!("/jobs/{missing}/steps/0/complete");
        refused(router, unknown, 404, "jobs.not_found").await;
        let outside = format!("/jobs/{job}/steps/2/complete");
        refused(router, outside, 404, "jobs.step.not_found").await;
    }
    refused(
        &administrator,
        parent.clone(),
        409,
        "jobs.invalid_transition",
    )
    .await;
    reserved(refused(&operator, parent, 409, "jobs.step.reserved").await);

    // The parent step is done and the job waits at a later step.
    let job = waiting_job(&lab, zone, vec![parent_step(), manual_step()]).await;
    let parent = format!("/jobs/{job}/steps/0/complete");
    send(&administrator, "POST", &parent, None)
        .await
        .assert_ok();
    let waiting = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(waiting.state, JobState::Waiting);
    refused(
        &administrator,
        parent.clone(),
        409,
        "jobs.invalid_transition",
    )
    .await;
    reserved(refused(&operator, parent, 409, "jobs.step.reserved").await);

    // The job ended.
    let job = lab.waiting_rollover(zone).await;
    let parent = format!("/jobs/{job}/steps/0/complete");
    send(&administrator, "POST", &parent, None)
        .await
        .assert_ok();
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Succeeded);
    for router in [&administrator, &operator] {
        refused(router, parent.clone(), 409, "jobs.invalid_transition").await;
    }
}

/// The undo task of the parent step, in a rollback, is reserved too: the jobs route refuses it
/// without `dns.keys` and leaves the rollback waiting; with the right it completes it and the
/// rollback ends.
#[tokio::test]
async fn the_parent_undo_task_needs_the_key_right() {
    let lab = Lab::new();
    let router = lab.router(&Rights::new(false));
    let (id, _) = create(&router, zone_body("example.test")).await;
    let job = lab.waiting_rollover(id.parse().expect("zone id")).await;
    let cx = tenko_core::RequestCtx::system(SystemComponent::Api);
    lab.engine.cancel(job, &cx).await.expect("cancel");
    let rolling = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(rolling.state, JobState::RollingBack);
    let complete = format!("/jobs/{job}/steps/0/complete");
    send(&router, "POST", &complete, None)
        .await
        .assert_problem(409, "jobs.step.reserved");
    assert_eq!(lab.job_state(job).await, JobState::RollingBack);
    let router = lab.router(&Rights::new(true));
    send(&router, "POST", &complete, None).await.assert_ok();
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Canceled);
}

/// The index of `job`'s parent step, taken from its steps by kind.
async fn parent_index(lab: &Lab, job: JobId) -> usize {
    let job = lab.engine.job(job).await.expect("job");
    job.steps
        .iter()
        .position(|step| step.kind == DNSSEC_PARENT)
        .expect("a parent step")
}

/// A real CSK rollover canceled while it waits for the DS at the parent rolls back: its undo
/// of the publish step frees the zone, and the undo task of the parent step waits (C5). The
/// jobs route, by the job and the parent step's index, refuses it without `dns.keys` (409
/// `jobs.step.reserved`) and leaves the job as it was; with the right it completes that undo
/// task with the note in the job's transitions and its audit record, and the rollback ends
/// `Canceled`. A step that is not manual (the publish step, done) is refused to both.
#[tokio::test]
async fn the_jobs_route_completes_the_undo_task_of_a_real_rollover_that_rolls_back() {
    let lab = Lab::rolling();
    let administrator = lab.router(&Rights::new(true));
    let operator = lab.router(&Rights::new(false));
    let mut body = zone_body("example.test");
    body["soa"]["ttl"] = json!(1);
    body["soa"]["minimum"] = json!(1);
    body["dnssec"] = json!({"mode": "online", "algorithm": "ecdsa_p256_sha256", "csk": true});
    let (id, _) = create(&administrator, body).await;
    lab.sign(id.parse().expect("zone id"), "example.test").await;
    let job = waiting_csk_rollover(&lab, &administrator, &id).await;
    let index = parent_index(&lab, job).await;
    for router in [&administrator, &operator] {
        send(
            router,
            "POST",
            &format!("/jobs/{job}/steps/0/complete"),
            None,
        )
        .await
        .assert_problem(409, "jobs.invalid_transition");
    }
    rolling_back(&lab, job).await;
    let status = send(
        &administrator,
        "GET",
        &format!("/dns/zones/{id}/dnssec"),
        None,
    )
    .await;
    status.assert_ok();
    assert_eq!(status.body["rollover_job"], Value::Null, "{}", status.body);

    let complete = format!("/jobs/{job}/steps/{index}/complete");
    let before = send(&administrator, "GET", &format!("/jobs/{job}"), None).await;
    before.assert_ok();
    send(&operator, "POST", &complete, None)
        .await
        .assert_problem(409, "jobs.step.reserved");
    let after = send(&administrator, "GET", &format!("/jobs/{job}"), None).await;
    // The detail's own `revision` is the store's at the read; the job and its log are compared.
    for part in ["job", "transitions"] {
        assert_eq!(after.body[part], before.body[part], "the job is unchanged");
    }
    let note = "the new DS is gone from the parent";
    let reply = send(
        &administrator,
        "POST",
        &complete,
        Some(json!({"note": note})),
    )
    .await;
    reply.assert_ok();
    assert_eq!(reply.body["id"], job.to_string());
    let ended = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(ended.state, JobState::Canceled, "{ended:?}");
    let detail = send(&administrator, "GET", &format!("/jobs/{job}"), None).await;
    assert!(
        detail.body["transitions"]
            .as_array()
            .expect("transitions")
            .iter()
            .any(|row| row["note"].as_str() == Some(note)),
        "{}",
        detail.body
    );
    assert!(
        lab.job_audits(job)
            .await
            .iter()
            .any(|context| context.get("note").map(String::as_str) == Some(note)),
        "the note is audited"
    );
    send(&administrator, "POST", &complete, None)
        .await
        .assert_problem(409, "jobs.invalid_transition");
}

/// Starts a real CSK rollover of zone `id` through the router and drives it to the parent step.
async fn waiting_csk_rollover(lab: &Lab, router: &Router, id: &str) -> JobId {
    let started = send(
        router,
        "POST",
        &format!("/dns/zones/{id}/dnssec/rollover"),
        Some(json!({"role": "csk"})),
    )
    .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
    let job: JobId = started.body["job_id"]
        .as_str()
        .expect("job id")
        .parse()
        .expect("a job id");
    let waiting = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(waiting.state, JobState::Waiting, "{waiting:?}");
    job
}

/// Cancels `job` and drives it until its parent undo task waits.
async fn rolling_back(lab: &Lab, job: JobId) {
    let cx = tenko_core::RequestCtx::system(SystemComponent::Api);
    lab.engine.cancel(job, &cx).await.expect("cancel");
    let rolling = lab.engine.drive_once(job).await.expect("drive");
    assert_eq!(rolling.state, JobState::RollingBack, "{rolling:?}");
}

/// The state of the step at `index` of `job`, as the job's page shows it.
async fn step_state(router: &Router, job: JobId, index: usize) -> Value {
    let detail = send(router, "GET", &format!("/jobs/{job}"), None).await;
    detail.assert_ok();
    detail.body["job"]["steps"][index]["state"]["state"].clone()
}

/// The undo of a rollover's publish step frees the zone while the undo task of its parent step
/// waits, so a second rollover starts and two of the zone's jobs wait for the parent at once.
/// The jobs route completes the one named by its job and step and leaves the other as it was:
/// a confirmation meant for one job cannot complete another. Without `dns.keys` both are
/// refused. A rollover of another zone that rolls back stays as it was throughout.
#[tokio::test]
async fn completing_one_of_two_waiting_rollovers_leaves_the_other() {
    let lab = Lab::rolling();
    let administrator = lab.router(&Rights::new(true));
    let operator = lab.router(&Rights::new(false));
    let mut zones = Vec::new();
    for apex in ["example.test", "other.example.test"] {
        let mut body = zone_body(apex);
        body["soa"]["ttl"] = json!(1);
        body["soa"]["minimum"] = json!(1);
        body["dnssec"] = json!({"mode": "online", "algorithm": "ecdsa_p256_sha256", "csk": true});
        let (id, _) = create(&administrator, body).await;
        lab.sign(id.parse().expect("zone id"), apex).await;
        zones.push(id);
    }
    let (id, other) = (zones[0].clone(), zones[1].clone());
    let elsewhere = waiting_csk_rollover(&lab, &administrator, &other).await;
    rolling_back(&lab, elsewhere).await;

    let first = waiting_csk_rollover(&lab, &administrator, &id).await;
    rolling_back(&lab, first).await;
    // The zone names no rollover now, so a second one starts while the first one's undo waits.
    let second = waiting_csk_rollover(&lab, &administrator, &id).await;
    let (one, two) = (
        parent_index(&lab, first).await,
        parent_index(&lab, second).await,
    );
    let waits = json!("waiting_for_manual");

    for (job, index) in [(first, one), (second, two)] {
        send(
            &operator,
            "POST",
            &format!("/jobs/{job}/steps/{index}/complete"),
            None,
        )
        .await
        .assert_problem(409, "jobs.step.reserved");
    }
    assert_eq!(lab.job_state(first).await, JobState::RollingBack);
    assert_eq!(lab.job_state(second).await, JobState::Waiting);

    // The first job's undo task, by its job and step: the second job is not touched.
    let before = send(&administrator, "GET", &format!("/jobs/{second}"), None).await;
    let reply = send(
        &administrator,
        "POST",
        &format!("/jobs/{first}/steps/{one}/complete"),
        None,
    )
    .await;
    reply.assert_ok();
    assert_eq!(reply.body["id"], first.to_string());
    let ended = lab.engine.drive_once(first).await.expect("drive");
    assert_eq!(ended.state, JobState::Canceled, "{ended:?}");
    let after = send(&administrator, "GET", &format!("/jobs/{second}"), None).await;
    for part in ["job", "transitions"] {
        assert_eq!(
            after.body[part], before.body[part],
            "the second job is unchanged"
        );
    }
    assert_eq!(step_state(&administrator, second, two).await, waits);

    // The second job's step, by its job and step: the first job stays ended.
    let reply = send(
        &administrator,
        "POST",
        &format!("/jobs/{second}/steps/{two}/complete"),
        None,
    )
    .await;
    reply.assert_ok();
    assert_eq!(reply.body["id"], second.to_string());
    assert_ne!(step_state(&administrator, second, two).await, waits);
    assert_eq!(lab.job_state(first).await, JobState::Canceled);

    assert_eq!(lab.job_state(elsewhere).await, JobState::RollingBack);
    let index = parent_index(&lab, elsewhere).await;
    send(
        &administrator,
        "POST",
        &format!("/jobs/{elsewhere}/steps/{index}/complete"),
        None,
    )
    .await
    .assert_ok();
    let ended = lab.engine.drive_once(elsewhere).await.expect("drive");
    assert_eq!(ended.state, JobState::Canceled, "{ended:?}");
}

/// The signing state shows the rollover job it stores, also one that is gone: that name
/// refuses a new rollover.
#[tokio::test]
async fn the_signing_state_shows_the_rollover_job_it_stores() {
    let lab = Lab::new();
    let router = lab.router(&Rights::new(true));
    let (id, _) = create(&router, zone_body("example.test")).await;
    let zone: ZoneId = id.parse().expect("zone id");
    let status = format!("/dns/zones/{id}/dnssec");
    for job in [lab.waiting_rollover(zone).await, JobId::generate()] {
        lab.name_rollover(zone, Some(job)).await;
        let shown = send(&router, "GET", &status, None).await;
        shown.assert_ok();
        assert_eq!(
            shown.body["rollover_job"],
            job.to_string(),
            "{}",
            shown.body
        );
    }
}

/// The reserved kind is the step the rollover's job puts first in line for the parent.
#[test]
fn the_reserved_kind_is_the_rollovers_parent_step() {
    assert_eq!(
        DNSSEC_PARENT.as_str(),
        tenko_dns::dnssec::rollover::PARENT_STEP
    );
}
