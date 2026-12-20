//! Who may turn a zone's signing on and off with the real authorizer: an API token acts with
//! its effective rights, the owner's at the time of the request within the token's own
//! grants, and passes only when they hold `dns.keys`; every refusal leaves the zone and its
//! keys as they were. Each change is audited with the zone, the time, the identity, the
//! token's id and the policy before and after. Creating and deleting a DNS key still needs a
//! session. Canceling a key rollover acts on the zone's keys and needs `dns.keys` too, and so
//! does completing its parent step through the jobs route; the zone's confirm route is gone.

use tenko_core::{
    Principal, SystemComponent,
    audit::AuditRecord,
    dns::{DnssecAlgorithm, KeyRole, KeyState, SignState, ZoneId, tables::SIGN_STATE},
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_jobs::{
    DNSSEC_PARENT, EngineConfig, JobEngine, JobKind, JobSpec, JobState, ManualStep, ManualTask,
    StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview, StepSpec,
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt as _, WriteBatch, tables::AUDIT};

use super::*;

const ZONE: &str = "example.test";
/// A passphrase of the second administrator, who signs in with a password.
const PASSPHRASE: &str = tenko_auth::testing::env::ADMIN_PASSWORD;
const PIN: &str = "739158";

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

    async fn preview(
        &self,
        _: &[u8],
        _: &dyn tenko_store::ReadView,
    ) -> Result<StepPreview, StepError> {
        Ok(StepPreview {
            summary: tenko_core::MessageKey::from_static("dns.dnssec.parent_ds"),
            args: std::collections::BTreeMap::new(),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, _: &[u8], _: &StepContext) -> Result<StepOutcome, StepError> {
        Ok(StepOutcome::Manual(ManualTask {
            instruction: tenko_core::MessageKey::from_static("dns.dnssec.parent_ds"),
            args: std::collections::BTreeMap::new(),
            undo: Some(tenko_core::MessageKey::from_static(
                "dns.dnssec.parent_ds_undo",
            )),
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

/// An installation with every module, the zone service over the vault, its administrator's
/// session and the zone [`ZONE`] signed online with an active key.
struct Signing {
    harness: Harness,
    engine: JobEngine,
    admin: String,
    zone: String,
}

impl Signing {
    async fn new() -> Self {
        let env = TestEnv::new().await;
        env.clock.set(Timestamp::now());
        let admin = env
            .setup(Profile::Home)
            .await
            .expect("setup succeeds")
            .secret
            .expose()
            .to_owned();
        let store: Arc<dyn Store> = env.store.clone();
        let vault: Arc<dyn tenko_vault::Vault> = env.vault.clone();
        let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
        engine.register(Arc::new(Parent));
        let zones = ZoneService::with_direct_jobs(store, Some(vault), ZoneConfig::default());
        let jobs = engine.clone();
        let harness = Harness::wired(env, move |state| {
            crate::api_with(state, ModuleSet::ALL)
                .0
                .layer(Extension(zones))
                .layer(Extension(jobs))
        });
        let body = json!({
            "name": ZONE,
            "kind": "primary",
            "soa": {"mname": format!("ns1.{ZONE}"), "rname": format!("hostmaster.{ZONE}")},
            "name_servers": [format!("ns1.{ZONE}")],
            "dnssec": {"mode": "online", "algorithm": "ecdsa_p256_sha256"},
        });
        let created = harness
            .call("POST", "/dns/zones", Cookie(&admin), Some(&body))
            .await;
        created.assert_status(201);
        let zone = created.body["id"].as_str().expect("an id").to_owned();
        let signing = Self {
            harness,
            engine,
            admin,
            zone,
        };
        signing.give_key().await;
        signing
    }

    /// Gives the zone an active CSK in its signing state, as the signer does when it signs.
    async fn give_key(&self) {
        let env = &self.harness.env;
        let zone: ZoneId = self.zone.parse().expect("a zone id");
        let cx = tenko_core::RequestCtx::system(SystemComponent::Dns);
        let mut batch = WriteBatch::for_request(&cx);
        let key = tenko_dns::dnssec::keys::stage_new_key(
            env.vault.as_ref(),
            &mut batch,
            &cx,
            zone,
            &ZONE.parse().expect("the apex"),
            KeyRole::Csk,
            DnssecAlgorithm::EcdsaP256Sha256,
            KeyState::Active,
            &[],
        )
        .expect("a key");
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
        env.store.propose(batch).await.expect("commit");
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        as_: Credential<'_>,
        body: Option<&Value>,
    ) -> Reply {
        self.harness.call(method, path, as_, body).await
    }

    /// A person with `roles`, signed in with `password`: the id and the session's secret.
    async fn person(&self, name: &str, password: &str, roles: &[&str]) -> (String, String) {
        let user = self
            .harness
            .create_user(&self.admin, name, password, roles)
            .await;
        let id = user["id"].as_str().expect("an id").to_owned();
        (id, self.harness.login(name, password).await)
    }

    /// A token made in `session`, with `grants` when given: its secret and its id.
    async fn token(&self, session: &str, grants: Option<Value>) -> (String, String) {
        let mut body = json!({"name": "signing", "expires_in_days": 30});
        if let Some(grants) = grants {
            body["grants"] = grants;
        }
        let created = self
            .call("POST", "/auth/tokens", Cookie(session), Some(&body))
            .await;
        created.assert_status(201);
        let secret = created.body["token"].as_str().expect("the secret");
        let id = created.body["info"]["id"].as_str().expect("the id");
        (secret.to_owned(), id.to_owned())
    }

    /// The zone's row and its signing state (with the keys) as the administrator reads them.
    async fn state(&self) -> (Value, Value) {
        let zone = self
            .call(
                "GET",
                &format!("/dns/zones/{}", self.zone),
                Cookie(&self.admin),
                None,
            )
            .await;
        zone.assert_status(200);
        let path = format!("/dns/zones/{}/dnssec", self.zone);
        let signing = self.call("GET", &path, Cookie(&self.admin), None).await;
        signing.assert_status(200);
        (zone.body, signing.body)
    }

    /// Sends the stored policy with `mode`.
    async fn set_mode(&self, as_: Credential<'_>, mode: &str) -> Reply {
        let (zone, _) = self.state().await;
        let mut policy = zone["dnssec"].clone();
        policy["mode"] = json!(mode);
        let path = format!("/dns/zones/{}", self.zone);
        self.call("PATCH", &path, as_, Some(&json!({"dnssec": policy})))
            .await
    }

    /// `as_` may change neither direction: each answers 403 `auth.forbidden` and the zone,
    /// its revision and its keys stay as they were.
    async fn assert_refused(&self, as_: Credential<'_>, who: &str) {
        let before = self.state().await;
        assert_eq!(before.0["dnssec"]["mode"], "online");
        assert_eq!(before.1["keys"].as_array().map(Vec::len), Some(1));
        for mode in ["off", "imported"] {
            let reply = self.set_mode(as_, mode).await;
            assert_eq!(reply.status.as_u16(), 403, "{who}, {mode}: {}", reply.text);
            assert_eq!(reply.body["code"], "auth.forbidden", "{who}, {mode}");
            assert_eq!(self.state().await, before, "{who}, {mode}: nothing changed");
        }
        assert!(self.updates().await.is_empty(), "{who}: nothing audited");
    }

    /// A job of `kind` on the zone whose one step waits for a person, as a running rollover
    /// waits between its steps.
    async fn waiting(&self, kind: &'static str) -> String {
        let task = ManualTask {
            instruction: tenko_core::MessageKey::from_static("dns.dnssec.parent_ds"),
            args: std::collections::BTreeMap::new(),
            undo: None,
        };
        let step = ManualStep::spec(&task, None).expect("the task encodes");
        self.waiting_at(kind, step).await
    }

    /// A key rollover of the zone whose one step, the parent step, waits for the DS at the
    /// parent.
    async fn waiting_parent(&self) -> String {
        let step = StepSpec {
            kind: DNSSEC_PARENT,
            params: tenko_core::serde_util::HexBytes(Vec::new()),
            timeout: None,
        };
        self.waiting_at("dns.dnssec.rollover", step).await
    }

    /// A job of `kind` on the zone whose one step, `step`, waits for a person.
    async fn waiting_at(&self, kind: &'static str, step: StepSpec) -> String {
        let spec = JobSpec {
            kind: JobKind::from_static(kind),
            title: tenko_core::MessageKey::from_static("dns.job.dnssec_rollover"),
            targets: vec![tenko_core::ObjectRef::from(
                self.zone.parse::<ZoneId>().expect("a zone id"),
            )],
            steps: vec![step],
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        };
        let cx = tenko_core::RequestCtx::system(SystemComponent::Dns);
        let job = self.engine.submit(spec, &cx).await.expect("submit");
        let ran = self.engine.drive_once(job).await.expect("drive");
        assert_eq!(ran.state, JobState::Waiting);
        job.to_string()
    }

    /// Whether a cancellation of `job` was requested.
    async fn cancel_requested(&self, job: &str) -> bool {
        let job = self
            .engine
            .job(job.parse().expect("a job id"))
            .await
            .expect("the job");
        assert_eq!(job.state, JobState::Waiting);
        job.cancel_requested.is_some()
    }

    /// The audit records of zone changes.
    async fn updates(&self) -> Vec<AuditRecord> {
        self.records("dns.zone.update").await
    }

    /// The audit records of `action`, oldest first.
    async fn records(&self, action: &str) -> Vec<AuditRecord> {
        let view = self
            .harness
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let audit = view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false);
        (audit.expect("the audit").into_iter())
            .map(|(_, record, _)| record)
            .filter(|record| record.draft.action.as_str() == action)
            .collect()
    }
}

/// Every token whose effective rights leave out `dns.keys` is refused both directions, and
/// nothing changes: the owner lost the right after the token was made; the token's grants
/// leave it out while its owner, an administrator, has it; an operator's token; a token that
/// only reads.
#[tokio::test]
async fn a_token_without_the_key_right_in_effect_changes_no_signing() {
    let signing = Signing::new().await;

    // An administrator's personal token, then the owner becomes an operator.
    let (demoted, session) = signing.person("demoted", PASSPHRASE, &["admin"]).await;
    let (lost, _) = signing.token(&session, None).await;
    let roles = signing
        .call(
            "PUT",
            &format!("/users/{demoted}/roles"),
            Cookie(&signing.admin),
            Some(&json!({"roles": ["operator"]})),
        )
        .await;
    roles.assert_status(200);
    signing
        .assert_refused(Bearer(&lost), "owner lost the right")
        .await;

    // The administrator's token whose grants hold the operator role only.
    let (narrow, _) = signing
        .token(&signing.admin, Some(json!([{"role": "operator"}])))
        .await;
    signing
        .assert_refused(Bearer(&narrow), "grants leave it out")
        .await;

    // An operator's personal token.
    let (_, operator) = signing.person("operator", PIN, &["operator"]).await;
    let (operator, _) = signing.token(&operator, None).await;
    signing.assert_refused(Bearer(&operator), "operator").await;

    // The administrator's token that reads only.
    let (viewer, _) = signing
        .token(&signing.admin, Some(json!([{"role": "viewer"}])))
        .await;
    signing.assert_refused(Bearer(&viewer), "read-only").await;
}

/// The record of a zone change: the zone, the time, who acted, and `dnssec` as the field
/// changed, with the policy before and after as the API spells it: `from` and `to` are the
/// modes.
#[track_caller]
fn assert_audited(
    record: &AuditRecord,
    zone: &str,
    principal: &Principal,
    secret: Option<&str>,
    (from, to): (&str, &str),
) -> (Value, Value) {
    assert_eq!(record.draft.objects.len(), 1);
    assert_eq!(record.draft.objects[0].id.to_string(), zone);
    assert_eq!(&record.principal, principal);
    assert!(record.at > Timestamp::UNIX_EPOCH);
    let [change] = record.draft.details.changes.as_slice() else {
        panic!("one change: {:?}", record.draft.details.changes);
    };
    assert_eq!(change.field, "dnssec");
    let policy = |value: &Option<String>| -> Value {
        serde_json::from_str(value.as_deref().expect("a value")).expect("the policy as JSON")
    };
    let (old, new) = (policy(&change.old), policy(&change.new));
    assert_eq!((&old["mode"], &new["mode"]), (&json!(from), &json!(to)));
    let stored = serde_json::to_string(record).expect("JSON");
    if let Some(secret) = secret {
        assert!(
            !stored.contains(secret),
            "the token is not stored: {stored}"
        );
    }
    (old, new)
}

/// A token whose owner and grants hold `dns.keys` turns signing off and on, and a session
/// does too; each change is one audit record with the zone, the time, the identity, the
/// policy before and after (on, off, or the changed field) and, for the token, its id and
/// never its secret.
#[tokio::test]
async fn a_token_with_the_key_right_and_a_session_turn_signing_off_and_on() {
    let signing = Signing::new().await;
    let (token, token_id) = signing.token(&signing.admin, None).await;

    signing
        .set_mode(Bearer(&token), "off")
        .await
        .assert_status(200);
    assert_eq!(signing.state().await.0["dnssec"]["mode"], "off");
    signing
        .set_mode(Bearer(&token), "online")
        .await
        .assert_status(200);
    assert_eq!(signing.state().await.0["dnssec"]["mode"], "online");
    let session = signing.admin.clone();
    signing
        .set_mode(Cookie(&session), "off")
        .await
        .assert_status(200);
    assert_eq!(signing.state().await.0["dnssec"]["mode"], "off");
    signing
        .set_mode(Cookie(&session), "online")
        .await
        .assert_status(200);
    assert_eq!(signing.state().await.0["dnssec"]["mode"], "online");
    // The mode stays and the policy changes: the record shows which field.
    let (zone, _) = signing.state().await;
    let mut policy = zone["dnssec"].clone();
    policy["signature_validity_days"] = json!(21);
    let path = format!("/dns/zones/{}", signing.zone);
    (signing.call(
        "PATCH",
        &path,
        Cookie(&session),
        Some(&json!({"dnssec": policy})),
    ))
    .await
    .assert_status(200);

    // The creation with signing on is a turn-on too.
    let created = signing.records("dns.zone.create").await;
    let [created] = created.as_slice() else {
        panic!("one zone was created: {created:?}");
    };
    let [change] = created.draft.details.changes.as_slice() else {
        panic!("one change: {:?}", created.draft.details.changes);
    };
    assert_eq!((change.field.as_str(), &change.old), ("dnssec", &None));
    let policy: Value =
        serde_json::from_str(change.new.as_deref().expect("a value")).expect("the policy as JSON");
    assert_eq!(policy["mode"], "online");

    let records = signing.updates().await;
    assert_eq!(records.len(), 5, "{records:?}");
    let Principal::User { id: owner, .. } = records[2].principal else {
        panic!(
            "a session's change names its user: {:?}",
            records[2].principal
        );
    };
    let token_principal = Principal::Token {
        id: token_id.parse().expect("a token id"),
        owner,
    };
    let modes = [
        ("online", "off"),
        ("off", "online"),
        ("online", "off"),
        ("off", "online"),
        ("online", "online"),
    ];
    let mut policies = Vec::new();
    for (index, (record, modes)) in records.iter().zip(modes).enumerate() {
        policies.push(if index < 2 {
            assert_audited(record, &signing.zone, &token_principal, Some(&token), modes)
        } else {
            assert_audited(record, &signing.zone, &records[2].principal, None, modes)
        });
    }
    let (old, new) = &policies[4];
    assert_eq!(old["signature_validity_days"], 14);
    assert_eq!(new["signature_validity_days"], 21);
    assert_eq!(old["algorithm"], new["algorithm"]);
    assert!(records.windows(2).all(|pair| pair[0].at <= pair[1].at));
}

/// Creating and deleting a DNS key needs a person's session: the token of an administrator
/// is refused both, and the key stays.
#[tokio::test]
async fn an_administrator_s_token_creates_and_deletes_no_dns_key() {
    let signing = Signing::new().await;
    let (token, _) = signing.token(&signing.admin, None).await;
    let body = json!({"name": "transfer-key", "algorithm": "hmac-sha256"});
    signing
        .call("POST", "/dns/keys", Bearer(&token), Some(&body))
        .await
        .assert_problem(403, "auth.forbidden");
    let listed = signing.call("GET", "/dns/keys", Bearer(&token), None).await;
    listed.assert_status(200);
    assert_eq!(listed.body["items"], json!([]));

    signing
        .call("POST", "/dns/keys", Cookie(&signing.admin), Some(&body))
        .await
        .assert_status(201);
    signing
        .call("DELETE", "/dns/keys/transfer-key", Bearer(&token), None)
        .await
        .assert_problem(403, "auth.forbidden");
    signing
        .call("GET", "/dns/keys/transfer-key", Bearer(&token), None)
        .await
        .assert_status(200);
}

/// Canceling a key rollover acts on the zone's keys: an operator's session and token, and an
/// administrator's token whose grants leave out `dns.keys`, are refused with 403
/// `auth.forbidden` and the rollover goes on; the operator still cancels a job of another
/// kind on the zone; a token with the right cancels the rollover. A job that does not exist
/// answers 404 to both, as before.
#[tokio::test]
async fn canceling_a_key_rollover_needs_the_key_right() {
    let signing = Signing::new().await;
    let rollover = signing.waiting("dns.dnssec.rollover").await;
    let cancel = format!("/jobs/{rollover}/cancel");

    let (_, operator) = signing.person("operator", PIN, &["operator"]).await;
    let (operator_token, _) = signing.token(&operator, None).await;
    let (narrow, _) = signing
        .token(&signing.admin, Some(json!([{"role": "operator"}])))
        .await;
    for (who, as_) in [
        ("operator", Cookie(&operator)),
        ("operator's token", Bearer(&operator_token)),
        ("grants leave it out", Bearer(&narrow)),
    ] {
        let reply = signing.call("POST", &cancel, as_, None).await;
        assert_eq!(reply.status.as_u16(), 403, "{who}: {}", reply.text);
        assert_eq!(reply.body["code"], "auth.forbidden", "{who}");
        assert!(
            !signing.cancel_requested(&rollover).await,
            "{who}: the rollover goes on"
        );
    }

    let edit = signing.waiting("dns.zone.edit").await;
    signing
        .call(
            "POST",
            &format!("/jobs/{edit}/cancel"),
            Cookie(&operator),
            None,
        )
        .await
        .assert_status(202);
    assert!(signing.cancel_requested(&edit).await);

    let missing = "/jobs/0190d1c2-0000-7000-8000-00000000ffff/cancel";
    for as_ in [Cookie(&operator), Cookie(&signing.admin)] {
        signing
            .call("POST", missing, as_, None)
            .await
            .assert_problem(404, "jobs.not_found");
    }

    let (token, _) = signing.token(&signing.admin, None).await;
    signing
        .call("POST", &cancel, Bearer(&token), None)
        .await
        .assert_status(202);
    assert!(signing.cancel_requested(&rollover).await);
}

/// A token whose owner is disabled is refused as unauthenticated (401) everywhere the key right
/// is asked: the signing change, the completion of the parent step through the jobs route and
/// the rollover's cancel; nothing changes.
#[tokio::test]
async fn a_token_whose_owner_is_disabled_acts_on_no_key() {
    let signing = Signing::new().await;
    let rollover = signing.waiting_parent().await;
    let (owner, session) = signing.person("disabled", PASSPHRASE, &["admin"]).await;
    let (token, _) = signing.token(&session, None).await;
    signing
        .call(
            "PATCH",
            &format!("/users/{owner}"),
            Cookie(&signing.admin),
            Some(&json!({"disabled": true})),
        )
        .await
        .assert_status(200);
    let before = signing.state().await;

    for mode in ["off", "imported"] {
        signing
            .set_mode(Bearer(&token), mode)
            .await
            .assert_problem(401, "auth.unauthenticated");
    }
    let complete = format!("/jobs/{rollover}/steps/0/complete");
    signing
        .call("POST", &complete, Bearer(&token), None)
        .await
        .assert_problem(401, "auth.unauthenticated");
    signing
        .call(
            "POST",
            &format!("/jobs/{rollover}/cancel"),
            Bearer(&token),
            None,
        )
        .await
        .assert_problem(401, "auth.unauthenticated");
    assert_eq!(signing.state().await, before);
    assert!(signing.updates().await.is_empty(), "nothing audited");
    assert!(!signing.cancel_requested(&rollover).await);
}

/// The jobs route asks a token for `dns.keys` on a key rollover's parent step: tokens without
/// the right in effect get 409 `jobs.step.reserved`, whose detail names the right, and the job
/// waits as it did; a token with it completes the step.
#[tokio::test]
async fn the_jobs_route_asks_a_token_for_the_key_right_on_the_parent_step() {
    let signing = Signing::new().await;
    let rollover = signing.waiting_parent().await;
    let complete = format!("/jobs/{rollover}/steps/0/complete");
    let (_, operator) = signing.person("operator", PIN, &["operator"]).await;
    let (operator, _) = signing.token(&operator, None).await;
    let (narrow, _) = signing
        .token(&signing.admin, Some(json!([{"role": "operator"}])))
        .await;
    for (who, token) in [("operator", &operator), ("grants leave it out", &narrow)] {
        let reply = signing.call("POST", &complete, Bearer(token), None).await;
        assert_eq!(reply.status.as_u16(), 409, "{who}: {}", reply.text);
        assert_eq!(reply.body["code"], "jobs.step.reserved", "{who}");
        let detail = reply.body["detail"].as_str().expect("a detail");
        assert!(detail.contains("dns.keys"), "{who}: {detail}");
        assert!(!signing.cancel_requested(&rollover).await, "{who}");
    }
    let (token, _) = signing.token(&signing.admin, None).await;
    let reply = signing.call("POST", &complete, Bearer(&token), None).await;
    reply.assert_status(200);
    assert_eq!(reply.body["id"], rollover);
    assert_eq!(reply.body["steps_done"], 1);
}

/// The zone's confirm route is gone: the served router answers it 404 `sys.route_not_found`,
/// for an administrator too, as any path without a route.
#[tokio::test]
async fn the_zone_s_confirm_route_is_not_served() {
    let (_, admin, app) = served().await;
    let path = "/dns/zones/0190d1c2-0000-7000-8000-00000000ffff/dnssec/rollover/confirm";
    for body in [None, Some(r#"{"note": "DS at the parent"}"#)] {
        let request = from("192.0.2.20", "POST", path, Cookie(&admin), body);
        send(&app, request)
            .await
            .assert_problem(404, "sys.route_not_found");
    }
}
