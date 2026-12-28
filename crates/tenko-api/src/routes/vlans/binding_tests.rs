//! What was reviewed is what runs: a VLAN provision that overwrites a network on the
//! controller is submitted with the `fingerprint` of the preview a person read
//! (`expect_fingerprint`), and runs only while the plan is still that one. Creating something
//! new needs no fingerprint. The requests are JSON, as a client sends them.
//!
//! Each test drives the route over one IPAM service, the job engine and an in-memory
//! network controller. Test data stays in the documentation ranges.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use tenko_core::{
    Action, Authorizer, CodedError, Denied, DenyReason, JobId, ObjectKind, ObjectRef, Principal,
    RequestCtx, ScopeFilter, SystemComponent, observe::NetworkDhcp,
};
use tenko_ipam::{
    IpamCommand, IpamConfig, IpamService, PlanOptions,
    vlan::{
        Controllers, NetworkControllers, NetworkSpec, codes,
        controllers::ControllerNetwork,
        memory::{Call, CallKind, MemoryController, MemoryControllers},
    },
};
use tenko_jobs::{EngineConfig, JobEngine, JobState};
use tenko_store::{MemStore, Store};
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

use super::routes;
use crate::{API_BASE, routes::tenancy::testkit::Reply, state::AppState};

const PROVISION: &str = "/vlans/provision";
const DRY_RUN: &str = "/vlans/provision?dry_run=true";
const PLAN_CHANGED: &str = "ipam.vlan.plan_changed";
const FINGERPRINT_REQUIRED: &str = "ipam.vlan.fingerprint_required";

/// The route over a store, the job engine and the controllers. [`Api::restart`] builds a
/// new service and engine over the same store and controllers, as a server restart does.
struct Api {
    router: Router,
    engine: JobEngine,
    service: Arc<IpamService>,
    store: Arc<dyn Store>,
    memory: MemoryControllers,
    state: AppState,
}

impl Api {
    fn new(memory: MemoryControllers) -> Self {
        Self::over(Arc::new(MemStore::default()), memory, AppState::default())
    }

    fn with_state(memory: MemoryControllers, state: AppState) -> Self {
        Self::over(Arc::new(MemStore::default()), memory, state)
    }

    fn over(store: Arc<dyn Store>, memory: MemoryControllers, state: AppState) -> Self {
        let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
        tenko_ipam::jobs::register_steps(&mut engine, &crate::routes::common::test_guard());
        let slot = Controllers::with(memory.clone());
        tenko_ipam::vlan::register_steps(&mut engine, &slot, &crate::routes::common::test_guard());
        let service = IpamService::new(
            Arc::clone(&store),
            Arc::new(engine.clone()),
            IpamConfig::default(),
        )
        .expect("service");
        let (router, _) = OpenApiRouter::<AppState>::new()
            .nest(API_BASE, routes())
            .split_for_parts();
        let router = router
            .with_state(state.clone())
            .layer(Extension(Arc::clone(&service)))
            .layer(Extension(engine.clone()))
            .layer(Extension(slot));
        Self {
            router,
            engine,
            service,
            store,
            memory,
            state,
        }
    }

    fn restart(&self) -> Self {
        Self::over(
            Arc::clone(&self.store),
            self.memory.clone(),
            self.state.clone(),
        )
    }

    async fn post(&self, path: &str, body: &Value, headers: &[(&str, &str)]) -> Reply {
        let mut builder = Request::builder()
            .method("POST")
            .uri(format!("{API_BASE}{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().expect("text").to_owned())
            .unwrap_or_default();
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
            etag: None,
            body,
        }
    }

    async fn preview(&self, request: &Value) -> Reply {
        let reply = self.post(DRY_RUN, request, &[]).await;
        reply.assert_json(200);
        reply
    }

    async fn submit(&self, request: &Value) -> Reply {
        self.post(PROVISION, request, &[]).await
    }

    /// Runs IPAM commands, given as JSON, and returns the identifier of each result.
    async fn run(&self, commands: Value) -> Vec<String> {
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        self.service
            .execute(
                &commands,
                &RequestCtx::system(SystemComponent::Api),
                &PlanOptions::default(),
            )
            .await
            .expect("setup commands")
            .results
            .into_iter()
            .map(|object| object.id.to_string())
            .collect()
    }

    async fn drive(&self, submitted: &Reply) -> tenko_jobs::Job {
        let id: JobId = submitted.body["job_id"]
            .as_str()
            .expect("job id")
            .parse()
            .expect("job id");
        self.engine.drive_once(id).await.expect("drive")
    }

    fn connector(&self, index: usize) -> tenko_core::ConnectorId {
        self.memory.snapshot()[index].info.id
    }

    /// The name of the network on VLAN `vid` of the first controller.
    fn network(&self, vid: u16) -> Option<String> {
        self.memory.snapshot()[0]
            .networks
            .iter()
            .find(|n| n.vlan == Some(vid))
            .map(|n| n.name.clone())
    }

    /// Somebody sets the network on VLAN `vid` of the first controller to `name` on the
    /// equipment, outside Tenko; it is created when absent.
    fn set_on_equipment(&self, vid: u16, name: &str) {
        let id = self.connector(0);
        self.memory.update(id, |c| {
            match c.networks.iter_mut().find(|n| n.vlan == Some(vid)) {
                Some(network) => network.name = name.to_owned(),
                None => c.networks.push(network(vid, name)),
            }
        });
    }

    fn writes(&self) -> usize {
        self.memory
            .calls()
            .iter()
            .filter(|call| matches!(call, Call::Apply { dry_run: false, .. }))
            .count()
    }
}

fn network(vid: u16, name: &str) -> ControllerNetwork {
    ControllerNetwork {
        id: format!("net-{vid}-{name}"),
        name: name.to_owned(),
        vlan: Some(vid),
        subnet: None,
        management: false,
        dhcp: None,
    }
}

fn one_controller() -> MemoryControllers {
    MemoryControllers::new(vec![MemoryController::new("unifi.example.test")])
}

/// A VLAN 70 that IPAM names "IoT" and the controller has as "Cameras": pushing it to the
/// controller overwrites the network. Returns the route and the request.
async fn overwrite() -> (Api, Value) {
    let api = Api::new(one_controller());
    api.set_on_equipment(70, "Cameras");
    let vlan = api
        .run(json!([{ "op": "create_vlan", "args": { "vid": 70, "name": "IoT" } }]))
        .await
        .remove(0);
    let request = json!({
        "vlan": vlan,
        "acknowledge": [codes::NETWORK_CHANGES],
    });
    (api, request)
}

/// A request that creates VLAN `vid` with a network prefix.
fn create(vid: u16) -> Value {
    json!({
        "create": { "vid": vid, "name": "IoT" },
        "prefix": { "cidr": "198.51.100.0/24" },
        "dhcp_relay": ["192.0.2.53"]
    })
}

/// The preview's fingerprint as it was answered (absent when the preview has none).
fn seen(preview: &Reply) -> Value {
    preview.body["fingerprint"].clone()
}

/// The fingerprint of a preview; the preview must carry one.
fn fingerprint(preview: &Reply) -> String {
    preview.body["fingerprint"]
        .as_str()
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| panic!("the preview carries no fingerprint: {}", preview.body))
        .to_owned()
}

/// The request bound to what the person reviewed.
fn bound(request: &Value, fingerprint: &Value) -> Value {
    let mut request = request.clone();
    request["expect_fingerprint"] = fingerprint.clone();
    request
}

/// Whether some object in `value` has a member named `key`.
fn has_member(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => map.contains_key(key) || map.values().any(|v| has_member(v, key)),
        Value::Array(items) => items.iter().any(|v| has_member(v, key)),
        _ => false,
    }
}

/// Whether some object in `value` has `path`, `now` and `wanted` with these values.
fn has_line(value: &Value, path: &str, now: &str, wanted: &str) -> bool {
    match value {
        Value::Object(map) => {
            (map.get("path") == Some(&json!(path))
                && map.get("now") == Some(&json!(now))
                && map.get("wanted") == Some(&json!(wanted)))
                || map.values().any(|v| has_line(v, path, now, wanted))
        }
        Value::Array(items) => items.iter().any(|v| has_line(v, path, now, wanted)),
        _ => false,
    }
}

#[tokio::test]
async fn a_change_on_the_equipment_after_the_preview_refuses_the_submit_and_writes_nothing() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    api.set_on_equipment(70, "Manual repair");
    let revision = api.engine.revision();

    let refused = api.submit(&bound(&request, &seen(&preview))).await;
    refused.assert_problem(409, PLAN_CHANGED);
    assert!(
        has_line(
            &refused.body,
            "networks/vlan-70/name",
            "Manual repair",
            "IoT"
        ),
        "each changed line with path, now and wanted: {}",
        refused.body
    );
    assert!(
        !has_member(&refused.body, "fingerprint"),
        "the refusal carries no fingerprint to copy: {}",
        refused.body
    );
    assert_eq!(api.engine.revision(), revision, "no job and no IPAM write");
    assert_eq!(api.writes(), 0);
    assert_eq!(api.network(70).as_deref(), Some("Manual repair"));
}

#[tokio::test]
async fn an_unchanged_plan_is_accepted_and_written() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    let submitted = api.submit(&bound(&request, &seen(&preview))).await;
    submitted.assert_json(202);
    let job = api.drive(&submitted).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(api.network(70).as_deref(), Some("IoT"));
}

#[tokio::test]
async fn a_change_to_another_vlan_or_another_object_does_not_refuse_the_submit() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    api.set_on_equipment(71, "Printers");
    api.set_on_equipment(72, "Guests");
    api.run(json!([{ "op": "create_vlan", "args": { "vid": 73, "name": "Lab" } }]))
        .await;
    let submitted = api.submit(&bound(&request, &seen(&preview))).await;
    submitted.assert_json(202);
    let job = api.drive(&submitted).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(api.network(70).as_deref(), Some("IoT"));
    assert_eq!(api.network(71).as_deref(), Some("Printers"));
}

#[tokio::test]
async fn an_automatic_overwrite_without_a_fingerprint_is_refused_even_when_acknowledged() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    assert_eq!(preview.body["controller"]["mode"], "automatic");
    assert_eq!(
        preview.body["controller"]["diff"][0]["before"], "Cameras",
        "{}",
        preview.body
    );
    let revision = api.engine.revision();
    // The request acknowledges that the write changes an existing network.
    api.submit(&request)
        .await
        .assert_problem(422, FINGERPRINT_REQUIRED);
    assert_eq!(api.engine.revision(), revision, "no job");
    assert_eq!(api.writes(), 0);
    assert_eq!(api.network(70).as_deref(), Some("Cameras"));
}

#[tokio::test]
async fn only_creates_go_without_a_fingerprint_until_the_thing_exists() {
    let api = Api::new(one_controller());
    let submitted = api.submit(&create(30)).await;
    submitted.assert_json(202);
    let job = api.drive(&submitted).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(api.network(30).as_deref(), Some("IoT"));

    // Previewed as a create; the network appears on the equipment before the submit, so
    // the submit would overwrite it. The acknowledgment is listed so that only the missing
    // fingerprint is left to refuse.
    let mut request = json!({ "create": { "vid": 31, "name": "IoT" } });
    let preview = api.preview(&request).await;
    assert_eq!(preview.body["controller"]["diff"][0]["before"], Value::Null);
    api.set_on_equipment(31, "Lobby");
    let revision = api.engine.revision();
    request["acknowledge"] = json!([codes::NETWORK_CHANGES]);
    api.submit(&request)
        .await
        .assert_problem(422, FINGERPRINT_REQUIRED);
    assert_eq!(api.engine.revision(), revision, "no job");
    assert_eq!(api.network(31).as_deref(), Some("Lobby"));
}

#[tokio::test]
async fn two_previews_of_one_state_have_one_fingerprint_also_after_a_restart() {
    let api = Api::new(one_controller());
    let first = api.preview(&create(30)).await;
    let second = api.preview(&create(30)).await;
    let restarted = api.restart();
    let third = restarted.preview(&create(30)).await;
    assert_ne!(
        first.body["vlan"]["id"], second.body["vlan"]["id"],
        "each preview of a create names a new identifier"
    );
    assert_eq!(fingerprint(&first), fingerprint(&second));
    assert_eq!(fingerprint(&first), fingerprint(&third));
}

#[tokio::test]
async fn a_repeated_idempotency_key_answers_the_first_result_after_the_equipment_changed() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    let request = bound(&request, &seen(&preview));
    let key = [("Idempotency-Key", "vlan-binding-1")];
    let first = api.post(PROVISION, &request, &key).await;
    first.assert_json(202);
    api.set_on_equipment(70, "Manual repair");
    let revision = api.engine.revision();
    let again = api.post(PROVISION, &request, &key).await;
    again.assert_json(202);
    assert_eq!(again.body["replayed"], true, "{}", again.body);
    assert_eq!(again.body["job_id"], first.body["job_id"]);
    assert_eq!(api.engine.revision(), revision, "no second job");
}

#[tokio::test]
async fn an_empty_relay_list_is_another_request_than_one_that_does_not_mention_the_relay() {
    let api = Api::new(one_controller());
    api.set_on_equipment(70, "IoT");
    let id = api.connector(0);
    api.memory.update(id, |c| {
        for network in &mut c.networks {
            network.dhcp = Some(NetworkDhcp::Relay);
        }
    });
    let vlan = api
        .run(json!([{ "op": "create_vlan", "args": { "vid": 70, "name": "IoT" } }]))
        .await
        .remove(0);
    let silent = json!({ "vlan": vlan });
    let mut off = json!({ "vlan": vlan, "dhcp_relay": [] });

    let kept = api.preview(&silent).await;
    assert_eq!(kept.body["controller"]["mode"], "unchanged");
    assert_eq!(kept.body["warnings"], Value::Null, "{}", kept.body);
    let goes = api.preview(&off).await;
    assert_eq!(
        goes.body["warnings"][1]["code"],
        codes::RELAY_OFF,
        "{}",
        goes.body
    );
    assert_differ(&kept, &goes, "an absent and an empty list");
    // The relay goes only in a write that names what was previewed.
    off["acknowledge"] = json!([codes::NETWORK_CHANGES]);
    api.submit(&off)
        .await
        .assert_problem(422, FINGERPRINT_REQUIRED);
    api.submit(&bound(&off, &seen(&kept)))
        .await
        .assert_problem(409, PLAN_CHANGED);

    let key = [("Idempotency-Key", "vlan-relay-1")];
    let first = api.post(PROVISION, &silent, &key).await;
    first.assert_json(202);
    let again = api.post(PROVISION, &silent, &key).await;
    again.assert_json(202);
    assert_eq!(again.body["replayed"], true, "{}", again.body);
    assert_eq!(again.body["job_id"], first.body["job_id"]);
    api.post(PROVISION, &bound(&off, &seen(&goes)), &key)
        .await
        .assert_problem(422, "ipam.idempotency_mismatch");
}

#[tokio::test]
async fn a_change_already_made_by_somebody_refuses_and_the_new_preview_has_nothing_to_do() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    api.set_on_equipment(70, "IoT");
    api.submit(&bound(&request, &seen(&preview)))
        .await
        .assert_problem(409, PLAN_CHANGED);
    let again = api.preview(&request).await;
    assert_eq!(
        again.body["controller"]["mode"], "unchanged",
        "{}",
        again.body
    );
    assert_eq!(
        again.body["controller"]["diff"],
        Value::Null,
        "{}",
        again.body
    );
}

#[tokio::test]
async fn equipment_that_cannot_be_read_at_submit_refuses_and_nothing_runs_on_the_old_reading() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    api.memory.fail_next(
        CallKind::Plan,
        CodedError::new("connect.unreachable", 502, "the controller went away"),
    );
    let revision = api.engine.revision();
    api.submit(&bound(&request, &seen(&preview)))
        .await
        .assert_problem(502, "connect.unreachable");
    assert_eq!(api.engine.revision(), revision, "no job");
    assert_eq!(api.writes(), 0);
    assert_eq!(api.network(70).as_deref(), Some("Cameras"));
}

#[tokio::test]
async fn equipment_that_changes_after_the_submit_is_left_alone_and_the_job_says_what_it_found() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    let submitted = api.submit(&bound(&request, &seen(&preview))).await;
    submitted.assert_json(202);
    api.set_on_equipment(70, "Manual repair");
    let job = api.drive(&submitted).await;
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    let error = serde_json::to_string(&job.error).expect("error");
    assert!(error.contains("Manual repair"), "{error}");
    assert_eq!(api.writes(), 0);
    assert_eq!(api.network(70).as_deref(), Some("Manual repair"));
}

#[tokio::test]
async fn a_change_to_the_vlan_in_ipam_after_the_preview_refuses_the_submit() {
    let site = json!([{ "op": "create_site", "args": { "name": "Branch" } }]);
    for change in ["rename", "site"] {
        let (api, request) = overwrite().await;
        let site = api.run(site.clone()).await.remove(0);
        let preview = api.preview(&request).await;
        let patch = match change {
            "rename" => json!({ "name": "Things" }),
            _ => json!({ "site": site }),
        };
        api.run(json!([{
            "op": "update_vlan",
            "args": { "id": request["vlan"], "patch": patch }
        }]))
        .await;
        let revision = api.engine.revision();
        api.submit(&bound(&request, &seen(&preview)))
            .await
            .assert_problem(409, PLAN_CHANGED);
        assert_eq!(api.engine.revision(), revision, "{change}: no job");
        assert_eq!(api.network(70).as_deref(), Some("Cameras"), "{change}");
    }
}

#[tokio::test]
async fn a_fingerprint_does_not_stand_in_for_an_acknowledgment() {
    let (api, acknowledged) = overwrite().await;
    let preview = api.preview(&acknowledged).await;
    let mut request = acknowledged.clone();
    request["acknowledge"] = json!([]);
    let unacknowledged = api.preview(&request).await;
    assert_eq!(
        unacknowledged.body["unacknowledged"],
        json!([codes::NETWORK_CHANGES])
    );
    let refused = api.submit(&bound(&request, &seen(&preview))).await;
    refused.assert_problem(409, "ipam.plan.unacknowledged");
    assert_eq!(refused.body["params"]["codes"], codes::NETWORK_CHANGES);
    assert_eq!(
        fingerprint(&preview),
        fingerprint(&unacknowledged),
        "the acknowledgments are not part of the fingerprint"
    );
}

#[tokio::test]
async fn the_in_memory_controller_refuses_an_undo_over_a_later_change() {
    let memory = one_controller();
    let id = memory.snapshot()[0].info.id;
    memory.update(id, |c| c.networks.push(network(70, "Cameras")));
    let spec = NetworkSpec {
        vid: 70,
        name: "IoT".to_owned(),
        dhcp_relay: None,
    };
    let plan = memory.plan_network(id, &spec, None).await.expect("plan");
    let receipt = memory
        .apply_network(&plan, false, None)
        .await
        .expect("write");
    memory.update(id, |c| {
        if let Some(network) = c.networks.iter_mut().find(|n| n.vlan == Some(70)) {
            network.name = "Manual repair".to_owned();
        }
    });
    let refused = memory
        .revert_network(&receipt, None)
        .await
        .expect_err("the undo would overwrite a later change");
    assert_eq!(
        refused.code.as_ref(),
        "connect.verify_mismatch",
        "{refused:?}"
    );
    let name = memory.snapshot()[0]
        .networks
        .iter()
        .find(|n| n.vlan == Some(70))
        .map(|n| n.name.clone());
    assert_eq!(name.as_deref(), Some("Manual repair"));
}

#[tokio::test]
async fn a_job_resumed_after_a_restart_compares_with_the_plan_of_its_submit() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    let submitted = api.submit(&bound(&request, &seen(&preview))).await;
    submitted.assert_json(202);
    // A fresh plan would now be a valid write ("Manual repair" to "IoT"); the reviewed one
    // was "Cameras" to "IoT".
    api.set_on_equipment(70, "Manual repair");
    let restarted = api.restart();
    let job = restarted.drive(&submitted).await;
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    assert_eq!(api.writes(), 0);
    assert_eq!(api.network(70).as_deref(), Some("Manual repair"));
}

#[tokio::test]
async fn a_controller_that_goes_away_before_the_submit_refuses_and_a_new_preview_runs() {
    let (api, request) = overwrite().await;
    let preview = api.preview(&request).await;
    assert_eq!(preview.body["controller"]["mode"], "automatic");
    let id = api.connector(0);
    api.memory.update(id, |c| c.info.enabled = false);
    let revision = api.engine.revision();
    api.submit(&bound(&request, &seen(&preview)))
        .await
        .assert_problem(409, PLAN_CHANGED);
    assert_eq!(api.engine.revision(), revision, "no job");

    let again = api.preview(&request).await;
    assert_eq!(again.body["controller"]["mode"], "manual", "{}", again.body);
    let mut request = bound(&request, &seen(&again));
    request["acknowledge"] = again.body["unacknowledged"].clone();
    if request["acknowledge"].is_null() {
        request["acknowledge"] = json!([]);
    }
    api.submit(&request).await.assert_json(202);
}

/// Allows everything except running a connector.
struct NoConnectorRuns;

impl Authorizer for NoConnectorRuns {
    fn check(&self, _: &Principal, action: Action, object: &ObjectRef) -> Result<(), Denied> {
        if action == Action::Execute && object.kind == ObjectKind::Connector {
            return Err(Denied {
                action,
                object: *object,
                reason: DenyReason::MissingPermission,
            });
        }
        Ok(())
    }

    fn scope(&self, _: &Principal, _: Action, _: ObjectKind) -> ScopeFilter {
        ScopeFilter::All
    }
}

#[tokio::test]
async fn a_submit_needs_the_right_to_run_the_chosen_connector_also_when_unnamed() {
    let state = AppState {
        authorizer: Some(Arc::new(NoConnectorRuns) as Arc<dyn Authorizer>),
        ..AppState::default()
    };
    let api = Api::with_state(one_controller(), state);
    let preview = api.preview(&create(30)).await;
    assert_eq!(preview.body["controller"]["mode"], "automatic");
    let revision = api.engine.revision();
    api.submit(&create(30))
        .await
        .assert_problem(403, "auth.forbidden");
    assert_eq!(api.engine.revision(), revision, "no job");
    assert_eq!(api.network(30), None);
}

#[tokio::test]
async fn a_fingerprint_does_not_depend_on_when_the_preview_was_made() {
    let (api, request) = overwrite().await;
    let first = api.preview(&request).await;
    let read_at = first.body["controller"]["read_at"].clone();
    assert!(read_at.is_string(), "{}", first.body);
    let later = tenko_core::testing::wait_until_async("a preview read at another time", || {
        let (api, request, read_at) = (&api, &request, &read_at);
        async move {
            let reply = api.preview(request).await;
            (reply.body["controller"]["read_at"] != *read_at).then_some(reply)
        }
    })
    .await;
    assert_eq!(fingerprint(&first), fingerprint(&later));
}

#[tokio::test]
async fn a_fingerprint_does_not_depend_on_another_vlan() {
    let (api, request) = overwrite().await;
    let first = api.preview(&request).await;
    api.set_on_equipment(71, "Printers");
    api.run(json!([{ "op": "create_vlan", "args": { "vid": 72, "name": "Lab" } }]))
        .await;
    let second = api.preview(&request).await;
    assert_ne!(first.body["base_revision"], second.body["base_revision"]);
    assert_eq!(fingerprint(&first), fingerprint(&second));
}

/// Asserts that two previews have different fingerprints.
fn assert_differ(one: &Reply, other: &Reply, what: &str) {
    assert_ne!(fingerprint(one), fingerprint(other), "{what}");
}

fn no_controller() -> Api {
    Api::new(MemoryControllers::new(Vec::new()))
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_vlan_id() {
    let api = no_controller();
    let one = api.preview(&create(30)).await;
    let other = api.preview(&create(31)).await;
    assert_differ(&one, &other, "vid");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_vlan_name() {
    let api = no_controller();
    let one = api.preview(&create(30)).await;
    let mut request = create(30);
    request["create"]["name"] = json!("Things");
    let other = api.preview(&request).await;
    assert_differ(&one, &other, "name");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_site() {
    let api = no_controller();
    let site = api
        .run(json!([{ "op": "create_site", "args": { "name": "Branch" } }]))
        .await
        .remove(0);
    let one = api.preview(&create(30)).await;
    let mut request = create(30);
    request["create"]["site"] = json!(site);
    let other = api.preview(&request).await;
    assert_differ(&one, &other, "site");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_status() {
    let api = no_controller();
    let vlan = api
        .run(json!([{ "op": "create_vlan", "args": { "vid": 70, "name": "IoT" } }]))
        .await
        .remove(0);
    let request = json!({ "vlan": vlan });
    let one = api.preview(&request).await;
    api.run(json!([{
        "op": "update_vlan",
        "args": { "id": vlan, "patch": { "status": "reserved" } }
    }]))
    .await;
    let other = api.preview(&request).await;
    assert_ne!(one.body["vlan"]["status"], other.body["vlan"]["status"]);
    assert_differ(&one, &other, "status");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_network_prefix() {
    let api = no_controller();
    let one = api.preview(&create(30)).await;
    let mut request = create(30);
    request["prefix"]["cidr"] = json!("198.51.100.0/25");
    let other = api.preview(&request).await;
    assert_differ(&one, &other, "cidr");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_connector() {
    let api = Api::new(MemoryControllers::new(vec![
        MemoryController::new("site-a.example.test"),
        MemoryController::new("site-b.example.test"),
    ]));
    let mut request = create(30);
    request["connector"] = json!(api.connector(0));
    let one = api.preview(&request).await;
    request["connector"] = json!(api.connector(1));
    let other = api.preview(&request).await;
    assert_eq!(
        one.body["controller"]["diff"],
        other.body["controller"]["diff"]
    );
    assert_differ(&one, &other, "connector");
}

#[tokio::test]
async fn a_fingerprint_depends_on_the_mode_and_the_step_kinds() {
    // A connector with writes off shows the same diff and leaves the step to a person.
    let api = Api::new(one_controller());
    let one = api.preview(&create(30)).await;
    let id = api.connector(0);
    api.memory.update(id, |c| c.info.writes_enabled = false);
    let other = api.preview(&create(30)).await;
    assert_eq!(
        one.body["controller"]["diff"],
        other.body["controller"]["diff"]
    );
    assert_ne!(
        one.body["controller"]["mode"],
        other.body["controller"]["mode"]
    );
    assert_differ(&one, &other, "mode and step kinds");
}

#[tokio::test]
async fn a_fingerprint_depends_on_what_the_equipment_has_before() {
    let (api, request) = overwrite().await;
    let one = api.preview(&request).await;
    api.set_on_equipment(70, "Lobby");
    let other = api.preview(&request).await;
    assert_differ(&one, &other, "diff before");
}

#[tokio::test]
async fn a_fingerprint_depends_on_what_the_write_sets_after() {
    let (api, request) = overwrite().await;
    let one = api.preview(&request).await;
    let mut renamed = request.clone();
    renamed["network_name"] = json!("Things");
    let other = api.preview(&renamed).await;
    assert_eq!(one.body["vlan"]["name"], other.body["vlan"]["name"]);
    assert_differ(&one, &other, "diff after");
}
