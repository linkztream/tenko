//! Route tests of the connectors area: instances over a connector host whose sample plugin
//! cannot start, so the API is exercised while the plugin keeps failing.

use std::{ffi::OsString, sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tenko_auth::settings::Profile;
use tenko_connect::{
    host::{
        ConnectorHost, HostConfig,
        launch::LaunchSpec,
        normalize::{DiscardSink, ObservationSink},
        registry::{Bundled, PluginRegistry},
        service::model::tables::INSTANCES,
        supervisor::SupervisorConfig,
    },
    sample,
};
use tenko_core::{
    Action, Authenticator, Authorizer, Denied, DenyReason, ObjectKind, ObjectRef, Principal,
    ScopeFilter, SecretId, SystemComponent, Timestamp,
};
use tenko_jobs::{EngineConfig, JobEngine};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch};
use tenko_vault::Vault;
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

use super::routes;
use crate::{
    API_BASE,
    problem::PROBLEM_JSON,
    routes::{
        auth::testkit::{self, Credential},
        secrets::tests::{Harness, USER_PIN},
        tests::zones::Between,
    },
    state::AppState,
};

/// Allows everything but revealing secrets.
struct NoReveal;

impl Authorizer for NoReveal {
    fn check(&self, _: &Principal, action: Action, object: &ObjectRef) -> Result<(), Denied> {
        if action == Action::Reveal {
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

/// Reads nothing.
struct Blind;

impl Authorizer for Blind {
    fn check(&self, _: &Principal, _: Action, _: &ObjectRef) -> Result<(), Denied> {
        Ok(())
    }

    fn scope(&self, _: &Principal, _: Action, _: ObjectKind) -> ScopeFilter {
        ScopeFilter::Nothing
    }
}

struct Fixture {
    router: Router,
    host: Arc<ConnectorHost>,
}

fn checked_by(authorizer: Option<Arc<dyn Authorizer>>) -> Fixture {
    let mut state = AppState::new(Arc::new(MemStore::default()));
    state.authorizer = authorizer;
    fixture(state, None)
}

/// A connector host over the store of `state` and `vault`, behind the checks of `state`.
fn fixture(state: AppState, vault: Option<Arc<dyn Vault>>) -> Fixture {
    let store: Arc<dyn Store> = Arc::clone(&state.store);
    let manifest = sample::manifest();
    let registry = PluginRegistry::new(
        vec![Bundled {
            manifest: manifest.clone(),
            launch: LaunchSpec {
                expected: Some(manifest),
                program: std::env::temp_dir().join("tenko-no-such-plugin-program"),
                args: vec![OsString::from("--mode"), OsString::from("normal")],
                cwd: None,
                env: Vec::new(),
            },
        }],
        None,
    );
    let host = ConnectorHost::new(
        Arc::clone(&store),
        vault,
        registry,
        HostConfig {
            supervisor: SupervisorConfig::default(),
            start_wait: Duration::from_millis(100),
            schedule: false,
            ..HostConfig::default()
        },
        Arc::new(DiscardSink) as Arc<dyn ObservationSink>,
    );
    let engine = JobEngine::new(store, EngineConfig::default());
    host.register_steps(&engine);
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest(API_BASE, routes())
        .split_for_parts();
    let router = router.with_state(state).layer(Extension(Arc::clone(&host)));
    Fixture { router, host }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn assert_problem(&self, status: u16, code: &str) {
        let label = format!("{} {}", self.status, self.body);
        assert_eq!(self.status.as_u16(), status, "{label}");
        assert_eq!(
            self.headers
                .get(header::CONTENT_TYPE)
                .map(|value| value.to_str().unwrap_or_default()),
            Some(PROBLEM_JSON),
            "{label}"
        );
        assert_eq!(self.body["code"], code, "{label}");
    }
}

async fn send(
    router: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    if_match: Option<&str>,
) -> Reply {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{API_BASE}{path}"));
    if let Some(etag) = if_match {
        builder = builder.header(header::IF_MATCH, etag);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON body")
    };
    Reply {
        status,
        headers,
        body,
    }
}

fn new_sample(name: &str) -> Value {
    json!({ "plugin": "sample", "name": name, "settings": { "hosts": 4 } })
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario from creation to deletion"
)]
async fn instances_are_created_read_changed_and_deleted() {
    let fx = checked_by(None);
    let plugins = send(&fx.router, "GET", "/connectors/plugins", None, None).await;
    assert_eq!(plugins.status, StatusCode::OK, "{}", plugins.body);
    assert_eq!(plugins.body["items"][0]["name"], "sample");
    assert_eq!(plugins.body["items"][0]["usable"], true);
    assert_eq!(
        plugins.body["items"][0]["manifest"]["settings"]["properties"]["hosts"]["type"],
        "integer"
    );

    let created = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("Lab")),
        None,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().expect("id").to_owned();
    assert_eq!(created.body["plugin"], "sample");
    assert_eq!(created.body["settings"]["hosts"], 4);
    assert_eq!(created.body["settings"]["site"], "lab");
    assert_eq!(created.body["capabilities"][0], "inventory");
    assert!(created.body["health"]["process"]["state"].is_string());
    let etag = created.headers[header::ETAG]
        .to_str()
        .expect("etag")
        .to_owned();
    assert_eq!(
        created.headers[header::LOCATION]
            .to_str()
            .expect("location"),
        format!("{API_BASE}/connectors/{id}")
    );

    let read = send(&fx.router, "GET", &format!("/connectors/{id}"), None, None).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.headers[header::ETAG].to_str().expect("etag"), etag);

    // A stale If-Match is a conflict; the current one applies.
    let stale = send(
        &fx.router,
        "PATCH",
        &format!("/connectors/{id}"),
        Some(json!({ "name": "Lab A" })),
        Some("\"999999\""),
    )
    .await;
    stale.assert_problem(409, "connect.instance.conflict");
    let renamed = send(
        &fx.router,
        "PATCH",
        &format!("/connectors/{id}"),
        Some(json!({ "name": "Lab A", "poll_interval_secs": 600 })),
        Some(&etag),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["name"], "Lab A");
    assert_eq!(renamed.body["poll_interval_secs"], 600);

    let second = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("Garage")),
        None,
    )
    .await;
    assert_eq!(second.status, StatusCode::CREATED);
    let page = send(&fx.router, "GET", "/connectors?limit=1", None, None).await;
    assert_eq!(page.body["items"][0]["name"], "Garage", "{}", page.body);
    let cursor = page.body["next_cursor"]
        .as_str()
        .expect("cursor")
        .to_owned();
    let next = send(
        &fx.router,
        "GET",
        &format!("/connectors?limit=1&cursor={cursor}"),
        None,
        None,
    )
    .await;
    assert_eq!(next.body["items"][0]["name"], "Lab A", "{}", next.body);
    assert!(next.body["next_cursor"].is_null());

    let disabled = send(
        &fx.router,
        "POST",
        &format!("/connectors/{id}/disable"),
        None,
        None,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.body["enabled"], false);
    assert_eq!(disabled.body["health"]["process"]["state"], "stopped");
    let run = send(
        &fx.router,
        "POST",
        &format!("/connectors/{id}/run"),
        None,
        None,
    )
    .await;
    run.assert_problem(409, "connect.instance.disabled");
    let enabled = send(
        &fx.router,
        "POST",
        &format!("/connectors/{id}/enable"),
        None,
        None,
    )
    .await;
    assert_eq!(enabled.body["enabled"], true);

    let run = send(
        &fx.router,
        "POST",
        &format!("/connectors/{id}/run"),
        None,
        None,
    )
    .await;
    assert_eq!(run.status, StatusCode::ACCEPTED, "{}", run.body);
    assert!(run.body["job"].is_string());

    let deleted = send(
        &fx.router,
        "DELETE",
        &format!("/connectors/{id}"),
        None,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = send(&fx.router, "GET", &format!("/connectors/{id}"), None, None).await;
    gone.assert_problem(404, "connect.instance.not_found");
    fx.host.shutdown().await;
}

#[tokio::test]
async fn invalid_requests_are_precise_problems() {
    let fx = checked_by(None);
    let bad = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(json!({ "plugin": "sample", "name": "x", "settings": { "hosts": 900 } })),
        None,
    )
    .await;
    bad.assert_problem(422, "connect.settings.invalid");
    assert_eq!(
        bad.body["errors"][0]["field"], "settings.hosts",
        "{}",
        bad.body
    );
    assert_eq!(bad.body["errors"][0]["code"], "connect.settings.range");

    let unknown = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(json!({ "plugin": "nope", "name": "x" })),
        None,
    )
    .await;
    unknown.assert_problem(422, "connect.plugin.unknown");

    let not_object = send(&fx.router, "POST", "/connectors", Some(json!([1])), None).await;
    not_object.assert_problem(400, "sys.invalid_request");
    let extra = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(json!({ "plugin": "sample", "name": "x", "color": "red" })),
        None,
    )
    .await;
    extra.assert_problem(400, "sys.invalid_request");

    let malformed = send(&fx.router, "GET", "/connectors/not-a-uuid", None, None).await;
    malformed.assert_problem(400, "sys.invalid_request");

    let first = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("Twice")),
        None,
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED);
    let twice = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("twice")),
        None,
    )
    .await;
    twice.assert_problem(409, "connect.instance.name_taken");
    fx.host.shutdown().await;
}

#[tokio::test]
async fn secret_references_need_permission_to_reveal_them() {
    let fx = checked_by(Some(Arc::new(NoReveal)));
    let secret = SecretId::generate();
    let body = json!({
        "plugin": "sample",
        "name": "With key",
        "secrets": { "api_key": { "secret": secret.to_string() } }
    });
    let refused = send(&fx.router, "POST", "/connectors", Some(body), None).await;
    refused.assert_problem(403, "auth.forbidden");

    // Without references the instance can be created and its settings changed.
    let created = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("Plain")),
        None,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().expect("id").to_owned();
    let changed = send(
        &fx.router,
        "PATCH",
        &format!("/connectors/{id}"),
        Some(json!({ "settings": { "hosts": 2 } })),
        None,
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let with_key = send(
        &fx.router,
        "PATCH",
        &format!("/connectors/{id}"),
        Some(json!({ "secrets": { "api_key": { "secret": secret.to_string() } } })),
        None,
    )
    .await;
    with_key.assert_problem(403, "auth.forbidden");
    fx.host.shutdown().await;
}

#[tokio::test]
async fn a_failing_plugin_never_affects_the_api() {
    let fx = checked_by(None);
    let created = send(
        &fx.router,
        "POST",
        "/connectors",
        Some(new_sample("Broken")),
        None,
    )
    .await;
    let id = created.body["id"].as_str().expect("id").to_owned();
    let mut last_error = Value::Null;
    for _ in 0..50 {
        let started = std::time::Instant::now();
        let read = send(&fx.router, "GET", &format!("/connectors/{id}"), None, None).await;
        assert_eq!(read.status, StatusCode::OK);
        assert!(started.elapsed() < Duration::from_secs(1));
        last_error = read.body["health"]["process"]["last_error"]["code"].clone();
        if !last_error.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(last_error, "connect.plugin.spawn_failed");
    let check = send(
        &fx.router,
        "POST",
        &format!("/connectors/{id}/check"),
        None,
        None,
    )
    .await;
    check.assert_problem(503, "connect.plugin.unavailable");
    fx.host.shutdown().await;
}

#[tokio::test]
async fn readers_without_permission_see_empty_lists() {
    let fx = checked_by(Some(Arc::new(Blind)));
    let plugins = send(&fx.router, "GET", "/connectors/plugins", None, None).await;
    assert_eq!(plugins.body["items"], json!([]));
    let list = send(&fx.router, "GET", "/connectors", None, None).await;
    assert_eq!(list.body["items"], json!([]));
}

/// Writes go from off to on by who may reveal and manage the secrets that the instance holds
/// (`docs/secrets.md`, section 6): an administrator's session, no operator and no token. Off,
/// no change, and an instance without a secret stay with who may change connectors.
#[tokio::test]
async fn writes_are_switched_on_by_who_may_manage_the_secrets_of_the_instance() {
    let h = Harness::new(Profile::Home).await;
    let mut state = AppState::new(h.env.store.clone());
    state.auth = Some(h.env.service.clone() as Arc<dyn Authenticator>);
    state.authorizer = Some(h.env.service.authorizer());
    let fx = fixture(state, Some(h.env.vault.clone() as Arc<dyn Vault>));
    h.create_user("olga", &["operator"]).await;
    let olga = h
        .passkey_session(&h.login("olga", USER_PIN).await, "olga")
        .await;
    let key = h
        .create_secret("controller", "tenko", "example-value")
        .await;
    let token = h.personal_token().await;
    let (admin, operator) = (Credential::Cookie(&h.admin), Credential::Cookie(&olga));
    let token = Credential::Bearer(&token);
    let call = async |by: Credential<'_>, method: &str, path: &str, body: Value| {
        let request = testkit::request(method, path, by, Some(&body), &[]);
        testkit::send_to(fx.router.clone(), request).await
    };
    let mut secret_bearing = new_sample("Core");
    secret_bearing["secrets"] = json!({ "api_key": { "secret": key } });
    let created = call(admin, "POST", "/connectors", secret_bearing).await;
    created.assert_status(201);
    assert_eq!(created.body["writes_enabled"], false);
    let path = format!("/connectors/{}", created.body["id"].as_str().expect("id"));

    let on = || json!({ "writes_enabled": true });
    let off = || json!({ "writes_enabled": false });
    for by in [operator, token] {
        for body in [on(), json!({ "name": "Core A", "writes_enabled": true })] {
            let refused = call(by, "PATCH", &path, body).await;
            refused.assert_problem(403, "auth.forbidden");
            assert_eq!(refused.body["params"]["kind"], "secret", "{}", refused.body);
        }
        // Off while off, and the other members, as before.
        for body in [off(), json!({ "name": "Core B" })] {
            let changed = call(by, "PATCH", &path, body).await;
            changed.assert_status(200);
            assert_eq!(changed.body["writes_enabled"], false);
        }
    }
    call(admin, "PATCH", &path, on()).await.assert_status(200);
    for by in [operator, token] {
        // On while on is no change; then off, and on again is refused.
        call(by, "PATCH", &path, on()).await.assert_status(200);
        let stopped = call(by, "PATCH", &path, off()).await;
        stopped.assert_status(200);
        assert_eq!(stopped.body["writes_enabled"], false);
        call(by, "PATCH", &path, on())
            .await
            .assert_problem(403, "auth.forbidden");
        call(admin, "PATCH", &path, on()).await.assert_status(200);
    }

    let plain = call(operator, "POST", "/connectors", new_sample("Plain")).await;
    plain.assert_status(201);
    let path = format!("/connectors/{}", plain.body["id"].as_str().expect("id"));
    let changed = call(operator, "PATCH", &path, on()).await;
    changed.assert_status(200);
    assert_eq!(changed.body["writes_enabled"], true);
    fx.host.shutdown().await;
}

/// The change rests on the instance that was checked: a secret that an administrator gives it
/// meanwhile does not come under the writes that an operator switches on, also when the
/// operator's `If-Match` names the revision of the administrator's write.
#[tokio::test]
async fn writes_are_not_switched_on_for_an_instance_that_changed_after_the_check() {
    let h = Harness::new(Profile::Home).await;
    let store = Arc::new(Between {
        inner: h.env.store.clone(),
        change: std::sync::Mutex::new(None),
    });
    let mut state = AppState::new(store.clone());
    state.auth = Some(h.env.service.clone() as Arc<dyn Authenticator>);
    state.authorizer = Some(h.env.service.authorizer());
    let fx = fixture(state, Some(h.env.vault.clone() as Arc<dyn Vault>));
    h.create_user("olga", &["operator"]).await;
    let olga = h
        .passkey_session(&h.login("olga", USER_PIN).await, "olga")
        .await;
    let key = h
        .create_secret("controller", "tenko", "example-value")
        .await;
    let call = async |method: &str, path: &str, body: Value, headers: &[(&str, &str)]| {
        let by = Credential::Cookie(&olga);
        let request = testkit::request(method, path, by, Some(&body), headers);
        testkit::send_to(fx.router.clone(), request).await
    };
    let view = async || {
        let view = h.env.store.read(ReadConsistency::Local).await;
        view.expect("a view")
    };
    for named in [false, true] {
        let mut plain = new_sample(if named { "Core" } else { "Edge" });
        plain["enabled"] = json!(false);
        let created = call("POST", "/connectors", plain, &[]).await;
        created.assert_status(201);
        let id = created.body["id"].as_str().expect("id").to_owned();
        let stored = async || {
            let row = view().await.get_typed(&INSTANCES, &id.parse().expect("id"));
            row.expect("the row").expect("an instance")
        };
        let (mut bound, _) = stored().await;
        let secret = serde_json::from_value(json!({ "secret": key })).expect("a reference");
        bound.secrets.insert("api_key".to_owned(), secret);

        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch
            .put_typed(&INSTANCES, &bound.id, &bound)
            .expect("encode");
        let next = view().await.revision().next();
        *store.change.lock().expect("the change") = Some((1, batch));
        let tag = format!("\"{next}\"");
        let headers = [("if-match", tag.as_str())];
        let path = format!("/connectors/{id}");
        let on = json!({ "writes_enabled": true });
        call("PATCH", &path, on, if named { &headers } else { &[] })
            .await
            .assert_problem(409, "connect.instance.conflict");
        assert_eq!(stored().await, (bound, next), "named: {named}");
    }
    fx.host.shutdown().await;
}
