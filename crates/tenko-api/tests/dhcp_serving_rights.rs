//! Who may make a DHCP scope serve, or change what selects it or where its names go: only a
//! principal whose DHCP right reaches every network. A principal whose grants cover some
//! prefixes only (a scoped operator, a scoped token) keeps every other edit of its own
//! scopes, and is refused with 403 `auth.out_of_scope`, nothing written, when it switches a
//! scope or its DDNS on, moves the scope's shared network or Interface-Id, changes its DDNS
//! zone or conflict rule, sets options 15/24, or resizes the scope's network.
//!
//! The API runs as the server wires it: the authentication service, its authorizer, the
//! anchors index, IPAM and the DHCP configuration service on one in-memory store.

mod dhcp_support;

use std::sync::Arc;

use axum::{Extension, Router, http::header};
use dhcp_support::{Reply, send};
use serde_json::{Value, json};
use tenko_api::state::AppState;
use tenko_auth::{settings::Profile, testing::TestEnv};
use tenko_core::{
    Action, Authenticator, Credentials, ObjectKind, Principal, ScopeFilter, Timestamp, UserId,
};
use tenko_dhcp::config::ConfigService;
use tenko_ipam::{IpamService, scope::ScopeIndex};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt, Store, tables};

/// The Home profile's test PIN, and the test passphrase that an administrator role needs.
const PIN: &str = "739158";
const PASSPHRASE: &str = "a-long-test-passphrase-739158";
/// A forward zone identifier; the scope only stores it.
const ZONE: &str = "0190d1c2-0000-7000-8000-00000000a001";
const OTHER_ZONE: &str = "0190d1c2-0000-7000-8000-00000000a002";
/// A shared network identifier that does not exist.
const UNKNOWN_SHARED_NETWORK: &str = "0190d1c2-0000-7000-8000-00000000b0ff";

/// How a request authenticates.
#[derive(Clone, Copy)]
enum As<'a> {
    Cookie(&'a str),
    Bearer(&'a str),
}

/// The installation: an administrator (DHCP right everywhere), a scoped operator over two
/// networks of its own, and a foreign network with an enabled scope outside its grants.
struct Lab {
    env: TestEnv,
    router: Router,
    /// The administrator's session.
    admin: String,
    /// The scoped operator's session.
    limited: String,
    /// `192.0.2.0/24`, granted to the scoped operator.
    v4: String,
    /// `2001:db8:1::/64`, granted to the scoped operator.
    v6: String,
    /// `198.51.100.0/24`, outside every grant, with an enabled scope.
    foreign: String,
}

impl Lab {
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
        let scope = Arc::new(ScopeIndex::new());
        store
            .register_index(Arc::clone(&scope) as _)
            .expect("register the anchors index");
        env.service.set_anchor_resolver(Arc::clone(&scope) as _);
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("IPAM");
        let config = ConfigService::with_direct_jobs(Arc::clone(&store));
        let authenticator: Arc<dyn Authenticator> = env.service.clone();
        let mut state = AppState::new(Arc::clone(&store));
        state.auth = Some(authenticator);
        state.authorizer = Some(env.service.authorizer());
        let (router, _) = tenko_api::api(state);
        let router = router
            .layer(Extension(ipam))
            .layer(Extension(scope))
            .layer(Extension(config))
            .layer(Extension(env.service.clone()));
        let mut lab = Self {
            env,
            router,
            admin,
            limited: String::new(),
            v4: String::new(),
            v6: String::new(),
            foreign: String::new(),
        };
        lab.v4 = lab
            .created("/prefixes", json!({ "cidr": "192.0.2.0/24" }))
            .await;
        lab.v6 = lab
            .created("/prefixes", json!({ "cidr": "2001:db8:1::/64" }))
            .await;
        lab.foreign = lab
            .created("/prefixes", json!({ "cidr": "198.51.100.0/24" }))
            .await;
        lab.admin_ok(
            "POST",
            "/dhcp/scopes",
            json!({ "prefix": lab.foreign }),
            201,
        )
        .await;
        let (id, session) = lab.person("scoped-operator", &[]).await;
        lab.grant(&id, "operator", &lab.v4.clone()).await;
        lab.grant(&id, "operator", &lab.v6.clone()).await;
        lab.limited = session;
        lab
    }

    async fn call(&self, method: &str, path: &str, as_: As<'_>, body: Option<Value>) -> Reply {
        let credential = match as_ {
            As::Cookie(secret) => (
                "cookie",
                format!(
                    "{}={secret}",
                    tenko_auth::service::session_cookie_name(false)
                ),
            ),
            As::Bearer(token) => ("authorization", format!("Bearer {token}")),
        };
        send(
            &self.router,
            method,
            path,
            body,
            &[(credential.0, credential.1.as_str())],
        )
        .await
    }

    fn admin(&self) -> As<'_> {
        As::Cookie(&self.admin)
    }

    fn limited(&self) -> As<'_> {
        As::Cookie(&self.limited)
    }

    /// A write by the administrator that must succeed with `status`.
    async fn admin_ok(&self, method: &str, path: &str, body: Value, status: u16) -> Reply {
        let reply = self.call(method, path, self.admin(), Some(body)).await;
        reply.assert_status(status);
        reply
    }

    /// Creates an object as the administrator and returns its id.
    async fn created(&self, path: &str, body: Value) -> String {
        self.admin_ok("POST", path, body, 201).await.body["item"]["id"]
            .as_str()
            .expect("an item id")
            .to_owned()
    }

    /// A signed-in user with these global roles: its id and session secret.
    async fn person(&self, name: &str, roles: &[&str]) -> (String, String) {
        let password = if roles.contains(&"admin") {
            PASSPHRASE
        } else {
            PIN
        };
        let reply = self
            .admin_ok(
                "POST",
                "/users",
                json!({ "name": name, "password": password, "roles": roles }),
                201,
            )
            .await;
        let id: UserId = serde_json::from_value(reply.body["id"].clone()).expect("an id");
        self.env.accept_password(id).await;
        let login = send(
            &self.router,
            "POST",
            "/auth/login/password",
            Some(json!({ "user_name": name, "password": password })),
            &[],
        )
        .await;
        login.assert_status(200);
        let prefix = format!("{}=", tenko_auth::service::session_cookie_name(false));
        let session = login
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| cookie.strip_prefix(&prefix))
            .and_then(|rest| rest.split(';').next())
            .expect("a session cookie")
            .to_owned();
        (id.to_string(), session)
    }

    /// Grants `role` over `prefix` and its subtree to `subject`.
    async fn grant(&self, subject: &str, role: &str, prefix: &str) {
        self.admin_ok(
            "POST",
            "/access/grants",
            json!({
                "subject": subject,
                "role": role,
                "scope": { "kind": "prefix", "value": { "id": prefix, "subtree": true } },
                "delegable": false,
            }),
            201,
        )
        .await;
    }

    /// A token of the administrator: personal without `grants`, scoped with them.
    async fn admin_token(&self, grants: Option<Value>) -> String {
        let mut body = json!({ "name": "automation" });
        if let Some(grants) = grants {
            body["grants"] = grants;
        }
        self.admin_ok("POST", "/auth/tokens", body, 201).await.body["token"]
            .as_str()
            .expect("the secret")
            .to_owned()
    }

    fn scope_path(prefix: &str) -> String {
        format!("/dhcp/scopes/{prefix}")
    }

    /// The scope of `prefix` as the administrator reads it.
    async fn scope(&self, prefix: &str) -> Reply {
        self.call("GET", &Self::scope_path(prefix), self.admin(), None)
            .await
    }

    /// A scope on `prefix` set up by the administrator with these extra members.
    async fn admin_scope(&self, prefix: &str, extra: Value) -> Value {
        let mut body = json!({ "prefix": prefix });
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        self.admin_ok("POST", "/dhcp/scopes", body, 201).await.body
    }

    /// The DDNS policy a new scope gets when the request names none (the server's).
    async fn default_ddns(&self) -> Value {
        self.scope(&self.foreign).await.body["ddns"].clone()
    }

    /// A shared network created by the administrator: its id.
    async fn shared_network(&self, name: &str) -> String {
        self.admin_ok(
            "POST",
            "/dhcp/shared-networks",
            json!({ "name": name }),
            201,
        )
        .await
        .body["id"]
            .as_str()
            .map_or_else(|| panic!("a shared network id"), ToOwned::to_owned)
    }

    /// The number of audit records.
    async fn audit_len(&self) -> usize {
        self.audit_actions().await.len()
    }

    /// The actions of every audit record, oldest first.
    async fn audit_actions(&self) -> Vec<String> {
        let view = self
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a read view");
        view.scan_typed(&tables::AUDIT, KeyRange::all(), usize::MAX, false)
            .expect("the audit table")
            .into_iter()
            .map(|(_, record, _)| record.draft.action.as_str().to_owned())
            .collect()
    }

    /// Sends a write that must be refused with 403 `auth.out_of_scope` and leave `watched`
    /// (a path the administrator reads) as it was, with no audit record of a write.
    async fn refused(
        &self,
        method: &str,
        path: &str,
        as_: As<'_>,
        body: Option<Value>,
        watched: &str,
    ) -> Reply {
        let before = self.call("GET", watched, self.admin(), None).await;
        let audit = self.audit_len().await;
        let reply = self.call(method, path, as_, body.clone()).await;
        assert_eq!(
            (reply.status.as_u16(), reply.body["code"].as_str()),
            (403, Some("auth.out_of_scope")),
            "{method} {path} {body:?}: {}",
            reply.body
        );
        let after = self.call("GET", watched, self.admin(), None).await;
        assert_eq!(
            (after.status, stored(&after.body)),
            (before.status, stored(&before.body)),
            "{method} {path}: the refused write changed {watched}"
        );
        let written: Vec<String> = self.audit_actions().await[audit..]
            .iter()
            .filter(|action| !action.starts_with("auth."))
            .cloned()
            .collect();
        assert!(
            written.is_empty(),
            "{method} {path}: the refused write left audit records {written:?}"
        );
        reply
    }

    /// Sends a write that must succeed with `status`.
    async fn passes(
        &self,
        method: &str,
        path: &str,
        as_: As<'_>,
        body: Option<Value>,
        status: u16,
    ) -> Reply {
        let reply = self.call(method, path, as_, body.clone()).await;
        assert_eq!(
            reply.status.as_u16(),
            status,
            "{method} {path} {body:?}: {}",
            reply.body
        );
        reply
    }
}

/// What a read shows of stored state: an option set that does not exist (`revision` 0) is
/// answered with `updated` stamped at the time of the read, so that member is left out.
fn stored(body: &Value) -> Value {
    let mut out = body.clone();
    if out["revision"] == 0
        && let Some(object) = out.as_object_mut()
    {
        object.remove("updated");
    }
    out
}

/// A copy of `value` with `member` set.
fn with(value: &Value, member: &str, set: Value) -> Value {
    let mut out = value.clone();
    out[member] = set;
    out
}

// ----- switching a scope on --------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_create_a_scope_that_serves() {
    let lab = Lab::new().await;
    let audit_before = lab.audit_len().await;
    let path = Lab::scope_path(&lab.v4);
    lab.refused(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(json!({ "prefix": lab.v4 })),
        &path,
    )
    .await;
    lab.refused(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(json!({ "prefix": lab.v4, "enabled": true })),
        &path,
    )
    .await;
    lab.scope(&lab.v4)
        .await
        .assert_problem(404, "dhcp.scope.not_found");
    let audit = lab.audit_actions().await.split_off(audit_before);
    assert!(
        !audit.iter().any(|action| action == "dhcp.scope.create"),
        "{audit:?}"
    );
}

#[tokio::test]
async fn a_limited_operator_creates_a_disabled_scope() {
    let lab = Lab::new().await;
    let created = lab
        .passes(
            "POST",
            "/dhcp/scopes",
            lab.limited(),
            Some(json!({ "prefix": lab.v4, "enabled": false })),
            201,
        )
        .await;
    assert_eq!(created.body["enabled"], false);
    assert_eq!(lab.scope(&lab.v4).await.body["enabled"], false);
}

#[tokio::test]
async fn a_limited_operator_cannot_switch_a_scope_on_but_may_keep_or_switch_it_off() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "enabled": true })),
        &path,
    )
    .await;
    // Disabled stays disabled.
    lab.passes(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "enabled": false })),
        200,
    )
    .await;
    // The administrator switches it on; the same value then passes, and off passes.
    lab.admin_ok("PATCH", &path, json!({ "enabled": true }), 200)
        .await;
    lab.passes(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "enabled": true })),
        200,
    )
    .await;
    let off = lab
        .passes(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "enabled": false })),
            200,
        )
        .await;
    assert_eq!(off.body["enabled"], false);
}

// ----- shared network ----------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_create_a_scope_in_a_shared_network() {
    let lab = Lab::new().await;
    let shared = lab.shared_network("office-link").await;
    lab.refused(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(json!({ "prefix": lab.v4, "enabled": false, "shared_network": shared })),
        &Lab::scope_path(&lab.v4),
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_cannot_join_leave_or_move_a_shared_network_even_when_disabled() {
    let lab = Lab::new().await;
    let first = lab.shared_network("office-link").await;
    let second = lab.shared_network("lab-link").await;
    let path = Lab::scope_path(&lab.v4);
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    // Join.
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "shared_network": first })),
        &path,
    )
    .await;
    lab.admin_ok("PATCH", &path, json!({ "shared_network": first }), 200)
        .await;
    // Move.
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "shared_network": second })),
        &path,
    )
    .await;
    // Leave (the nil UUID).
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "shared_network": "00000000-0000-0000-0000-000000000000" })),
        &path,
    )
    .await;
    // The same value passes.
    lab.passes(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "shared_network": first })),
        200,
    )
    .await;
    // An enabled scope is refused the same way.
    lab.admin_ok("PATCH", &path, json!({ "enabled": true }), 200)
        .await;
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "shared_network": second })),
        &path,
    )
    .await;
}

#[tokio::test]
async fn an_unknown_shared_network_is_refused_as_out_of_scope_not_as_missing() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    lab.refused(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(
            json!({ "prefix": lab.v4, "enabled": false, "shared_network": UNKNOWN_SHARED_NETWORK }),
        ),
        &path,
    )
    .await;
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    let reply = lab
        .refused(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "shared_network": UNKNOWN_SHARED_NETWORK })),
            &path,
        )
        .await;
    assert!(!reply.body.to_string().contains(UNKNOWN_SHARED_NETWORK));
}

// ----- DHCPv6 Interface-Id -------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_set_change_or_remove_the_interface_id() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v6);
    lab.refused(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(json!({ "prefix": lab.v6, "enabled": false, "v6": { "interface_id": "lab-lan6" } })),
        &path,
    )
    .await;
    lab.admin_scope(&lab.v6, json!({ "enabled": false })).await;
    // Set.
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "v6": { "interface_id": "lab-lan6" } })),
        &path,
    )
    .await;
    lab.admin_ok(
        "PATCH",
        &path,
        json!({ "v6": { "interface_id": "lab-lan6" } }),
        200,
    )
    .await;
    // Changed.
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "v6": { "interface_id": "lab-lan7" } })),
        &path,
    )
    .await;
    // Removed, by replacing the settings or by `clear_v6`.
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "v6": { "preferred_secs": 60 } })),
        &path,
    )
    .await;
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "clear_v6": true })),
        &path,
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_changes_the_other_dhcpv6_settings() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v6);
    lab.admin_scope(
        &lab.v6,
        json!({ "enabled": false, "v6": { "interface_id": "lab-lan6" } }),
    )
    .await;
    let changed = lab
        .passes(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "v6": { "interface_id": "lab-lan6", "preferred_secs": 60, "rapid_commit": false } })),
            200,
        )
        .await;
    assert_eq!(changed.body["v6"]["preferred_secs"], 60);
}

// ----- DDNS ------------------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_create_a_scope_with_a_ddns_zone_rule_or_switch_on() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    let default = lab.default_ddns().await;
    let conflict = if default["conflict"] == "protect" {
        "replace"
    } else {
        "protect"
    };
    let changes = [
        with(&default, "forward_zone", json!(ZONE)),
        with(&default, "conflict", json!(conflict)),
        with(&default, "enabled", json!(default["enabled"] != true)),
        with(&default, "reverse", json!(default["reverse"] != true)),
    ];
    for ddns in changes {
        // `enabled` or `reverse` turned off against a default that is on is not a refusal.
        if (ddns["enabled"] == false && default["enabled"] == true)
            || (ddns["reverse"] == false && default["reverse"] == true)
        {
            continue;
        }
        lab.refused(
            "POST",
            "/dhcp/scopes",
            lab.limited(),
            Some(json!({ "prefix": lab.v4, "enabled": false, "ddns": ddns })),
            &path,
        )
        .await;
    }
    // The server's policy itself passes.
    lab.passes(
        "POST",
        "/dhcp/scopes",
        lab.limited(),
        Some(json!({ "prefix": lab.v4, "enabled": false, "ddns": default })),
        201,
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_cannot_change_the_ddns_zone_or_conflict_rule_or_switch_ddns_on() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    let base = json!({
        "enabled": false,
        "reverse": false,
        "conflict": "protect",
        "forward_zone": ZONE,
        "client_may_update_a": false,
        "legacy_clients": false,
        "refuse_foreign": false,
    });
    let stored = lab
        .admin_scope(&lab.v4, json!({ "enabled": false, "ddns": base }))
        .await["ddns"]
        .clone();
    for ddns in [
        with(&stored, "forward_zone", json!(OTHER_ZONE)),
        with(&stored, "forward_zone", Value::Null),
        with(&stored, "conflict", json!("replace")),
        with(&stored, "enabled", json!(true)),
        with(&stored, "reverse", json!(true)),
    ] {
        lab.refused(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "ddns": ddns })),
            &path,
        )
        .await;
    }
    // A zone set where there was none is refused as well.
    lab.admin_ok(
        "PATCH",
        &path,
        json!({ "ddns": with(&stored, "forward_zone", Value::Null) }),
        200,
    )
    .await;
    let unzoned = lab.scope(&lab.v4).await.body["ddns"].clone();
    lab.refused(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "ddns": with(&unzoned, "forward_zone", json!(ZONE)) })),
        &path,
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_switches_ddns_off_and_edits_its_other_members() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    let on = json!({
        "enabled": true,
        "reverse": true,
        "conflict": "protect",
        "forward_zone": ZONE,
        "client_may_update_a": false,
        "legacy_clients": false,
        "refuse_foreign": false,
    });
    let stored = lab
        .admin_scope(&lab.v4, json!({ "enabled": false, "ddns": on }))
        .await["ddns"]
        .clone();
    let mut edited = stored.clone();
    edited["ttl"] = json!(300);
    edited["legacy_clients"] = json!(true);
    edited["refuse_foreign"] = json!(true);
    edited["client_may_update_a"] = json!(true);
    edited["reverse"] = json!(false);
    lab.passes(
        "PATCH",
        &path,
        lab.limited(),
        Some(json!({ "ddns": edited })),
        200,
    )
    .await;
    let off = lab
        .passes(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "ddns": with(&edited, "enabled", json!(false)) })),
            200,
        )
        .await;
    assert_eq!(off.body["ddns"]["enabled"], false);
}

// ----- options 15 and 24 -------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_add_change_or_remove_option_15() {
    let lab = Lab::new().await;
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    let path = format!("/dhcp/option-sets/scope:{}", lab.v4);
    let router = json!({ "code": 3, "typed": { "ipv4": { "values": ["192.0.2.1"] } } });
    let domain = |name: &str| json!({ "code": 15, "typed": { "text": name } });
    // Added.
    lab.refused(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [router, domain("example.test")] })),
        &path,
    )
    .await;
    lab.admin_ok(
        "PUT",
        &path,
        json!({ "values": [router, domain("example.test")] }),
        200,
    )
    .await;
    // Changed.
    lab.refused(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [router, domain("other.example.test")] })),
        &path,
    )
    .await;
    // Removed, by PUT or DELETE.
    lab.refused(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [router] })),
        &path,
    )
    .await;
    lab.refused("DELETE", &path, lab.limited(), None, &path)
        .await;
    // Unchanged, beside another option that changes: passes.
    lab.passes(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [
            { "code": 3, "typed": { "ipv4": { "values": ["192.0.2.254"] } } },
            domain("example.test"),
        ] })),
        200,
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_cannot_add_or_remove_option_24() {
    let lab = Lab::new().await;
    lab.admin_scope(&lab.v6, json!({ "enabled": false })).await;
    let path = format!("/dhcp/option-sets/scope:{}", lab.v6);
    let search = json!({ "space": "dhcp6", "code": 24, "typed": { "names": ["example.test"] } });
    lab.refused(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [search] })),
        &path,
    )
    .await;
    lab.admin_ok("PUT", &path, json!({ "values": [search] }), 200)
        .await;
    lab.refused(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [{ "space": "dhcp6", "code": 24, "typed": { "names": ["other.example.test"] } }] })),
        &path,
    )
    .await;
    lab.refused("DELETE", &path, lab.limited(), None, &path)
        .await;
}

#[tokio::test]
async fn a_limited_operator_sets_option_119_and_other_options() {
    let lab = Lab::new().await;
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    let path = format!("/dhcp/option-sets/scope:{}", lab.v4);
    lab.passes(
        "PUT",
        &path,
        lab.limited(),
        Some(json!({ "values": [
            { "code": 3, "typed": { "ipv4": { "values": ["192.0.2.1"] } } },
            { "code": 119, "typed": { "names": ["example.test"] } },
        ] })),
        200,
    )
    .await;
    lab.passes("DELETE", &path, lab.limited(), None, 204).await;
}

// ----- the scope's network -------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_cannot_resize_the_network_of_a_scope_enabled_or_not() {
    let lab = Lab::new().await;
    let prefix = format!("/prefixes/{}", lab.v4);
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    let reply = lab
        .refused(
            "PATCH",
            &prefix,
            lab.limited(),
            Some(json!({ "cidr": "192.0.2.0/25" })),
            &prefix,
        )
        .await;
    assert_eq!(lab.scope(&lab.v4).await.body["cidr"], "192.0.2.0/24");
    assert!(reply.body.to_string().contains("auth.out_of_scope"));
    lab.admin_ok(
        "PATCH",
        &Lab::scope_path(&lab.v4),
        json!({ "enabled": true }),
        200,
    )
    .await;
    lab.refused(
        "PATCH",
        &prefix,
        lab.limited(),
        Some(json!({ "cidr": "192.0.2.0/25" })),
        &Lab::scope_path(&lab.v4),
    )
    .await;
}

#[tokio::test]
async fn a_limited_operator_resizes_a_network_without_a_scope() {
    let lab = Lab::new().await;
    let resized = lab
        .passes(
            "PATCH",
            &format!("/prefixes/{}", lab.v4),
            lab.limited(),
            Some(json!({ "cidr": "192.0.2.0/25" })),
            200,
        )
        .await;
    assert_eq!(
        resized.body["item"]["cidr"], "192.0.2.0/25",
        "{}",
        resized.body
    );
}

// ----- what stays --------------------------------------------------------------------------

#[tokio::test]
async fn a_limited_operator_keeps_every_other_edit_of_its_scope_and_may_delete_it() {
    let lab = Lab::new().await;
    let path = Lab::scope_path(&lab.v4);
    lab.admin_scope(&lab.v4, json!({ "enabled": true })).await;
    for body in [
        json!({ "description": "office" }),
        json!({ "restricted": true }),
        json!({ "server_id": "192.0.2.1" }),
        json!({ "authoritative": false }),
        json!({ "lease": { "default_secs": 600, "min_secs": 300, "max_secs": 900 } }),
    ] {
        lab.passes("PATCH", &path, lab.limited(), Some(body), 200)
            .await;
    }
    lab.passes(
        "POST",
        &format!("{path}/exclusions"),
        lab.limited(),
        Some(json!({ "first": "192.0.2.50", "last": "192.0.2.59" })),
        201,
    )
    .await;
    // A pool: an IPAM range of role `dhcp_pool`, then its DHCP settings.
    let pool = lab
        .passes(
            "POST",
            &format!("/prefixes/{}/ranges", lab.v4),
            lab.limited(),
            Some(json!({ "first": "192.0.2.100", "last": "192.0.2.199", "role": "dhcp_pool" })),
            201,
        )
        .await
        .body["item"]["id"]
        .as_str()
        .expect("a range id")
        .to_owned();
    lab.passes(
        "PUT",
        &format!("/dhcp/pools/{pool}"),
        lab.limited(),
        Some(json!({ "lease": { "default_secs": 1800, "min_secs": 900, "max_secs": 3600 } })),
        200,
    )
    .await;
    assert_eq!(lab.scope(&lab.v4).await.body["enabled"], true);
    lab.passes("DELETE", &path, lab.limited(), None, 204).await;
}

#[tokio::test]
async fn a_full_administrator_makes_every_write_a_limited_operator_is_refused() {
    let lab = Lab::new().await;
    let shared = lab.shared_network("office-link").await;
    let v4 = Lab::scope_path(&lab.v4);
    let v6 = Lab::scope_path(&lab.v6);
    let mut ddns = lab.default_ddns().await;
    ddns["enabled"] = json!(true);
    ddns["reverse"] = json!(true);
    ddns["forward_zone"] = json!(ZONE);
    ddns["conflict"] = json!("replace");
    lab.passes(
        "POST",
        "/dhcp/scopes",
        lab.admin(),
        Some(json!({ "prefix": lab.v4, "shared_network": shared, "ddns": ddns })),
        201,
    )
    .await;
    lab.passes(
        "POST",
        "/dhcp/scopes",
        lab.admin(),
        Some(json!({ "prefix": lab.v6, "enabled": false, "v6": { "interface_id": "lab-lan6" } })),
        201,
    )
    .await;
    lab.passes(
        "PATCH",
        &v6,
        lab.admin(),
        Some(json!({ "enabled": true })),
        200,
    )
    .await;
    lab.passes(
        "PATCH",
        &v6,
        lab.admin(),
        Some(json!({ "clear_v6": true })),
        200,
    )
    .await;
    lab.passes(
        "PATCH",
        &v4,
        lab.admin(),
        Some(json!({ "shared_network": "00000000-0000-0000-0000-000000000000" })),
        200,
    )
    .await;
    lab.passes(
        "PUT",
        &format!("/dhcp/option-sets/scope:{}", lab.v4),
        lab.admin(),
        Some(json!({ "values": [{ "code": 15, "typed": { "text": "example.test" } }] })),
        200,
    )
    .await;
    lab.passes(
        "PUT",
        &format!("/dhcp/option-sets/scope:{}", lab.v6),
        lab.admin(),
        Some(json!({ "values": [{ "space": "dhcp6", "code": 24, "typed": { "names": ["example.test"] } }] })),
        200,
    )
    .await;
    lab.passes(
        "DELETE",
        &format!("/dhcp/option-sets/scope:{}", lab.v4),
        lab.admin(),
        None,
        204,
    )
    .await;
    lab.passes(
        "PATCH",
        &format!("/prefixes/{}", lab.v4),
        lab.admin(),
        Some(json!({ "cidr": "192.0.2.0/25" })),
        200,
    )
    .await;
    assert_eq!(lab.scope(&lab.v4).await.body["cidr"], "192.0.2.0/25");
}

// ----- tokens ------------------------------------------------------------------------------

#[tokio::test]
async fn a_scoped_token_of_a_full_administrator_is_limited() {
    let lab = Lab::new().await;
    let token = lab
        .admin_token(Some(json!([{
            "role": "operator",
            "scope": { "kind": "prefix", "value": { "id": lab.v4, "subtree": true } },
        }])))
        .await;
    let path = Lab::scope_path(&lab.v4);
    lab.refused(
        "POST",
        "/dhcp/scopes",
        As::Bearer(&token),
        Some(json!({ "prefix": lab.v4 })),
        &path,
    )
    .await;
    lab.passes(
        "POST",
        "/dhcp/scopes",
        As::Bearer(&token),
        Some(json!({ "prefix": lab.v4, "enabled": false })),
        201,
    )
    .await;
    lab.refused(
        "PATCH",
        &path,
        As::Bearer(&token),
        Some(json!({ "enabled": true })),
        &path,
    )
    .await;
}

#[tokio::test]
async fn a_personal_token_of_a_full_administrator_switches_a_scope_on() {
    let lab = Lab::new().await;
    let token = lab.admin_token(None).await;
    let path = Lab::scope_path(&lab.v4);
    lab.passes(
        "POST",
        "/dhcp/scopes",
        As::Bearer(&token),
        Some(json!({ "prefix": lab.v4, "enabled": false })),
        201,
    )
    .await;
    let on = lab
        .passes(
            "PATCH",
            &path,
            As::Bearer(&token),
            Some(json!({ "enabled": true })),
            200,
        )
        .await;
    assert_eq!(on.body["enabled"], true);
}

// ----- what a refusal tells --------------------------------------------------------------

#[tokio::test]
async fn a_refusal_names_the_callers_own_scope_only_and_says_who_may_do_it() {
    let lab = Lab::new().await;
    let foreign_cidr = lab.scope(&lab.foreign).await.body["cidr"]
        .as_str()
        .expect("a cidr")
        .to_owned();
    let shared = lab.shared_network("office-link").await;
    lab.admin_ok(
        "PATCH",
        &Lab::scope_path(&lab.foreign),
        json!({ "shared_network": shared }),
        200,
    )
    .await;
    lab.admin_scope(&lab.v4, json!({ "enabled": false })).await;
    let path = Lab::scope_path(&lab.v4);
    let reply = lab
        .refused(
            "PATCH",
            &path,
            lab.limited(),
            Some(json!({ "shared_network": shared })),
            &path,
        )
        .await;
    let text = reply.body.to_string();
    for foreign in [lab.foreign.as_str(), foreign_cidr.as_str(), "198.51.100."] {
        assert!(!text.contains(foreign), "{foreign} in {text}");
    }
    assert!(reply.body["params"]["action"].is_string(), "{text}");
    assert!(reply.body["params"]["kind"].is_string(), "{text}");
    let detail = reply.body["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("need the DHCP right over all networks"),
        "{text}"
    );
}

// ----- which principals count as everywhere ----------------------------------------------

/// The principals of every kind the installation knows, by label.
async fn principals(lab: &Lab) -> Vec<(String, Principal)> {
    let service = &lab.env.service;
    let now = Timestamp::now();
    let resolve = |credentials: Credentials| async move {
        service
            .authenticate_credentials(&credentials, now)
            .await
            .expect("valid credentials")
            .principal
    };
    let mut out = vec![(
        "administrator session".to_owned(),
        resolve(Credentials::Session(lab.admin.clone())).await,
    )];
    for role in ["admin", "operator", "viewer", "auditor"] {
        let (_, session) = lab.person(&format!("global-{role}"), &[role]).await;
        out.push((
            format!("global {role}"),
            resolve(Credentials::Session(session)).await,
        ));
    }
    out.push((
        "scoped grant".to_owned(),
        resolve(Credentials::Session(lab.limited.clone())).await,
    ));
    let personal = lab.admin_token(None).await;
    out.push((
        "personal token".to_owned(),
        resolve(Credentials::Bearer(personal)).await,
    ));
    let scoped = lab
        .admin_token(Some(json!([{
            "role": "operator",
            "scope": { "kind": "prefix", "value": { "id": lab.v4, "subtree": true } },
        }])))
        .await;
    out.push((
        "scoped token".to_owned(),
        resolve(Credentials::Bearer(scoped)).await,
    ));
    let mixed = lab
        .admin_token(Some(json!([
            { "role": "operator", "scope": { "kind": "prefix", "value": { "id": lab.v4, "subtree": true } } },
            { "role": "operator" },
        ])))
        .await;
    out.push((
        "scoped token with an unscoped grant".to_owned(),
        resolve(Credentials::Bearer(mixed)).await,
    ));
    for (name, roles) in [
        ("svc-global", json!(["operator"])),
        ("svc-scoped", json!([])),
    ] {
        let account = lab
            .admin_ok(
                "POST",
                "/access/service-accounts",
                json!({ "name": name, "display_name": "Automation", "roles": roles }),
                201,
            )
            .await
            .body["id"]
            .as_str()
            .expect("an account id")
            .to_owned();
        let grant = if roles.as_array().is_some_and(Vec::is_empty) {
            lab.grant(&account, "operator", &lab.v4).await;
            json!({ "role": "operator", "scope": { "kind": "prefix", "value": { "id": lab.v4, "subtree": true } } })
        } else {
            json!({ "role": "operator" })
        };
        let token = lab
            .admin_ok(
                "POST",
                &format!("/access/service-accounts/{account}/tokens"),
                json!({ "name": "automation", "grants": [grant] }),
                201,
            )
            .await
            .body["token"]
            .as_str()
            .expect("the secret")
            .to_owned();
        out.push((
            format!("service account {name}"),
            resolve(Credentials::Bearer(token)).await,
        ));
    }
    out
}

#[tokio::test]
async fn an_unrestricted_ipam_writer_always_holds_the_dhcp_right_everywhere() {
    let lab = Lab::new().await;
    let authorizer = lab.env.service.authorizer();
    let mut seen_unrestricted = 0;
    for (label, principal) in principals(&lab).await {
        let unrestricted = ScopeIndex::unrestricted(authorizer.as_ref(), &principal);
        let prefix_update = authorizer.scope(&principal, Action::Update, ObjectKind::Prefix);
        let everywhere = authorizer
            .scope(&principal, Action::Update, ObjectKind::DhcpScope)
            .is_all();
        if unrestricted && !matches!(prefix_update, ScopeFilter::Nothing) {
            seen_unrestricted += 1;
            assert!(
                everywhere,
                "{label}: unrestricted IPAM writes without the DHCP right everywhere"
            );
        }
    }
    // The administrator, the global admin and operator, the personal token, the token with
    // an unscoped grant and the global service account.
    assert!(seen_unrestricted >= 6, "{seen_unrestricted}");
    let limited = principals_limited(&lab).await;
    assert!(!ScopeIndex::unrestricted(authorizer.as_ref(), &limited));
    assert!(
        !authorizer
            .scope(&limited, Action::Update, ObjectKind::DhcpScope)
            .is_all()
    );
}

async fn principals_limited(lab: &Lab) -> Principal {
    lab.env
        .service
        .authenticate_credentials(&Credentials::Session(lab.limited.clone()), Timestamp::now())
        .await
        .expect("the scoped operator's session")
        .principal
}
