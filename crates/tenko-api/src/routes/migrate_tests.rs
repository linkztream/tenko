//! Route tests of the mirrored sources (WP14.1, E73): how the push and the management
//! operations answer over HTTP, each refusal with its status and code. What the service does
//! behind them is `crates/tenko-migrate/tests/mirror_service.rs`. The service runs on the
//! harness's clock, so the floor between pushes and the minute between audited refusals are
//! the test's, not the machine's.

use std::{io::Write as _, sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    body::Body,
    http::{Request, header},
};
use serde_json::json;
use tenko_auth::clock::Clock;
use tenko_core::Authenticator;
use tenko_migrate::mirror::MirrorService;
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt as _, Store as _, tables};

use crate::{
    API_BASE,
    middleware::HttpConfig,
    modules::ModuleSet,
    routes::auth::testkit::{Credential::*, Harness, Reply, send_to},
    server,
    state::AppState,
    ui::UiSource,
};

const FIXTURE: &str = include_str!("../../../tenko-core/tests/fixtures/mirror/snapshot.json");

async fn harness() -> (Harness, String) {
    let (harness, admin, _) = harness_with_app().await;
    (harness, admin)
}

/// A harness over the API's routes, and the API listener's router as the server builds it
/// (`server::app`, with `middleware::outer` and its deadline for request bodies) over the
/// same environment and mirror service.
async fn harness_with_app() -> (Harness, String, Router) {
    let (plain, admin) = Harness::installed().await;
    let env = plain.env;
    let clock: Arc<dyn Clock> = env.clock.clone();
    let service =
        Arc::new(MirrorService::new(env.store.clone(), Arc::clone(&env.service)).with_clock(clock));
    let authenticator: Arc<dyn Authenticator> = env.service.clone();
    let mut state = AppState::new(env.store.clone());
    state.auth = Some(authenticator);
    state.authorizer = Some(env.service.authorizer());
    let app = server::app(state, &HttpConfig::default(), &UiSource::Embedded)
        .expect("the application")
        .layer(Extension(Arc::clone(&service)))
        .layer(Extension(env.service.clone()));
    let harness = Harness::wired(env, move |state| {
        crate::api_with(state, ModuleSet::ALL)
            .0
            .layer(Extension(service))
    });
    (harness, admin, app)
}

/// Moves the service's clock past the floor between two pushes.
fn later(harness: &Harness, secs: u64) {
    harness.env.clock.advance(Duration::from_secs(secs));
}

/// Creates a mirror and returns its id and token.
async fn mirror(harness: &Harness, admin: &str, name: &str) -> (String, String) {
    let reply = harness
        .call(
            "POST",
            "/migrate/mirrors",
            Cookie(admin),
            Some(&json!({ "name": name, "kind": "windows-dhcp", "token_expires_in_days": 30 })),
        )
        .await;
    reply.assert_status(201);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    (
        reply.body["mirror"]["id"]
            .as_str()
            .expect("an id")
            .to_owned(),
        reply.body["token"].as_str().expect("the token").to_owned(),
    )
}

/// The fixture with another sequence.
fn snapshot(sequence: u64) -> String {
    FIXTURE.replacen("\"sequence\": 1,", &format!("\"sequence\": {sequence},"), 1)
}

fn push_request(
    id: &str,
    credential: &str,
    body: impl Into<Body>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut request = Request::builder()
        .method("PUT")
        .uri(format!("{API_BASE}/migrate/mirrors/{id}/snapshot"))
        .header(header::AUTHORIZATION, format!("Bearer {credential}"))
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(body.into()).expect("a request")
}

async fn push(
    harness: &Harness,
    id: &str,
    credential: &str,
    body: impl Into<Body>,
    headers: &[(&str, &str)],
) -> Reply {
    harness
        .send(push_request(id, credential, body, headers))
        .await
}

/// A push through the server's own router.
async fn push_to(app: &Router, id: &str, credential: &str, body: impl Into<Body>) -> Reply {
    send_to(app.clone(), push_request(id, credential, body, &[])).await
}

/// The codes of the audited refusals of pushes, oldest first.
async fn refused_codes(harness: &Harness) -> Vec<String> {
    let view = harness
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    view.scan_typed(&tables::AUDIT, KeyRange::all(), 100_000, false)
        .expect("audit")
        .into_iter()
        .filter(|(_, record, _)| record.draft.action.as_str() == "migrate.mirror.refuse")
        .map(|(_, record, _)| record.draft.details.context["code"].clone())
        .collect()
}

fn gzip(text: &str) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text.as_bytes()).expect("gzip");
    encoder.finish().expect("gzip")
}

async fn refusals(harness: &Harness) -> usize {
    refused_codes(harness).await.len()
}

#[tokio::test]
async fn a_push_answers_with_its_status_and_code() {
    let (harness, admin) = harness().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    let accepted = push(&harness, &id, &token, snapshot(1), &[]).await;
    accepted.assert_status(200);
    assert_eq!(accepted.body, json!({ "sequence": 1, "changed": true }));
    later(&harness, 10);
    let gzipped = push(
        &harness,
        &id,
        &token,
        gzip(&snapshot(2)),
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(gzipped.body, json!({ "sequence": 2, "changed": false }));

    later(&harness, 10);
    let replay = push(&harness, &id, &token, snapshot(2), &[]).await;
    replay.assert_problem(409, "migrate.mirror.sequence");
    assert_eq!(
        (
            &replay.body["params"]["sequence"],
            &replay.body["params"]["last"]
        ),
        (&json!("2"), &json!("2"))
    );
    later(&harness, 10);
    let invalid = push(
        &harness,
        &id,
        &token,
        snapshot(3).replacen("\"192.0.2.110\"", "\"192.0.2.0.1\"", 1),
        &[],
    )
    .await;
    invalid.assert_problem(422, "migrate.mirror.invalid");
    assert_eq!(invalid.body["params"]["path"], "dhcp.leases[0].ip");
    later(&harness, 10);
    push(
        &harness,
        &id,
        &token,
        snapshot(3),
        &[("content-encoding", "br")],
    )
    .await
    .assert_problem(400, "sys.invalid_request");
    // A body above the bound without a declared length: the read stops at the bound.
    later(&harness, 10);
    let chunks = (0..9).map(|_| Ok::<_, std::io::Error>(vec![b' '; 1 << 20]));
    let streamed = push(
        &harness,
        &id,
        &token,
        Body::from_stream(futures::stream::iter(chunks)),
        &[],
    )
    .await;
    streamed.assert_problem(413, "migrate.mirror.too_large");
    // Within the floor: 429 with the seconds to wait.
    let fast = push(&harness, &id, &token, snapshot(9), &[]).await;
    fast.assert_problem(429, "migrate.mirror.rate");
    assert_eq!(fast.header("retry-after"), Some("10"));

    // Every refusal above came within one minute of the first: one audit record.
    assert_eq!(refusals(&harness).await, 1);
    later(&harness, 61);
    push(&harness, &id, &token, snapshot(2), &[])
        .await
        .assert_problem(409, "migrate.mirror.sequence");
    assert_eq!(refusals(&harness).await, 2);
}

/// A body that arrives in the parts sent on the channel it returns, and a signal that the
/// route has started to read it.
fn slow_body() -> (
    Body,
    tokio::sync::mpsc::Sender<Vec<u8>>,
    Arc<tokio::sync::Notify>,
) {
    let (part, parts) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let reading = Arc::new(tokio::sync::Notify::new());
    let body = futures::stream::unfold(
        (parts, Arc::clone(&reading)),
        |(mut parts, reading)| async move {
            reading.notify_one();
            let chunk = parts.recv().await?;
            Some((Ok::<_, std::io::Error>(chunk), (parts, reading)))
        },
    );
    (Body::from_stream(body), part, reading)
}

#[tokio::test]
async fn a_slow_body_holds_one_push_of_its_mirror_and_no_other_mirror_s() {
    let (harness, admin, app) = harness_with_app().await;
    let (first, first_token) = mirror(&harness, &admin, "dc1").await;
    let (second, second_token) = mirror(&harness, &admin, "dc2").await;
    // Through the server's own router: the first body sends a few octets and then nothing.
    // Time stands still from here and moves on whenever nothing else is to be done: while
    // the first body is still arriving, its mirror's next push and the other mirror push,
    // and the first ends at the server's deadline for bodies.
    let (body, part, reading) = slow_body();
    part.send(b"{\"format\"".to_vec()).await.expect("sent");
    tokio::time::pause();
    let app = &app;
    let (slow, (again, other)) = tokio::join!(push_to(app, &first, &first_token, body), async {
        reading.notified().await;
        (
            push_to(app, &first, &first_token, snapshot(1)).await,
            push_to(app, &second, &second_token, snapshot(1)).await,
        )
    });
    // One push of a mirror in flight on the node: the second waits for no body.
    again.assert_problem(429, "migrate.mirror.rate");
    assert_eq!(again.header("retry-after"), Some("10"));
    // Had the first push held the node's decode while its body arrived, the other mirror
    // would have waited for it and been answered 429.
    other.assert_status(200);
    slow.assert_problem(408, "sys.body_timeout");
    drop(part);
    // The cut push is over: the mirror's next one is admitted.
    later(&harness, 10);
    push_to(app, &first, &first_token, snapshot(1))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn a_push_cut_by_the_body_deadline_is_audited_as_such() {
    let (harness, admin, app) = harness_with_app().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    let (body, part, _) = slow_body();
    part.send(b"{".to_vec()).await.expect("sent");
    tokio::time::pause();
    push_to(&app, &id, &token, body)
        .await
        .assert_problem(408, "sys.body_timeout");
    assert_eq!(refused_codes(&harness).await, ["sys.body_timeout"]);
    drop(part);
}

#[tokio::test]
async fn a_push_whose_connection_drops_lets_its_mirror_s_next_one_in() {
    let (harness, admin, app) = harness_with_app().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    let (body, part, reading) = slow_body();
    let dropped = tokio::spawn(send_to(app.clone(), push_request(&id, &token, body, &[])));
    reading.notified().await;
    dropped.abort();
    assert!(dropped.await.expect_err("aborted").is_cancelled());
    drop(part);
    later(&harness, 10);
    push_to(&app, &id, &token, snapshot(1))
        .await
        .assert_status(200);
}

/// A push dropped while its body waits to be decoded holds its mirror and the node's decode
/// until the decode has run. The runtime has one blocking thread, which the test holds until
/// the other pushes are answered, so the dropped push's decode waits for it.
#[test]
fn a_dropped_push_holds_its_mirror_and_the_decode_until_its_decode_ends() {
    use futures::FutureExt as _;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("a runtime")
        .block_on(async {
            let (harness, admin) = harness().await;
            let (first, first_token) = mirror(&harness, &admin, "dc1").await;
            let (second, second_token) = mirror(&harness, &admin, "dc2").await;
            let (free, held) = std::sync::mpsc::channel::<()>();
            let holder = tokio::task::spawn_blocking(move || held.recv());
            let mut dropped = Box::pin(push(&harness, &first, &first_token, snapshot(1), &[]));
            assert!(dropped.as_mut().now_or_never().is_none(), "the push waits");
            let answered = |reply| tokio::time::timeout(Duration::from_secs(10), reply);
            // It holds the node's decode before the drop; otherwise the setup failed, not the rule.
            let reached = answered(push(&harness, &second, &second_token, snapshot(1), &[]))
                .await
                .expect("answered");
            assert_eq!(
                reached.header("retry-after"),
                Some("2"),
                "the push reached its decode"
            );
            drop(dropped);
            later(&harness, 10);
            let again = answered(push(&harness, &first, &first_token, snapshot(2), &[]))
                .await
                .expect("the dropped push still holds its mirror");
            again.assert_problem(429, "migrate.mirror.rate");
            assert_eq!(again.header("retry-after"), Some("10"));
            let other = answered(push(&harness, &second, &second_token, snapshot(1), &[]))
                .await
                .expect("the dropped push still holds the decode");
            other.assert_problem(429, "migrate.mirror.rate");
            assert_eq!(other.header("retry-after"), Some("2"));
            free.send(()).expect("let go");
            holder.await.expect("ended").expect("heard");
            // The one blocking thread runs its work in order: the dropped decode has ended.
            tokio::task::spawn_blocking(|| ()).await.expect("after it");
            later(&harness, 10);
            push(&harness, &first, &first_token, snapshot(2), &[])
                .await
                .assert_status(200);
        });
}

/// A push dropped while its snapshot row waits to be encoded holds its mirror and the node's
/// decode until the encode has run. Its decode has ended when the test takes the runtime's
/// one blocking thread, so the push next waits for that thread at its encode.
#[test]
fn a_dropped_push_holds_its_mirror_and_the_decode_until_its_encode_ends() {
    use futures::FutureExt as _;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("a runtime")
        .block_on(async {
            let (harness, admin) = harness().await;
            let (first, first_token) = mirror(&harness, &admin, "dc1").await;
            let (second, second_token) = mirror(&harness, &admin, "dc2").await;
            // A clock the process's guard holds stores no snapshot, so the push would have no
            // encode to wait at: a wall clock that stepped on the runner must not decide the
            // test. Holding issuing alone pins destruction to trusted on this thread; nothing
            // after the mirrors' tokens were made issues anything.
            let _trusted = tenko_core::clock::testing::hold_issuing(tenko_core::clock::Held {
                reason: tenko_core::clock::Reason::Jump,
                jump_ms: 0,
                since: tenko_core::Timestamp::UNIX_EPOCH,
                release: tenko_core::clock::Release::Person,
                until: None,
            });
            // The one blocking thread is taken while the push starts, so its decode cannot end
            // before the first poll returns.
            let (start, started) = std::sync::mpsc::channel::<()>();
            let taken = tokio::task::spawn_blocking(move || started.recv());
            let mut dropped = Box::pin(push(&harness, &first, &first_token, snapshot(1), &[]));
            assert!(
                dropped.as_mut().now_or_never().is_none(),
                "the push decodes"
            );
            start.send(()).expect("let go");
            taken.await.expect("ended").expect("heard");
            // The one blocking thread runs its work in order: the decode has ended.
            tokio::task::spawn_blocking(|| ()).await.expect("after it");
            let (free, held) = std::sync::mpsc::channel::<()>();
            let holder = tokio::task::spawn_blocking(move || held.recv());
            assert!(
                dropped.as_mut().now_or_never().is_none(),
                "the push waits at its encode"
            );
            drop(dropped);
            let answered = |reply| tokio::time::timeout(Duration::from_secs(10), reply);
            later(&harness, 10);
            let again = answered(push(&harness, &first, &first_token, snapshot(2), &[]))
                .await
                .expect("the dropped push still holds its mirror");
            again.assert_problem(429, "migrate.mirror.rate");
            assert_eq!(again.header("retry-after"), Some("10"));
            let other = answered(push(&harness, &second, &second_token, snapshot(1), &[]))
                .await
                .expect("the dropped push still holds the decode");
            other.assert_problem(429, "migrate.mirror.rate");
            assert_eq!(other.header("retry-after"), Some("2"));
            free.send(()).expect("let go");
            holder.await.expect("ended").expect("heard");
            tokio::task::spawn_blocking(|| ()).await.expect("after it");
            later(&harness, 10);
            push(&harness, &first, &first_token, snapshot(2), &[])
                .await
                .assert_status(200);
        });
}

#[tokio::test]
async fn a_finding_names_mirrors_that_share_a_name_by_their_ids() {
    let (harness, admin) = harness().await;
    let (first, first_token) = mirror(&harness, &admin, "dc").await;
    let (second, second_token) = mirror(&harness, &admin, "dc").await;
    push(&harness, &first, &first_token, snapshot(1), &[])
        .await
        .assert_status(200);
    push(&harness, &second, &second_token, snapshot(1), &[])
        .await
        .assert_status(200);
    later(&harness, 200);
    let status = harness
        .call("GET", "/system/status", Cookie(&admin), None)
        .await;
    status.assert_status(200);
    let stale = status.body["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| warning["code"] == "migrate.mirror.stale")
        .expect("the stale mirrors");
    let short = |id: &str| id[id.len() - 8..].to_owned();
    let mut ids = vec![first.clone(), second.clone()];
    ids.sort();
    let mut shown: Vec<String> = stale["params"]["ids"]
        .as_str()
        .expect("ids")
        .split(',')
        .map(str::to_owned)
        .collect();
    shown.sort();
    assert_eq!(shown, ids);
    let names = stale["params"]["mirrors"].as_str().expect("names");
    for id in [&first, &second] {
        assert!(names.contains(&format!("dc ({})", short(id))), "{names}");
    }
}

#[tokio::test]
async fn only_the_mirror_s_own_token_pushes() {
    let (harness, admin) = harness().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    let (other, other_token) = mirror(&harness, &admin, "dc2").await;
    push(&harness, &id, &other_token, snapshot(1), &[])
        .await
        .assert_problem(403, "auth.forbidden");
    push(&harness, &other, &token, snapshot(1), &[])
        .await
        .assert_problem(403, "auth.forbidden");
    let personal = harness
        .call(
            "POST",
            "/auth/tokens",
            Cookie(&admin),
            Some(&json!({ "name": "automation", "expires_in_days": 30 })),
        )
        .await;
    personal.assert_status(201);
    let personal = personal.body["token"].as_str().expect("token").to_owned();
    push(&harness, &id, &personal, snapshot(1), &[])
        .await
        .assert_problem(403, "auth.forbidden");
    let by_session = harness
        .call(
            "PUT",
            &format!("/migrate/mirrors/{id}/snapshot"),
            Cookie(&admin),
            Some(&serde_json::from_str(&snapshot(1)).expect("json")),
        )
        .await;
    by_session.assert_problem(403, "auth.forbidden");

    harness
        .call(
            "PATCH",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            Some(&json!({ "enabled": false })),
        )
        .await
        .assert_status(200);
    push(&harness, &id, &token, snapshot(1), &[])
        .await
        .assert_problem(403, "migrate.mirror.disabled");
    let renewed = harness
        .call(
            "POST",
            &format!("/migrate/mirrors/{id}/token"),
            Cookie(&admin),
            Some(&json!({})),
        )
        .await;
    renewed.assert_status(201);
    push(&harness, &id, &token, snapshot(1), &[])
        .await
        .assert_problem(401, "auth.unauthenticated");
    harness
        .call(
            "DELETE",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_status(204);
    let new_token = renewed.body["token"].as_str().expect("token");
    push(&harness, &id, new_token, snapshot(1), &[])
        .await
        .assert_problem(401, "auth.unauthenticated");
}

#[tokio::test]
async fn a_mirror_token_bound_to_its_sources_pushes_from_nowhere_else() {
    let (harness, admin) = harness().await;
    let bound = harness
        .call(
            "POST",
            "/migrate/mirrors",
            Cookie(&admin),
            Some(&json!({ "name": "dc1", "kind": "windows-dhcp", "source_prefixes": ["192.0.2.0/24"] })),
        )
        .await;
    bound.assert_status(201);
    assert_eq!(
        bound.body["mirror"]["source_prefixes"],
        json!(["192.0.2.0/24"])
    );
    harness
        .call(
            "POST",
            "/migrate/mirrors",
            Cookie(&admin),
            Some(
                &json!({ "name": "dc2", "kind": "windows-dhcp", "source_prefixes": ["0.0.0.0/0"] }),
            ),
        )
        .await
        .assert_problem(400, "migrate.mirror.invalid_settings");
    // The harness's requests carry no client address, which is not inside the prefixes.
    let id = bound.body["mirror"]["id"].as_str().expect("id");
    let token = bound.body["token"].as_str().expect("token");
    assert!(token.starts_with("tnkc_"), "the constrained form");
    push(&harness, id, token, snapshot(1), &[])
        .await
        .assert_problem(401, "auth.unauthenticated");
}

#[tokio::test]
async fn the_management_operations_answer_with_their_codes() {
    let (harness, admin) = harness().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    harness
        .call(
            "PATCH",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            Some(&json!({ "name": " dc1" })),
        )
        .await
        .assert_problem(400, "migrate.mirror.invalid_settings");
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}/losses"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_problem(404, "migrate.mirror.no_snapshot");
    push(&harness, &id, &token, snapshot(1), &[])
        .await
        .assert_status(200);

    let list = harness
        .call("GET", "/migrate/mirrors", Cookie(&admin), None)
        .await;
    list.assert_status(200);
    assert_eq!(list.body["items"][0]["losses_open"], 4);
    let losses = harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}/losses"),
            Cookie(&admin),
            None,
        )
        .await;
    let key = losses.body["entries"][0]["key"].clone();
    harness
        .call(
            "POST",
            &format!("/migrate/mirrors/{id}/losses/ack"),
            Cookie(&admin),
            Some(&json!({ "sequence": 1, "keys": [key] })),
        )
        .await
        .assert_status(200);
    later(&harness, 10);
    push(
        &harness,
        &id,
        &token,
        snapshot(2).replacen(
            "is not carried; policies",
            "is not carried now; policies",
            1,
        ),
        &[],
    )
    .await
    .assert_status(200);
    harness
        .call(
            "POST",
            &format!("/migrate/mirrors/{id}/losses/ack"),
            Cookie(&admin),
            Some(&json!({ "sequence": 1, "keys": [key] })),
        )
        .await
        .assert_problem(409, "migrate.mirror.snapshot_moved");
    let diff = harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}/scopes/192.0.2.0%2F24/diff"),
            Cookie(&admin),
            None,
        )
        .await;
    diff.assert_status(200);
    assert_eq!(diff.body["scope"], "192.0.2.0/24");
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}/scopes/198.51.100.0%2F24/diff"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_problem(404, "migrate.mirror.scope_not_found");
}

// ---------------------------------------------------------------------------------------
// The takeover findings in the status (WP14.2, T4f-a, rows O1, O2 and O5, and the texts of
// section 4)

/// The record of a takeover job that succeeded at `at`, its step 1 naming Tenko's scope
/// `prefix` and the window mirror `mirror`.
fn committed_job(
    job_id: tenko_core::JobId,
    prefix: tenko_core::PrefixId,
    mirror: tenko_core::MirrorId,
    at: tenko_core::Timestamp,
) -> tenko_jobs::Job {
    use tenko_core::{
        MessageKey, NodeId, ObjectRef, RequestCtx, Revision, SystemComponent, ipam::Stamp,
        serde_util::HexBytes,
    };
    use tenko_migrate::takeover::{check::Checked, job};

    let by = RequestCtx::system(SystemComponent::Api);
    let checked = Checked {
        scope: prefix,
        scope_rev: Revision::ZERO,
        forward: None,
        reverse: std::collections::BTreeMap::new(),
        frozen: std::collections::BTreeSet::new(),
        writers: std::collections::BTreeSet::new(),
        mirrors: vec![mirror],
        decline_hold_secs: 0,
        node: NodeId(1),
    };
    tenko_jobs::Job {
        id: job_id,
        spec: tenko_jobs::JobSpec {
            kind: tenko_jobs::JobKind::from_static(job::TAKEOVER_JOB),
            title: MessageKey::from_static("jobs.test.title"),
            targets: vec![ObjectRef::from(prefix)],
            steps: vec![tenko_jobs::StepSpec {
                kind: job::CHECK,
                params: HexBytes(vec![0xA0]),
                timeout: None,
            }],
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        },
        state: tenko_jobs::JobState::Succeeded,
        steps: vec![tenko_jobs::StepRecord {
            index: 0,
            kind: job::CHECK,
            state: tenko_jobs::StepState::Done,
            attempts: 1,
            started: Some(at),
            finished: Some(at),
            output: Some(HexBytes(
                tenko_core::codec::to_cbor(&checked)
                    .expect("output")
                    .to_vec(),
            )),
        }],
        created: Stamp::new(at, by.principal.clone()),
        started: Some(at),
        runner: None,
        revision: Revision::ZERO,
        cancel_requested: None,
        error: None,
        finished: Some(at),
    }
}

/// Records a takeover of `mirror` (with its failover `partner`) committed at `at` for
/// `192.0.2.0/24`, as the commit leaves it, with its job's record (step 1's output naming
/// Tenko's scope), and Tenko's scope disabled by a person at `disabled`.
async fn put_committed_takeover(
    harness: &Harness,
    mirror: tenko_core::MirrorId,
    partner: Option<tenko_core::MirrorId>,
    at: tenko_core::Timestamp,
    disabled: tenko_core::Timestamp,
) -> tenko_core::TakeoverId {
    use tenko_core::{
        PrefixId, RequestCtx, SystemComponent, UserId,
        dhcp::{DdnsPolicy, Scope, tables::SCOPES},
        ipam::Stamp,
        migrate::{
            Takeover, TakeoverCounts, TakeoverId, TakeoverPartner, TakeoverState, tables::TAKEOVERS,
        },
        serde_util::HexBytes,
    };

    let by = RequestCtx::system(SystemComponent::Api);
    let prefix = PrefixId::generate();
    let scope = Scope {
        prefix,
        enabled: false,
        lease: None,
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy::default(),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: Stamp::new(at, by.principal.clone()),
        updated: Stamp::new(disabled, by.principal.clone()),
    };
    let job_id = tenko_core::JobId::generate();
    let record = committed_job(job_id, prefix, mirror, at);
    let id = TakeoverId::for_job(job_id);
    let takeover = Takeover {
        id,
        mirror,
        scope: "192.0.2.0/24".parse().expect("net"),
        sequence: 1,
        state: TakeoverState::Done,
        counts: TakeoverCounts::default(),
        partner: partner.map(|mirror| TakeoverPartner {
            mirror,
            sequence: 1,
            leases_hash: HexBytes(Vec::new()),
        }),
        job: job_id,
        at,
        by: UserId::generate(),
        run: None,
        silencing_at: Some(at),
        restore: std::collections::BTreeMap::new(),
        committed_at: Some(at),
        final_seq: std::collections::BTreeMap::new(),
    };
    let mut batch = tenko_store::WriteBatch::for_request(&by);
    batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
    batch
        .put_typed(&tenko_jobs::tables::JOBS, &job_id, &record)
        .expect("job");
    batch.put_typed(&TAKEOVERS, &id, &takeover).expect("row");
    harness.env.store.propose(batch).await.expect("written");
    id
}

/// Row O1: `both_silent` in the status: one warning per (code, case) with the English text
/// of the case, its mirrors by name and id, its scopes, takeovers and evidence, and its
/// times in the `Timestamp` form; a param without a value is left out, and no warning
/// carries `raised_at` (O5). The evidence text names its mirror.
#[tokio::test]
async fn o1_a_takeover_finding_carries_its_case_scopes_and_evidence() {
    let (harness, admin) = harness().await;
    let (id, token) = mirror(&harness, &admin, "dc1").await;
    let pushed = harness.env.clock.now();
    push(&harness, &id, &token, snapshot(1), &[])
        .await
        .assert_status(200);
    later(&harness, 10);
    let committed = harness.env.clock.now();
    let takeover = put_committed_takeover(
        &harness,
        id.parse().expect("a mirror id"),
        None,
        committed,
        committed,
    )
    .await;
    later(&harness, 120);
    let status = harness
        .call("GET", "/system/status", Cookie(&admin), None)
        .await;
    status.assert_status(200);
    let warning = status.body["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| warning["code"] == "migrate.takeover.both_silent")
        .expect("both_silent")
        .clone();
    let detail = warning["detail"].as_str().expect("detail");
    assert!(
        detail.starts_with(
            "Tenko does not serve the scope, and it is not proven that Windows answers it"
        ),
        "{detail}"
    );
    let short = &id[id.len() - 8..];
    assert_eq!(
        warning["params"],
        json!({
            "case": "scope_off",
            "severity": "error",
            "mirrors": format!("dc1 ({short})"),
            "ids": id,
            "count": "1",
            "scopes": "192.0.2.0/24",
            "takeovers": takeover.to_string(),
            "evidence": format!("dc1: push {pushed} seq 1, bindings not read"),
            "silent_since": committed.to_string(),
        })
    );
}

/// Row O2: the level of `both_silent` follows its `severity` param: `review` is a warning to
/// review, any other value an error to act on; every other code keeps its level.
#[test]
fn o2_the_level_of_both_silent_follows_its_severity() {
    use crate::{
        dto::system::{FindingSeverity, StatusWarning},
        findings::health_level,
        routes::system::diagnostics::warning_severity,
    };
    use tenko_ipam::findings::FindingLevel;

    let warning = |code: &str, severity: &str| StatusWarning {
        code: code.to_owned(),
        detail: String::new(),
        params: std::collections::BTreeMap::from([("severity".to_owned(), severity.to_owned())]),
    };
    let both_silent = tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT;
    for (severity, expected, level) in [
        ("review", FindingSeverity::Warning, FindingLevel::Review),
        ("error", FindingSeverity::Error, FindingLevel::Act),
    ] {
        let warning = warning(both_silent, severity);
        assert_eq!(warning_severity(&warning), expected, "{severity}");
        assert_eq!(
            health_level(&warning.code, &warning.params),
            level,
            "{severity}"
        );
    }
    let active = warning(tenko_core::migrate::findings::MIRROR_SCOPE_ACTIVE, "review");
    assert_eq!(warning_severity(&active), FindingSeverity::Error);
    assert_eq!(
        health_level(&active.code, &active.params),
        FindingLevel::Act
    );
}

/// The warning of `code` in the status, with its `detail` and `params`.
async fn status_warning_of(harness: &Harness, admin: &str, code: &str) -> serde_json::Value {
    let status = harness
        .call("GET", "/system/status", Cookie(admin), None)
        .await;
    status.assert_status(200);
    status.body["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| warning["code"] == code)
        .unwrap_or_else(|| panic!("{code} in {:?}", status.body["warnings"]))
        .clone()
}

/// The English source text of `key` in `ui/i18n/en.d/dashboard.xlf`, read as the UI sources
/// are read in `routes/i18n/tests.rs`.
fn dashboard_unit(key: &str) -> String {
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/i18n/en.d/dashboard.xlf");
    let bytes = std::fs::read(&file).unwrap_or_else(|error| panic!("{}: {error}", file.display()));
    crate::i18n::xliff::read(&bytes)
        .expect("dashboard.xlf reads")
        .units
        .into_iter()
        .find(|unit| unit.id == key)
        .and_then(|unit| unit.source)
        .unwrap_or_else(|| panic!("no unit {key} in dashboard.xlf"))
}

/// `template` with each `{name}` replaced by the param `name` in one pass, so that a value
/// is never read as a placeholder; an unknown placeholder stays.
fn fill(template: &str, params: &serde_json::Value) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        let name = &after[..close];
        match params.get(name).and_then(serde_json::Value::as_str) {
            Some(value) => out.push_str(value),
            None => out.push_str(&rest[open..=open + 1 + close]),
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

// The findings that cannot be read (`migrate.findings.unread`, rows U1 to U4)

/// An alarm of each kind: `both_silent` for a takeover of `dc1`, and `dc2` stale.
async fn raise_two_alarms(harness: &Harness, admin: &str) {
    let (id, _) = mirror(harness, admin, "dc1").await;
    let (stale, token) = mirror(harness, admin, "dc2").await;
    push(harness, &stale, &token, snapshot(1), &[])
        .await
        .assert_status(200);
    let committed = harness.env.clock.now();
    let id = id.parse().expect("a mirror id");
    put_committed_takeover(harness, id, None, committed, committed).await;
    later(harness, 200);
}

/// Writes a takeover row that does not decode, so that every read of the findings fails.
async fn break_the_findings(harness: &Harness) -> tenko_core::TakeoverId {
    use tenko_core::{TakeoverId, codec::encode_key, migrate::tables::TAKEOVERS};

    let id = TakeoverId::for_job(tenko_core::JobId::generate());
    let mut batch = tenko_store::WriteBatch::for_request(&tenko_core::RequestCtx::system(
        tenko_core::SystemComponent::Api,
    ));
    batch.put(TAKEOVERS.name().clone(), encode_key(&id), vec![0xFF_u8]);
    harness.env.store.propose(batch).await.expect("written");
    id
}

/// Removes the row of [`break_the_findings`].
async fn repair_the_findings(harness: &Harness, id: tenko_core::TakeoverId) {
    let mut batch = tenko_store::WriteBatch::for_request(&tenko_core::RequestCtx::system(
        tenko_core::SystemComponent::Api,
    ));
    batch.delete_typed(&tenko_core::migrate::tables::TAKEOVERS, &id);
    harness.env.store.propose(batch).await.expect("written");
}

/// The items of a list, those of this module apart from the others.
fn ours_and_others(list: &serde_json::Value) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    list.as_array()
        .expect("a list")
        .iter()
        .cloned()
        .partition(|item| {
            item["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("migrate."))
        })
}

/// The codes of `items`, sorted.
fn codes_of(items: &[serde_json::Value]) -> Vec<&str> {
    let mut codes: Vec<&str> = items
        .iter()
        .map(|item| item["code"].as_str().expect("a code"))
        .collect();
    codes.sort_unstable();
    codes
}

/// Rows U1 to U3 in the status and in the findings index the server runs. While a row does not
/// decode, both hold one warning without params in place of the module's alarms, to act on in
/// the index, which drops the alarms it held; the warnings of other sources stay as they were.
/// The next good read has the alarms again, in the index at the first findings request after
/// the health conditions aged.
#[tokio::test]
async fn u1_u3_a_failed_read_is_one_alarm_in_the_status_and_the_index_until_the_next_good_read() {
    use crate::{dto::system::StatusWarning, findings::FindingsService};

    let (plain, admin) = harness().await;
    raise_two_alarms(&plain, &admin).await;
    let env = plain.env;
    let mirrors = Arc::new(
        MirrorService::new(env.store.clone(), Arc::clone(&env.service))
            .with_clock(env.clock.clone()),
    );
    let index = FindingsService::new(
        env.store.clone(),
        tenko_ipam::findings::FindingsConfig::default(),
        false,
        AppState::new(env.store.clone()).events().clone(),
    );
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    index.spawn(stopped);
    let served = Arc::clone(&index);
    let harness = Harness::wired(env, move |state| {
        state.set_notice(StatusWarning {
            code: "sys.test.other".to_owned(),
            detail: "a warning of another source".to_owned(),
            params: std::collections::BTreeMap::new(),
        });
        crate::api_with(state, ModuleSet::ALL)
            .0
            .layer(Extension(mirrors))
            .layer(Extension(served))
    });
    let get = async |path: &str, list: &str| {
        let reply = harness.call("GET", path, Cookie(&admin), None).await;
        reply.assert_status(200);
        ours_and_others(&reply.body[list])
    };
    let status = async || get("/system/status", "warnings").await;
    let listed = async || {
        index.age_health();
        get("/findings?source=health", "items").await
    };
    let alarms = ["migrate.mirror.stale", "migrate.takeover.both_silent"];

    let (raised, others) = status().await;
    assert_eq!(codes_of(&raised), alarms);
    assert!(codes_of(&others).contains(&"sys.test.other"), "{others:?}");
    let (held, held_others) = listed().await;
    assert_eq!(codes_of(&held), alarms);
    assert!(codes_of(&held_others).contains(&"sys.test.other"));

    let row = break_the_findings(&harness).await;
    let text = dashboard_unit("dashboard.finding.health.migrate.findings.unread");
    let (held, during) = listed().await;
    assert_eq!(codes_of(&held), ["migrate.findings.unread"]);
    assert_eq!(held[0]["severity"], "act", "{}", held[0]);
    assert_eq!(held[0]["summary"], text, "{}", held[0]);
    assert_eq!(during, held_others, "the findings of other sources");
    let unread = json!({ "code": "migrate.findings.unread", "detail": text });
    assert_eq!(status().await, (vec![unread], others.clone()));

    repair_the_findings(&harness, row).await;
    let (held, _) = listed().await;
    assert_eq!(codes_of(&held), alarms);
    assert_eq!(status().await, (raised, others));
}

/// Rows U1, U2 and U4 on the list itself: a store that fails gives the one warning, an error;
/// no mirror service, and a good read that finds nothing, give none.
#[tokio::test]
async fn u4_only_a_failed_read_raises_the_unread_finding() {
    use crate::{dto::system::FindingSeverity, routes::system::diagnostics::warning_severity};

    let (harness, _) = harness().await;
    let over = |store: tenko_store::MemStore| {
        Some(Arc::new(MirrorService::new(
            Arc::new(store),
            Arc::clone(&harness.env.service),
        )))
    };
    assert_eq!(super::warnings(None).await, []);
    assert_eq!(
        super::warnings(over(tenko_store::MemStore::default())).await,
        []
    );
    let failing = tenko_store::MemStore::default();
    failing.shutdown();
    let found = super::warnings(over(failing)).await;
    let codes: Vec<&str> = found.iter().map(|warning| warning.code.as_str()).collect();
    assert_eq!(codes, ["migrate.findings.unread"]);
    assert_eq!(warning_severity(&found[0]), FindingSeverity::Error);
}

/// The document of a bug report lists the module's findings of the status, each with its code
/// and severity only: no mirror, scope or evidence leaves the node.
#[tokio::test]
async fn the_diagnostics_list_the_findings_of_the_status_by_code_and_severity() {
    let (harness, admin) = harness().await;
    raise_two_alarms(&harness, &admin).await;
    let listed = async || {
        let reply = harness
            .call("GET", "/system/diagnostics", Cookie(&admin), None)
            .await;
        reply.assert_status(200);
        ours_and_others(&reply.body["findings"]).0
    };

    let stale = json!({ "code": "migrate.mirror.stale", "severity": "warning" });
    let silent = json!({ "code": "migrate.takeover.both_silent", "severity": "error" });
    assert_eq!(listed().await, [stale, silent]);

    break_the_findings(&harness).await;
    let unread = json!({ "code": "migrate.findings.unread", "severity": "error" });
    assert_eq!(listed().await, [unread]);
}

/// Row O5: no warning carries `raised_at`, also when Tenko's scope was disabled long after
/// the commit; `silent_since` is the commit.
#[tokio::test]
async fn o5_no_warning_carries_raised_at() {
    let (harness, admin) = harness().await;
    let (id, _) = mirror(&harness, &admin, "dc1").await;
    let committed = harness.env.clock.now();
    later(&harness, 300);
    put_committed_takeover(
        &harness,
        id.parse().expect("a mirror id"),
        None,
        committed,
        harness.env.clock.now(),
    )
    .await;
    later(&harness, 200);
    let warning = status_warning_of(&harness, &admin, "migrate.takeover.both_silent").await;
    assert_eq!(warning["params"]["silent_since"], committed.to_string());
    assert_eq!(warning["params"].get("raised_at"), None, "{warning}");
}

/// Section 2 evidence text and row O1: the texts of a pair each name their mirror, so the two
/// can be told apart: one with its push, one with no push on this node.
#[tokio::test]
async fn o1_the_evidence_of_a_pair_names_each_mirror() {
    let (harness, admin) = harness().await;
    let (first, token) = mirror(&harness, &admin, "dc1").await;
    let (second, _) = mirror(&harness, &admin, "dc2").await;
    let pushed = harness.env.clock.now();
    push(&harness, &first, &token, snapshot(1), &[])
        .await
        .assert_status(200);
    later(&harness, 10);
    let committed = harness.env.clock.now();
    put_committed_takeover(
        &harness,
        first.parse().expect("a mirror id"),
        Some(second.parse().expect("a mirror id")),
        committed,
        committed,
    )
    .await;
    later(&harness, 120);
    let warning = status_warning_of(&harness, &admin, "migrate.takeover.both_silent").await;
    let evidence = warning["params"]["evidence"].as_str().expect("evidence");
    let mut parts: Vec<&str> = evidence.split("; ").collect();
    parts.sort_unstable();
    assert_eq!(parts.len(), 2, "{evidence}");
    assert_eq!(
        parts[0],
        format!("dc1: push {pushed} seq 1, bindings not read"),
        "{evidence}"
    );
    assert!(
        parts[1].starts_with("dc2: no push on this node since "),
        "{evidence}"
    );
}

/// Section 2 evidence text (B10): a `both_silent` finding with no mirror left carries the
/// evidence "none"; the mirror-only codes carry no `evidence` param.
#[tokio::test]
async fn o1_none_without_a_mirror_and_no_evidence_for_the_mirror_codes() {
    use tenko_core::migrate::tables::MIRRORS;

    let (harness, admin) = harness().await;
    let (id, _) = mirror(&harness, &admin, "dc1").await;
    let committed = harness.env.clock.now();
    put_committed_takeover(
        &harness,
        id.parse().expect("a mirror id"),
        None,
        committed,
        committed,
    )
    .await;
    // Fabricated: the mirror row removed, as a delete under the override leaves it.
    let mirror_id: tenko_core::MirrorId = id.parse().expect("a mirror id");
    let mut batch = tenko_store::WriteBatch::for_request(&tenko_core::RequestCtx::system(
        tenko_core::SystemComponent::Api,
    ));
    batch.delete_typed(&MIRRORS, &mirror_id);
    harness.env.store.propose(batch).await.expect("written");
    later(&harness, 120);
    let warning = status_warning_of(&harness, &admin, "migrate.takeover.both_silent").await;
    assert_eq!(warning["params"]["evidence"], "none", "{warning}");

    let reply = harness
        .call(
            "POST",
            "/migrate/mirrors",
            Cookie(&admin),
            Some(&json!({ "name": "dc2", "kind": "windows-dhcp", "token_expires_in_days": 7 })),
        )
        .await;
    reply.assert_status(201);
    let expiring = status_warning_of(&harness, &admin, "migrate.mirror.token_expiring").await;
    assert_eq!(expiring["params"].get("evidence"), None, "{expiring}");
}

/// Row N1's text: a mirror whose name contains "{evidence}" is printed as it is: the detail
/// equals its unit in `dashboard.xlf` with the params put in, in one pass.
#[tokio::test]
async fn n1_a_mirror_name_with_a_placeholder_is_printed_as_it_is() {
    let (harness, admin) = harness().await;
    let (id, token) = mirror(&harness, &admin, "dc{evidence}").await;
    let committed = harness.env.clock.now();
    put_committed_takeover(
        &harness,
        id.parse().expect("a mirror id"),
        None,
        committed,
        committed,
    )
    .await;
    later(&harness, 601);
    push(&harness, &id, &token, snapshot(1), &[])
        .await
        .assert_status(200);
    let warning = status_warning_of(&harness, &admin, "migrate.takeover.not_stopped").await;
    let unit = dashboard_unit("dashboard.finding.health.migrate.takeover.not_stopped");
    assert!(
        warning["params"]["mirrors"]
            .as_str()
            .is_some_and(|mirrors| mirrors.starts_with("dc{evidence}")),
        "{warning}"
    );
    assert_eq!(
        warning["detail"],
        fill(&unit, &warning["params"]),
        "{warning}"
    );
}

/// Section 4, row B5: the text names the commit ("after the takeover committed at"), not the
/// start of a silence, since Tenko may have served in between.
#[tokio::test]
async fn b5_the_text_names_the_commit() {
    let (harness, admin) = harness().await;
    let (id, _) = mirror(&harness, &admin, "dc1").await;
    // The start of the service and the commit are two instants: the evidence names the first.
    later(&harness, 1);
    let committed = harness.env.clock.now();
    later(&harness, 300);
    put_committed_takeover(
        &harness,
        id.parse().expect("a mirror id"),
        None,
        committed,
        harness.env.clock.now(),
    )
    .await;
    later(&harness, 120);
    let warning = status_warning_of(&harness, &admin, "migrate.takeover.both_silent").await;
    let detail = warning["detail"].as_str().expect("detail");
    assert!(
        detail.contains(&format!("after the takeover committed at {committed}")),
        "{detail}"
    );
    assert!(!detail.contains(&format!("since {committed}")), "{detail}");
}

/// Section 4: the cases' templates. B5's causes name the commit; B6 counts from
/// `silent_since`; `behind` and `unknown` start with their own claim, and `behind` names no
/// time and ends with the evidence.
#[test]
fn section_4_the_texts_of_b5_b6_behind_and_unknown() {
    use tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT as BS;
    use tenko_migrate::mirror::findings::cases;

    for case in [cases::SCOPE_OFF, cases::NOT_SERVING] {
        let text = super::finding_text(BS, Some(case));
        assert!(
            text.contains("after the takeover committed at {silent_since}"),
            "{case}: {text}"
        );
    }
    let reverting = super::finding_text(BS, Some(cases::REVERTING));
    assert!(
        reverting.contains("while the takeover is being reverted (counted from {silent_since})"),
        "{reverting}"
    );
    let failed = super::finding_text(BS, Some(cases::REVERT_FAILED));
    for part in [
        "Tenko does not serve the scope, or cannot read whether it does,",
        "after the takeover committed at {silent_since}: a revert failed or was canceled. Choose \
         one server.",
        "Windows: go back by hand as the takeover script's README says (\"Going back by hand\"), \
         and send the revert again only when Windows serves every scope of the window;",
        "if it is refused because no mirror is left, close the run, then delete this scope in Tenko.",
        "Tenko: make every Windows server of the scope silent and check it, then switch the scope \
         on, with Tenko's DHCP role running",
    ] {
        assert!(failed.contains(part), "{failed}");
    }
    let behind = super::finding_text(BS, Some(cases::BEHIND));
    assert!(
        behind.starts_with(
            "Tenko's DHCP role has not loaded the scope's latest change, so it is not known \
             whether Tenko serves the scope, and it is not proven that Windows answers it"
        ),
        "{behind}"
    );
    assert!(!behind.contains("{silent_since}"), "{behind}");
    assert!(
        behind.trim_end_matches('.').ends_with("{evidence}"),
        "{behind}"
    );
    let unknown = super::finding_text(BS, Some(cases::UNKNOWN));
    assert!(
        unknown.starts_with(
            "Tenko cannot read whether it serves the scope (a stored record it needs is missing or \
             unreadable), and it is not proven that Windows answers it"
        ),
        "{unknown}"
    );
}

/// A failed revert's finding groups scopes, so one with a mirror left and one without share
/// it: its text names both ways out, Windows with the revert sent last, and Tenko.
#[test]
fn a_failed_revert_grouping_a_scope_with_a_mirror_and_one_without_names_both_ways_out() {
    use tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT as BS;
    use tenko_migrate::mirror::findings::cases;

    let finding = tenko_migrate::mirror::Finding {
        code: BS,
        case: Some(cases::REVERT_FAILED),
        severity: Some("error"),
        mirrors: vec![(tenko_core::MirrorId::generate(), "dhcp1".to_owned())],
        scopes: vec![
            "192.0.2.0/24".parse().expect("a scope"),
            "198.51.100.0/24".parse().expect("a scope"),
        ],
        takeovers: Vec::new(),
        evidence: Vec::new(),
        silent_since: None,
        deadline: None,
    };
    let warning = super::status_warning(&finding);
    for part in [
        "Choose one server.",
        "Windows: go back by hand as the takeover script's README says (\"Going back by hand\"), \
         and send the revert again only when Windows serves every scope of the window;",
        "if it is refused because no mirror is left, close the run, then delete this scope in Tenko.",
        "Tenko: make every Windows server of the scope silent and check it, then switch the scope \
         on, with Tenko's DHCP role running",
    ] {
        assert!(warning.detail.contains(part), "{}", warning.detail);
    }
    assert_eq!(
        warning.params.get("case").map(String::as_str),
        Some("revert_failed")
    );
}

/// Section 4: each English text of the route equals its unit in `ui/i18n/en.d/dashboard.xlf`,
/// one per (code, case), 16 keys.
#[test]
fn section_4_the_route_texts_equal_their_units() {
    use tenko_core::migrate::findings::{
        MIRROR_SCOPE_ACTIVE as SA, TAKEOVER_BOTH_SILENT as BS, TAKEOVER_NOT_STOPPED as NS,
    };
    use tenko_migrate::mirror::findings::cases;

    let mut keys: Vec<(&str, Option<&str>)> = [
        cases::WINDOW,
        cases::ROLLING_BACK,
        cases::STUCK,
        cases::ROLLED_BACK,
        cases::SCOPE_OFF,
        cases::OVERLAP,
        cases::NOT_SERVING,
        cases::BEHIND,
        cases::UNKNOWN,
        cases::REVERTING,
        cases::REVERTED,
        cases::REVERT_FAILED,
    ]
    .into_iter()
    .map(|case| (BS, Some(case)))
    .collect();
    keys.extend(
        [cases::WINDOW, cases::TWO_ANSWER, cases::UNREAD]
            .into_iter()
            .map(|case| (SA, Some(case))),
    );
    keys.push((NS, None));
    assert_eq!(keys.len(), 16);
    for (code, case) in keys {
        let key = match case {
            Some(case) => format!("dashboard.finding.health.{code}.{case}"),
            None => format!("dashboard.finding.health.{code}"),
        };
        assert_eq!(
            super::finding_text(code, case),
            dashboard_unit(&key),
            "{key}"
        );
    }
}

/// A takeover whose rollback failed is reported `stuck` until a person reverts it: the text
/// names the takeovers and that way out, in English and in Swedish.
#[test]
fn the_stuck_text_names_the_takeover_and_the_revert() {
    use tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT as BS;
    use tenko_migrate::mirror::findings::cases;

    let text = super::finding_text(BS, Some(cases::STUCK));
    assert!(
        text.contains("reverts the takeover ({takeovers})"),
        "{text}"
    );
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/i18n/sv.d/dashboard.xlf");
    let bytes = std::fs::read(&file).unwrap_or_else(|error| panic!("{}: {error}", file.display()));
    let key = format!("dashboard.finding.health.{BS}.{}", cases::STUCK);
    let swedish = (crate::i18n::xliff::read(&bytes)
        .expect("dashboard.xlf reads")
        .units)
        .into_iter()
        .find(|unit| unit.id == key)
        .and_then(|unit| unit.target)
        .expect("the Swedish unit");
    assert!(
        swedish.contains("återställer övertagandet ({takeovers})"),
        "{swedish}"
    );
}

// ---------------------------------------------------------------------------------------
// The delete refusal and the override (WP14.2, T4f-a2, rows G1, G3, G4, G6 and G7 over HTTP;
// G5 is in `routes/tests/mirrors.rs`)

/// Moves the sign-in of the session `secret` back by `secs`, as if it happened then.
async fn signed_in_ago(harness: &Harness, secret: &str, secs: u64) {
    use tenko_auth::model::SESSIONS;
    let view = harness
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let hash = tenko_auth::secret::hash_secret(secret);
    let (mut record, _) = (view.get_typed(&SESSIONS, &hash).expect("read")).expect("the session");
    record.authenticated_at = harness
        .env
        .clock
        .now()
        .checked_sub(Duration::from_secs(secs))
        .expect("a time");
    let mut batch = tenko_store::WriteBatch::new(
        tenko_core::Principal::system(tenko_core::SystemComponent::Auth),
        tenko_core::Timestamp::now(),
    );
    batch.put_typed(&SESSIONS, &hash, &record).expect("encode");
    harness.env.store.propose(batch).await.expect("commit");
}

/// The context of each `migrate.mirror.delete` record, oldest first.
async fn mirror_deletes(harness: &Harness) -> Vec<std::collections::BTreeMap<String, String>> {
    let view = harness
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    view.scan_typed(&tables::AUDIT, KeyRange::all(), 100_000, false)
        .expect("audit")
        .into_iter()
        .filter(|(_, record, _)| record.draft.action.as_str() == "migrate.mirror.delete")
        .map(|(_, record, _)| record.draft.details.context)
        .collect()
}

/// A mirror `dc1` that a committed takeover of `192.0.2.0/24` still needs: Tenko's scope is
/// disabled and no push restores the row. The mirror's id and the takeover's.
async fn unrestored_mirror(harness: &Harness, admin: &str) -> (String, String) {
    let (id, _) = mirror(harness, admin, "dc1").await;
    let now = harness.env.clock.now();
    let takeover =
        put_committed_takeover(harness, id.parse().expect("a mirror id"), None, now, now).await;
    (id, takeover.to_string())
}

/// The override action's path for mirror `id`.
fn override_path(id: &str) -> String {
    format!("/migrate/mirrors/{id}/delete")
}

/// Row G1 over HTTP: the plain `DELETE` of a mirror a takeover still needs answers 409
/// `migrate.mirror.unrestored` with `reason`, `scopes`, `takeovers` and `count`, and a detail
/// that names the override action; the mirror stays.
#[tokio::test]
async fn g1_the_plain_delete_answers_409_naming_the_override_action() {
    let (harness, admin) = harness().await;
    let (id, takeover) = unrestored_mirror(&harness, &admin).await;
    let path = format!("/migrate/mirrors/{id}");
    let reply = harness.call("DELETE", &path, Cookie(&admin), None).await;
    reply.assert_problem(409, "migrate.mirror.unrestored");
    let params = &reply.body["params"];
    assert_eq!(params["reason"], "evidence", "{}", reply.body);
    assert_eq!(params["scopes"], "192.0.2.0/24", "{}", reply.body);
    assert_eq!(params["takeovers"], takeover, "{}", reply.body);
    assert_eq!(params["count"], "1", "{}", reply.body);
    let detail = reply.body["detail"].as_str().expect("a detail");
    assert!(
        detail.contains("POST")
            && detail.contains("/migrate/mirrors/")
            && detail.contains("/delete"),
        "{detail}"
    );
    harness
        .call("GET", &path, Cookie(&admin), None)
        .await
        .assert_status(200);
    assert_eq!(mirror_deletes(&harness).await.len(), 0);
}

/// Row G3 over HTTP: a person's fresh session deletes the mirror with a reason: 204, the
/// mirror gone, one record `migrate.mirror.delete` with `override` = the reason and
/// `unrestored` = the takeover; a second call answers 404 `migrate.mirror.not_found`.
#[tokio::test]
async fn g3_the_override_answers_204_and_audits_the_reason_and_the_takeovers() {
    let (harness, admin) = harness().await;
    let (id, takeover) = unrestored_mirror(&harness, &admin).await;
    let body = json!({ "reason": "the server was rebuilt" });
    harness
        .call("POST", &override_path(&id), Cookie(&admin), Some(&body))
        .await
        .assert_status(204);
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_problem(404, "migrate.mirror.not_found");
    let deletes = mirror_deletes(&harness).await;
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    assert_eq!(
        deletes[0].get("override").map(String::as_str),
        Some("the server was rebuilt")
    );
    assert_eq!(
        deletes[0].get("unrestored").map(String::as_str),
        Some(takeover.as_str())
    );
    harness
        .call("POST", &override_path(&id), Cookie(&admin), Some(&body))
        .await
        .assert_problem(404, "migrate.mirror.not_found");
}

/// Row G4: the override with a valid body from a session that signed in more than five
/// minutes ago answers 403 `auth.step_up_required`; the mirror stays.
#[tokio::test]
async fn g4_an_old_sign_in_needs_a_step_up() {
    let (harness, admin) = harness().await;
    let (id, _) = unrestored_mirror(&harness, &admin).await;
    signed_in_ago(&harness, &admin, 301).await;
    harness
        .call(
            "POST",
            &override_path(&id),
            Cookie(&admin),
            Some(&json!({ "reason": "the server was rebuilt" })),
        )
        .await
        .assert_problem(403, "auth.step_up_required");
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_status(200);
}

/// Row G6: a body without `reason`, a `reason` empty after trimming, above 4,096 bytes (also
/// in fewer characters), or with a control or hidden character answers 400
/// `sys.invalid_request`, judged before the sign-in's age (G4) and before a token's refusal
/// (G7); 4,096 bytes after trimming are accepted.
#[tokio::test]
async fn g6_a_missing_empty_long_or_hidden_reason_is_refused_first() {
    let (harness, admin) = harness().await;
    let (id, _) = unrestored_mirror(&harness, &admin).await;
    let path = override_path(&id);
    for body in [
        json!({}),
        json!({ "reason": "" }),
        json!({ "reason": "   " }),
        json!({ "reason": "a".repeat(4_097) }),
        json!({ "reason": "\u{e9}".repeat(2_049) }),
        json!({ "reason": "rebuilt\u{202e}tliuber" }),
        json!({ "reason": "rebuilt\u{7}" }),
    ] {
        harness
            .call("POST", &path, Cookie(&admin), Some(&body))
            .await
            .assert_problem(400, "sys.invalid_request");
    }
    let personal = harness
        .call(
            "POST",
            "/auth/tokens",
            Cookie(&admin),
            Some(&json!({ "name": "automation", "expires_in_days": 30 })),
        )
        .await;
    personal.assert_status(201);
    let personal = personal.body["token"].as_str().expect("token").to_owned();
    harness
        .call(
            "POST",
            &path,
            Bearer(&personal),
            Some(&json!({ "reason": " " })),
        )
        .await
        .assert_problem(400, "sys.invalid_request");
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_status(200);
    let longest = json!({ "reason": format!("  {}  ", "a".repeat(4_096)) });
    harness
        .call("POST", &path, Cookie(&admin), Some(&longest))
        .await
        .assert_status(204);

    let (harness, admin) = self::harness().await;
    let (id, _) = unrestored_mirror(&harness, &admin).await;
    signed_in_ago(&harness, &admin, 301).await;
    harness
        .call(
            "POST",
            &override_path(&id),
            Cookie(&admin),
            Some(&json!({ "reason": "" })),
        )
        .await
        .assert_problem(400, "sys.invalid_request");
}

/// Row G7: a token is refused on both routes as today, 403 `auth.forbidden`, the override with
/// a valid body too; the mirror stays.
#[tokio::test]
async fn g7_a_token_is_refused_on_both_routes() {
    let (harness, admin) = harness().await;
    let (id, _) = unrestored_mirror(&harness, &admin).await;
    let personal = harness
        .call(
            "POST",
            "/auth/tokens",
            Cookie(&admin),
            Some(&json!({ "name": "automation", "expires_in_days": 30 })),
        )
        .await;
    personal.assert_status(201);
    let personal = personal.body["token"].as_str().expect("token").to_owned();
    harness
        .call(
            "DELETE",
            &format!("/migrate/mirrors/{id}"),
            Bearer(&personal),
            None,
        )
        .await
        .assert_problem(403, "auth.forbidden");
    harness
        .call(
            "POST",
            &override_path(&id),
            Bearer(&personal),
            Some(&json!({ "reason": "the server was rebuilt" })),
        )
        .await
        .assert_problem(403, "auth.forbidden");
    harness
        .call(
            "GET",
            &format!("/migrate/mirrors/{id}"),
            Cookie(&admin),
            None,
        )
        .await
        .assert_status(200);
}

/// The case `overlap` of `both_silent`: Tenko's own scope is off and another Tenko scope, in
/// some VRF, answers addresses of the scope. The text says so without naming that scope: its
/// only placeholders are the finding's own fields.
#[test]
fn the_overlap_case_says_another_scope_answers_without_naming_it() {
    use tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT as BS;

    let text = super::finding_text(BS, Some("overlap"));
    assert!(
        text.starts_with(
            "Tenko's own scope is off and another Tenko scope, in some VRF, answers addresses of \
             the scope; it is not proven that Windows answers it"
        ),
        "{text}"
    );
    let own = [
        "silent_since",
        "evidence",
        "mirrors",
        "takeovers",
        "deadline",
    ];
    for placeholder in text.split('{').skip(1) {
        let name = placeholder.split('}').next().unwrap_or_default();
        assert!(own.contains(&name), "{{{name}}}: {text}");
    }
}
