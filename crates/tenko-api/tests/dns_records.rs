//! The DNS record operations through the router: listing, batch changes, zone file import
//! and export, over the zone service on an in-memory store.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tenko_api::state::AppState;
use tenko_core::{
    RequestCtx, SystemComponent,
    dns::{DnsName, Origin, Rdata, RecordData, RrSet, ScopeName, tables::RRSETS},
    ipam::Stamp,
};
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_store::{MemStore, Store, WriteBatch};
use tower::ServiceExt;

const API: &str = "/api/v1";
const PROBLEM_JSON: &str = "application/problem+json";
const MISSING: &str = "0190d1c2-0000-7000-8000-0000000000ff";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Reply {
    #[track_caller]
    fn assert_problem(&self, status: u16, code: &str) {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        assert_eq!(
            self.headers
                .get(header::CONTENT_TYPE)
                .map(axum::http::HeaderValue::as_bytes),
            Some(PROBLEM_JSON.as_bytes())
        );
        assert_eq!(self.body["code"], code, "{}", self.body);
    }
}

fn app() -> (Router, Arc<ZoneService>, Arc<MemStore>) {
    let store = Arc::new(MemStore::default());
    let vault = Arc::new(tenko_vault::MemVault::with_store(Arc::clone(&store)));
    let service = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        Some(vault as Arc<dyn tenko_vault::Vault>),
        ZoneConfig::default(),
    );
    let (router, _) = tenko_api::api(AppState::default());
    (
        router.layer(axum::Extension(Arc::clone(&service))),
        service,
        store,
    )
}

async fn send(router: &Router, method: &str, path: &str, body: Option<Value>) -> Reply {
    send_with(router, method, path, body, &[]).await
}

async fn send_with(
    router: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    extra: &[(&str, &str)],
) -> Reply {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{API}{path}"));
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    }
    .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = if bytes.is_empty() || !text.starts_with(['{', '[']) {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON")
    };
    Reply {
        status,
        headers,
        body,
        text,
    }
}

fn zone_body(name: &str) -> Value {
    json!({
        "name": name,
        "kind": "primary",
        "serial": "counter",
        "soa": {"mname": "ns1.example.test", "rname": "hostmaster.example.test"},
        "name_servers": ["ns1.example.test"],
    })
}

async fn create_zone(router: &Router, name: &str) -> String {
    let reply = send(router, "POST", "/dns/zones", Some(zone_body(name))).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    reply.body["id"].as_str().expect("id").to_owned()
}

fn set_a(name: &str, address: &str) -> Value {
    json!({
        "op": "set", "name": name, "type": "A", "ttl": 300,
        "records": [{"type": "A", "address": address}],
    })
}

async fn batch(router: &Router, id: &str, changes: Vec<Value>, query: &str) -> Reply {
    send(
        router,
        "POST",
        &format!("/dns/zones/{id}/records/batch{query}"),
        Some(json!({ "changes": changes })),
    )
    .await
}

async fn list(router: &Router, id: &str, query: &str) -> Reply {
    let reply = send(
        router,
        "GET",
        &format!("/dns/zones/{id}/records{query}"),
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply
}

fn owners(reply: &Reply) -> Vec<String> {
    reply.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| {
            format!(
                "{} {}",
                item["name"].as_str().expect("name"),
                item["type"].as_str().expect("type")
            )
        })
        .collect()
}

/// A zone with a few hosts: `a`, `b`, `c` as A sets and `a` also as TXT.
async fn populated(router: &Router) -> String {
    let id = create_zone(router, "example.test").await;
    let reply = batch(
        router,
        &id,
        vec![
            set_a("a.example.test", "192.0.2.1"),
            set_a("b.example.test", "192.0.2.2"),
            set_a("c.example.test", "192.0.2.3"),
            json!({"op": "set", "name": "a.example.test", "type": "TXT", "ttl": 60,
                   "records": [{"type": "TXT", "strings": ["hello"]}]}),
        ],
        "",
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    id
}

async fn put_ipam(store: &Arc<MemStore>, zone: &str, name: &str, address: &str) {
    let address = address.parse().expect("address");
    put(store, zone, name, &RecordData::A { address }, Origin::Ipam).await;
}

/// Writes one record straight to the store, as a writer other than the API leaves it.
async fn put(store: &Arc<MemStore>, zone: &str, name: &str, record: &RecordData, origin: Origin) {
    let cx = RequestCtx::system(SystemComponent::Dns);
    let rrset = RrSet {
        zone: zone.parse().expect("zone id"),
        scope: ScopeName::DEFAULT,
        name: DnsName::new(name).expect("name"),
        rtype: record.rtype(),
        ttl: 600,
        rdata: vec![Rdata::from_data(record)],
        origin,
        key: None,
        principal: None,
        updated: Stamp::new(cx.now, cx.principal.clone()),
    };
    let mut write = WriteBatch::for_request(&cx);
    write
        .put_typed(&RRSETS, &rrset.key(), &rrset)
        .expect("stage");
    store.propose(write).await.expect("a write");
}

#[tokio::test]
async fn the_records_list_in_canonical_order_and_page_by_cursor() {
    let (router, ..) = app();
    let id = populated(&router).await;
    let all = list(&router, &id, "").await;
    assert_eq!(
        owners(&all),
        [
            "example.test NS",
            "example.test SOA",
            "a.example.test A",
            "a.example.test TXT",
            "b.example.test A",
            "c.example.test A",
        ]
    );
    let first = list(&router, &id, "?limit=2").await;
    assert_eq!(owners(&first), ["example.test NS", "example.test SOA"]);
    let mut seen = owners(&first);
    let mut cursor = first.body["next_cursor"].as_str().map(str::to_owned);
    while let Some(next) = cursor {
        let page = list(&router, &id, &format!("?limit=2&cursor={next}")).await;
        seen.extend(owners(&page));
        cursor = page.body["next_cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(seen, owners(&all));
}

#[tokio::test]
async fn the_records_filter_by_name_type_and_origin() {
    let (router, _, store) = app();
    let id = populated(&router).await;
    assert_eq!(
        owners(&list(&router, &id, "?name=a").await),
        ["a.example.test A", "a.example.test TXT"]
    );
    assert_eq!(
        owners(&list(&router, &id, "?name=%40").await),
        ["example.test NS", "example.test SOA"]
    );
    assert_eq!(
        owners(&list(&router, &id, "?type=TXT").await),
        ["a.example.test TXT"]
    );
    assert_eq!(
        owners(&list(&router, &id, "?name=b&type=A").await),
        ["b.example.test A"]
    );
    assert_eq!(
        list(&router, &id, "?origin=ipam").await.body["items"],
        json!([])
    );
    put_ipam(&store, &id, "host.example.test", "192.0.2.20").await;
    let ipam = list(&router, &id, "?origin=ipam").await;
    assert_eq!(owners(&ipam), ["host.example.test A"]);
    assert_eq!(ipam.body["items"][0]["origin"], "ipam");
    assert_eq!(owners(&list(&router, &id, "?origin=manual").await).len(), 6);
}

#[tokio::test]
async fn the_record_list_refuses_bad_queries_scopes_and_zones() {
    let (router, ..) = app();
    let id = populated(&router).await;
    let reply = send(
        &router,
        "GET",
        &format!("/dns/zones/{id}/records?limit=0"),
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    let reply = send(
        &router,
        "GET",
        &format!("/dns/zones/{id}/records?cursor=garbage"),
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    send(
        &router,
        "GET",
        &format!("/dns/zones/{id}/records?scope=nowhere"),
        None,
    )
    .await
    .assert_problem(400, "dns.zone.invalid");
    send(
        &router,
        "GET",
        &format!("/dns/zones/{MISSING}/records"),
        None,
    )
    .await
    .assert_problem(404, "dns.zone.not_found");
    send(&router, "GET", "/dns/zones/nope/records", None)
        .await
        .assert_problem(400, "sys.invalid_request");
}

#[tokio::test]
async fn a_batch_sets_adds_removes_and_deletes_rrsets() {
    let (router, ..) = app();
    let id = create_zone(&router, "example.test").await;

    let set = batch(
        &router,
        &id,
        vec![set_a("www.example.test", "192.0.2.10")],
        "",
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body["dry_run"], false);
    assert_eq!(set.body["serial"], 2);
    assert!(set.body["revision"].is_number());
    assert!(set.body["changes"][0]["before"].is_null());
    assert_eq!(set.body["changes"][0]["after"]["ttl"], 300);

    let add = batch(
        &router,
        &id,
        vec![json!({"op": "add", "name": "www.example.test", "type": "A",
                    "records": [{"type": "A", "address": "192.0.2.11"}]})],
        "",
    )
    .await;
    assert_eq!(add.status, StatusCode::OK, "{}", add.body);
    assert_eq!(add.body["serial"], 3);
    assert_eq!(
        add.body["changes"][0]["after"]["records"]
            .as_array()
            .expect("records")
            .len(),
        2
    );

    let remove = batch(
        &router,
        &id,
        vec![
            json!({"op": "remove", "name": "www.example.test", "type": "A",
                    "records": [{"type": "A", "address": "192.0.2.10"}]}),
        ],
        "",
    )
    .await;
    assert_eq!(remove.status, StatusCode::OK, "{}", remove.body);
    assert_eq!(
        remove.body["changes"][0]["after"]["records"][0]["address"],
        "192.0.2.11"
    );

    let delete = batch(
        &router,
        &id,
        vec![json!({"op": "delete", "name": "www.example.test", "type": "A"})],
        "",
    )
    .await;
    assert_eq!(delete.status, StatusCode::OK, "{}", delete.body);
    assert!(delete.body["changes"][0]["after"].is_null());
    assert_eq!(delete.body["serial"], 5);
    assert_eq!(
        owners(&list(&router, &id, "").await),
        ["example.test NS", "example.test SOA"]
    );
}

#[tokio::test]
async fn a_dry_run_batch_writes_nothing() {
    let (router, ..) = app();
    let id = create_zone(&router, "example.test").await;
    let before = list(&router, &id, "").await;
    let dry = batch(
        &router,
        &id,
        vec![set_a("www.example.test", "192.0.2.10")],
        "?dry_run=true",
    )
    .await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.body);
    assert_eq!(dry.body["dry_run"], true);
    assert!(dry.body["revision"].is_null());
    assert_eq!(dry.body["changes"].as_array().expect("changes").len(), 1);
    assert_eq!(dry.body["changes"][0]["after"]["name"], "www.example.test");
    let after = list(&router, &id, "").await;
    assert_eq!(after.body["items"], before.body["items"]);
    let zone = send(&router, "GET", &format!("/dns/zones/{id}"), None).await;
    assert_eq!(zone.body["soa_serial"], 1);
}

#[tokio::test]
async fn an_invalid_or_conflicting_batch_is_refused_whole() {
    let (router, ..) = app();
    let id = create_zone(&router, "example.test").await;
    batch(
        &router,
        &id,
        vec![set_a("www.example.test", "192.0.2.10")],
        "",
    )
    .await;

    // A record of another type than the set.
    let invalid = batch(
        &router,
        &id,
        vec![
            set_a("ok.example.test", "192.0.2.50"),
            json!({"op": "set", "name": "bad.example.test", "type": "A", "ttl": 300,
                   "records": [{"type": "MX", "preference": 10, "exchange": "mail.example.test"}]}),
        ],
        "",
    )
    .await;
    invalid.assert_problem(400, "dns.record.invalid");

    // A name outside the zone.
    let outside = batch(
        &router,
        &id,
        vec![set_a("www.other.test", "192.0.2.51")],
        "",
    )
    .await;
    assert_eq!(outside.status, StatusCode::BAD_REQUEST, "{}", outside.body);

    // A CNAME beside the A set.
    let conflict = batch(
        &router,
        &id,
        vec![
            json!({"op": "set", "name": "www.example.test", "type": "CNAME", "ttl": 300,
                    "records": [{"type": "CNAME", "target": "host.example.test"}]}),
        ],
        "",
    )
    .await;
    conflict.assert_problem(409, "dns.record.conflict");

    // Nothing of the refused batches was written.
    assert_eq!(
        owners(&list(&router, &id, "").await),
        ["example.test NS", "example.test SOA", "www.example.test A"]
    );
    send(
        &router,
        "POST",
        &format!("/dns/zones/{MISSING}/records/batch"),
        Some(json!({"changes": []})),
    )
    .await
    .assert_problem(404, "dns.zone.not_found");
}

#[tokio::test]
async fn another_origin_needs_a_take_over() {
    let (router, _, store) = app();
    let id = create_zone(&router, "example.test").await;
    put_ipam(&store, &id, "host.example.test", "192.0.2.20").await;

    let refused = batch(
        &router,
        &id,
        vec![set_a("host.example.test", "192.0.2.21")],
        "",
    )
    .await;
    refused.assert_problem(409, "dns.record.origin");
    assert_eq!(refused.body["params"]["origin"], "ipam");

    let mut change = set_a("host.example.test", "192.0.2.21");
    change["take_over"] = json!(true);
    let taken = batch(&router, &id, vec![change], "").await;
    assert_eq!(taken.status, StatusCode::OK, "{}", taken.body);
    let after = list(&router, &id, "?name=host").await;
    assert_eq!(after.body["items"][0]["origin"], "manual");
    assert_eq!(
        after.body["items"][0]["records"][0]["address"],
        "192.0.2.21"
    );
}

const ZONE_FILE: &str = "$ORIGIN example.test.\n$TTL 300\nwww A 192.0.2.10\nwww A 192.0.2.11\nmail MX 10 mx.example.test.\n@ TXT \"hello world\"\n";

async fn import(router: &Router, id: &str, text: &str, query: &str, replace: bool) -> Reply {
    send(
        router,
        "POST",
        &format!("/dns/zones/{id}/records/import{query}"),
        Some(json!({"zone_file": text, "replace": replace})),
    )
    .await
}

#[tokio::test]
async fn a_dry_run_import_previews_without_writing() {
    let (router, ..) = app();
    let id = create_zone(&router, "example.test").await;
    let preview = import(&router, &id, ZONE_FILE, "?dry_run=true", false).await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    assert_eq!(preview.body["dry_run"], true);
    assert_eq!(preview.body["added"], 3);
    assert_eq!(preview.body["losses"], json!([]));
    let types = preview.body["types"].as_array().expect("types");
    let count = |name: &str| {
        types
            .iter()
            .find(|entry| entry["rtype"] == name)
            .map(|entry| entry["records"].clone())
    };
    assert_eq!(count("A"), Some(json!(2)));
    assert_eq!(count("MX"), Some(json!(1)));
    assert_eq!(count("TXT"), Some(json!(1)));
    assert_eq!(
        owners(&list(&router, &id, "").await),
        ["example.test NS", "example.test SOA"]
    );
}

#[tokio::test]
async fn an_import_starts_a_job_that_writes_the_records() {
    let (router, service, _) = app();
    let id = create_zone(&router, "example.test").await;
    let started = import(&router, &id, ZONE_FILE, "", false).await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
    let job_id = started.body["job_id"].as_str().expect("job id");
    assert_eq!(
        started.headers.get(header::LOCATION).expect("location"),
        &format!("/api/v1/jobs/{job_id}")
    );

    let job = service
        .direct_jobs()
        .expect("direct jobs")
        .job(job_id.parse().expect("job id"))
        .expect("finished job");
    let report = tenko_dns::zone::import::report_of(&job).expect("report");
    assert_eq!(report.added, 3);
    assert!(!report.dry_run);
    assert_eq!(
        owners(&list(&router, &id, "").await),
        [
            "example.test NS",
            "example.test SOA",
            "example.test TXT",
            "mail.example.test MX",
            "www.example.test A",
        ]
    );
}

#[tokio::test]
async fn a_zone_file_with_an_include_or_a_syntax_error_is_refused_with_its_line() {
    let (router, ..) = app();
    let id = create_zone(&router, "example.test").await;
    for query in ["?dry_run=true", ""] {
        let include = import(
            &router,
            &id,
            "$TTL 300\n$INCLUDE other.zone\n",
            query,
            false,
        )
        .await;
        assert_eq!(
            include.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            include.body
        );
        assert_eq!(include.body["code"], "dns.zonefile.invalid");
        assert_eq!(include.body["params"]["line"], "2");

        let syntax = import(
            &router,
            &id,
            "$TTL 300\nwww A 192.0.2.10\nwww A not-an-address\n",
            query,
            false,
        )
        .await;
        assert_eq!(
            syntax.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            syntax.body
        );
        assert_eq!(syntax.body["code"], "dns.zonefile.invalid");
        assert_eq!(syntax.body["params"]["line"], "3");
    }
    assert_eq!(
        owners(&list(&router, &id, "").await),
        ["example.test NS", "example.test SOA"]
    );
    import(&router, MISSING, ZONE_FILE, "", false)
        .await
        .assert_problem(404, "dns.zone.not_found");
}

#[tokio::test]
async fn an_export_is_a_zone_file_that_imports_to_the_same_bytes() {
    let (router, ..) = app();
    let id = populated(&router).await;
    let path = format!("/dns/zones/{id}/records/export");
    let export = send(&router, "GET", &path, None).await;
    assert_eq!(export.status, StatusCode::OK);
    assert_eq!(
        export.headers.get(header::CONTENT_TYPE).expect("type"),
        "text/dns"
    );
    assert!(
        export.text.starts_with("$ORIGIN example.test.\n"),
        "{}",
        export.text
    );
    assert!(export.text.contains("192.0.2.1"));
    assert_eq!(send(&router, "GET", &path, None).await.text, export.text);

    let second = create_zone(&router, "copy.test").await;
    let text = export
        .text
        .replace("$ORIGIN example.test.", "$ORIGIN copy.test.");
    let started = import(&router, &second, &text, "", true).await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
    let copy = send(
        &router,
        "GET",
        &format!("/dns/zones/{second}/records/export"),
        None,
    )
    .await;
    assert_eq!(copy.status, StatusCode::OK);
    assert!(copy.text.starts_with("$ORIGIN copy.test.\n"));
    let body = |text: &str| text.lines().skip(1).collect::<Vec<_>>().join("\n");
    assert_eq!(body(&copy.text), body(&export.text));

    send(
        &router,
        "GET",
        &format!("/dns/zones/{MISSING}/records/export"),
        None,
    )
    .await
    .assert_problem(404, "dns.zone.not_found");
}

/// The revision of the A set at `name` in the list, null when the list has none.
async fn listed(router: &Router, id: &str, name: &str) -> Value {
    let reply = list(router, id, "").await;
    let items = reply.body["items"].as_array().expect("items");
    items
        .iter()
        .find(|item| item["name"] == name && item["type"] == "A")
        .map_or(Value::Null, |item| item["revision"].clone())
}

/// `change` on the condition that its RRset stands at `revision`.
fn expecting(mut change: Value, revision: &Value) -> Value {
    change["expect_revision"] = revision.clone();
    change
}

/// The list and a batch answer carry the revision of each RRset: `before` the one that
/// the list had, `after` the one of the commit, which the list has next. A dry run has no
/// revision to give in `after`.
#[tokio::test]
async fn the_list_and_a_batch_answer_carry_the_revision_of_each_rrset() {
    let (router, ..) = app();
    let id = populated(&router).await;
    for item in list(&router, &id, "").await.body["items"]
        .as_array()
        .expect("items")
    {
        assert!(item["revision"].is_u64(), "{item}");
    }
    let (a, b) = ("a.example.test", "b.example.test");
    let (was_a, was_b) = (listed(&router, &id, a).await, listed(&router, &id, b).await);
    let changes = vec![
        set_a(a, "192.0.2.11"),
        json!({"op": "delete", "name": b, "type": "A"}),
        set_a("new.example.test", "192.0.2.12"),
    ];
    let change_of = |reply: &Reply, name: &str| {
        let changes = reply.body["changes"].as_array().expect("changes");
        let found = changes.iter().find(|change| change["name"] == name);
        found.expect("a change of the name").clone()
    };

    let dry = batch(&router, &id, changes.clone(), "?dry_run=true").await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.body);
    let edited = change_of(&dry, a);
    assert_eq!(edited["before"]["revision"], was_a, "{edited}");
    for name in [a, "new.example.test"] {
        let after = change_of(&dry, name)["after"].clone();
        assert!(after.is_object(), "{after}");
        assert!(after.get("revision").is_none(), "{after}");
    }

    let done = batch(&router, &id, changes, "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let revision = &done.body["revision"];
    assert!(revision.is_u64(), "{}", done.body);
    let edited = change_of(&done, a);
    assert_eq!(edited["before"]["revision"], was_a, "{edited}");
    assert_eq!(&edited["after"]["revision"], revision, "{edited}");
    let deleted = change_of(&done, b);
    assert_eq!(deleted["before"]["revision"], was_b, "{deleted}");
    assert!(deleted["after"].is_null(), "{deleted}");
    let made = change_of(&done, "new.example.test");
    assert!(made["before"].is_null(), "{made}");
    assert_eq!(&made["after"]["revision"], revision, "{made}");
    assert_eq!(&listed(&router, &id, a).await, revision);
    assert_eq!(&listed(&router, &id, "new.example.test").await, revision);
}

/// `expect_revision` on the wire: the RRset's revision is accepted, an old one is refused
/// with the RRset in the parameters, and 0 is an RRset that does not exist.
#[tokio::test]
async fn a_change_at_another_revision_is_refused() {
    let (router, ..) = app();
    let id = populated(&router).await;
    let name = "a.example.test";
    let set = batch(&router, &id, vec![set_a(name, "192.0.2.10")], "").await;
    let old = set.body["revision"].clone();
    assert!(old.is_u64(), "{}", set.body);
    let right = expecting(set_a(name, "192.0.2.11"), &old);
    let done = batch(&router, &id, vec![right], "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let new = "new.example.test";
    let before = list(&router, &id, "").await;
    for revision in [old, json!(0)] {
        let changes = vec![
            set_a(new, "192.0.2.12"),
            expecting(set_a(name, "192.0.2.13"), &revision),
        ];
        let refused = batch(&router, &id, changes, "").await;
        refused.assert_problem(409, "dns.record.changed");
        assert_eq!(
            refused.body["params"],
            json!({"scope": "default", "name": name, "type": "A"})
        );
        assert_eq!(list(&router, &id, "").await.body, before.body);
    }

    let change = expecting(set_a(new, "192.0.2.12"), &json!(0));
    let made = batch(&router, &id, vec![change], "").await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    assert_eq!(
        list(&router, &id, "?name=new").await.body["items"][0]["name"],
        new
    );
}

/// An RRset that a batch does not write keeps its revision, in the list and in `before` of
/// the next batch, though the store stands at a later one.
#[tokio::test]
async fn an_rrset_that_a_batch_does_not_write_keeps_its_revision() {
    let (router, ..) = app();
    let id = populated(&router).await;
    let (a, c) = ("a.example.test", "c.example.test");
    let was = listed(&router, &id, c).await;
    let done = batch(&router, &id, vec![set_a(a, "192.0.2.11")], "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_ne!(done.body["revision"], was, "{}", done.body);
    assert_eq!(listed(&router, &id, a).await, done.body["revision"]);
    assert_eq!(listed(&router, &id, c).await, was);

    let change = expecting(set_a(c, "192.0.2.13"), &was);
    let next = batch(&router, &id, vec![change], "").await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.body);
    let changed = &next.body["changes"][0];
    assert_eq!(changed["before"]["revision"], was, "{changed}");
}

/// `expect_revision` is judged against the RRset in the scope of its change, not against
/// the one of the same name and type in `default`.
#[tokio::test]
async fn a_revision_is_judged_in_the_scope_of_its_change() {
    let (router, ..) = app();
    let mut zone = zone_body("example.test");
    zone["scopes"] = json!([{"name": "inside"}]);
    let zone = send(&router, "POST", "/dns/zones", Some(zone)).await;
    assert_eq!(zone.status, StatusCode::CREATED, "{}", zone.body);
    let id = zone.body["id"].as_str().expect("id");
    let name = "www.example.test";
    let inside = |address: &str| {
        let mut change = set_a(name, address);
        change["scope"] = json!("inside");
        change
    };
    let default = batch(&router, id, vec![set_a(name, "192.0.2.80")], "").await;
    let own = batch(&router, id, vec![inside("192.0.2.80")], "").await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);

    let of_default = expecting(inside("192.0.2.90"), &default.body["revision"]);
    let refused = batch(&router, id, vec![of_default], "").await;
    refused.assert_problem(409, "dns.record.changed");
    assert_eq!(
        refused.body["params"],
        json!({"scope": "inside", "name": name, "type": "A"})
    );
    let right = expecting(inside("192.0.2.90"), &own.body["revision"]);
    let done = batch(&router, id, vec![right], "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// A zone with what an update could write before: an NS at `_tcp`, a DNAME at `branch`, a DS
/// beside a person's NS, a `wpad` and a wildcard, each of the origin `dynamic`. With it the
/// name and the type of each, and the record a person puts in its place.
async fn written_by_updates(
    router: &Router,
    store: &Arc<MemStore>,
) -> (String, [(&'static str, Value); 5]) {
    let id = create_zone(router, "example.test").await;
    let host = |text: &str| DnsName::new(text).expect("name");
    let delegation = json!({"op": "set", "name": "signed.example.test", "type": "NS",
        "records": [{"type": "NS", "host": "ns1.signed.example.test"}]});
    let reply = batch(router, &id, vec![delegation], "").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let ns = RecordData::Ns {
        host: host("ns.other.test"),
    };
    let dname = RecordData::Dname {
        target: host("other.test"),
    };
    let ds = RecordData::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: tenko_core::serde_util::HexBytes(vec![7; 32]),
    };
    let address = RecordData::A {
        address: "192.0.2.66".parse().expect("address"),
    };
    let own = json!({"type": "A", "address": "192.0.2.10"});
    let rows = [
        (
            "_tcp.example.test",
            ns,
            json!({"type": "NS", "host": "ns1.example.test"}),
        ),
        (
            "branch.example.test",
            dname,
            json!({"type": "DNAME", "target": "own.test"}),
        ),
        (
            "signed.example.test",
            ds,
            json!({"type": "DS", "key_tag": 2, "algorithm": 13, "digest_type": 2,
                   "digest": "08".repeat(32)}),
        ),
        ("wpad.example.test", address.clone(), own.clone()),
        ("*.example.test", address, own),
    ];
    for (name, record, _) in &rows {
        put(store, &id, name, record, Origin::Dynamic).await;
    }
    (id, rows.map(|(name, _, own)| (name, own)))
}

/// What an update wrote is found by its type, or by the start of its name where the name is
/// what gives it away: the five searches of the notice for administrators.
#[tokio::test]
async fn records_that_an_update_wrote_are_found_by_type_and_by_the_start_of_the_name() {
    let (router, _, store) = app();
    let (id, _) = written_by_updates(&router, &store).await;
    for (query, found) in [
        (
            "?type=NS",
            vec![
                "example.test NS",
                "_tcp.example.test NS",
                "signed.example.test NS",
            ],
        ),
        ("?type=DNAME", vec!["branch.example.test DNAME"]),
        ("?type=DS", vec!["signed.example.test DS"]),
        ("?name=wpad", vec!["wpad.example.test A"]),
        ("?name=%2A", vec!["*.example.test A"]),
    ] {
        let reply = list(&router, &id, query).await;
        assert_eq!(owners(&reply), found, "{query}");
    }
}

/// A person deletes each of them, or puts a record of the zone's own in its place, by taking
/// it over; without that the API refuses and names the origin.
#[tokio::test]
async fn a_person_deletes_or_replaces_what_an_update_wrote_by_taking_it_over() {
    for replace in [false, true] {
        let (router, _, store) = app();
        let (id, rows) = written_by_updates(&router, &store).await;
        for (name, own) in rows {
            let mut change = json!({"op": "delete", "name": name, "type": own["type"]});
            if replace {
                change["op"] = json!("set");
                change["records"] = json!([own]);
            }
            let refused = batch(&router, &id, vec![change.clone()], "").await;
            refused.assert_problem(409, "dns.record.origin");
            assert_eq!(refused.body["params"]["origin"], "dynamic", "{name}");
            change["take_over"] = json!(true);
            let done = batch(&router, &id, vec![change], "").await;
            assert_eq!(done.status, StatusCode::OK, "{name}: {}", done.body);
            let kind = own["type"].as_str().expect("type");
            let all = list(&router, &id, &format!("?type={kind}")).await;
            let items = all.body["items"].as_array().expect("items");
            let held = items.iter().find(|item| item["name"] == name);
            if replace {
                let held = held.expect("it stands");
                assert_eq!(held["origin"], "manual", "{held}");
                assert_eq!(held["records"], json!([own]), "{held}");
            } else {
                assert_eq!(held, None, "{name}");
            }
        }
    }
}
