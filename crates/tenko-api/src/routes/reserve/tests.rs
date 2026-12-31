//! Tests of the reserve routes (DHCP-01, IPAM-18, IPAM-23): what they write, in one batch with one
//! audit record, and what they refuse without writing anything.

use std::sync::Arc;

use serde_json::{Value, json};
use tenko_core::{
    Action, ObjectKind, PrefixId, Principal, SystemComponent, Timestamp,
    audit::AuditRecord,
    dhcp::{
        DdnsPolicy, Lease, Lease6, LeaseTimes, Scope,
        tables::{LEASES, LEASES6, SCOPES},
    },
    ipam::{RangeRole, Stamp},
};
use tenko_ipam::tables::HOSTS;
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt, WriteBatch, tables};

use super::super::tenancy::testkit::{Api, Policy, Reply};
use crate::state::AppState;

/// The API with the network `192.0.2.0/24` and, when `scope`, a DHCP scope on it.
async fn network(scope: bool) -> (Api, PrefixId) {
    let api = Api::new();
    let prefix = api.make_prefix(None, "192.0.2.0/24").await;
    if scope {
        add_scope(&api, prefix).await;
    }
    (api, prefix)
}

/// Writes a scope row for the prefix, as the DHCP configuration service would.
async fn add_scope(api: &Api, prefix: PrefixId) {
    let now = Timestamp::now();
    let stamp = Stamp::new(now, Principal::system(SystemComponent::Dhcp));
    let scope = Scope {
        v6: None,
        prefix,
        enabled: false,
        lease: Some(LeaseTimes::fixed(3_600)),
        authoritative: None,
        server_id: None,
        ddns: DdnsPolicy::default(),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        created: stamp.clone(),
        updated: stamp,
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
    api.store().propose(batch).await.expect("commit");
}

fn id_of(value: &Value) -> String {
    value["id"].as_str().expect("id").to_owned()
}

/// Creates an address and returns its identifier.
async fn address(api: &Api, body: &Value) -> String {
    id_of(&api.create("/addresses", body).await)
}

/// Creates a host with one interface and returns the host and the interface.
async fn host(api: &Api, name: &str, mode: &str, interface: &Value) -> (String, String) {
    let body = json!({ "name": name, "mode": mode, "interfaces": [interface] });
    let host = id_of(&api.create("/hosts", &body).await);
    let interfaces = api.get(&format!("/hosts/{host}/interfaces")).await.ids();
    (host, interfaces[0].clone())
}

/// The audit records, oldest first.
async fn audit(api: &Api) -> Vec<AuditRecord> {
    let view = api
        .store()
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    view.scan_typed(&tables::AUDIT, KeyRange::all(), usize::MAX, false)
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record)
        .collect()
}

/// How many audit records there are.
async fn audit_count(api: &Api) -> usize {
    audit(api).await.len()
}

async fn reserve(api: &Api, address: &str, body: &Value) -> Reply {
    api.post(&format!("/addresses/{address}/reserve"), body)
        .await
}

#[tokio::test]
async fn an_unbound_address_gets_a_new_reserved_host_in_one_batch_and_one_audit_record() {
    let (api, prefix) = network(true).await;
    let id = address(&api, &json!({ "ip": "192.0.2.20" })).await;
    let before = audit_count(&api).await;
    let reply = reserve(
        &api,
        &id,
        &json!({ "new_host": "printer01", "mac": "02:00:5e:10:00:01" }),
    )
    .await;
    reply.assert_json(200);
    let body = &reply.body;
    assert_eq!(body["dry_run"], false);
    assert_eq!(body["unchanged"], false);
    assert_eq!(body["scope"], prefix.to_string());
    assert_eq!(body["host"]["name"], "printer01");
    assert_eq!(body["host"]["mode"], "reserved");
    assert_eq!(body["interface"]["name"], "eth0");
    assert_eq!(body["interface"]["mac"], "02:00:5e:10:00:01");
    assert_eq!(body["address"]["interface"], body["interface"]["id"]);
    assert_eq!(body["address"]["status"], "active");

    // One batch: every row carries the one revision; one audit record names them all.
    let revision = body["revision"].as_u64().expect("revision");
    for object in ["host", "interface", "address"] {
        assert_eq!(body[object]["meta"]["revision"], revision, "{object}");
    }
    let records = audit(&api).await;
    assert_eq!(records.len(), before + 1);
    let record = records.last().expect("record");
    assert_eq!(record.draft.action.as_str(), "ipam.address.reserve");
    let kinds: Vec<ObjectKind> = record.draft.objects.iter().map(|o| o.kind).collect();
    assert!(kinds.contains(&ObjectKind::Host), "{kinds:?}");
    assert!(kinds.contains(&ObjectKind::Interface), "{kinds:?}");
    assert!(kinds.contains(&ObjectKind::Address), "{kinds:?}");
    assert!(
        record
            .draft
            .details
            .changes
            .iter()
            .all(|change| change.object.is_some()),
        "every change names its object"
    );
}

#[tokio::test]
async fn an_existing_static_host_becomes_reserved_and_its_interface_gets_the_identity() {
    let (api, _) = network(true).await;
    let (host_id, interface) = host(&api, "nas01", "static", &json!({ "name": "lan" })).await;
    let id = address(
        &api,
        &json!({ "ip": "192.0.2.21", "interface": interface, "status": "planned" }),
    )
    .await;
    let reply = reserve(
        &api,
        &id,
        &json!({ "mac": "02:00:5e:10:00:02", "client_id": "01:02:00:5e:10:00:02" }),
    )
    .await;
    reply.assert_json(200);
    assert_eq!(reply.body["host"]["id"], host_id);
    assert_eq!(reply.body["host"]["mode"], "reserved");
    assert_eq!(reply.body["interface"]["id"], interface);
    assert_eq!(reply.body["interface"]["mac"], "02:00:5e:10:00:02");
    assert_eq!(reply.body["interface"]["client_id"], "0102005e100002");
    // A planned address stays planned.
    assert_eq!(reply.body["address"]["status"], "planned");
}

#[tokio::test]
async fn a_request_that_finds_the_reservation_in_place_changes_nothing() {
    let (api, _) = network(true).await;
    let id = address(&api, &json!({ "ip": "192.0.2.22" })).await;
    let body = json!({ "new_host": "cam01", "mac": "02:00:5e:10:00:03" });
    reserve(&api, &id, &body).await.assert_json(200);
    let before = audit_count(&api).await;
    let again = reserve(&api, &id, &json!({ "mac": "02:00:5e:10:00:03" })).await;
    again.assert_json(200);
    assert_eq!(again.body["unchanged"], true);
    assert_eq!(again.body["job_id"], Value::Null);
    assert_eq!(audit_count(&api).await, before);
}

#[tokio::test]
async fn a_prefix_without_a_scope_is_refused_and_nothing_is_written() {
    let (api, _) = network(false).await;
    let (host_id, interface) = host(&api, "nas02", "static", &json!({ "name": "lan" })).await;
    let id = address(&api, &json!({ "ip": "192.0.2.23", "interface": interface })).await;
    let before = audit_count(&api).await;
    reserve(&api, &id, &json!({ "mac": "02:00:5e:10:00:04" }))
        .await
        .assert_problem(404, "dhcp.scope.not_found");
    assert_eq!(audit_count(&api).await, before);
    let host = api.get(&format!("/hosts/{host_id}")).await;
    assert_eq!(host.body["mode"], "static");
    let interface = api.get(&format!("/interfaces/{interface}")).await;
    assert_eq!(interface.body["mac"], Value::Null);
}

#[tokio::test]
async fn an_interface_without_identity_is_refused_with_no_identity() {
    let (api, _) = network(true).await;
    let (host_id, interface) = host(&api, "nas03", "static", &json!({ "name": "lan" })).await;
    let id = address(&api, &json!({ "ip": "192.0.2.24", "interface": interface })).await;
    let before = audit_count(&api).await;
    let reply = reserve(&api, &id, &json!({})).await;
    reply.assert_problem(409, "dhcp.reservation.no_identity");
    assert_eq!(reply.body["params"]["host"], host_id);
    assert_eq!(audit_count(&api).await, before);
    assert_eq!(
        api.get(&format!("/hosts/{host_id}")).await.body["mode"],
        "static"
    );
}

#[tokio::test]
async fn a_client_another_reserved_host_presents_in_the_scope_is_a_409() {
    let (api, _) = network(true).await;
    let (other, other_interface) = host(
        &api,
        "phone01",
        "reserved",
        &json!({ "name": "wlan", "mac": "02:00:5e:10:00:05" }),
    )
    .await;
    address(
        &api,
        &json!({ "ip": "192.0.2.25", "interface": other_interface }),
    )
    .await;
    let id = address(&api, &json!({ "ip": "192.0.2.26" })).await;
    let before = audit_count(&api).await;
    let reply = reserve(
        &api,
        &id,
        &json!({ "new_host": "phone02", "mac": "02:00:5e:10:00:05" }),
    )
    .await;
    reply.assert_problem(409, "dhcp.reservation.conflict");
    assert!(
        reply.body["params"]["hosts"]
            .as_str()
            .is_some_and(|hosts| hosts.contains(&other)),
        "{}",
        reply.body
    );
    // Nothing of the plan was written: no host phone02.
    assert_eq!(audit_count(&api).await, before);
    let hosts = api.get("/hosts?q=phone02").await;
    hosts.assert_no_items();

    // The same MAC address keyed by a client identifier is another client.
    reserve(
        &api,
        &id,
        &json!({ "new_host": "phone02", "mac": "02:00:5e:10:00:05", "client_id": "ff00aa" }),
    )
    .await
    .assert_json(200);
}

#[tokio::test]
async fn an_address_another_reserved_host_holds_is_a_409() {
    let (api, _) = network(true).await;
    let (_, interface) = host(
        &api,
        "tv01",
        "reserved",
        &json!({ "name": "lan", "mac": "02:00:5e:10:00:06" }),
    )
    .await;
    let id = address(&api, &json!({ "ip": "192.0.2.27", "interface": interface })).await;
    let reply = reserve(
        &api,
        &id,
        &json!({ "new_host": "tv02", "mac": "02:00:5e:10:00:07" }),
    )
    .await;
    reply.assert_problem(409, "dhcp.reservation.conflict");
    assert_eq!(reply.body["params"]["address"], "192.0.2.27");
}

/// Writes a lease row of `state` at `addr` for the MAC `chaddr` (hexadecimal; empty: no client),
/// ending in a day. A DHCPv6 row has the DUID-LL of the MAC.
async fn lease_at(api: &Api, prefix: PrefixId, addr: &str, chaddr: &str, state: &str) -> Timestamp {
    let view = api
        .store()
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let (row, _) = view
        .get_typed(&tenko_ipam::tables::PREFIXES, &prefix)
        .expect("read")
        .expect("the prefix");
    let vrf = row.vrf;
    let now = Timestamp::now();
    let ends = now
        .checked_add(std::time::Duration::from_secs(86_400))
        .expect("a time");
    let mut row = json!({
        "addr": addr, "vrf": vrf, "scope": prefix, "client": { "htype": 1, "chaddr": chaddr },
        "state": state, "cltt": now, "ends": ends, "node": 1
    });
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    if addr.contains(':') {
        for (key, value) in [
            ("prefix_len", json!(128)),
            ("kind", json!("na")),
            ("iaid", json!(1)),
        ] {
            row[key] = value;
        }
        row["duid"] = json!(format!("00030001{chaddr}"));
        row["preferred_ends"] = json!(ends);
        let lease: Lease6 = serde_json::from_value(row).expect("a lease");
        batch.put_typed(&LEASES6, &(lease.vrf, lease.addr6()), &lease)
    } else {
        let lease: Lease = serde_json::from_value(row).expect("a lease");
        batch.put_typed(&LEASES, &(lease.vrf, lease.addr), &lease)
    }
    .expect("lease");
    api.store().propose(batch).await.expect("commit");
    ends
}

#[tokio::test]
async fn an_address_inside_a_pool_is_reserved_and_a_live_lease_warns() {
    let (api, prefix) = network(true).await;
    api.make_range(prefix, "192.0.2.100", "192.0.2.199", RangeRole::DhcpPool)
        .await;
    let (host_id, interface) = host(&api, "nas04", "static", &json!({ "name": "lan" })).await;
    let id = address(
        &api,
        &json!({ "ip": "192.0.2.150", "interface": interface }),
    )
    .await;
    // IPAM-23: another client holds the address; the reservation is written and says until when.
    let ends = lease_at(&api, prefix, "192.0.2.150", "00005e005399", "active").await;
    let reply = reserve(&api, &id, &json!({ "mac": "02:00:5e:10:00:08" })).await;
    reply.assert_json(200);
    let warnings = reply.body["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["code"], "dhcp.reservation.leased");
    assert_eq!(warnings[0]["requires_ack"], false);
    assert_eq!(warnings[0]["params"]["ip"], "192.0.2.150");
    assert_eq!(warnings[0]["params"]["until"], ends.to_string());
    assert_eq!(
        api.get(&format!("/hosts/{host_id}")).await.body["mode"],
        "reserved"
    );
    // The client's own lease warns of nothing, nor does a probe's mark that names it: the
    // engine gives it the address. An abandoned row that names nobody blocks every client.
    for (ip, chaddr, state, warned) in [
        ("192.0.2.151", "02005e100009", "active", false),
        ("192.0.2.152", "02005e10000a", "abandoned", false),
        ("192.0.2.153", "", "abandoned", true),
    ] {
        lease_at(&api, prefix, ip, chaddr, state).await;
        let reply = api
            .post(
                "/addresses/reserve",
                &json!({ "ip": ip, "new_host": format!("dev{}", &ip[10..]), "mac": format!("02:00:5e:10:00:{}", chaddr.get(10..).unwrap_or("0b")) }),
            )
            .await;
        reply.assert_json(200);
        assert_eq!(
            !reply.body["warnings"]
                .as_array()
                .expect("warnings")
                .is_empty(),
            warned,
            "{ip}"
        );
    }
}

#[tokio::test]
async fn the_value_route_creates_an_address_ipam_does_not_hold() {
    let (api, prefix) = network(true).await;
    let reply = api
        .post(
            "/addresses/reserve",
            &json!({
                "ip": "192.0.2.30",
                "new_host": "laptop01",
                "mac": "02:00:5e:10:00:09",
                "status": "planned"
            }),
        )
        .await;
    reply.assert_json(200);
    assert_eq!(reply.body["address"]["ip"], "192.0.2.30");
    assert_eq!(reply.body["address"]["status"], "planned");
    assert_eq!(reply.body["scope"], prefix.to_string());
    assert_eq!(reply.body["host"]["mode"], "reserved");

    // An address it holds is used as it is.
    let again = api
        .post(
            "/addresses/reserve",
            &json!({ "ip": "192.0.2.30", "mac": "02:00:5e:10:00:09" }),
        )
        .await;
    again.assert_json(200);
    assert_eq!(again.body["address"]["id"], reply.body["address"]["id"]);
    assert_eq!(again.body["unchanged"], true);
}

#[tokio::test]
async fn a_dry_run_answers_the_plan_and_writes_nothing() {
    let (api, _) = network(true).await;
    let id = address(&api, &json!({ "ip": "192.0.2.31" })).await;
    let before = audit_count(&api).await;
    let reply = api
        .post(
            &format!("/addresses/{id}/reserve?dry_run=true"),
            &json!({ "new_host": "nas05", "mac": "02:00:5e:10:00:0a" }),
        )
        .await;
    reply.assert_json(200);
    assert_eq!(reply.body["dry_run"], true);
    assert_eq!(reply.body["revision"], Value::Null);
    assert_eq!(reply.body["host"]["mode"], "reserved");
    assert!(reply.body["plan"].is_object());
    assert_eq!(audit_count(&api).await, before);
    api.get("/hosts?q=nas05").await.assert_no_items();
}

#[tokio::test]
async fn malformed_requests_are_400() {
    let (api, _) = network(true).await;
    let id = address(&api, &json!({ "ip": "192.0.2.32" })).await;
    for body in [
        // An unbound address and no host named.
        json!({ "mac": "02:00:5e:10:00:0b" }),
        // An existing and a new host.
        json!({ "host": super::super::tenancy::testkit::unknown_id(), "new_host": "x01" }),
        // A status that makes no reservation.
        json!({ "new_host": "x01", "mac": "02:00:5e:10:00:0b", "status": "deprecated" }),
        // The address by value on the identifier route.
        json!({ "ip": "192.0.2.33", "new_host": "x01" }),
    ] {
        reserve(&api, &id, &body)
            .await
            .assert_problem(400, "ipam.validation");
    }
    api.post("/addresses/reserve", &json!({ "new_host": "x01" }))
        .await
        .assert_problem(400, "ipam.validation");
}

#[tokio::test]
async fn the_route_asks_for_the_ipam_writes_it_makes_and_nothing_else() {
    let (owner, _) = network(true).await;
    let (host_id, _) = host(&owner, "nas06", "static", &json!({ "name": "lan" })).await;
    let id = address(&owner, &json!({ "ip": "192.0.2.34" })).await;
    let body = json!({ "host": host_id, "mac": "02:00:5e:10:00:0c" });

    // A reader is refused before anything is written.
    let reader = owner.sibling(AppState {
        authorizer: Some(Policy::new(true, false) as Arc<dyn tenko_core::Authorizer>),
        ..AppState::default()
    });
    reserve(&reader, &id, &body)
        .await
        .assert_problem(403, "auth.forbidden");
    assert_eq!(
        owner.get(&format!("/hosts/{host_id}")).await.body["mode"],
        "static"
    );

    // A writer is asked first for what the request names (the address, the host), before
    // anything is read, then exactly for the updates of the host, the interface and the
    // address.
    let policy = Policy::new(true, true);
    let writer = owner.sibling(AppState {
        authorizer: Some(Arc::clone(&policy) as Arc<dyn tenko_core::Authorizer>),
        ..AppState::default()
    });
    reserve(&writer, &id, &body).await.assert_json(200);
    let asked: Vec<(Action, ObjectKind)> = policy
        .asked()
        .iter()
        .filter(|(action, _)| *action != Action::Read)
        .map(|(action, object)| (*action, object.kind))
        .collect();
    assert_eq!(
        asked,
        [
            (Action::Update, ObjectKind::Address),
            (Action::Update, ObjectKind::Host),
            (Action::Update, ObjectKind::Host),
            (Action::Update, ObjectKind::Interface),
            (Action::Update, ObjectKind::Address),
        ]
    );
}

/// T2: both routes and both families save a reservation over a row that keeps the address from
/// its device, and say until when; the page's box is made of the dry run's warning.
#[tokio::test]
async fn t2_both_routes_warn_of_a_row_that_keeps_the_address_from_its_new_device() {
    // In DHCPv6 an abandoned row names the client that declined the address.
    let (leased, abandoned) = ("dhcp.reservation.leased", "ipam.address.abandoned");
    for (net, host, mark) in [
        ("192.0.2.0/24", "192.0.2.", ""),
        ("2001:db8:1::/64", "2001:db8:1::", "00005e005399"),
    ] {
        let api = Api::new();
        let prefix = api.make_prefix(None, net).await;
        add_scope(&api, prefix).await;
        for (n, state, chaddr, code) in [
            (20, "active", "00005e005399", leased),
            (21, "active", "00005e005399", leased),
            (30, "abandoned", mark, abandoned),
            (31, "abandoned", mark, abandoned),
        ] {
            let ip = format!("{host}{n}");
            let mut body =
                json!({ "new_host": format!("dev{n}"), "mac": format!("02:00:5e:10:00:{n}") });
            let mut path = "/addresses/reserve".to_owned();
            if n % 2 == 0 {
                body["ip"] = json!(ip);
            } else {
                let id = address(&api, &json!({ "ip": ip })).await;
                path = format!("/addresses/{id}/reserve");
            }
            let ends = lease_at(&api, prefix, &ip, chaddr, state).await;
            for query in ["?dry_run=true", ""] {
                let reply = api.post(&format!("{path}{query}"), &body).await;
                reply.assert_json(200);
                let warnings = reply.body["warnings"].as_array().expect("warnings");
                let ours = |w: &&Value| w["code"] == leased || w["code"] == abandoned;
                let ours: Vec<_> = warnings.iter().filter(ours).collect();
                assert_eq!(ours.len(), 1, "{ip}{query}: {warnings:?}");
                assert_eq!(ours[0]["code"], code, "{ip}{query}");
                assert_eq!(ours[0]["params"], json!({ "ip": ip, "until": ends }));
                assert_eq!(ours[0]["requires_ack"], false);
            }
        }
    }
}

/// Issues 236 and 249: a second address reserved for one device in one network warns, in the dry
/// run, in the write and when the same request finds it in place.
#[tokio::test]
async fn a_second_address_for_a_device_in_a_network_warns_every_time_it_is_asked_for() {
    let (api, _) = network(true).await;
    let mac = "02:00:5e:10:00:50";
    let first = json!({ "ip": "192.0.2.50", "new_host": "nas50", "mac": mac });
    let first = api.post("/addresses/reserve", &first).await;
    first.assert_json(200);
    assert_eq!(first.body["warnings"], json!([]));
    let second = json!({ "ip": "192.0.2.51", "host": first.body["host"]["id"], "mac": mac });
    for (query, unchanged) in [("?dry_run=true", false), ("", false), ("", true)] {
        let path = format!("/addresses/reserve{query}");
        let reply = api.post(&path, &second).await;
        reply.assert_json(200);
        assert_eq!(reply.body["unchanged"], unchanged, "{path}");
        let warnings = reply.body["warnings"].as_array().expect("warnings");
        let codes: Vec<_> = warnings.iter().map(|w| &w["code"]).collect();
        assert_eq!(codes, ["dhcp.reservation.duplicate"], "{path}: {unchanged}");
    }
}

/// T1 over HTTP: the dry run and the write answer the same 409 with the field, and nothing is
/// written.
#[tokio::test]
async fn t1_an_address_another_device_leases_is_a_409_on_its_field() {
    let (api, prefix) = network(true).await;
    let ends = lease_at(&api, prefix, "192.0.2.40", "00005e005399", "active").await;
    let before = audit_count(&api).await;
    for path in ["/addresses?dry_run=true", "/addresses"] {
        let reply = api.post(path, &json!({ "ip": "192.0.2.40" })).await;
        reply.assert_problem(409, "ipam.address.leased");
        assert_eq!(
            reply.body["params"],
            json!({ "ip": "192.0.2.40", "until": ends })
        );
        assert_eq!(reply.body["errors"][0]["field"], "ip", "{}", reply.body);
    }
    assert_eq!(audit_count(&api).await, before);
}

/// The warnings of a reservation that say the address was another host's.
fn other_host(reply: &Reply) -> Vec<&Value> {
    let warnings = reply.assert_json(200).body["warnings"].as_array();
    (warnings.expect("warnings").iter())
        .filter(|w| w["code"] == "dhcp.reservation.other_host")
        .collect()
}

/// Issue 266: an address that a live host has is taken from it with one warning that names the
/// host, by both routes, for a new host and for one that is there, in the dry run and in the write.
#[tokio::test]
async fn an_address_of_another_host_is_taken_from_it_with_a_warning_that_names_the_host() {
    let (api, _) = network(true).await;
    let mut n = 60;
    for mode in ["static", "dynamic", "unmanaged"] {
        for (by_value, new) in [(false, true), (true, false)] {
            n += 1;
            let (ip, holder) = (format!("192.0.2.{n}"), format!("nas{n}"));
            let (_, interface) = host(&api, &holder, mode, &json!({ "name": "lan" })).await;
            let id = address(&api, &json!({ "ip": ip, "interface": interface })).await;
            let mut body = json!({ "mac": format!("02:00:5e:10:00:{n}") });
            if new {
                body["new_host"] = json!(format!("dev{n}"));
            } else {
                let (there, name) = (json!({ "name": "lan" }), format!("dev{n}"));
                body["host"] = json!(host(&api, &name, "static", &there).await.0);
            }
            let mut path = format!("/addresses/{id}/reserve");
            if by_value {
                body["ip"] = json!(ip);
                path = "/addresses/reserve".to_owned();
            }
            for query in ["?dry_run=true", ""] {
                let case = format!("{mode} {path}{query}");
                let reply = api.post(&format!("{path}{query}"), &body).await;
                let told = other_host(&reply);
                assert_eq!(told.len(), 1, "{case}: {}", reply.body);
                let params = json!({ "ip": ip, "host": holder });
                assert_eq!(told[0]["params"], params, "{case}");
                assert_eq!(told[0]["object"]["id"], id, "{case}");
                assert_eq!(told[0]["requires_ack"], false, "{case}");
                assert_eq!(reply.body["host"]["name"], format!("dev{n}"), "{case}");
            }
            // The reservation is in place, and the address is its host's own.
            if !new {
                let again = api.post(&path, &body).await;
                assert_eq!(again.body["unchanged"], true);
                assert_eq!(other_host(&again), [&Value::Null; 0]);
            }
        }
    }
}

/// Issue 266: a `dynamic` host has its address on a lease, so nobody changes it on the device. The
/// plan warns of the host and of the lease, and the first says only what holds beside the second.
#[tokio::test]
async fn a_dynamic_host_with_its_own_lease_is_warned_of_twice_without_a_contradiction() {
    let (api, prefix) = network(true).await;
    let port = json!({ "name": "lan", "mac": "00:00:5e:00:53:99" });
    let (_, interface) = host(&api, "laptop", "dynamic", &port).await;
    let id = address(&api, &json!({ "ip": "192.0.2.80", "interface": interface })).await;
    lease_at(&api, prefix, "192.0.2.80", "00005e005399", "active").await;
    let new = json!({ "new_host": "dev80", "mac": "02:00:5e:10:00:80" });
    let reply = reserve(&api, &id, &new).await;
    let told = other_host(&reply);
    assert_eq!(told.len(), 1, "{}", reply.body);
    assert_eq!(
        told[0]["message"],
        "192.0.2.80 is taken from host laptop; if the address is set on the device itself, change it there too: until then two devices can have the same address"
    );
    let warnings = reply.body["warnings"].as_array().expect("warnings");
    assert!(
        (warnings.iter()).any(|w| w["code"] == "dhcp.reservation.leased"),
        "{warnings:?}"
    );
}

/// Issue 266: the address of the chosen host itself, of no host and of a deleted one is taken from
/// nobody.
#[tokio::test]
async fn an_address_that_no_other_live_host_has_warns_of_none() {
    let (api, _) = network(true).await;
    let (own, interface) = host(&api, "nas70", "static", &json!({ "name": "lan" })).await;
    let id = address(&api, &json!({ "ip": "192.0.2.70", "interface": interface })).await;
    let same = json!({ "mac": "02:00:5e:10:00:70" });
    let port = json!({ "host": own, "new_interface": "wlan", "mac": "02:00:5e:10:00:71" });
    for body in [same, port] {
        let reply = reserve(&api, &id, &body).await;
        assert_eq!(other_host(&reply), [&Value::Null; 0], "{body}");
        assert_eq!(reply.body["host"]["id"], own);
        assert_eq!(reply.body["unchanged"], false);
    }

    let unbound = address(&api, &json!({ "ip": "192.0.2.72" })).await;
    let new = json!({ "new_host": "dev72", "mac": "02:00:5e:10:00:72" });
    let reply = reserve(&api, &unbound, &new).await;
    assert_eq!(other_host(&reply), [&Value::Null; 0]);

    // IPAM deletes the address with its host. A row that says otherwise names nobody either.
    let (gone, interface) = host(&api, "nas73", "static", &json!({ "name": "lan" })).await;
    let id = address(&api, &json!({ "ip": "192.0.2.73", "interface": interface })).await;
    let gone = gone.parse().expect("an id");
    let view = api.store().read(ReadConsistency::Local).await;
    let row = view.expect("view").get_typed(&HOSTS, &gone).expect("read");
    let (mut row, _) = row.expect("the host");
    let system = Principal::system(SystemComponent::Api);
    row.meta.deleted = Some(Stamp::new(Timestamp::now(), system.clone()));
    let mut batch = WriteBatch::new(system, Timestamp::now());
    batch.put_typed(&HOSTS, &gone, &row).expect("the host");
    api.store().propose(batch).await.expect("commit");
    let new = json!({ "new_host": "dev73", "mac": "02:00:5e:10:00:73" });
    let reply = reserve(&api, &id, &new).await;
    assert_eq!(other_host(&reply), [&Value::Null; 0]);
}
