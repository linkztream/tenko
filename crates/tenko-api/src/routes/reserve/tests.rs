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

/// Two hosts with an interface each, for the tests of what the caller expects.
async fn two_ports(api: &Api) -> [String; 2] {
    let mut ports = [(); 2].map(|()| String::new());
    for (port, name) in ports.iter_mut().zip(["nas90", "nas91"]) {
        *port = host(api, name, "static", &json!({ "name": "lan" })).await.1;
    }
    ports
}

/// The request for `ip`, by the identifier of the address or by its value.
fn request(ip: &str, id: Option<&str>, body: &Value) -> (String, Value) {
    let mut body = body.clone();
    let Some(id) = id else {
        body["ip"] = json!(ip);
        return ("/addresses/reserve".to_owned(), body);
    };
    (format!("/addresses/{id}/reserve"), body)
}

/// The refusal of a plan that no longer holds: it names no object, by no parameter either.
fn assert_stale(reply: &Reply, case: &str) {
    assert_eq!(
        reply.body["code"], "ipam.plan.stale",
        "{case}: {}",
        reply.body
    );
    reply.assert_problem(409, "ipam.plan.stale");
    let params = &reply.body["params"];
    assert!(params.is_null() || *params == json!({}), "{case}: {params}");
    let detail = reply.body["detail"].as_str().expect("a detail");
    for mark in ["nas9", "00005e", "0003"] {
        assert!(!detail.contains(mark), "{case}: {detail}");
    }
}

/// The warnings of an answer without the objects, since each request plans its own new ones.
fn told(reply: &Reply) -> Vec<(Value, Value)> {
    let warnings = reply.assert_json(200).body["warnings"].as_array();
    (warnings.expect("warnings").iter())
        .map(|w| (w["code"].clone(), w["params"].clone()))
        .collect()
}

/// What the caller saw is compared with what is there, in the dry run and in the write, by both
/// routes and for both families: every state of the address (on no interface, on one, on another)
/// and of its lease (none, one client's, another's), each seen as every one of them. Only what is
/// as it was seen goes through, and it answers as a request that names nothing.
#[tokio::test]
async fn a_reservation_holds_for_the_interface_and_the_client_that_the_caller_saw() {
    for (net, base, tag) in [
        ("192.0.2.0/24", "192.0.2.", ""),
        ("2001:db8:1::/64", "2001:db8:1::", "00030001"),
    ] {
        let api = Api::new();
        let prefix = api.make_prefix(None, net).await;
        add_scope(&api, prefix).await;
        let [one, two] = two_ports(&api).await;
        let ports = [None, Some(one), Some(two)];
        let clients = [None, Some("00005e005398"), Some("00005e005399")];
        let states = || {
            ports
                .iter()
                .flat_map(|on| clients.map(|client| (on, client)))
        };
        let mut n = 10;
        for by_value in [false, true] {
            for (on, client) in states() {
                n += 1;
                let ip = format!("{base}{n}");
                let id = address(&api, &json!({ "ip": ip, "interface": on })).await;
                if let Some(client) = client {
                    lease_at(&api, prefix, &ip, client, "active").await;
                }
                let new =
                    json!({ "new_host": format!("dev{n}"), "mac": format!("02:00:5e:10:00:{n}") });
                let (path, mut body) = request(&ip, (!by_value).then_some(&id), &new);
                let dry = format!("{path}?dry_run=true");
                let plain = api.post(&dry, &body).await;
                plain.assert_json(200);
                let before = audit_count(&api).await;
                let expect = |on: &Option<String>, client: Option<&str>| json!({ "interface": on, "leased_to": client.map(|c| format!("{tag}{c}")) });
                for seen in states().filter(|seen| *seen != (on, client)) {
                    let case =
                        format!("{ip} by value {by_value}: {on:?} {client:?} seen as {seen:?}");
                    body["expect"] = expect(seen.0, seen.1);
                    for path in [&dry, &path] {
                        assert_stale(&api.post(path, &body).await, &case);
                    }
                }
                assert_eq!(audit_count(&api).await, before, "{ip}");
                body["expect"] = expect(on, client);
                let reply = api.post(&dry, &body).await;
                assert_eq!(told(&reply), told(&plain), "{ip}");
                let reply = api.post(&path, &body).await;
                assert_eq!(told(&reply), told(&plain), "{ip}");
                assert_eq!(reply.body["host"]["name"], format!("dev{n}"));
                assert_eq!(audit_count(&api).await, before + 1, "{ip}");
                // The record says what the yes was given for.
                let record = audit(&api).await.pop().expect("a record");
                let said = record.draft.details.context.get("expect");
                let said: Value = serde_json::from_str(said.expect("the state")).expect("JSON");
                assert_eq!(said, body["expect"], "{ip}");
            }
        }
    }
}

/// The row of an address keeps its identifier and its interface when it gets another address: a yes
/// for the one does not reserve the other. By the value nothing is there any longer.
#[tokio::test]
async fn a_yes_for_an_address_does_not_reserve_the_one_that_its_row_has_now() {
    for (net, was, now) in [
        ("192.0.2.0/24", "192.0.2.20", "192.0.2.50"),
        ("2001:db8:1::/64", "2001:db8:1::20", "2001:db8:1::50"),
    ] {
        let api = Api::new();
        let prefix = api.make_prefix(None, net).await;
        add_scope(&api, prefix).await;
        let [port, _] = two_ports(&api).await;
        let id = address(&api, &json!({ "ip": was, "interface": port })).await;
        let new = json!({
            "new_host": "dev20", "mac": "02:00:5e:10:00:20",
            "expect": { "address": was, "interface": port, "leased_to": null }
        });
        for id in [Some(id.as_str()), None] {
            let (path, body) = request(was, id, &new);
            let dry = api.post(&format!("{path}?dry_run=true"), &body).await;
            dry.assert_json(200);
        }
        let moved = json!({ "ip": now });
        let moved = api.patch(&format!("/addresses/{id}"), None, &moved).await;
        moved.assert_json(200);
        for id in [Some(id.as_str()), None] {
            let (path, body) = request(was, id, &new);
            for query in ["?dry_run=true", ""] {
                let path = format!("{path}{query}");
                assert_stale(&api.post(&path, &body).await, &path);
            }
        }
        // Who sees the new address may reserve it.
        let (path, mut body) = request(now, Some(&id), &new);
        body["expect"]["address"] = json!(now);
        let reply = api.post(&path, &body).await;
        assert_eq!(reply.assert_json(200).body["address"]["ip"], now);
    }
}

/// The address went to a reserved host, or lost its interface when the request names no host:
/// what the caller saw is gone, and that is the answer, not the refusal of the plan it would be.
#[tokio::test]
async fn an_address_that_moved_is_refused_as_stale_before_anything_else() {
    let (api, _) = network(true).await;
    let [was, _] = two_ports(&api).await;
    let port = json!({ "name": "lan", "mac": "02:00:5e:10:00:90" });
    let (_, taken) = host(&api, "tv90", "reserved", &port).await;
    let new = json!({ "new_host": "dev90", "mac": "02:00:5e:10:00:91" });
    let own = json!({ "mac": "02:00:5e:10:00:92" });
    for (n, (now, body, without)) in [
        (json!(taken), new, (409, "dhcp.reservation.conflict")),
        (Value::Null, own, (400, "ipam.validation")),
    ]
    .into_iter()
    .enumerate()
    {
        let ip = format!("192.0.2.9{n}");
        let id = address(&api, &json!({ "ip": ip, "interface": now })).await;
        for id in [Some(id.as_str()), None] {
            let (path, mut body) = request(&ip, id, &body);
            for query in ["?dry_run=true", ""] {
                let path = format!("{path}{query}");
                let plain = api.post(&path, &body).await;
                plain.assert_problem(without.0, without.1);
                let mut body = body.clone();
                body["expect"] = json!({ "interface": was });
                assert_stale(&api.post(&path, &body).await, &path);
            }
            body["expect"] = json!({ "interface": now });
            let still = api.post(&path, &body).await;
            still.assert_problem(without.0, without.1);
        }
    }
}

/// A renewal by the same client is no change, whatever it says beside its identifier. A lease that
/// ended, that was declined or whose row is gone is one, and so is another client with the same
/// hardware address, and a device that answered at an address that nobody had on lease.
#[tokio::test]
async fn a_renewed_lease_is_no_change_and_an_ended_one_is() {
    let (api, prefix) = network(true).await;
    let mut n = 10;
    // Each case: the client identifier and the state of the row now; whether the yes still holds.
    // The caller saw the lease of the client identifier `ff01`, or of the MAC address alone, an
    // address that no lease held, or an abandoned one, which no client has.
    for (seen, id, state, holds) in [
        (json!("ff01"), Some("ff01"), "active", true),
        (json!("ff01"), Some("ff02"), "active", false),
        (json!("ff01"), None, "active", false),
        (json!("ff01"), Some("ff01"), "expired", false),
        (json!("ff01"), Some("ff01"), "released", false),
        (json!("ff01"), Some("ff01"), "abandoned", false),
        (json!("ff01"), None, "gone", false),
        (json!("00005e005399"), None, "active", true),
        (json!("00005e005399"), Some("ff01"), "active", false),
        (json!("00005e005399"), None, "abandoned", false),
        (Value::Null, None, "abandoned", false),
        (Value::Null, None, "expired", true),
        (json!(""), None, "abandoned", true),
        (json!(""), None, "active", false),
        (json!(""), None, "gone", false),
    ] {
        for by_value in [false, true] {
            n += 1;
            let ip = format!("192.0.2.{n}");
            let at = address(&api, &json!({ "ip": ip })).await;
            lease_at(&api, prefix, &ip, "00005e005399", "active").await;
            let addr: std::net::Ipv4Addr = ip.parse().expect("an address");
            let view = api.store().read(ReadConsistency::Local).await;
            let view = view.expect("view");
            let rows = view.scan_typed(&LEASES, KeyRange::all(), usize::MAX, false);
            let mut rows = rows.expect("leases").into_iter().map(|(_, row, _)| row);
            let row = rows.find(|row| row.addr == addr).expect("the lease");
            let mut row = serde_json::to_value(row).expect("a row");
            row["client"]["client_id"] = json!(id);
            row["state"] = json!(if state == "gone" { "free" } else { state });
            row["cltt"] = json!(Timestamp::now());
            row["hostname"] = json!("renewed");
            let row: Lease = serde_json::from_value(row).expect("a lease");
            let system = Principal::system(SystemComponent::Dhcp);
            let mut batch = WriteBatch::new(system, Timestamp::now());
            if state == "gone" {
                batch.delete_typed(&LEASES, &(row.vrf, row.addr));
            } else {
                batch
                    .put_typed(&LEASES, &(row.vrf, row.addr), &row)
                    .expect("a row");
            }
            api.store().propose(batch).await.expect("commit");

            let new = json!({
                "new_host": format!("dev{n}"), "mac": format!("02:00:5e:10:00:{n}"),
                "expect": { "leased_to": seen }
            });
            let (path, body) = request(&ip, (!by_value).then_some(&at), &new);
            let case = format!("{seen} is {id:?} {state}");
            for query in ["?dry_run=true", ""] {
                let reply = api.post(&format!("{path}{query}"), &body).await;
                if holds {
                    assert_eq!(reply.status, 200, "{case}: {}", reply.body);
                } else {
                    assert_stale(&reply, &case);
                }
            }
        }
    }
}

/// The same for DHCPv6: the lease ends with the state of its row, and comes back with it. The row of
/// an abandoned address still names the client that declined it, which does not have it.
#[tokio::test]
async fn a_dhcpv6_lease_that_ended_is_a_change_until_the_client_has_it_again() {
    let api = Api::new();
    let prefix = api.make_prefix(None, "2001:db8:1::/64").await;
    add_scope(&api, prefix).await;
    let ip = "2001:db8:1::20";
    let mut body = json!({
        "ip": ip, "new_host": "dev20", "mac": "02:00:5e:10:00:20"
    });
    let client = json!("0003000100005e005399");
    for (state, now) in [
        ("active", client.clone()),
        ("expired", Value::Null),
        ("released", Value::Null),
        ("abandoned", json!("")),
        ("active", client.clone()),
    ] {
        lease_at(&api, prefix, ip, "00005e005399", state).await;
        for seen in [client.clone(), Value::Null, json!("")] {
            body["expect"] = json!({ "leased_to": seen });
            let reply = api.post("/addresses/reserve?dry_run=true", &body).await;
            if seen == now {
                reply.assert_json(200);
            } else {
                assert_stale(&reply, &format!("{state} seen as {seen}"));
            }
        }
    }
}

/// An address that IPAM did not hold when the caller looked: the yes is for a new one, so a row
/// that came since refuses it, on an interface or on none. A row that was there is no surprise.
#[tokio::test]
async fn a_yes_to_a_new_address_takes_no_row_that_came_since() {
    let (api, _) = network(true).await;
    let [port, _] = two_ports(&api).await;
    let path = "/addresses/reserve";
    let none = json!({ "address": null, "interface": null, "leased_to": null });
    for (n, on) in [(20, None), (21, Some(&port))] {
        let ip = format!("192.0.2.{n}");
        let mut body = json!({
            "ip": ip, "new_host": format!("dev{n}"), "mac": format!("02:00:5e:10:00:{n}"), "expect": none
        });
        let dry = api.post(&format!("{path}?dry_run=true"), &body).await;
        dry.assert_json(200);
        address(&api, &json!({ "ip": ip, "interface": on })).await;
        for query in ["?dry_run=true", ""] {
            let path = format!("{path}{query}");
            assert_stale(&api.post(&path, &body).await, &path);
        }
        body["expect"]["interface"] = json!(on);
        assert_stale(&api.post(path, &body).await, path);
        body["expect"]["address"] = json!(ip);
        api.post(path, &body).await.assert_json(200);
    }
    let body = json!({
        "ip": "192.0.2.22", "new_host": "dev22", "mac": "02:00:5e:10:00:22", "expect": none
    });
    let reply = api.post(path, &body).await;
    reply.assert_json(200);
    assert_eq!(reply.body["address"]["ip"], "192.0.2.22");
}

/// A request that expects nothing answers as before, and so does what it leaves out; a member that
/// Tenko does not know is refused, so that no yes is taken to hold for it.
#[tokio::test]
async fn what_the_caller_does_not_say_is_not_compared() {
    let (api, prefix) = network(true).await;
    let [port, other] = two_ports(&api).await;
    let id = address(&api, &json!({ "ip": "192.0.2.30", "interface": port })).await;
    lease_at(&api, prefix, "192.0.2.30", "00005e005399", "active").await;
    let new = json!({ "new_host": "dev30", "mac": "02:00:5e:10:00:30" });
    let path = format!("/addresses/{id}/reserve?dry_run=true");
    let plain = api.post(&path, &new).await;
    plain.assert_json(200);
    for expect in [
        Value::Null,
        json!({}),
        json!({ "interface": port }),
        json!({ "address": "192.0.2.30" }),
        json!({ "leased_to": "00:00:5e:00:53:99" }),
    ] {
        let mut body = new.clone();
        body["expect"] = expect;
        let reply = api.post(&path, &body).await;
        assert_eq!(
            reply.assert_json(200).body["warnings"],
            plain.body["warnings"],
            "{body}"
        );
    }
    let mut body = new.clone();
    body["expect"] = json!({ "interface": port, "lease": null });
    let reply = api.post(&path, &body).await;
    reply.assert_problem(400, "sys.invalid_request");
    // One fact that holds does not carry another that does not.
    for expect in [
        json!({ "interface": other, "leased_to": "00005e005399" }),
        json!({ "interface": port, "leased_to": null }),
        json!({ "address": null, "interface": port }),
    ] {
        body["expect"] = expect;
        assert_stale(&api.post(&path, &body).await, &body.to_string());
    }
}

// ----- a reserved address is given to another host after a yes (issue 270) ---------------------

/// Both families: the network, and what its addresses begin with.
const NETS: [(&str, &str); 2] = [
    ("192.0.2.0/24", "192.0.2."),
    ("2001:db8:1::/64", "2001:db8:1::"),
];

/// A network with a scope and `nas90`, which has the address `20` reserved for the device `…90`.
/// With them the host, its interface and the address, whose row has everything a person writes.
async fn reserved_at_20(net: &str, base: &str) -> (Api, PrefixId, [String; 3]) {
    let api = Api::new();
    let prefix = api.make_prefix(None, net).await;
    add_scope(&api, prefix).await;
    let owner = json!({ "key": "owner", "kind": { "type": "text" }, "applies_to": ["address"] });
    let owner = json!([{ "op": "create_custom_field", "args": owner }]);
    api.run(serde_json::from_value(owner).expect("a command"))
        .await;
    let port = json!({ "name": "lan", "mac": "00:00:5e:00:53:90" });
    let (old, on) = host(&api, "nas90", "reserved", &port).await;
    let row = json!({
        "ip": format!("{base}20"), "interface": on, "dns_name": "files.example.test",
        "description": "the file server", "tags": ["infra"],
        "custom": { "owner": { "type": "text", "value": "ops" } }
    });
    let id = address(&api, &row).await;
    (api, prefix, [old, on, id])
}

/// Sends `body` by the identifier and by the value, as a dry run and as a write: `check` judges each
/// answer, and nothing is written.
async fn refused(api: &Api, ip: &str, id: &str, body: &Value, check: impl Fn(&Reply, &str)) {
    let before = audit_count(api).await;
    for id in [Some(id), None] {
        let (path, body) = request(ip, id, body);
        for query in ["?dry_run=true", ""] {
            let path = format!("{path}{query}");
            check(
                &api.post(&path, &body).await,
                &format!("{path} {}", body["expect"]),
            );
        }
    }
    assert_eq!(audit_count(api).await, before, "{body}");
}

/// What the last audit record says that the caller expected, as it was written.
async fn recorded(api: &Api) -> String {
    let record = audit(api).await.pop().expect("a record");
    assert_eq!(record.draft.action.as_str(), "ipam.address.reserve");
    let said = record.draft.details.context.get("expect");
    said.expect("what the caller expected").clone()
}

/// The row of the address moves as it is to the new host, in one batch with one record that holds
/// the yes. The old host keeps its mode, its interface and its other address. The plan warns of the
/// old host and of the lease of its device, and asks for no acknowledgment of the host.
#[tokio::test]
async fn a_yes_that_names_the_reserved_host_gives_its_address_to_another_one() {
    for (net, base) in NETS {
        for (by_value, new) in [(false, true), (true, false)] {
            let (api, prefix, [old, on, id]) = reserved_at_20(net, base).await;
            let ip = format!("{base}20");
            let kept = json!({ "ip": format!("{base}21"), "interface": on });
            let kept = address(&api, &kept).await;
            lease_at(&api, prefix, &ip, "00005e005390", "active").await;
            let mut body = json!({
                "mac": "00:00:5e:00:53:91", "expect": { "reserved_for": old }
            });
            if new {
                body["new_host"] = json!("nas91");
            } else {
                let there = json!({ "name": "lan" });
                body["host"] = json!(host(&api, "nas91", "static", &there).await.0);
                let tag = if base.contains(':') { "00030001" } else { "" };
                let client = format!("{tag}00005e005390");
                body["expect"] = json!({
                    "address": ip, "interface": on, "leased_to": client, "reserved_for": old
                });
            }
            let (path, body) = request(&ip, (!by_value).then_some(&id), &body);
            let row = format!("/addresses/{id}");
            let was = api.get(&row).await.body;
            let others = [
                format!("/hosts/{old}"),
                format!("/interfaces/{on}"),
                format!("/addresses/{kept}"),
            ];
            let mut before = Vec::new();
            for path in &others {
                before.push(api.get(path).await.body);
            }
            let records = audit_count(&api).await;

            let check = |reply: &Reply, case: &str| {
                let told = other_host(reply);
                assert_eq!(told.len(), 1, "{case}: {}", reply.body);
                let params = json!({ "ip": ip, "host": "nas90" });
                assert_eq!(told[0]["params"], params, "{case}");
                assert_eq!(told[0]["requires_ack"], false, "{case}");
                let warnings = reply.body["warnings"].as_array().expect("warnings");
                // IPAM warns beside them of every reserved host that has no DUID for IPv6.
                let missing = Some("ipam.host.reservation_identifier");
                let mut codes: Vec<_> = warnings.iter().map(|w| w["code"].as_str()).collect();
                codes.retain(|code| *code != missing);
                codes.sort_unstable();
                let both = ["dhcp.reservation.leased", "dhcp.reservation.other_host"];
                assert_eq!(codes, both.map(Some), "{case}");
                assert_eq!(reply.body["host"]["name"], "nas91", "{case}");
                assert_eq!(reply.body["host"]["mode"], "reserved", "{case}");
            };
            let dry = api.post(&format!("{path}?dry_run=true"), &body).await;
            check(&dry, &format!("dry run {body}"));
            assert_eq!(audit_count(&api).await, records);
            assert_eq!(api.get(&row).await.body, was);

            let reply = api.post(&path, &body).await;
            check(&reply, &format!("write {body}"));
            let revision = &reply.body["revision"];
            for object in ["host", "interface", "address"] {
                let meta = &reply.body[object]["meta"];
                assert_eq!(meta["revision"], *revision, "{object}");
            }
            assert_eq!(audit_count(&api).await, records + 1);
            let said: Value = serde_json::from_str(&recorded(&api).await).expect("JSON");
            assert_eq!(said, body["expect"]);

            // The row is the same one on another interface.
            let mut now = api.get(&row).await.body;
            assert_eq!(now["interface"], reply.body["interface"]["id"]);
            assert_ne!(now["interface"], was["interface"]);
            now["interface"] = was["interface"].clone();
            for stamp in ["revision", "updated"] {
                now["meta"][stamp] = was["meta"][stamp].clone();
            }
            assert_eq!(now, was);
            for (path, before) in others.iter().zip(&before) {
                assert_eq!(api.get(path).await.body, *before, "{path}");
            }
        }
    }
}

/// Of two administrators the second is refused, and so is the first one's request when it comes
/// again. So is a yes to take the address from a host that is not a reserved one any longer, or that
/// does not have the address. An address that was deleted answers by its identifier as before.
#[tokio::test]
async fn a_yes_to_take_an_address_from_a_host_that_has_it_no_longer_is_stale() {
    for (net, base) in NETS {
        let ip = format!("{base}20");
        let yes = |name: &str, old: &str| {
            json!({
                "new_host": name, "mac": "00:00:5e:00:53:91", "expect": { "reserved_for": old }
            })
        };
        let (api, _, [old, _, id]) = reserved_at_20(net, base).await;
        let first = yes("nas91", &old);
        let (path, sent) = request(&ip, Some(&id), &first);
        api.post(&path, &sent).await.assert_json(200);
        for again in [first, yes("nas92", &old)] {
            refused(&api, &ip, &id, &again, assert_stale).await;
        }

        let (api, _, [old, _, id]) = reserved_at_20(net, base).await;
        let mode = json!({ "mode": "static" });
        let mode = api.patch(&format!("/hosts/{old}"), None, &mode).await;
        mode.assert_json(200);
        refused(&api, &ip, &id, &yes("nas91", &old), assert_stale).await;

        let (api, _, [old, _, id]) = reserved_at_20(net, base).await;
        let row = format!("/addresses/{id}");
        let off = api.patch(&row, None, &json!({ "interface": null })).await;
        off.assert_json(200);
        refused(&api, &ip, &id, &yes("nas91", &old), assert_stale).await;
        // Without a host the request means the one of the address, which has none now.
        let mut own = yes("nas91", &old);
        own.as_object_mut().expect("a body").remove("new_host");
        refused(&api, &ip, &id, &own, assert_stale).await;

        api.delete(&row, None).await.assert_json(200);
        let gone = |reply: &Reply, case: &str| {
            if case.contains(&id) {
                reply.assert_problem(409, "ipam.object_deleted");
            } else {
                assert_stale(reply, case);
            }
        };
        refused(&api, &ip, &id, &yes("nas91", &old), gone).await;
    }
}

/// A caller who saw no reservation is told that the address changed, and not whose reservation it is:
/// for a new host, and also when the reserved host is the one that the request names.
#[tokio::test]
async fn a_yes_that_saw_no_reserved_host_is_stale_where_one_has_the_address() {
    for (net, base) in NETS {
        let (api, _, [old, _, id]) = reserved_at_20(net, base).await;
        for who in [json!({ "new_host": "nas91" }), json!({ "host": old })] {
            let mut body = who;
            body["mac"] = json!("00:00:5e:00:53:91");
            body["expect"] = json!({ "reserved_for": null });
            refused(&api, &format!("{base}20"), &id, &body, assert_stale).await;
        }
    }
}

/// Where no reserved host has the address, a caller who says so is answered as one who says nothing:
/// for an address that IPAM does not hold, one on no interface and one of a host of another mode.
/// The record holds what was said, and nothing of what was not.
#[tokio::test]
async fn a_yes_that_saw_no_reserved_host_holds_where_none_has_the_address() {
    for (net, base) in NETS {
        let api = Api::new();
        let prefix = api.make_prefix(None, net).await;
        add_scope(&api, prefix).await;
        let port = json!({ "name": "lan" });
        let (_, on) = host(&api, "nas90", "static", &port).await;
        let mut n = 20;
        for (held, on) in [(false, None), (true, None), (true, Some(&on))] {
            for by_value in [true, false] {
                for (expect, said) in [
                    (json!({ "reserved_for": null }), r#"{"reserved_for":null}"#),
                    (json!({ "leased_to": null }), r#"{"leased_to":null}"#),
                ] {
                    if !held && !by_value {
                        continue;
                    }
                    n += 1;
                    let (ip, mut id) = (format!("{base}{n}"), None);
                    if held {
                        id = Some(address(&api, &json!({ "ip": ip, "interface": on })).await);
                    }
                    let new = json!({
                        "new_host": format!("dev{n}"), "mac": format!("00:00:5e:00:53:{n}")
                    });
                    let (path, mut body) = request(&ip, id.as_deref().filter(|_| !by_value), &new);
                    let dry = format!("{path}?dry_run=true");
                    let plain = api.post(&dry, &body).await;
                    body["expect"] = expect;
                    for path in [&dry, &path] {
                        let reply = api.post(path, &body).await;
                        assert_eq!(told(&reply), told(&plain), "{path} {body}");
                    }
                    assert_eq!(recorded(&api).await, said, "{path} {body}");
                }
            }
        }
    }
}

/// A host's own reservation, named by the caller, is no other host's: the request is answered as one
/// that does not name it, when it changes the device and when the reservation is in place.
#[tokio::test]
async fn a_host_that_has_the_address_reserved_itself_is_answered_as_before() {
    for (net, base) in NETS {
        for by_value in [false, true] {
            let (api, _, [own, _, id]) = reserved_at_20(net, base).await;
            let ip = format!("{base}20");
            for (mac, unchanged) in [("00:00:5e:00:53:90", true), ("00:00:5e:00:53:91", false)] {
                let plain = json!({ "host": own, "mac": mac });
                let (path, mut body) = request(&ip, (!by_value).then_some(&id), &plain);
                let dry = format!("{path}?dry_run=true");
                let plain = api.post(&dry, &body).await;
                body["expect"] = json!({ "reserved_for": own });
                for path in [&dry, &path] {
                    let reply = api.post(path, &body).await;
                    assert_eq!(told(&reply), told(&plain), "{path} {body}");
                    assert_eq!(other_host(&reply), [&Value::Null; 0], "{path} {body}");
                    assert_eq!(reply.body["unchanged"], unchanged, "{path} {body}");
                }
            }
        }
    }
}

/// The yes covers the address and not the device: when another reserved host presents the same client
/// identity in the network, a third one or the old host at its other address, the request is refused
/// for that client.
#[tokio::test]
async fn a_yes_gives_no_address_to_a_device_that_is_reserved_on_another_host() {
    for (net, base) in NETS {
        for third in [true, false] {
            let (api, _, [old, on, id]) = reserved_at_20(net, base).await;
            let (mut holder, mut at, mut mac) = (old.clone(), on, "00:00:5e:00:53:90");
            if third {
                mac = "00:00:5e:00:53:91";
                let port = json!({ "name": "lan", "mac": mac });
                (holder, at) = host(&api, "nas92", "reserved", &port).await;
            }
            address(&api, &json!({ "ip": format!("{base}21"), "interface": at })).await;
            let body = json!({
                "new_host": "nas91", "mac": mac, "expect": { "reserved_for": old }
            });
            let conflict = |reply: &Reply, case: &str| {
                reply.assert_problem(409, "dhcp.reservation.conflict");
                let params = &reply.body["params"];
                let hosts = params["hosts"].as_str().expect("the hosts");
                assert!(params["client"].is_string(), "{case}: {params}");
                assert!(hosts.contains(&holder), "{case}: {params}");
            };
            refused(&api, &format!("{base}20"), &id, &body, conflict).await;
        }
    }
}
