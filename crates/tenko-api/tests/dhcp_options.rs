//! The DHCP option catalog, custom definitions, option sets and the effective options of a
//! client through the router.

mod dhcp_support;

use dhcp_support::{App, MISSING, Reply, send};
use serde_json::{Value, json};

#[tokio::test]
async fn the_catalog_lists_the_built_in_and_the_server_managed_codes() {
    let app = App::new();
    let catalog = app.get("/dhcp/option-catalog").await;
    catalog.assert_status(200);
    let entries = catalog.body.as_array().expect("entries");
    let find = |code: u64| {
        entries
            .iter()
            .find(|entry| entry["code"] == code)
            .unwrap_or_else(|| panic!("code {code}"))
    };
    assert_eq!(find(6)["name"], "domain-name-servers");
    assert_eq!(find(6)["kind"], "ipv4_address");
    assert_eq!(find(6)["array"], true);
    assert_eq!(find(6)["server_managed"], false);
    assert_eq!(find(51)["server_managed"], true);
    // WP9.4: the DHCPv4 catalog, then the DHCPv6 one, each by code.
    let keys: Vec<(u8, u64)> = entries
        .iter()
        .map(|e| {
            (
                u8::from(e["space"] == "dhcp6"),
                e["code"].as_u64().expect("code"),
            )
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted);
    assert!(keys.iter().any(|(space, code)| *space == 1 && *code == 23));
}

#[tokio::test]
async fn a_definition_is_created_changed_and_deleted_unless_used() {
    let app = App::new();
    let created = app
        .send(
            "POST",
            "/dhcp/option-defs",
            Some(json!({ "code": 224, "name": "site-flag", "kind": "u16" })),
        )
        .await;
    created.assert_status(201);
    assert_eq!(created.body["space"], "dhcp4");
    assert_eq!(created.body["used_by"], 0);
    let id = created.text("id");
    app.send(
        "POST",
        "/dhcp/option-defs",
        Some(json!({ "code": 224, "name": "other", "kind": "u8" })),
    )
    .await
    .assert_problem(409, "dhcp.option_def.exists");
    app.send(
        "POST",
        "/dhcp/option-defs",
        Some(json!({ "code": 6, "name": "dns", "kind": "ipv4_address", "array": true })),
    )
    .await
    .assert_problem(409, "dhcp.option.code_reserved");
    app.send(
        "POST",
        "/dhcp/option-defs",
        Some(json!({ "code": 225, "name": "bad", "kind": "string", "array": true })),
    )
    .await
    .assert_problem(400, "dhcp.option.invalid");
    // A vendor space carries its vendor class.
    app.send(
        "POST",
        "/dhcp/option-defs",
        Some(json!({ "space": "acme", "code": 1, "name": "acme-server", "kind": "ipv4_address", "vendor_class": "ACME" })),
    )
    .await
    .assert_status(201);
    assert_eq!(app.get("/dhcp/option-defs").await.items().len(), 2);

    let path = format!("/dhcp/option-defs/{id}");
    app.send_with(
        "PUT",
        "/dhcp/option-sets/server",
        Some(json!({ "values": [{ "code": 224, "typed": { "unsigned": [80] } }] })),
        &[],
    )
    .await
    .assert_status(200);
    assert_eq!(app.get(&path).await.body["used_by"], 1);
    app.send("PATCH", &path, Some(json!({ "kind": "u32" })))
        .await
        .assert_problem(409, "dhcp.option_def.in_use");
    app.send("PATCH", &path, Some(json!({ "description": "a flag" })))
        .await
        .assert_status(200);
    app.send("DELETE", &path, None)
        .await
        .assert_problem(409, "dhcp.option_def.in_use");
    app.send("DELETE", "/dhcp/option-sets/server", None)
        .await
        .assert_status(204);
    app.send("DELETE", &path, None).await.assert_status(204);
    app.get(&path)
        .await
        .assert_problem(404, "dhcp.option_def.not_found");
    assert_eq!(
        app.audit_actions().await,
        [
            "dhcp.option.def_create",
            "dhcp.option.def_create",
            "dhcp.option.set",
            "dhcp.option.def_update",
            "dhcp.option.set",
            "dhcp.option.def_delete",
        ]
    );
}

#[tokio::test]
async fn option_sets_take_wire_and_typed_values_checked_against_their_type() {
    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    let path = format!("/dhcp/option-sets/scope:{prefix}");
    let empty = app.get(&path).await;
    empty.assert_status(200);
    assert_eq!(empty.etag(), "0");
    assert_eq!(empty.body["values"], json!([]));
    let set = app
        .send_with(
            "PUT",
            &path,
            Some(json!({ "values": [
                { "code": 3, "typed": { "ipv4": { "values": ["192.0.2.1"] } } },
                { "code": 6, "data": "c0000235c0000236" },
                { "code": 15, "typed": { "text": "example.test" } },
                { "code": 119, "typed": { "names": ["example.test", "lab.example.test"] } },
            ] })),
            &[("if-match", "\"0\"")],
        )
        .await;
    set.assert_status(200);
    assert_eq!(set.body["level"], "scope");
    assert_eq!(set.body["path"], format!("scope:{prefix}"));
    let values = set.body["values"].as_array().expect("values");
    assert_eq!(values[0]["data"], "c0000201");
    assert_eq!(values[1]["name"], "domain-name-servers");
    assert_eq!(
        values[1]["typed"],
        json!({ "ipv4": { "values": ["192.0.2.53", "192.0.2.54"] } })
    );
    assert_eq!(values[2]["typed"], json!({ "text": "example.test" }));
    let etag = set.etag();
    assert_eq!(app.get(&path).await.etag(), etag);

    for (body, status, code) in [
        (
            json!({ "values": [{ "code": 51, "data": "00000e10" }] }),
            409,
            "dhcp.option.code_reserved",
        ),
        (
            json!({ "values": [{ "code": 230, "data": "01" }] }),
            400,
            "dhcp.option.unknown",
        ),
        (
            json!({ "values": [{ "code": 3, "data": "c00002" }] }),
            400,
            "dhcp.option.invalid",
        ),
        (
            json!({ "values": [{ "code": 3 }] }),
            400,
            "dhcp.option.invalid",
        ),
        (
            json!({ "values": [{ "code": 26, "typed": { "unsigned": [70000] } }] }),
            400,
            "dhcp.option.invalid",
        ),
        (
            json!({ "values": [{ "code": 3, "data": "c0000201" }, { "code": 3, "data": "c0000202" }] }),
            400,
            "dhcp.option.invalid",
        ),
    ] {
        app.send("PUT", &path, Some(body))
            .await
            .assert_problem(status, code);
    }
    app.send_with(
        "PUT",
        &path,
        Some(json!({ "values": [] })),
        &[("if-match", "\"1\"")],
    )
    .await
    .assert_problem(412, "sys.store.precondition_failed");
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/scope:{MISSING}"),
        Some(json!({ "values": [] })),
    )
    .await
    .assert_problem(404, "dhcp.scope.not_found");
    app.get(&format!("/dhcp/option-sets/policy:{MISSING}"))
        .await
        .assert_problem(404, "dhcp.policy.not_found");

    app.send("PUT", "/dhcp/option-sets/server", Some(json!({ "values": [{ "code": 42, "typed": { "ipv4": { "values": ["192.0.2.123"] } } }] })))
        .await
        .assert_status(200);
    let all = app.get("/dhcp/option-sets").await;
    assert_eq!(all.items().len(), 2);
    assert_eq!(all.items()[0]["path"], "server");
    let scopes = app.get("/dhcp/option-sets?level=scope").await;
    assert_eq!(scopes.items().len(), 1);
    app.send("DELETE", &path, None).await.assert_status(204);
    app.send("DELETE", &path, None).await.assert_status(204);
    assert_eq!(app.get(&path).await.body["values"], json!([]));
}

#[tokio::test]
async fn the_effective_options_merge_the_levels_and_the_reservation() {
    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    app.range(&prefix, "192.0.2.100", "192.0.2.199", "dhcp_pool")
        .await;
    let reserved = app.host("printer", "reserved", Some(1), "192.0.2.20").await;
    let dns = |last: u8| json!({ "code": 6, "typed": { "ipv4": { "values": [format!("192.0.2.{last}")] } } });
    app.send(
        "PUT",
        "/dhcp/option-sets/server",
        Some(json!({ "values": [dns(53), { "code": 42, "data": "c000027b" }] })),
    )
    .await
    .assert_status(200);
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/scope:{prefix}"),
        Some(json!({ "values": [{ "code": 3, "data": "c0000201" }, dns(54)] })),
    )
    .await
    .assert_status(200);
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/host:{reserved}"),
        Some(json!({ "values": [dns(55)] })),
    )
    .await
    .assert_status(200);

    let path = format!("/dhcp/scopes/{prefix}/effective-options");
    let printer = app.get(&format!("{path}?mac=00:00:5e:00:53:01")).await;
    printer.assert_status(200);
    assert_eq!(printer.body["reservation"], reserved.as_str());
    let options = printer.body["options"].as_array().expect("options");
    let summary: Vec<(u64, String)> = options
        .iter()
        .map(|o| {
            (
                o["value"]["code"].as_u64().expect("code"),
                o["level"].as_str().expect("level").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (6, "host".to_owned()),
            (42, "server".to_owned()),
            (3, "scope".to_owned())
        ]
    );
    assert_eq!(
        options[0]["typed"],
        json!({ "ipv4": { "values": ["192.0.2.55"] } })
    );
    assert_eq!(options[0]["name"], "domain-name-servers");
    assert_eq!(options[0]["owner"], json!({ "host": reserved }));

    let stranger = app.get(&format!("{path}?mac=00:00:5e:00:53:77")).await;
    stranger.assert_status(200);
    assert_eq!(stranger.body["reservation"], Value::Null);
    assert_eq!(stranger.body["options"][0]["level"], "scope");
    assert_eq!(stranger.body["policies"], json!([]));
    app.get(&format!("{path}?client_id=zz"))
        .await
        .assert_problem(400, "sys.invalid_query");
    app.get(&format!("/dhcp/scopes/{MISSING}/effective-options"))
        .await
        .assert_problem(404, "dhcp.scope.not_found");
}

// WP8.6: the architecture and the host name reach the matcher of the effective view.
#[tokio::test]
async fn the_effective_options_take_the_architecture_and_the_host_name() {
    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    let uefi = app
        .send(
            "POST",
            "/dhcp/classes",
            Some(json!({ "name": "uefi", "matches": [{ "architecture": { "code": 7 } }] })),
        )
        .await;
    uefi.assert_status(201);
    let laptops = app
        .send(
            "POST",
            "/dhcp/classes",
            Some(json!({
                "name": "laptops",
                "matches": [{ "host_name": { "value": "laptop", "prefix": true } }],
            })),
        )
        .await;
    laptops.assert_status(201);
    let policy = app
        .send(
            "POST",
            "/dhcp/policies",
            Some(json!({
                "name": "uefi-boot",
                "scope": prefix,
                "condition": { "join": "or", "terms": [{ "class": uefi.text("id") }] },
            })),
        )
        .await;
    policy.assert_status(201);
    let policy_id = policy.text("id");
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/policy:{policy_id}"),
        Some(json!({ "values": [{ "code": 67, "typed": { "text": "ipxe.efi" } }] })),
    )
    .await
    .assert_status(200);

    let path = format!("/dhcp/scopes/{prefix}/effective-options?mac=00:00:5e:00:53:01");
    let firmware = app
        .get(&format!("{path}&architecture=7&host_name=laptop-7"))
        .await;
    firmware.assert_status(200);
    assert_eq!(firmware.body["policies"], json!([policy_id]));
    let classes = firmware.body["classes"].as_array().expect("classes");
    assert!(classes.contains(&json!(uefi.text("id"))), "{classes:?}");
    assert!(classes.contains(&json!(laptops.text("id"))), "{classes:?}");
    let boot = firmware.body["options"]
        .as_array()
        .expect("options")
        .iter()
        .find(|o| o["value"]["code"] == 67)
        .expect("option 67");
    assert_eq!(boot["level"], "policy");

    let bios = app.get(&format!("{path}&architecture=0")).await;
    bios.assert_status(200);
    assert_eq!(bios.body["policies"], json!([]));
    app.get(&format!("{path}&architecture=70000"))
        .await
        .assert_problem(400, "sys.invalid_query");
}

/// Option 43 of the OFFER the engine gives a DISCOVER through the relay 192.0.2.1 from the
/// client with vendor class `class` that asks for option 43, on the image built from the
/// store as the role builds it.
async fn offered_43(app: &App, class: &[u8]) -> Option<Vec<u8>> {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tenko_dhcp::{
        allocator::SingleNode,
        guard::{DhcpProfile, Guard},
        lease::MemLeaseTable,
        v4::{
            BOOTREQUEST, Message, MessageBuilder, MessageType, code,
            engine::{
                self, Action, Context, EngineSettings, HashedAllocator, ListenMode, OfferTable,
                Received, Scratch,
            },
        },
    };
    let view = app.config.view(None).await.expect("a view");
    let data = tenko_dhcp::config::load::data(view.as_ref(), false).expect("the rows");
    let image = tenko_dhcp::config::image::build(&data).image;
    let relay = Ipv4Addr::new(192, 0, 2, 1);
    let mut buf = [0u8; 576];
    let mut request = MessageBuilder::new(&mut buf, 576).expect("a builder");
    request
        .op(BOOTREQUEST)
        .htype(1)
        .hlen(6)
        .hops(1)
        .xid(0x5e00_5301)
        .giaddr(relay);
    request
        .chaddr(&[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01])
        .expect("chaddr");
    request.message_type(MessageType::Discover).expect("53");
    request
        .option(code::VENDOR_CLASS_IDENTIFIER, class)
        .expect("60");
    request
        .option(code::PARAMETER_REQUEST_LIST, &[1, 3, 43])
        .expect("55");
    let len = request.finish().expect("finish");
    let guard = Guard::new(DhcpProfile::Lab);
    let (leases, offers, settings) = (
        MemLeaseTable::default(),
        OfferTable::with_capacity(16),
        EngineSettings::default(),
    );
    let ctx = Context {
        image: &image,
        leases: &leases,
        offers: &offers,
        ownership: &SingleNode,
        allocator: &HashedAllocator,
        settings: &settings,
        guard: &guard,
        accepting: true,
        now: "2026-12-17T12:00:00Z".parse().expect("time"),
    };
    let mut scratch = Scratch::new();
    let answer = engine::handle(
        &ctx,
        &Received {
            bytes: &buf[..len],
            source: SocketAddrV4::new(relay, 67),
            local: Ipv4Addr::new(192, 0, 2, 10),
            mode: ListenMode::Relay,
        },
        &mut scratch,
    );
    let Action::Reply { len, .. } = answer.action else {
        panic!("an offer, not {:?}", answer.action);
    };
    Message::parse(&scratch.reply[..len])
        .expect("the offer parses")
        .option(code::VENDOR_SPECIFIC)
        .expect("43")
        .map(<[u8]>::to_vec)
}

/// The codes of the vendor space `space` in an effective view.
fn vendor_codes(body: &Value, space: &str) -> Vec<u64> {
    body["options"]
        .as_array()
        .expect("options")
        .iter()
        .filter(|o| o["value"]["space"] == space)
        .map(|o| o["value"]["code"].as_u64().expect("code"))
        .collect()
}

#[tokio::test]
async fn a_vendor_space_reaches_the_packet_of_its_vendor_class_only() {
    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    app.range(&prefix, "192.0.2.100", "192.0.2.199", "dhcp_pool")
        .await;
    for (code, kind) in [(241, "ipv4_address"), (242, "binary")] {
        app.send(
            "POST",
            "/dhcp/option-defs",
            Some(json!({ "space": "cisco-ap", "code": code, "name": format!("wlc-{code}"), "kind": kind, "array": code == 241, "vendor_class": "Cisco AP c3700" })),
        )
        .await
        .assert_status(201);
    }
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/scope:{prefix}"),
        Some(json!({ "values": [
            { "code": 3, "data": "c0000201" },
            { "space": "cisco-ap", "code": 241, "typed": { "ipv4": { "values": ["192.0.2.40"] } } },
        ] })),
    )
    .await
    .assert_status(200);

    let path = format!("/dhcp/scopes/{prefix}/effective-options?mac=00:00:5e:00:53:01");
    let ap = app
        .get(&format!("{path}&vendor_class=Cisco%20AP%20c3700"))
        .await;
    ap.assert_status(200);
    assert_eq!(vendor_codes(&ap.body, "cisco-ap"), [241]);
    assert_eq!(
        offered_43(&app, b"Cisco AP c3700").await,
        Some(vec![241, 4, 192, 0, 2, 40])
    );
    for class in ["MSFT%205.0", "Cisco%20AP"] {
        let other = app.get(&format!("{path}&vendor_class={class}")).await;
        other.assert_status(200);
        assert_eq!(vendor_codes(&other.body, "cisco-ap"), Vec::<u64>::new());
    }
    let none = app.get(&path).await;
    assert_eq!(vendor_codes(&none.body, "cisco-ap"), Vec::<u64>::new());
    assert_eq!(offered_43(&app, b"MSFT 5.0").await, None);

    // A raw option 43 at the server is less specific than the scope's space: the access
    // point keeps the space, another client gets the raw option.
    app.send(
        "PUT",
        "/dhcp/option-sets/server",
        Some(json!({ "values": [{ "code": 43, "data": "01020304" }] })),
    )
    .await
    .assert_status(200);
    let ap = app
        .get(&format!("{path}&vendor_class=Cisco%20AP%20c3700"))
        .await;
    assert_eq!(vendor_codes(&ap.body, "cisco-ap"), [241]);
    assert_eq!(
        offered_43(&app, b"Cisco AP c3700").await,
        Some(vec![241, 4, 192, 0, 2, 40])
    );
    assert_eq!(offered_43(&app, b"MSFT 5.0").await, Some(vec![1, 2, 3, 4]));
}

/// Defines `cisco-ap` codes 241 (addresses) and 242 (binary) for `Cisco AP c3700`.
async fn cisco_space(app: &App) {
    for (code, kind) in [(241, "ipv4_address"), (242, "binary")] {
        app.send(
            "POST",
            "/dhcp/option-defs",
            Some(json!({ "space": "cisco-ap", "code": code, "name": format!("wlc-{code}"), "kind": kind, "array": code == 241, "vendor_class": "Cisco AP c3700" })),
        )
        .await
        .assert_status(201);
    }
}

async fn put_set(app: &App, owner: &str, values: Value) -> Reply {
    app.send(
        "PUT",
        &format!("/dhcp/option-sets/{owner}"),
        Some(json!({ "values": values })),
    )
    .await
}

/// The owner levels of option 43 and of the `cisco-ap` codes in the effective view of an
/// access point.
async fn view_43(app: &App, prefix: &str) -> Vec<(String, u64, String)> {
    let path = format!(
        "/dhcp/scopes/{prefix}/effective-options?mac=00:00:5e:00:53:01&vendor_class=Cisco%20AP%20c3700"
    );
    let view = app.get(&path).await;
    view.assert_status(200);
    view.body["options"]
        .as_array()
        .expect("options")
        .iter()
        .filter(|o| o["value"]["space"] == "cisco-ap" || o["value"]["code"] == 43)
        .map(|o| {
            (
                o["value"]["space"].as_str().expect("space").to_owned(),
                o["value"]["code"].as_u64().expect("code"),
                o["level"].as_str().expect("level").to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_more_specific_level_wins_between_a_raw_option_43_and_a_vendor_space() {
    let app = App::new();
    let link = app
        .send(
            "POST",
            "/dhcp/shared-networks",
            Some(json!({ "name": "office-link" })),
        )
        .await;
    link.assert_status(201);
    let link = link.text("id");
    let prefix = app.prefix("192.0.2.0/24").await;
    app.send(
        "POST",
        "/dhcp/scopes",
        Some(json!({ "prefix": prefix, "shared_network": link })),
    )
    .await
    .assert_status(201);
    let pool = app
        .range(&prefix, "192.0.2.100", "192.0.2.199", "dhcp_pool")
        .await;
    cisco_space(&app).await;
    let at = |code: u64, level: &str| ("cisco-ap".to_owned(), code, level.to_owned());
    let raw = |level: &str| ("dhcp4".to_owned(), 43, level.to_owned());

    // The server's raw option 43 and the shared network's vendor space: the shared network
    // is more specific. A client of another vendor class gets the raw option.
    put_set(&app, "server", json!([{ "code": 43, "data": "01020304" }]))
        .await
        .assert_status(200);
    put_set(
        &app,
        &format!("shared_network:{link}"),
        json!([{ "space": "cisco-ap", "code": 241, "data": "c0000228" }]),
    )
    .await
    .assert_status(200);
    assert_eq!(
        offered_43(&app, b"Cisco AP c3700").await,
        Some(vec![241, 4, 192, 0, 2, 40])
    );
    assert_eq!(offered_43(&app, b"MSFT 5.0").await, Some(vec![1, 2, 3, 4]));
    assert_eq!(view_43(&app, &prefix).await, [at(241, "shared_network")]);

    // The scope's raw option 43 is more specific than the shared network's space, and at
    // the scope's own level a raw option 43 wins over the scope's vendor value.
    put_set(
        &app,
        &format!("scope:{prefix}"),
        json!([
            { "code": 43, "data": "0506" },
            { "space": "cisco-ap", "code": 242, "data": "22" },
        ]),
    )
    .await
    .assert_status(200);
    assert_eq!(offered_43(&app, b"Cisco AP c3700").await, Some(vec![5, 6]));
    assert_eq!(view_43(&app, &prefix).await, [raw("scope")]);

    // The pool's vendor value is more specific than the scope's raw option: the client
    // gets the space, merged per code. The view leaves pools out, as for every option.
    put_set(
        &app,
        &format!("pool:{pool}"),
        json!([{ "space": "cisco-ap", "code": 241, "data": "c0000229" }]),
    )
    .await
    .assert_status(200);
    assert_eq!(
        offered_43(&app, b"Cisco AP c3700").await,
        Some(vec![241, 4, 192, 0, 2, 41, 242, 1, 0x22])
    );
    assert_eq!(view_43(&app, &prefix).await, [raw("scope")]);

    // A raw option 43 on the pool wins at the pool's level.
    put_set(
        &app,
        &format!("pool:{pool}"),
        json!([
            { "space": "cisco-ap", "code": 241, "data": "c0000229" },
            { "code": 43, "data": "09" },
        ]),
    )
    .await
    .assert_status(200);
    assert_eq!(offered_43(&app, b"Cisco AP c3700").await, Some(vec![9]));

    // Without the scope's raw option, the view shows the vendor values the client gets.
    put_set(
        &app,
        &format!("scope:{prefix}"),
        json!([{ "space": "cisco-ap", "code": 242, "data": "22" }]),
    )
    .await
    .assert_status(200);
    put_set(&app, &format!("pool:{pool}"), json!([]))
        .await
        .assert_status(200);
    assert_eq!(
        view_43(&app, &prefix).await,
        [at(241, "shared_network"), at(242, "scope")]
    );
    assert_eq!(
        offered_43(&app, b"Cisco AP c3700").await,
        Some(vec![241, 4, 192, 0, 2, 40, 242, 1, 0x22])
    );
}

#[tokio::test]
async fn a_vendor_value_that_could_never_be_sent_is_refused_at_the_write() {
    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    let v6 = app.scope("2001:db8:1::/64").await;
    cisco_space(&app).await;
    app.send(
        "POST",
        "/dhcp/option-defs",
        Some(json!({ "space": "lone", "code": 1, "name": "lone-1", "kind": "binary" })),
    )
    .await
    .assert_status(201);
    let scope = format!("scope:{prefix}");
    let refused = |reply: &Reply, space: &str, code: u64| {
        reply.assert_problem(400, "dhcp.option.invalid");
        assert_eq!(reply.body["params"]["space"], space, "{:?}", reply.body);
        assert_eq!(reply.body["params"]["code"], code.to_string());
    };
    // Longer than the length octet of a sub-option.
    let long = put_set(
        &app,
        &scope,
        json!([{ "space": "cisco-ap", "code": 242, "data": "11".repeat(256) }]),
    )
    .await;
    refused(&long, "cisco-ap", 242);
    put_set(
        &app,
        &scope,
        json!([{ "space": "cisco-ap", "code": 242, "data": "11".repeat(255) }]),
    )
    .await
    .assert_status(200);
    // A space whose definition names no vendor class.
    refused(
        &put_set(
            &app,
            &scope,
            json!([{ "space": "lone", "code": 1, "data": "01" }]),
        )
        .await,
        "lone",
        1,
    );
    // A DHCPv6 scope sends no vendor space.
    refused(
        &put_set(
            &app,
            &format!("scope:{v6}"),
            json!([{ "space": "cisco-ap", "code": 242, "data": "11" }]),
        )
        .await,
        "cisco-ap",
        242,
    );
    // A second space that would send code 241 to the same vendor class.
    let twin = app
        .send(
            "POST",
            "/dhcp/option-defs",
            Some(json!({ "space": "cisco-twin", "code": 241, "name": "twin", "kind": "binary", "vendor_class": "Cisco AP c3700" })),
        )
        .await;
    twin.assert_problem(400, "dhcp.option.invalid");
    assert_eq!(twin.body["params"]["field"], "vendor_class");
    let other = app
        .send(
            "POST",
            "/dhcp/option-defs",
            Some(json!({ "space": "cisco-twin", "code": 241, "name": "twin", "kind": "binary", "vendor_class": "Cisco AP c9100" })),
        )
        .await;
    other.assert_status(201);
    app.send(
        "PATCH",
        &format!("/dhcp/option-defs/{}", other.text("id")),
        Some(json!({ "vendor_class": "Cisco AP c3700" })),
    )
    .await
    .assert_problem(400, "dhcp.option.invalid");
    // The class of a definition a set uses is not taken away.
    let defs = app.get("/dhcp/option-defs").await.items();
    let used = defs
        .iter()
        .find(|def| def["space"] == "cisco-ap" && def["code"] == 242)
        .expect("242");
    app.send(
        "PATCH",
        &format!("/dhcp/option-defs/{}", used["id"].as_str().expect("id")),
        Some(json!({ "vendor_class": "" })),
    )
    .await
    .assert_problem(409, "dhcp.option_def.in_use");
}

#[tokio::test]
async fn a_stored_value_that_cannot_be_sent_reads_and_its_set_says_which_on_save() {
    use tenko_core::{
        Principal, SystemComponent, Timestamp,
        dhcp::{OptionOwner, OptionSet, OptionSpace, OptionValue, tables},
        ipam::Stamp,
        serde_util::HexBytes,
    };
    use tenko_store::{Store, WriteBatch};

    let app = App::new();
    let prefix = app.scope("192.0.2.0/24").await;
    cisco_space(&app).await;
    let owner = OptionOwner::Scope(prefix.parse().expect("prefix"));
    let now = Timestamp::now();
    let set = OptionSet {
        owner,
        values: vec![
            OptionValue::v4(3, vec![192, 0, 2, 1]),
            OptionValue {
                space: OptionSpace::new("cisco-ap").expect("space"),
                code: 242,
                data: HexBytes(vec![0x11; 300]),
            },
        ],
        updated: Stamp::new(now, Principal::system(SystemComponent::Dhcp)),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    batch
        .put_typed(&tables::OPTION_SETS, &owner, &set)
        .expect("set");
    app.store.propose(batch).await.expect("rows");

    let path = format!("scope:{prefix}");
    let read = app.get(&format!("/dhcp/option-sets/{path}")).await;
    read.assert_status(200);
    // Saved back in wire form, as read.
    let values: Vec<Value> = read.body["values"]
        .as_array()
        .expect("values")
        .iter()
        .map(|value| json!({ "space": value["space"], "code": value["code"], "data": value["data"] }))
        .collect();
    assert_eq!(values.len(), 2);
    let values = json!(values);
    let saved = put_set(&app, &path, values.clone()).await;
    saved.assert_problem(400, "dhcp.option.invalid");
    assert_eq!(saved.body["params"]["space"], "cisco-ap");
    assert_eq!(saved.body["params"]["code"], "242");
    let kept: Vec<Value> = values
        .as_array()
        .expect("values")
        .iter()
        .filter(|value| value["space"] != "cisco-ap")
        .cloned()
        .collect();
    put_set(&app, &path, json!(kept)).await.assert_status(200);
}

#[tokio::test]
async fn a_principal_limited_to_some_networks_keeps_the_ddns_domain_of_a_scope() {
    let app = App::new();
    let limited = app.limited();
    let v4 = app.scope("192.0.2.0/24").await;
    let v6 = app.scope("2001:db8:1::/64").await;
    let path4 = format!("/dhcp/option-sets/scope:{v4}");
    let path6 = format!("/dhcp/option-sets/scope:{v6}");
    let router = json!({ "code": 3, "typed": { "ipv4": { "values": ["192.0.2.1"] } } });
    let domain = |name: &str| json!({ "code": 15, "typed": { "text": name } });
    let search = json!({ "code": 119, "typed": { "names": ["example.test"] } });
    let refused = |reply: &Reply| {
        reply.assert_problem(403, "auth.out_of_scope");
        assert_eq!(reply.body["params"]["action"], "update", "{}", reply.body);
        assert_eq!(reply.body["params"]["kind"], "dhcp_scope", "{}", reply.body);
    };
    // Adding option 15 is refused; the router and the search list (119) pass.
    let put = |values: Value| Some(json!({ "values": values }));
    refused(
        &send(
            &limited,
            "PUT",
            &path4,
            put(json!([router, domain("example.test")])),
            &[],
        )
        .await,
    );
    send(&limited, "PUT", &path4, put(json!([router, search])), &[])
        .await
        .assert_status(200);
    // An administrator sets the domain; sent back unchanged it passes, changed or dropped not.
    app.send("PUT", &path4, put(json!([router, domain("example.test")])))
        .await
        .assert_status(200);
    send(
        &limited,
        "PUT",
        &path4,
        put(json!([router, search, domain("example.test")])),
        &[],
    )
    .await
    .assert_status(200);
    refused(
        &send(
            &limited,
            "PUT",
            &path4,
            put(json!([router, domain("other.test")])),
            &[],
        )
        .await,
    );
    refused(&send(&limited, "PUT", &path4, put(json!([router])), &[]).await);
    refused(&send(&limited, "DELETE", &path4, None, &[]).await);
    let kept = app.get(&path4).await;
    assert!(
        kept.body["values"]
            .as_array()
            .expect("values")
            .iter()
            .any(|value| value["code"] == 15),
        "{}",
        kept.body
    );
    // Option 24 of a DHCPv6 scope is the domain there.
    let list = json!({ "space": "dhcp6", "code": 24, "typed": { "names": ["example.net"] } });
    refused(&send(&limited, "PUT", &path6, put(json!([list])), &[]).await);
    app.send("PUT", &path6, put(json!([list])))
        .await
        .assert_status(200);
    refused(&send(&limited, "DELETE", &path6, None, &[]).await);
    // A set without the domain is cleared.
    app.send("PUT", &path4, put(json!([router])))
        .await
        .assert_status(200);
    send(&limited, "DELETE", &path4, None, &[])
        .await
        .assert_status(204);
}
