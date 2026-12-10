//! Compatibility of the data-directory format (OPS-23): this binary opens the data
//! directories of every earlier format and finds their objects.
//!
//! `tests/fixtures/datadir/v<N>/` holds a small data directory written by the binary whose
//! format is N: the closed store (`store/`), the key-encryption key of the fixture
//! (`fixture-kek.hex`, a key made for this fixture that protects nothing else) and
//! `expected.json`, the objects the test must find. The fixture of a format is written once,
//! by the release that introduces the format, and never changed afterwards; later binaries
//! migrate it at start. Regenerate the fixture of the current format with
//!
//! ```text
//! TENKO_REGENERATE_FIXTURES=1 cargo test -p tenko --test upgrade_compat
//! ```
//!
//! and review the diff: the redb files differ at every generation (time stamps,
//! identifiers), the objects in `expected.json` must not. Documentation data only
//! (RFC 5737, RFC 3849, RFC 7042, `.test` names).
//!
//! A directory that this binary has migrated must also be refused by a binary of the
//! previous format: after each migrated start the test runs the preflight of the previous
//! format's registry on the migrated store and expects `upgrade.format_newer`, so that an
//! older binary cannot be started on the directory by mistake.

mod serve_support;

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use serve_support::{Node, api::Api, run_tenko, wait_for_setup_token};
use tenko::upgrade::{
    datadir::{UpgradeError, preflight},
    migrations::{INITIAL, MIGRATIONS, Registry},
};

/// The directory of the fixtures.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("datadir")
}

/// The format this binary writes.
fn binary_format() -> u64 {
    let outcome = run_tenko(&["upgrade", "format"], &[]);
    outcome.assert_code(0);
    outcome.stdout.trim().parse().expect("a format number")
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create");
    for entry in fs::read_dir(from).expect("list") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// The objects the fixture holds, written by the generator and asserted by the test.
fn objects(api: &Api) -> Value {
    let mut prefixes: Vec<String> = api
        .list_all("/prefixes")
        .iter()
        .map(|item| item["cidr"].as_str().expect("cidr").to_owned())
        .collect();
    prefixes.sort();
    let mut addresses: Vec<String> = api
        .list_all("/addresses")
        .iter()
        .map(|item| item["ip"].as_str().expect("ip").to_owned())
        .collect();
    addresses.sort();
    let mut hosts: Vec<String> = api
        .list_all("/hosts")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect();
    hosts.sort();
    let mut vlans: Vec<u64> = api
        .list_all("/vlans")
        .iter()
        .map(|item| item["vid"].as_u64().expect("vid"))
        .collect();
    vlans.sort_unstable();
    let mut objects = json!({
        "prefixes": prefixes,
        "addresses": addresses,
        "hosts": hosts,
        "vlans": vlans,
    });
    // From format 8 on: the DNS zones, by name, with whether each is served.
    let listed = api.list_all("/dns/zones");
    let zones: Vec<Value> = listed
        .iter()
        .map(|zone| json!([zone["name"], zone["served"]]))
        .collect();
    if !zones.is_empty() {
        objects["zones"] = json!(zones);
    }
    // From format 10 on: the zone scopes that receive IPAM names, with their mapping.
    let mut published = Vec::new();
    for zone in &listed {
        for scope in zone["scopes"].as_array().into_iter().flatten() {
            if !scope["publish"].is_null() {
                published.push(json!([zone["name"], scope["name"], scope["publish"]]));
            }
        }
    }
    if !published.is_empty() {
        objects["published"] = json!(published);
    }
    // From format 11 on: the interfaces that keep Windows' key, with the key.
    let mut marked = Vec::new();
    for host in api.list_all("/hosts") {
        let path = format!("/hosts/{}/interfaces", host["id"].as_str().expect("an id"));
        for interface in api.list_all(&path) {
            if !interface["windows_key"].is_null() {
                marked.push(json!([
                    host["name"],
                    interface["name"],
                    interface["windows_key"]
                ]));
            }
        }
    }
    if !marked.is_empty() {
        marked.sort_by_key(ToString::to_string);
        objects["marked"] = json!(marked);
    }
    objects
}

/// A node that runs the DNS role too (the zone routes), on a loopback port.
fn dns_node() -> Node {
    let port = tenko_core::testing::free_port().release();
    Node::new()
        .with_args(&["--roles", "controller,dns"])
        .with_config(&format!(
            "[dns]
listen = [\"127.0.0.1:{port}\"]
workers = 1
"
        ))
}

/// The configuration that opens the closed store `store_dir` of a stopped node.
fn closed_store(store_dir: &Path) -> tenko_store::raft::RaftStoreConfig {
    let node = fs::read_to_string(store_dir.join(tenko_store::raft::NODE_ID_FILE))
        .expect("the node id")
        .trim()
        .parse()
        .expect("a node id");
    let mut config = tenko_store::raft::RaftStoreConfig::new(store_dir);
    config.node_id = tenko_core::NodeId(node);
    config.fsync_probe_samples = 0;
    config
}

/// The reserved host of the fixture from format 11 on, whose interface keeps Windows' key.
const MARKED_HOST: &str = "imported01";
/// Its key, hexadecimal: a client identifier of RFC 7042 documentation octets without its
/// type octet.
const MARKED_KEY: &str = "00005e005301";

/// Writes [`MARKED_HOST`] into the closed store `store_dir` as a mirror does: through the
/// IPAM service, which a request cannot reach with a Windows key.
fn marked_interface(store_dir: &Path) {
    use std::collections::{BTreeMap, BTreeSet};
    let host = tenko_ipam::command::HostInput {
        id: None,
        tenant: None,
        name: MARKED_HOST.parse().expect("a host name"),
        mode: Some(tenko_core::ipam::AssignmentMode::Reserved),
        lock: None,
        site: None,
        interfaces: vec![tenko_ipam::command::InterfaceInput {
            id: None,
            host: None,
            name: "eth0".to_owned(),
            mac: None,
            duid: None,
            client_id: None,
            windows_key: Some(tenko_core::serde_util::HexBytes(
                tenko_core::serde_util::from_hex(MARKED_KEY).expect("hex"),
            )),
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }],
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    };
    tokio::runtime::Runtime::new()
        .expect("a runtime")
        .block_on(async {
            let store = std::sync::Arc::new(
                tenko_store::raft::RaftStore::open(closed_store(store_dir))
                    .await
                    .expect("open the store"),
            );
            let ipam = tenko_ipam::IpamService::with_direct_jobs(
                store.clone() as std::sync::Arc<dyn tenko_store::Store>
            )
            .expect("the IPAM service");
            let cx = tenko_core::RequestCtx::system(tenko_core::SystemComponent::Connector);
            ipam.execute(
                &[tenko_ipam::IpamCommand::CreateHost(host)],
                &cx,
                &tenko_ipam::PlanOptions::default(),
            )
            .await
            .expect("the marked host");
            drop(ipam);
            store.shutdown().await.expect("close the store");
        });
}

/// The zone of the fixture from format 8 on: the plan's domain zone, unserved.
const UNSERVED_ZONE: &str = "corp.example.test";

/// Writes [`UNSERVED_ZONE`] into the closed store `store_dir` as a takeover run's create does:
/// an unserved secondary of the plan's PDC emulator, stamped with a delegated session.
fn unserved_zone(store_dir: &Path) {
    use tenko_core::dns::{
        DnsName, PrimaryServer, SecondarySource, SerialPolicy, SoaDefaults, TransferPolicy,
        UpdatePolicy, ZoneKind,
    };
    let name = |text: &str| DnsName::new(text).expect("a name");
    let config = closed_store(store_dir);
    let run = tenko_core::Principal::User {
        id: tenko_core::UserId::generate(),
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Password,
        delegation: Some(tenko_core::DelegationId::generate()),
    };
    let zone = tenko_dns::zone::NewZone {
        name: name(UNSERVED_ZONE),
        kind: ZoneKind::Secondary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::default(),
        soa: SoaDefaults::new(
            name("tenko.corp.example.test"),
            name("hostmaster.corp.example.test"),
        ),
        name_servers: Vec::new(),
        transfer: TransferPolicy::default(),
        update: UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: Some(SecondarySource {
            primaries: vec![PrimaryServer {
                address: "192.0.2.11".parse().expect("an address"),
                port: 53,
                key: None,
                xot: false,
                tls_name: None,
            }],
        }),
        description: None,
        reverse_of: None,
        catalog: false,
    };
    tokio::runtime::Runtime::new()
        .expect("a runtime")
        .block_on(async {
            let store = std::sync::Arc::new(
                tenko_store::raft::RaftStore::open(config)
                    .await
                    .expect("open the store"),
            );
            let zones = tenko_dns::zone::ZoneService::with_direct_jobs(
                store.clone(),
                None,
                tenko_dns::zone::ZoneConfig::default(),
            );
            let cx = tenko_core::RequestCtx::new(run);
            let written = zones.create_unserved(&cx, zone).await.expect("the zone");
            assert!(!written.zone.served);
            store.shutdown().await.expect("close the store");
        });
}

/// The names in the IPAM name index of the closed store `store_dir`, sorted.
fn indexed_names(store_dir: &Path) -> Vec<String> {
    use tenko_store::ReadViewExt as _;
    let config = closed_store(store_dir);
    tokio::runtime::Runtime::new()
        .expect("a runtime")
        .block_on(async {
            let store = tenko_store::raft::RaftStore::open(config)
                .await
                .expect("open the store");
            let view = tenko_store::Store::read(&store, tenko_store::ReadConsistency::Local)
                .await
                .expect("a view");
            let mut names: Vec<String> = view
                .scan_typed(
                    &tenko_ipam::tables::ADDRESS_NAMES,
                    tenko_store::KeyRange::all(),
                    usize::MAX,
                    false,
                )
                .expect("the name index")
                .into_iter()
                .map(|((name, _), (), _)| name.to_string())
                .collect();
            drop(view);
            store.shutdown().await.expect("close the store");
            names.sort();
            names
        })
}

/// Writes the objects of the fixture through the API.
fn populate(api: &Api) {
    let vlan = api
        .post("/vlans", &json!({ "vid": 42, "name": "office" }))
        .expect(201);
    let vlan_id = vlan["item"]["id"].as_str().expect("a VLAN id").to_owned();
    let office = api
        .post(
            "/prefixes",
            &json!({ "cidr": "192.0.2.0/24", "description": "office", "vlan": vlan_id }),
        )
        .expect(201);
    let office_id = office["item"]["id"].as_str().expect("an id").to_owned();
    api.post(
        "/prefixes",
        &json!({ "cidr": "198.51.100.0/24", "description": "lab" }),
    )
    .expect(201);
    api.post(
        "/prefixes",
        &json!({ "cidr": "2001:db8:42::/48", "description": "office v6" }),
    )
    .expect(201);
    let host = api
        .post(
            "/hosts",
            &json!({
                "name": "printer01",
                "mode": "static",
                "interfaces": [{ "name": "eth0", "mac": "00-00-5E-00-53-2A" }],
            }),
        )
        .expect(201);
    let host_id = host["item"]["id"].as_str().expect("an id").to_owned();
    let interface = api.get(&format!("/hosts/{host_id}/interfaces")).expect(200)["items"][0]["id"]
        .as_str()
        .expect("an interface")
        .to_owned();
    api.post(
        &format!("/prefixes/{office_id}/next-free-address"),
        &json!({ "interface": interface, "dns_name": "printer01.example.test" }),
    )
    .expect(201);
    // From format 10 on: a primary zone whose scope `inside` receives every IPAM name.
    let zone = api
        .post(
            "/dns/zones",
            &json!({
                "name": MAPPED_ZONE,
                "kind": "primary",
                "soa": { "mname": "ns1.mapped.example.test", "rname": "hostmaster.mapped.example.test" },
                "name_servers": ["ns1.mapped.example.test"],
                "scopes": [{ "name": "inside" }],
            }),
        )
        .expect(201);
    let zone_id = zone["id"].as_str().expect("a zone id");
    api.put(
        &format!("/dns/zones/{zone_id}/scopes/inside/publish"),
        &json!({ "kind": "all" }),
    )
    .expect(200);
}

/// Waits for the reconciler's round that the leader starts right after the start: it
/// creates the reverse zones of the managed prefixes (docs/dns.md, reverse zones per
/// prefix), so a listing before it ends finds fewer zones than one after. A run on demand
/// never overlaps the leader's, so once it answers that round's zones are there; being a full
/// run itself, it creates any that round has not yet.
fn settle(api: &Api, format: u64) {
    let run = api
        .post_unkeyed("/proposals/reconcile", &json!({}))
        .expect(200);
    assert!(
        run["dns"].is_object() && run["dns"]["failures"].is_null(),
        "the reconcile run on format {format}: {run}"
    );
}

/// The primary zone of the fixture from format 10 on, with a mapped scope.
const MAPPED_ZONE: &str = "mapped.example.test";

/// Writes `fixtures/datadir/v<format>/` with the running binary.
fn regenerate(format: u64) {
    let target = fixtures().join(format!("v{format}"));
    // No integration listener, so no integration certificate and its key; the controller's
    // internal CA is made at every start, as in every fixture since format 2.
    let mut node = dns_node().with_config("[integrations]\nlisten = []");
    let mut server = node.start();
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    populate(&api);
    settle(&api, format);
    let mut expected = json!({
        "format": format,
        "written_by": serve_support::VERSION,
        "admin": serve_support::ADMIN,
        "password": serve_support::PASSWORD,
        "objects": objects(&api),
    });
    server.stop().assert_code(0);
    unserved_zone(&node.data_dir().join("store"));
    let zones = expected["objects"]["zones"]
        .as_array_mut()
        .expect("the zones");
    zones.push(json!([UNSERVED_ZONE, false]));
    zones.sort_by_key(|zone| zone[0].as_str().map(str::to_owned));
    marked_interface(&node.data_dir().join("store"));
    let hosts = expected["objects"]["hosts"]
        .as_array_mut()
        .expect("the hosts");
    hosts.push(json!(MARKED_HOST));
    hosts.sort_by_key(ToString::to_string);
    expected["objects"]["marked"] = json!([[MARKED_HOST, "eth0", MARKED_KEY]]);
    let _ = fs::remove_dir_all(&target);
    copy_dir(&node.data_dir().join("store"), &target.join("store"));
    // The fixture stays in the repository for good: only the pages in use.
    tenko_store::format::compact_closed_store(&target.join("store")).expect("compact the fixture");
    let key = fs::read(node.kek_path()).expect("the key file");
    let hex: String = if key.len() == 32 {
        key.iter().fold(String::new(), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        })
    } else {
        String::from_utf8(key)
            .expect("a text key")
            .trim()
            .to_owned()
    };
    fs::write(target.join("fixture-kek.hex"), format!("{hex}\n")).expect("write the key");
    fs::write(
        target.join("expected.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&expected).expect("JSON")
        ),
    )
    .expect("write expected.json");
}

/// The format numbers that have a fixture, oldest first.
fn fixture_formats() -> Vec<u64> {
    let mut formats: Vec<u64> = fs::read_dir(fixtures())
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().to_str()?.strip_prefix('v')?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    formats.sort_unstable();
    formats
}

#[test]
fn every_earlier_format_opens_with_its_objects() {
    let current = binary_format();
    if std::env::var("TENKO_REGENERATE_FIXTURES").is_ok_and(|value| value == "1") {
        regenerate(current);
    }
    let formats = fixture_formats();
    assert!(
        formats.contains(&1),
        "the fixture of format 1 is missing; regenerate it"
    );
    assert!(
        formats.contains(&current),
        "format {current} has no fixture: every format adds one (docs/upgrades.md)"
    );
    let size: u64 = formats
        .iter()
        .map(|format| dir_size(&fixtures().join(format!("v{format}"))))
        .sum();
    // WP7.0: 8 MiB since format 4, 10 MiB since format 9 (formats 1 to 8 held 7.86 MiB). A
    // fixture written before format 7 holds about 1.2 MiB, its redb files keeping most of
    // their pre-allocated megabyte (docs/upgrades.md section 4.5); from format 7 on the
    // generator compacts the files and a fixture holds about 0.4 MiB.
    assert!(size < 10 * 1024 * 1024, "the fixtures grew to {size} bytes");
    for format in formats.iter().filter(|format| **format >= 7) {
        let one = dir_size(&fixtures().join(format!("v{format}")));
        assert!(
            one < 512 * 1024,
            "the fixture of format {format} holds {one} bytes"
        );
    }
    let migrated: Vec<u64> = formats
        .into_iter()
        .filter(|format| opens(*format, current))
        .collect();
    assert!(
        migrated.contains(&1),
        "this binary migrates the fixture of format 1; migrated: {migrated:?}"
    );
}

/// The password of the administrator in the fixtures of formats 1 to 6, which were written
/// when a PIN was allowed for an administrator; a later fixture names its password in
/// `expected.json`.
const FIXTURE_PASSWORD: &str = "739153";

fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .map(|entry| {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    dir_size(&entry.path())
                } else {
                    entry.metadata().map_or(0, |metadata| metadata.len())
                }
            })
            .sum()
    })
}

/// Opens a copy of the fixture of `format` with this binary and finds its objects. Returns
/// whether the start migrated the copy.
fn opens(format: u64, current: u64) -> bool {
    let fixture = fixtures().join(format!("v{format}"));
    let expected: Value =
        serde_json::from_slice(&fs::read(fixture.join("expected.json")).expect("expected.json"))
            .expect("JSON");
    assert_eq!(expected["format"], format);
    let mut node = dns_node();
    copy_dir(&fixture.join("store"), &node.data_dir().join("store"));
    let key = fs::read_to_string(fixture.join("fixture-kek.hex")).expect("the fixture key");
    fs::write(node.kek_path(), key.trim()).expect("write the key");

    // The dry run of the check agrees with what the start then does.
    let check = run_tenko(
        &[
            "upgrade",
            "check",
            "--data-dir",
            node.data_dir().to_str().expect("UTF-8"),
            "--json",
        ],
        &[],
    );
    let verdict = if format == current {
        "current"
    } else {
        "migration_needed"
    };
    assert_eq!(check.json()["verdict"], verdict, "{}", check.diagnostics());

    let mut server = node.start();
    let mut api = Api::new(&node);
    if let Some(password) = expected["password"].as_str() {
        api.login_password_with(password);
    } else {
        api.login_password_with(FIXTURE_PASSWORD);
        // The stored administrator has a PIN, which the administrator rule no longer allows:
        // the account must change it before anything else is open to it.
        api.post_unkeyed(
            "/auth/password",
            &json!({ "current_password": FIXTURE_PASSWORD, "new_password": serve_support::PASSWORD }),
        )
        .expect(200);
    }
    settle(&api, format);
    assert_eq!(
        objects(&api),
        expected["objects"],
        "the objects of format {format}"
    );
    let status = api.get("/system/updates").ok();
    assert_eq!(status["format"], current);
    let mut named: Vec<String> = api
        .list_all("/addresses")
        .iter()
        .filter_map(|item| Some(item["dns_name"].as_str()?.to_owned()))
        .collect();
    named.sort();
    let outcome = server.stop();
    outcome.assert_code(0);
    // From format 9 on every named address has its row in the name index.
    assert_eq!(
        indexed_names(&node.data_dir().join("store")),
        named,
        "the name index after opening format {format}"
    );
    let migrated = format != current;
    if migrated {
        outcome.assert_stderr_contains(&format!("migrated from format {format}"));
        assert!(
            node.data_dir().join("upgrade-backups").is_dir(),
            "the start copied the store before migrating"
        );
    }
    let marker =
        fs::read_to_string(node.data_dir().join("store").join("format")).expect("the marker");
    assert!(
        marker.starts_with(&format!("tenko-data-format {current}\n")),
        "{marker}"
    );
    if migrated {
        assert_previous_binary_refuses(
            &node.data_dir().join("store"),
            u32::try_from(current).expect("a small format number"),
        );
    }
    migrated
}

/// The registry of the binary of format `current - 1`: the migrations up to that format.
fn previous_registry(current: u32) -> Registry<'static> {
    let previous = current - 1;
    let count = usize::try_from(previous - INITIAL).expect("a small format number");
    Registry {
        current: previous,
        migrations: &MIGRATIONS[..count],
    }
}

/// A binary of format `current - 1` reads the marker of the migrated store directory and
/// refuses it with `upgrade.format_newer`, naming both formats, before it opens a file.
fn assert_previous_binary_refuses(store_dir: &Path, current: u32) {
    let previous = current - 1;
    let rule = format!("a binary of format {previous} refuses the migrated directory");
    let error = preflight(store_dir, previous_registry(current)).expect_err(&rule);
    assert_eq!(error.code(), "upgrade.format_newer", "{rule}: {error}");
    assert!(
        matches!(
            error,
            UpgradeError::Newer { found, supported }
                if found == current && supported == previous
        ),
        "{rule}, with format {current} found and {previous} supported: {error:?}"
    );
}
