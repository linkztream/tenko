//! The roles of a node against the real binary (OPS-01): the file's roles seed the stored
//! set, a change through `PUT /nodes/{id}/roles` makes a supervised server stop with exit
//! status 12 and the next start runs the stored set, an unsupervised server waits for a
//! restart by hand, `--roles` pins the roles, the probe role switched on at runtime is
//! in the system status once the restart applies it, and a kept fence for an older copy of
//! the store keeps the dns and dhcp roles off until a start without it, and so does a local
//! stop beside `tenko.toml`, over `--roles` and over the stored set.
//!
//! The servers run without the variables a service manager passes on (`INVOCATION_ID`,
//! `JOURNAL_STREAM`, `NOTIFY_SOCKET`), so that only `TENKO_SUPERVISED=1` decides whether a
//! server counts as supervised. The dhcp role is the one switched: without `[dhcp] listen`
//! it builds its tables and opens no port.

mod serve_support;

use std::time::Duration;

use serde_json::{Value, json};
use serve_support::{Node, Proc, api::Api, wait_for_setup_token};
use tenko_core::testing::wait_until;

/// How long a supervised server may take to stop by itself after a role change.
const RESTART_TIMEOUT: Duration = Duration::from_secs(60);

/// Starts the node, supervised when `supervised`, with `args` after `serve`.
#[track_caller]
fn start(node: &mut Node, supervised: bool, args: &[&str]) -> Proc {
    node.start_by(|node| {
        node.write_config();
        let mut command = node.serve_command();
        command.args(args);
        for name in [
            "INVOCATION_ID",
            "JOURNAL_STREAM",
            "NOTIFY_SOCKET",
            "TENKO_SUPERVISED",
        ] {
            command.env_remove(name);
        }
        if supervised {
            command.env("TENKO_SUPERVISED", "1");
        }
        Proc::spawn(command)
    })
}

/// The node id of the server, from its status.
fn own_id(api: &Api) -> u64 {
    api.get("/system/status").ok()["node"]["id"]
        .as_u64()
        .expect("node id")
}

/// The roles of the node once its stored set is seeded.
fn seeded(api: &Api, id: u64) -> Value {
    wait_until("the stored roles to be seeded", || {
        let roles = api.get(&format!("/nodes/{id}/roles")).ok();
        if roles["stored"] == true {
            Ok(roles)
        } else {
            Err(roles)
        }
    })
}

fn warning_codes(api: &Api) -> Vec<String> {
    api.get("/system/status").ok()["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter_map(|warning| warning["code"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn a_supervised_server_restarts_itself_to_apply_its_roles() {
    let mut node = Node::new();
    let mut server = start(&mut node, true, &[]);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let id = own_id(&api);

    // The file's roles are the stored set from the first start.
    let before = seeded(&api, id);
    assert_eq!(before["configured"], json!(["controller"]));
    assert_eq!(before["running"], json!(["controller"]));
    assert_eq!(before["origin"], "seed");
    assert_eq!(before["pinned"], false);
    assert_eq!(before["restart"], "none");

    let changed = api
        .put(
            &format!("/nodes/{id}/roles"),
            &json!({ "roles": ["controller", "dhcp"] }),
        )
        .ok();
    assert_eq!(changed["configured"], json!(["controller", "dhcp"]));
    assert_eq!(changed["running"], json!(["controller"]));
    assert_eq!(changed["restart"], "scheduled");
    let cookie = api.cookie().map(str::to_owned);
    let outcome = server.finish(RESTART_TIMEOUT);
    assert_eq!(
        outcome.code,
        Some(12),
        "the server stops for its restart\n{}",
        outcome.diagnostics()
    );
    assert!(
        outcome
            .stderr
            .contains("the roles of this node changed to controller,dhcp"),
        "{}",
        outcome.diagnostics()
    );

    // The supervisor starts it again: the stored set decides over the file's.
    let mut server = start(&mut node, true, &[]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    let after = api.get(&format!("/nodes/{id}/roles")).ok();
    assert_eq!(after["running"], json!(["controller", "dhcp"]));
    assert_eq!(after["restart"], "none");
    let status = api.get("/system/status").ok();
    let roles = status["node"]["roles"].as_array().expect("roles");
    assert!(roles.contains(&json!("dhcp")), "{status}");
    let audit = api.get("/audit?action=nodes.roles").ok();
    assert_eq!(
        audit["items"].as_array().expect("items").len(),
        1,
        "{audit}"
    );
    server.stop().assert_code(0);
}

#[test]
fn an_unsupervised_server_waits_and_roles_on_the_command_line_pin() {
    let mut node = Node::new();
    let mut server = start(&mut node, false, &[]);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let id = own_id(&api);
    seeded(&api, id);

    let changed = api
        .put(
            &format!("/nodes/{id}/roles"),
            &json!({ "roles": ["controller", "dhcp"] }),
        )
        .ok();
    assert_eq!(changed["restart"], "required");
    wait_until("the restart notice", || {
        warning_codes(&api).contains(&"node.roles.restart_required".to_owned())
    });
    let cookie = api.cookie().map(str::to_owned);
    server.stop().assert_code(0);

    // `--roles` pins the roles: the stored set is not used and cannot be changed.
    let mut server = start(&mut node, false, &["--roles", "controller"]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    let pinned = api.get(&format!("/nodes/{id}/roles")).ok();
    assert_eq!(pinned["pinned"], true);
    assert_eq!(pinned["running"], json!(["controller"]));
    assert_eq!(pinned["configured"], json!(["controller", "dhcp"]));
    assert_eq!(pinned["restart"], "none");
    let refused = api.put(
        &format!("/nodes/{id}/roles"),
        &json!({ "roles": ["controller"] }),
    );
    assert_eq!(refused.status, 409, "{}", refused.text);
    assert_eq!(refused.code().as_deref(), Some("node.roles.pinned"));
    server
        .stop()
        .assert_code(0)
        .assert_stderr_contains("roles controller (pinned by --roles)");
}

/// A `[scan]` section over the loopback only, every method that would send to another host
/// switched off, for the node that gets the probe role.
const LOOPBACK_SCAN: &str = "[scan]\n\
     prefixes = [\"127.0.0.1/32\"]\n\
     [scan.icmp]\nenabled = false\n\
     [scan.mdns]\nenabled = false\n\
     [scan.llmnr]\nenabled = false\n\
     [scan.reverse_dns]\nenabled = false\n\
     [scan.tcp_connect]\nports = [9]\ntimeout_ms = 1000\n";

/// The roles `GET /system/status` lists for the node.
fn status_roles(api: &Api) -> Vec<Value> {
    api.get("/system/status").ok()["node"]["roles"]
        .as_array()
        .expect("roles")
        .clone()
}

#[test]
fn the_probe_role_switched_on_at_runtime_is_in_the_status_after_the_restart() {
    let mut node = Node::new().with_config(LOOPBACK_SCAN);
    let mut server = start(&mut node, true, &[]);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let id = own_id(&api);
    seeded(&api, id);
    assert!(!status_roles(&api).contains(&json!("probe")));

    // The Nodes page switches the role on: stored at once, run from the next start.
    let changed = api
        .put(
            &format!("/nodes/{id}/roles"),
            &json!({ "roles": ["controller", "probe"] }),
        )
        .ok();
    assert_eq!(changed["configured"], json!(["controller", "probe"]));
    assert_eq!(changed["running"], json!(["controller"]));
    assert_eq!(changed["restart"], "scheduled");
    let cookie = api.cookie().map(str::to_owned);
    let outcome = server.finish(RESTART_TIMEOUT);
    assert_eq!(
        outcome.code,
        Some(12),
        "the server stops for its restart\n{}",
        outcome.diagnostics()
    );

    // After the restart the controller runs the probe in process, and the status lists it.
    let mut server = start(&mut node, true, &[]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    let after = api.get(&format!("/nodes/{id}/roles")).ok();
    assert_eq!(after["running"], json!(["controller", "probe"]));
    let roles = status_roles(&api);
    assert!(roles.contains(&json!("controller")), "{roles:?}");
    assert!(roles.contains(&json!("probe")), "{roles:?}");
    let probes = api.get("/scans/probes").ok();
    assert_eq!(probes["items"][0]["node"], json!(id), "{probes}");
    assert_eq!(probes["items"][0]["in_process"], true, "{probes}");
    server.stop().assert_code(0);
}

/// A controller that keeps a fence for an older copy of its store starts without its dns and
/// dhcp roles and says why, while its API answers; once the fence file is gone (a forced step
/// moves it aside, a rejoin empties the directory) the next start runs them again.
#[test]
fn a_kept_fence_for_an_older_copy_keeps_the_dns_and_dhcp_roles_off() {
    use tenko_cluster::generation::FenceFile;

    let dns = tenko_core::testing::free_port().release();
    let mut node = Node::new().with_config(&format!(
        "[dns]\nlisten = [\"127.0.0.1:{dns}\"]\nworkers = 1\n"
    ));
    let roles = ["--roles", "controller,dns,dhcp"];
    let mut server = start(&mut node, false, &roles);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let cookie = api.cookie().map(str::to_owned);
    for role in ["dns", "dhcp"] {
        assert!(status_roles(&api).contains(&json!(role)), "{role}");
    }
    server.stop().assert_code(0);

    // The fence a controller keeps when a leader found its store started from an older copy.
    let fence = FenceFile {
        kind: tenko_store::FenceReason::Reverted,
        records: Vec::new(),
        at: tenko_core::Timestamp::now(),
        detail: None,
    };
    fence.save(&node.data_dir()).expect("keep the fence");
    // A fenced controller is not ready (503), so only its ready line is awaited.
    node.write_config();
    let mut command = node.serve_command();
    command.args(roles).env_remove("TENKO_SUPERVISED");
    let mut server = Proc::spawn(command);
    assert!(
        server
            .wait_stdout_line(serve_support::READY_TIMEOUT, |line| line
                .contains(" ready at "))
            .is_some(),
        "{}",
        server.diagnostics()
    );
    let mut api = Api::new(&node);
    api.set_cookie(cookie.clone());
    let status = api.get("/system/status").ok();
    assert_eq!(status["store"]["quorum"]["state"], "fenced", "{status}");
    assert_eq!(status["store"]["quorum"]["reason"], "reverted", "{status}");
    assert_eq!(status["node"]["roles"], json!(["controller"]), "{status}");
    let outcome = server.stop();
    for role in ["dns", "dhcp"] {
        outcome.assert_stderr_contains(&format!(
            "this controller stopped writing (cluster.member.reverted), so the {role} role does \
             not run"
        ));
    }

    let kept = node
        .data_dir()
        .join(tenko_cluster::identity::NODE_DIR)
        .join(tenko_cluster::generation::FENCE_FILE);
    std::fs::remove_file(kept).expect("remove the fence");
    let mut server = start(&mut node, false, &roles);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    for role in ["dns", "dhcp"] {
        assert!(status_roles(&api).contains(&json!(role)), "{role}");
    }
    server.stop().assert_code(0);
}

/// A local stop beside `tenko.toml` (OPS-31) keeps its role off over `--roles` and over the stored
/// set, and schedules no restart; a stop that cannot be trusted keeps both data-plane roles
/// off while the controller answers. The dhcp role is the one stopped.
#[test]
fn a_local_stop_wins_over_roles_and_the_stored_set() {
    let mut node = Node::new();
    let stop = node.config_path().with_file_name("local-stop");
    put_stop(&stop, "dhcp\n");
    let mut server = start(&mut node, false, &["--roles", "controller,dhcp"]);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let cookie = api.cookie().map(str::to_owned);
    let id = own_id(&api);
    assert_eq!(status_roles(&api), [json!("controller")]);
    assert!(warning_codes(&api).contains(&"node.roles.stopped_locally".to_owned()));
    server
        .stop()
        .assert_code(0)
        .assert_stderr_contains("the dhcp role is stopped on this machine by its administrator");

    // Without the stop, unpinned: the stored set gains dhcp for the next start.
    std::fs::remove_file(&stop).expect("lift the stop");
    let mut server = start(&mut node, false, &[]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie.clone());
    seeded(&api, id);
    let changed = api
        .put(
            &format!("/nodes/{id}/roles"),
            &json!({ "roles": ["controller", "dhcp"] }),
        )
        .ok();
    assert_eq!(changed["restart"], "required");
    server.stop().assert_code(0);

    // The stored set names dhcp; the stop keeps it off, and nothing is due to restart.
    put_stop(&stop, "dhcp\n");
    let mut server = start(&mut node, false, &[]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie.clone());
    let roles = api.get(&format!("/nodes/{id}/roles")).ok();
    assert_eq!(
        roles["configured"],
        json!(["controller", "dhcp"]),
        "{roles}"
    );
    assert_eq!(roles["running"], json!(["controller"]), "{roles}");
    assert_eq!(roles["restart"], "none", "{roles}");
    assert_eq!(status_roles(&api), [json!("controller")]);
    server.stop().assert_code(0);

    // A stop that cannot be trusted: the controller is ready, dhcp is off, the Error finding.
    put_stop(&stop, "dhcp \n");
    let mut server = start(&mut node, false, &[]);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    assert_eq!(status_roles(&api), [json!("controller")]);
    assert!(warning_codes(&api).contains(&"node.roles.local_stop_unreadable".to_owned()));
    server.stop().assert_code(0);
}

/// Writes a local stop as root's command leaves it, mode 0644 whatever the umask of the test.
fn put_stop(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).expect("the stop");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }
}

/// A local stop of dns over `--roles`: the dns role does not run while dhcp does, and a stop
/// that cannot be trusted keeps both off.
#[test]
fn a_local_dns_stop_keeps_the_dns_role_off() {
    let dns = tenko_core::testing::free_port().release();
    let mut node = Node::new().with_config(&format!(
        "[dns]\nlisten = [\"127.0.0.1:{dns}\"]\nworkers = 1\n"
    ));
    let stop = node.config_path().with_file_name("local-stop");
    put_stop(&stop, "dns\n");
    let roles = ["--roles", "controller,dns,dhcp"];
    let mut server = start(&mut node, false, &roles);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    let cookie = api.cookie().map(str::to_owned);
    assert_eq!(status_roles(&api), [json!("controller"), json!("dhcp")]);
    server
        .stop()
        .assert_code(0)
        .assert_stderr_contains("the dns role is stopped on this machine by its administrator");

    put_stop(&stop, "dns \n");
    let mut server = start(&mut node, false, &roles);
    let mut api = Api::new(&node);
    api.set_cookie(cookie);
    assert_eq!(status_roles(&api), [json!("controller")]);
    server.stop().assert_code(0);
}
