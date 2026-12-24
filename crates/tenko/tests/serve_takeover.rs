//! The DHCP takeover's wiring against the real binary (WP14.2): with the DHCP and the DNS
//! module the server registers the takeover job's steps before its runner starts and adds the
//! calls of a run's window, so a run's delegated session starts its window (202), the steps
//! read the pushes the mirror routes took, and a waiting job resumes after a restart. Without
//! the DNS module the calls answer 501, and a start that finds takeover jobs open logs one
//! error event that names them. A node that does not run the dhcp and the dns role, or whose
//! dhcp role has no DHCPv4 listener that leases, refuses the start, the notice and the
//! silence call with 409 `reason` `role`. After the commit the way back by hand of the takeover
//! script's README ("Going back by hand") is played on Tenko's side.
//!
//! The run is built as the takeover script and a person build it, through the API: the
//! script's approval over the node's internal authority, its mirror of one DHCP server with
//! two scopes, the prepare of both scopes switched off, and the person's binding of the
//! window. Documentation addresses only, but the mirror host is loopback, where the node listens.

mod serve_support;

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Method;
use serde_json::{Value, json};
use serve_support::{
    Node, Proc, Transport,
    api::{Api, Reply},
    wait_for_setup_token,
};
use sha2::{Digest as _, Sha256};
use tenko_auth::{approval::ApprovalTicket, testing::approval::Script};
use tenko_core::{Timestamp, testing::wait_until_within};

/// The plan's two scopes, in plan order.
const SCOPES: [&str; 2] = ["192.0.2.0/24", "198.51.100.0/24"];

/// The plan's one zone, which the run creates as a secondary of its domain controller. A
/// secondary of the domain or of a scope's reverse zone would fail the takeover's check: it
/// adopts names only into a zone the run flipped to primary, which needs a transfer first.
const ZONES: [&str; 1] = ["_msdcs.corp.example.test"];

/// The message of the one error event of a start without the takeover's steps.
const OPEN_EVENT: &str = "takeover jobs are open but this node runs without the DHCP or DNS module: they roll back without their compensation";

/// The modules of a node without DNS.
const NO_DNS: &str = "modules = [\"ipam\", \"dhcp\", \"discovery\"]";

/// The modules of a node without DHCP.
const NO_DHCP: &str = "modules = [\"ipam\", \"dns\", \"discovery\"]";

/// How long a job may take to reach a step.
const STEP_TIMEOUT: Duration = Duration::from_secs(90);

/// The roles of a node that serves a window: the dhcp and the dns role beside the controller.
const SERVING: &str = "controller,dns,dhcp";

/// A node that can serve a window: its dns role and a DHCPv4 relay listener of its dhcp
/// role, each on a loopback port of its own.
fn serving_node() -> Node {
    dns_node().with_config(&relay_listener())
}

/// A node whose dns role listens on a loopback port of its own and whose dhcp role has the
/// listeners of the `[dhcp]` table a start passes as `top`, or none.
fn dns_node() -> Node {
    let dns = tenko_core::testing::free_port().release();
    Node::new()
        .with_transport(Transport::InternalCa)
        .with_config(&format!(
            "[dns]\nlisten = [\"127.0.0.1:{dns}\"]\nworkers = 1\n"
        ))
}

/// A `[dhcp]` table with one DHCPv4 relay listener on a loopback port of its own.
fn relay_listener() -> String {
    let port = tenko_core::testing::free_port().release();
    format!(
        "[dhcp]\nlisten = [{{ address = \"127.0.0.1\", mode = \"relay\" }}]\nport = {port}\nworkers = 1\n"
    )
}

/// A `[dhcp]` table with one DHCPv6 relay listener on a loopback port of its own and no
/// DHCPv4 one: the role reports that it serves, and gives no DHCPv4 address.
fn dhcpv6_listener() -> String {
    let port = tenko_core::testing::free_port().release();
    format!(
        "[dhcp]\nlisten = [{{ address = \"::1\", mode = \"relay\" }}]\nworkers = 1\n[dhcp.v6]\nport = {port}\n"
    )
}

/// Writes the node's configuration with [`SERVING`] and `top` among the top-level keys and
/// starts it.
#[track_caller]
fn start_with(node: &mut Node, top: &str) -> Proc {
    start_as(node, SERVING, top)
}

/// As [`start_with`], with `roles`.
#[track_caller]
fn start_as(node: &mut Node, roles: &str, top: &str) -> Proc {
    node.start_by(|node| {
        let text = node.config_text().replacen(
            "roles = \"controller\"\n",
            &format!("roles = \"{roles}\"\n{top}\n"),
            1,
        );
        std::fs::write(node.config_path(), text).expect("write tenko.toml");
        Proc::spawn(node.serve_command())
    })
}

/// A snapshot's scope `cidr` with one pool, switched on at the source.
fn source_scope(cidr: &str) -> Value {
    let net: ipnet::Ipv4Net = cidr.parse().expect("a network");
    let [a, b, c, _] = net.network().octets();
    let origin =
        json!({ "sheet": "Get-DhcpServerv4Scope", "column": format!("ScopeId={a}.{b}.{c}.0") });
    json!({
        "cidr": cidr, "name": format!("Net {c}"), "active": true, "lease_secs": 691_200,
        "ranges": [{ "first": format!("{a}.{b}.{c}.100"), "last": format!("{a}.{b}.{c}.199") }],
        "exclusions": [], "reservations": [], "options": [],
        "restricted": false, "delay_ms": 0, "origin": origin
    })
}

/// The mirror's push at `sequence`, taken now, its one interface bound or, once Windows is
/// silent, not.
fn push_body(sequence: u64, bound: bool) -> Value {
    json!({
        "format": 1, "sequence": sequence, "taken_at": Timestamp::now(),
        "source": {
            "kind": "windows-dhcp", "server": "dhcp1.corp.example.test",
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [],
            "scopes": SCOPES.map(source_scope),
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": [],
            "bindings": [{ "address": "192.0.2.21", "bound": bound }]
        },
        "losses": { "entries": [] }
    })
}

/// A client of the node that sends `secret` as its bearer credential and no cookie.
struct Bearer {
    api: Api,
    secret: String,
}

impl Bearer {
    fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Reply {
        let body = body.map(|body| ("application/json", body.to_string().into_bytes()));
        let auth = [("Authorization", format!("Bearer {}", self.secret))];
        self.api.send(method, path, body, &auth)
    }
}

/// A run of the reference plan with one DHCP server and two scopes, its window bound.
struct Run {
    id: String,
    script: Bearer,
    mirror: Bearer,
    mirror_id: String,
}

/// The script asks for `plan`, the person approves it with the code over `root` (the SHA-256
/// of the node's internal authority's root) and the script collects its session: the session
/// and its run.
fn approved(person: &Api, root: [u8; 32], plan: &Value) -> (Bearer, String) {
    let script = Script::default();
    let body = script.request_for(plan);
    let anonymous = person.anonymous();
    let ticket = anonymous.send(
        Method::POST,
        "/auth/approvals",
        Some(("application/json", body.clone().into_bytes())),
        &[],
    );
    let ticket: ApprovalTicket = serde_json::from_value(ticket.expect(201)).expect("a ticket");
    let key = URL_SAFE_NO_PAD.decode(script.key()).expect("the key");
    let code = tenko_auth::approval::code(
        "corp.example.test",
        &root,
        &Sha256::digest(body.as_bytes()).into(),
        &key,
        ticket.id,
    );
    let path = format!("/auth/approvals/{}/approve", ticket.id);
    person.post_unkeyed(&path, &json!({ "code": code })).ok();
    let path = format!("/auth/approvals/{}/collect", ticket.id);
    let collect = script.collect(&ticket).into_bytes();
    let session = anonymous.send(
        Method::POST,
        &path,
        Some(("application/json", collect)),
        &[],
    );
    let session = session.ok();
    let script = Bearer {
        api: person.anonymous(),
        secret: session["secret"].as_str().expect("a secret").to_owned(),
    };
    let id = session["delegation"].as_str().expect("a run").to_owned();
    (script, id)
}

/// The run's session creates the plan's zones ([`ZONES`]), which the window's binding asks for.
fn create_zones(script: &Bearer) {
    for name in ZONES {
        let zone = json!({
            "name": name, "kind": "secondary", "catalog": false,
            "soa": { "mname": "tenko.corp.example.test", "rname": "hostmaster.corp.example.test" },
            "source": { "primaries": [{ "address": "192.0.2.11" }] }
        });
        script
            .send(Method::POST, "/dns/zones", Some(&zone))
            .expect(201);
    }
}

impl Run {
    /// The script's approved session ([`approved`] with `root`), then its mirror, one push, the
    /// plan's zones, the prepare of both scopes, and the person's binding of the window.
    fn bound(person: &Api, root: [u8; 32]) -> Self {
        let mut plan = tenko_auth::testing::approval::plan();
        (plan["dhcp_servers"].as_array_mut().expect("servers")).truncate(1);
        plan["scopes"] = json!(SCOPES);
        plan["zones"] = json!(ZONES);
        // The node listens on loopback only: the mirror host pushes from there.
        plan["mirror_host"]["address"] = json!("127.0.0.1");
        let (script, id) = approved(person, root, &plan);
        let created = script.send(
            Method::POST,
            "/migrate/mirrors",
            Some(&json!({
                "name": "dhcp1.corp.example.test", "kind": "windows-dhcp",
                "source_prefixes": ["127.0.0.1/32"]
            })),
        );
        let created = created.expect(201);
        let run = Self {
            id,
            script,
            mirror: Bearer {
                api: person.anonymous(),
                secret: created["token"].as_str().expect("a token").to_owned(),
            },
            mirror_id: created["mirror"]["id"].as_str().expect("an id").to_owned(),
        };
        run.push(1);
        create_zones(&run.script);
        for scope in SCOPES {
            let path = format!(
                "/migrate/mirrors/{}/scopes/{}/prepare",
                run.mirror_id,
                scope.replace('/', "%2F")
            );
            run.script.send(Method::POST, &path, None).ok();
        }
        let mirror = person
            .get(&format!("/migrate/mirrors/{}", run.mirror_id))
            .ok();
        let window =
            json!({ "mirrors": [{ "mirror": run.mirror_id, "hash": mirror["last_hash"] }] });
        let bound = person.post_unkeyed(&format!("/migrate/runs/{}/window", run.id), &window);
        bound.expect(204);
        run
    }

    fn push(&self, sequence: u64) {
        let path = format!("/migrate/mirrors/{}/snapshot", self.mirror_id);
        self.mirror
            .send(Method::PUT, &path, Some(&push_body(sequence, true)))
            .ok();
    }

    /// As [`Run::push`], once the mirror's floor between two pushes has passed.
    fn push_paced(&self, sequence: u64) {
        self.push_paced_as(sequence, true);
    }

    /// As [`Run::push_paced`], with the source's interface bound or not.
    fn push_paced_as(&self, sequence: u64, bound: bool) {
        let path = format!("/migrate/mirrors/{}/snapshot", self.mirror_id);
        let body = push_body(sequence, bound);
        wait_until_within("a push past the floor", STEP_TIMEOUT, || {
            let reply = self.mirror.send(Method::PUT, &path, Some(&body));
            match reply.status {
                429 => Err(reply.text),
                _ => Ok(reply.ok()),
            }
        });
    }

    /// The session's call `op` of its run, without a body.
    fn call(&self, op: &str) -> Reply {
        let path = format!("/migrate/runs/{}/{op}", self.id);
        self.script.send(Method::POST, &path, None)
    }

    /// The window's jobs as the run's view shows them.
    fn takeover(&self) -> Vec<Value> {
        let view = (self.script).send(Method::GET, &format!("/migrate/runs/{}", self.id), None);
        view.ok()["takeover"].as_array().expect("takeover").clone()
    }

    /// Waits until every window job is at step index `step` in `state`, and answers the
    /// entries.
    #[track_caller]
    fn wait_for_step(&self, step: u64, state: &str) -> Vec<Value> {
        let what = format!("every job {state} at step {step}");
        wait_until_within(&what, STEP_TIMEOUT, || {
            let jobs = self.takeover();
            let at = |job: &Value| job["step"] == step && job["state"] == state;
            if !jobs.is_empty() && jobs.iter().all(at) {
                Ok(jobs)
            } else {
                Err(format!("{jobs:#?}"))
            }
        })
    }
}

/// The SHA-256 of the node's root, from the fingerprint the setup answers.
fn root_of(setup: &Value) -> [u8; 32] {
    let text = setup["ca_fingerprint"].as_str().expect("a fingerprint");
    let hex: String = text.chars().filter(char::is_ascii_hexdigit).collect();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("32 octets")
}

#[track_caller]
fn assert_not_implemented(reply: &Reply) {
    assert_eq!(reply.status, 501, "{}", reply.text);
    assert_eq!(reply.code().as_deref(), Some("sys.not_implemented"));
}

/// With the DHCP and the DNS module: the start answers 202; after a restart the jobs' push
/// wait resumes (the steps are registered before the runner starts) and reads the push the
/// mirror route took (one mirror service), so they wait at the silence step. Without the DNS module:
/// the start, the notice and the silence call answer 501, and the start of the node logs one
/// error event naming the open jobs.
#[test]
fn a_window_starts_with_the_dhcp_and_the_dns_module_and_not_without_dns() {
    let mut node = serving_node();
    let mut server = start_with(&mut node, "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    // The approval binds the code to the root the node serves its API with.
    let run = Run::bound(&person, root_of(&setup));

    let started = run.call("takeover");
    let body = started.expect(202);
    let jobs: Vec<String> = (body["jobs"].as_array().expect("jobs").iter())
        .map(|entry| entry["job"].as_str().expect("a job").to_owned())
        .collect();
    assert_eq!(jobs.len(), SCOPES.len(), "{body}");
    // Step index 1 waits for a push after the start.
    run.wait_for_step(1, "running");
    let outcome = server.stop();
    outcome.assert_code(0);
    assert!(
        !outcome.stderr.contains(OPEN_EVENT),
        "{}",
        outcome.diagnostics()
    );

    // A restart with the steps: the waiting step resumes, and the push the route takes
    // reaches it (one mirror service), so the jobs adopt and wait at the silence step.
    let mut server = start_with(&mut node, "");
    run.push(2);
    for job in run.wait_for_step(3, "waiting") {
        assert_eq!(job["error_code"], Value::Null, "{job}");
    }
    let outcome = server.stop();
    outcome.assert_code(0);
    assert!(
        !outcome.stderr.contains(OPEN_EVENT),
        "{}",
        outcome.diagnostics()
    );

    // Without the DNS module: 501 for every call, and one event with the open jobs.
    let mut server = start_with(&mut node, NO_DNS);
    for op in ["takeover", "notice", "silence"] {
        assert_not_implemented(&run.call(op));
    }
    let outcome = server.stop();
    outcome.assert_code(0);
    let events: Vec<&str> = (outcome.stderr.lines())
        .filter(|line| line.contains(OPEN_EVENT))
        .collect();
    assert_eq!(events.len(), 1, "{}", outcome.diagnostics());
    assert!(events[0].contains("ERROR"), "{}", events[0]);
    for job in &jobs {
        assert!(events[0].contains(job.as_str()), "{job}: {}", events[0]);
    }
}

/// The installation's stored choice drops the DNS module while the running node still has it
/// (no service manager, so no restart): the start is refused with the module switch's 409 and
/// starts nothing. Back to every module, the same start is taken.
#[test]
fn a_start_is_refused_while_the_stored_modules_lack_dns() {
    let mut node = serving_node();
    let mut server = start_with(&mut node, "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));

    let changed = person.put(
        "/system/modules",
        &json!({ "modules": ["ipam", "dhcp", "discovery"] }),
    );
    assert_eq!(changed.ok()["restart"], "required");
    let refused = run.call("takeover");
    let problem = refused.expect(409);
    assert_eq!(problem["code"], "migrate.takeover.running", "{problem}");
    assert_eq!(problem["params"]["reason"], "module", "{problem}");
    assert_eq!(problem["params"]["jobs"], Value::Null, "{problem}");
    assert_eq!(run.takeover(), Vec::<Value>::new());

    let all = json!({ "modules": ["ipam", "dns", "dhcp", "discovery"] });
    assert_eq!(person.put("/system/modules", &all).ok()["restart"], "none");
    run.call("takeover").expect(202);
    server.stop().assert_code(0);
}

/// A node without the DNS module and without an open takeover job logs no such event.
#[test]
fn a_node_without_dns_and_without_open_jobs_logs_no_event() {
    let mut node = Node::new();
    let mut server = start_with(&mut node, NO_DNS);
    let mut person = Api::new(&node);
    person.setup(&wait_for_setup_token(&server));
    let modules = person.get("/system/modules").ok();
    assert_eq!(modules["running"], json!(["ipam", "dhcp", "discovery"]));
    let outcome = server.stop();
    outcome.assert_code(0);
    assert!(
        !outcome.stderr.contains(OPEN_EVENT),
        "{}",
        outcome.diagnostics()
    );
}

/// Writes the local stop of `roles` (one name per line) beside `tenko.toml`, as root's
/// command does; `None` removes it.
fn local_stop(node: &Node, roles: Option<&str>) {
    let path = node.config_path().with_file_name("local-stop");
    let Some(roles) = roles else {
        std::fs::remove_file(&path).expect("remove the stop");
        return;
    };
    std::fs::write(&path, roles).expect("the stop");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }
}

#[track_caller]
fn assert_refused_for_role(reply: &Reply) {
    let problem = reply.expect(409);
    assert_eq!(problem["code"], "migrate.takeover.running", "{problem}");
    assert_eq!(problem["params"]["reason"], "role", "{problem}");
}

/// A node that does not run the dhcp role, or the dns role, refuses the start with 409
/// `reason` `role` and submits nothing: roles without dhcp, and either role stopped on the
/// machine. Once both run the start and the notice are taken; a dhcp role stopped on the
/// machine while the window is open then refuses the notice and the silence call the same way,
/// so no commit answers for scopes this node does not serve.
#[test]
fn a_node_that_does_not_run_the_dhcp_or_the_dns_role_refuses_the_window() {
    // The first start stores the node's roles, which win over the file afterwards.
    let mut node = serving_node();
    let mut server = start_as(&mut node, "controller,dns", "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));
    assert_refused_because(
        &run.call("takeover"),
        "this node does not run both the dhcp and the dns role",
    );
    assert_eq!(run.takeover(), Vec::<Value>::new());
    server.stop().assert_code(0);

    let mut node = serving_node();
    let mut server = start_with(&mut node, "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));
    server.stop().assert_code(0);
    for stopped in ["dhcp\n", "dns\n"] {
        local_stop(&node, Some(stopped));
        let mut server = start_with(&mut node, "");
        assert_refused_for_role(&run.call("takeover"));
        assert_eq!(run.takeover(), Vec::<Value>::new(), "{stopped}");
        server.stop().assert_code(0);
    }

    local_stop(&node, None);
    let mut server = start_with(&mut node, "");
    // The start reads a push this node took since it started; step index 1 waits for one
    // after the start.
    run.push_paced(2);
    run.call("takeover").expect(202);
    run.wait_for_step(1, "running");
    run.push_paced(3);
    run.wait_for_step(3, "waiting");
    run.call("notice").expect(200);
    server.stop().assert_code(0);

    local_stop(&node, Some("dhcp\n"));
    let mut server = start_with(&mut node, "");
    for op in ["notice", "silence"] {
        assert_refused_for_role(&run.call(op));
    }
    for job in run.wait_for_step(3, "waiting") {
        assert_eq!(job["error_code"], Value::Null, "{job}");
    }
    server.stop().assert_code(0);
}

/// A fragment of the refusal of a node whose dhcp role has no DHCPv4 listener that leases,
/// was stopped in place included.
const NO_DHCPV4: &str =
    "the dhcp role of this node gives no DHCPv4 address: it has no IPv4 `relay` or `direct` entry";

/// As [`assert_refused_for_role`], and the detail holds `why`.
#[track_caller]
fn assert_refused_because(reply: &Reply, why: &str) {
    assert_refused_for_role(reply);
    let detail = reply.json()["detail"].as_str().unwrap_or("").to_owned();
    assert!(detail.contains(why), "{why:?} is not in {detail:?}");
}

/// The items of the first page of a list.
fn listed(person: &Api, path: &str) -> Vec<Value> {
    let page = person.get(path).ok();
    page["items"].as_array().expect("items").clone()
}

/// The takeover records and the audit records of takeovers, both of which a refusal leaves
/// as they are.
fn written(person: &Api) -> [Vec<Value>; 2] {
    ["/migrate/takeovers", "/audit?action=migrate."].map(|path| listed(person, path))
}

/// Asserts that the refused call `op` moves no store revision. The node writes on its own
/// too, about every 10 s, so the call is sent until it lands between two equal revisions,
/// which a call that writes never does.
#[track_caller]
fn assert_moves_no_revision(person: &Api, run: &Run, op: &str) {
    let revision = || person.get("/migrate/takeovers").ok()["revision"].clone();
    for _ in 0..20 {
        let before = revision();
        assert_refused_because(&run.call(op), NO_DHCPV4);
        if revision() == before {
            return;
        }
    }
    panic!("a refused {op} moved the store revision each time");
}

/// The `field` of each window job in the run's view.
fn each(jobs: &[Value], field: &str) -> Vec<Value> {
    jobs.iter().map(|job| job[field].clone()).collect()
}

/// A dhcp role that listens for DHCPv6 only runs and reports that it serves, and gives no
/// client of a window's scope an address: the start, the notice and the silence call are
/// refused on such a node, each before it writes anything, and each is taken once the node
/// has its DHCPv4 listener. The silence call is refused although Windows is proven silent, so
/// that nothing but the gate stands between it and a commit nobody would answer for.
#[test]
fn a_node_that_leases_no_dhcpv4_refuses_the_start_the_notice_and_the_silence_call() {
    let (relay, dhcpv6) = (relay_listener(), dhcpv6_listener());
    let mut node = dns_node();
    let mut server = start_with(&mut node, &dhcpv6);
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));
    let node_id = person.get("/system/status").ok()["node"]["id"].clone();
    let role = person.get(&format!("/nodes/{node_id}/dhcp")).ok();
    assert_eq!(role["serving"], true, "{role}");
    assert_refused_because(&run.call("takeover"), NO_DHCPV4);
    assert_eq!(run.takeover(), Vec::<Value>::new());
    assert_eq!(listed(&person, "/migrate/takeovers"), Vec::<Value>::new());
    server.stop().assert_code(0);

    // With the listener the same start is taken, and the jobs reach the silence step.
    let mut server = start_with(&mut node, &relay);
    run.push_paced(2);
    run.call("takeover").expect(202);
    run.wait_for_step(1, "running");
    run.push_paced(3);
    run.wait_for_step(3, "waiting");
    server.stop().assert_code(0);

    // The first notice, refused: no record, and every job still waits.
    let mut server = start_with(&mut node, &dhcpv6);
    run.push_paced(4);
    assert_refused_because(&run.call("notice"), NO_DHCPV4);
    assert_eq!(listed(&person, "/migrate/takeovers"), Vec::<Value>::new());
    let jobs = run.wait_for_step(3, "waiting");
    assert_eq!(each(&jobs, "row_state"), [Value::Null, Value::Null]);
    server.stop().assert_code(0);

    let mut server = start_with(&mut node, &relay);
    run.push_paced(5);
    run.call("notice").expect(200);
    server.stop().assert_code(0);

    // After the notice Windows is silent, which two pushes prove.
    let mut server = start_with(&mut node, &dhcpv6);
    run.push_paced_as(6, false);
    run.push_paced_as(7, false);
    let before = written(&person);
    assert_eq!(each(&before[0], "state"), ["silencing", "silencing"]);
    for op in ["notice", "silence"] {
        assert_refused_because(&run.call(op), NO_DHCPV4);
        assert_eq!(written(&person), before, "a refused {op} writes nothing");
        assert_moves_no_revision(&person, &run, op);
    }
    let jobs = run.wait_for_step(3, "waiting");
    assert_eq!(each(&jobs, "row_state"), ["silencing", "silencing"]);
    assert_eq!(each(&jobs, "scope_enabled"), [false, false]);
    assert_eq!(each(&jobs, "error_code"), [Value::Null, Value::Null]);
    server.stop().assert_code(0);

    // The listener is back: the same call commits the window.
    let mut server = start_with(&mut node, &relay);
    run.push_paced_as(8, false);
    run.push_paced_as(9, false);
    run.call("silence").expect(200);
    let jobs = run.takeover();
    assert_eq!(each(&jobs, "row_state"), ["done", "done"]);
    assert_eq!(each(&jobs, "scope_enabled"), [true, true]);
    server.stop().assert_code(0);
}

/// A plan without a DHCP scope has nothing that this node must serve: its start is answered,
/// with no job, on a node without a DHCPv4 listener, where a start with a scope is refused.
#[test]
fn a_start_without_a_scope_is_answered_on_a_node_that_leases_no_dhcpv4() {
    let mut node = dns_node();
    let mut server = start_with(&mut node, "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let mut plan = tenko_auth::testing::approval::plan();
    plan["dhcp_servers"] = json!([]);
    plan["scopes"] = json!([]);
    plan["zones"] = json!(ZONES);
    let (script, run) = approved(&person, root_of(&setup), &plan);
    create_zones(&script);
    let path = format!("/migrate/runs/{run}/window");
    (person.post_unkeyed(&path, &json!({ "mirrors": [] }))).expect(204);

    let started = script.send(Method::POST, &format!("/migrate/runs/{run}/takeover"), None);
    assert_eq!(started.expect(200), json!({ "jobs": [] }));
    server.stop().assert_code(0);
}

/// The stored modules are asked before the roles: a node without any DHCP listener whose
/// stored choice drops the DNS module is told of the module, and of the listener only once
/// the modules are back.
#[test]
fn the_stored_modules_refuse_a_start_before_the_dhcp_listener_does() {
    let mut node = dns_node();
    let mut server = start_with(&mut node, "");
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));
    let choose = |modules: Value| {
        (person.put("/system/modules", &json!({ "modules": modules }))).ok()["restart"].clone()
    };

    assert_eq!(choose(json!(["ipam", "dhcp", "discovery"])), "required");
    let problem = run.call("takeover").expect(409);
    assert_eq!(problem["code"], "migrate.takeover.running", "{problem}");
    assert_eq!(problem["params"]["reason"], "module", "{problem}");
    assert_eq!(run.takeover(), Vec::<Value>::new());

    assert_eq!(choose(json!(["ipam", "dns", "dhcp", "discovery"])), "none");
    assert_refused_because(&run.call("takeover"), NO_DHCPV4);
    assert_eq!(run.takeover(), Vec::<Value>::new());
    server.stop().assert_code(0);
}

/// The code and the `params.reason` of a refusal with `status`.
#[track_caller]
fn refusal(reply: &Reply, status: u16) -> (String, Value) {
    let reason = reply.expect(status)["params"]["reason"].clone();
    (reply.code().unwrap_or_default(), reason)
}

/// The path of the takeover script's README ("Going back by hand"), its steps 1, 3 and 5 played
/// on Tenko's side of a committed window:
///
/// - before it begins, a prefix is renumbered while its scope is on, and back: the scope is on
///   at each network, and the revert is refused while the prefix has another one;
/// - step 1: the stop holds from the next start on. A service that runs already serves on, so
///   the step restarts it;
/// - step 3, with DHCP stopped: without the DHCP module none of its paths answers, nor the
///   revert's, and `modules` of `tenko.toml` is not changed by the API. With the module on, the
///   stop holds: the node answers nobody, the scopes are stored as switched on and can be
///   switched off;
/// - step 5, with the stop lifted: without the DNS module the DHCP role serves on and only the
///   revert is refused. The revert ends the takeovers as `reverted`; from then on Tenko keeps
///   the scopes off, and nothing is left to send.
#[test]
fn the_way_back_by_hand_finds_tenko_as_the_readme_says() {
    const NO_ROUTE: &str = "sys.route_not_found";
    let relay = relay_listener();
    let mut node = dns_node();
    let mut server = start_with(&mut node, &relay);
    let mut person = Api::new(&node);
    let setup = person.setup(&wait_for_setup_token(&server));
    let run = Run::bound(&person, root_of(&setup));
    run.push_paced(2);
    run.call("takeover").expect(202);
    run.wait_for_step(1, "running");
    run.push_paced(3);
    run.wait_for_step(3, "waiting");
    run.call("notice").expect(200);
    run.push_paced_as(4, false);
    run.push_paced_as(5, false);
    run.call("silence").expect(200);

    let node_id = person.get("/system/status").ok()["node"]["id"].clone();
    let role = format!("/nodes/{node_id}/dhcp");
    let takeovers = listed(&person, "/migrate/takeovers");
    assert_eq!(each(&takeovers, "state"), ["done", "done"]);
    let taken = (takeovers.iter())
        .find(|row| row["scope"] == SCOPES[0])
        .expect("the first scope's takeover");
    let revert = format!(
        "/migrate/takeovers/{}/revert",
        taken["id"].as_str().expect("an id")
    );
    let request = json!({ "confirm": run.id, "expect_state": "done" });
    let scopes = || {
        let mut scopes = listed(&person, "/dhcp/scopes");
        scopes.sort_by_key(|scope| scope["cidr"] != SCOPES[0]);
        scopes
    };
    let on = || each(&scopes(), "enabled");
    assert_eq!(on(), [true, true]);
    let paths: Vec<[String; 2]> = (scopes().iter())
        .map(|scope| {
            let prefix = scope["prefix"].as_str().expect("a prefix");
            [
                format!("/dhcp/scopes/{prefix}"),
                format!("/prefixes/{prefix}"),
            ]
        })
        .collect();
    let [scope, prefix] = &paths[0];
    // The takeover names the network it took over; its job names the prefix.
    let job = person.get(&format!("/jobs/{}", taken["job"].as_str().expect("a job")));
    let target = json!({ "kind": "prefix", "id": scopes()[0]["prefix"] });
    assert_eq!(job.ok()["job"]["spec"]["targets"][0], target);
    let renumber = |cidr: &str| person.patch(prefix, &json!({ "cidr": cidr }), None).ok();
    let switch = |path: &str, on: bool| person.patch(path, &json!({ "enabled": on }), None);

    // Before the path: renumbered while its scope is on, and back.
    renumber("192.0.2.0/23");
    assert_eq!(on(), [true, true]);
    let refused = person.post_unkeyed(&revert, &request);
    let renumbered = ("migrate.takeover.state".to_owned(), json!("renumbered"));
    assert_eq!(refusal(&refused, 409), renumbered);
    renumber(SCOPES[0]);
    assert_eq!(on(), [true, true]);

    // Step 1: the stop, which the running service has not read.
    local_stop(&node, Some("dhcp\n"));
    assert_eq!(person.get(&role).ok()["serving"], true);
    server.stop().assert_code(0);

    // Step 3, the DHCP module off.
    let mut server = start_with(&mut node, &format!("{NO_DHCP}\n{relay}"));
    for path in ["/dhcp/scopes", "/migrate/takeovers", role.as_str()] {
        assert_eq!(refusal(&person.get(path), 404).0, NO_ROUTE, "{path}");
    }
    let refused = person.post_unkeyed(&revert, &request);
    assert_eq!(refusal(&refused, 404).0, NO_ROUTE);
    let modules = json!({ "modules": ["ipam", "dns", "dhcp"] });
    let pinned = person.put("/system/modules", &modules);
    assert_eq!(refusal(&pinned, 409).0, "modules.pinned");
    server.stop().assert_code(0);

    // Step 3, every module on.
    let mut server = start_with(&mut node, &relay);
    assert_eq!(refusal(&person.get(&role), 409).0, "dhcp.node.not_dhcp");
    assert_eq!(on(), [true, true], "stored as they were");
    for [scope, _] in &paths {
        switch(scope, false).ok();
    }
    assert_eq!(on(), [false, false]);
    server.stop().assert_code(0);

    // Step 5, the stop lifted (step 4) and the DNS module off.
    local_stop(&node, None);
    let mut server = start_with(&mut node, &format!("{NO_DNS}\n{relay}"));
    assert_eq!(person.get(&role).ok()["serving"], true);
    let refused = person.post_unkeyed(&revert, &request);
    assert_eq!(
        refusal(&refused, 501),
        ("sys.not_implemented".to_owned(), json!("modules"))
    );
    server.stop().assert_code(0);

    // Step 5, the revert.
    let mut server = start_with(&mut node, &relay);
    let accepted = person.post_unkeyed(&revert, &request).expect(202);
    let job = accepted["job"].as_str().expect("a job");
    let ended = person.wait_for_job(job, STEP_TIMEOUT);
    assert_eq!(ended["job"]["state"], "succeeded", "{ended}");
    let takeovers = listed(&person, "/migrate/takeovers");
    assert_eq!(each(&takeovers, "state"), ["reverted", "reverted"]);
    let held = ("migrate.takeover.running".to_owned(), json!("reverted"));
    assert_eq!(refusal(&switch(scope, true), 409), held);
    let refused = person.post_unkeyed(&revert, &request);
    let reverted = ("migrate.takeover.state".to_owned(), json!("reverted"));
    assert_eq!(refusal(&refused, 409), reverted);
    server.stop().assert_code(0);
}
