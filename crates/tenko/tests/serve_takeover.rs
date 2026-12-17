//! The DHCP takeover's wiring against the real binary (WP14.2): with the DHCP and the DNS
//! module the server registers the takeover job's steps before its runner starts and adds the
//! calls of a run's window, so a run's delegated session starts its window (202), the steps
//! read the pushes the mirror routes took, and a waiting job resumes after a restart. Without
//! the DNS module the calls answer 501, and a start that finds takeover jobs open logs one
//! error event that names them. A node that does not run the dhcp and the dns role refuses
//! the start, the notice and the silence call with 409 `reason` `role`.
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

/// How long a job may take to reach a step.
const STEP_TIMEOUT: Duration = Duration::from_secs(90);

/// The roles of a node that serves a window: the dhcp and the dns role beside the controller.
const SERVING: &str = "controller,dns,dhcp";

/// A node whose dns role listens on a loopback port of its own (its dhcp role has no
/// listener and answers nothing, which the start does not ask).
fn serving_node() -> Node {
    let dns = tenko_core::testing::free_port().release();
    Node::new()
        .with_transport(Transport::InternalCa)
        .with_config(&format!(
            "[dns]\nlisten = [\"127.0.0.1:{dns}\"]\nworkers = 1\n"
        ))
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

/// The mirror's push at `sequence`, taken now, its one interface bound.
fn push_body(sequence: u64) -> Value {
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
            "bindings": [{ "address": "192.0.2.21", "bound": true }]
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

impl Run {
    /// The script asks, the person approves with the code over `root` (the SHA-256 of the
    /// node's internal authority's root), the script collects its session; then its mirror,
    /// one push, the plan's zones, the prepare of both scopes, and the person's binding of
    /// the window.
    fn bound(person: &Api, root: [u8; 32]) -> Self {
        let script = Script::default();
        let mut plan = tenko_auth::testing::approval::plan();
        (plan["dhcp_servers"].as_array_mut().expect("servers")).truncate(1);
        plan["scopes"] = json!(SCOPES);
        plan["zones"] = json!(ZONES);
        // The node listens on loopback only: the mirror host pushes from there.
        plan["mirror_host"]["address"] = json!("127.0.0.1");
        let body = script.request_for(&plan);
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
        for name in ZONES {
            let zone = json!({
                "name": name, "kind": "secondary", "catalog": false,
                "soa": { "mname": "tenko.corp.example.test", "rname": "hostmaster.corp.example.test" },
                "source": { "primaries": [{ "address": "192.0.2.11" }] }
            });
            run.script
                .send(Method::POST, "/dns/zones", Some(&zone))
                .expect(201);
        }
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
            .send(Method::PUT, &path, Some(&push_body(sequence)))
            .ok();
    }

    /// As [`Run::push`], once the mirror's floor between two pushes has passed.
    fn push_paced(&self, sequence: u64) {
        let path = format!("/migrate/mirrors/{}/snapshot", self.mirror_id);
        let body = push_body(sequence);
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
    assert_refused_for_role(&run.call("takeover"));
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
