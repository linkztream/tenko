//! The DHCP relay of a network that a VLAN provision finds on the controller (IPAM-03,
//! CONN-06), against the real binary: the server runs the bundled UniFi plugin as its own
//! process, and the plugin reads and writes a small classic API on loopback that has one
//! network, on VLAN 60, with a DHCP relay.

mod serve_support;

use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use serve_support::{Node, api::Api, wait_for_setup_token};
use tenko_core::testing::wait_until;

const PREVIEW: &str = "/vlans/provision?dry_run=true";
const PROVISION: &str = "/vlans/provision";
const DHCP: &str = "networks/vlan-60/dhcp";

/// The part of a controller's classic API that a provision uses, with one network.
struct Controller {
    addr: SocketAddr,
    network: Arc<Mutex<Value>>,
}

impl Controller {
    fn start() -> Self {
        let network = Arc::new(Mutex::new(json!({
            "_id": "5f1000000000000000000005",
            "name": "Relay",
            "purpose": "corporate",
            "vlan_enabled": true,
            "vlan": 60,
            "ip_subnet": "203.0.113.129/25",
            "dhcpd_enabled": false,
            "dhcp_relay_enabled": true,
        })));
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("an address");
        let served = Arc::clone(&network);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let network = Arc::clone(&served);
                thread::spawn(move || answer(stream, &network));
            }
        });
        Self { addr, network }
    }

    /// The network's name, and whether the controller relays DHCP on it.
    fn state(&self) -> (Value, Value) {
        let network = self.network.lock().expect("the network");
        (
            network["name"].clone(),
            network["dhcp_relay_enabled"].clone(),
        )
    }
}

/// Answers the one request of a connection.
fn answer(stream: TcpStream, network: &Mutex<Value>) {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or_default() == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        if request.is_empty() {
            request = line;
        } else if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().expect("a length");
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("the body");
    let data = if request.contains("/rest/networkconf") {
        let mut network = network.lock().expect("the network");
        if request.starts_with("PUT ") {
            let change: Value = serde_json::from_slice(&body).expect("JSON");
            for (member, value) in change.as_object().expect("an object") {
                network[member] = value.clone();
            }
        }
        vec![network.clone()]
    } else {
        // No devices, clients, wireless networks or port profiles.
        Vec::new()
    };
    let text = json!({ "meta": { "rc": "ok" }, "data": data }).to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Set-Cookie: unifises=example-session\r\nConnection: close\r\n\r\n",
        text.len()
    );
    let mut stream = reader.into_inner();
    // A client that went away needs no answer.
    let _ = stream.write_all((head + &text).as_bytes());
}

/// Confirms `preview` of `request` and waits for its job.
fn run(api: &Api, request: &Value, preview: &Value) {
    let mut confirmed = request.clone();
    confirmed["expect_fingerprint"] = preview["fingerprint"].clone();
    confirmed["acknowledge"] = json!(["ipam.vlan.network_changes"]);
    let submitted = api.post(PROVISION, &confirmed).expect(202);
    let job = submitted["job_id"].as_str().expect("a job");
    let detail = api.wait_for_job(job, Duration::from_secs(60));
    assert_eq!(detail["job"]["state"], "succeeded", "{detail}");
}

fn codes(preview: &Value) -> Vec<&str> {
    preview["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| warning["code"].as_str())
        .collect()
}

#[test]
fn a_provision_leaves_the_relay_alone_unless_the_request_switches_it_off() {
    let controller = Controller::start();
    let mut node = Node::new();
    let server = node.start();
    let token = wait_for_setup_token(&server);
    let mut api = Api::new(&node);
    api.setup_strong(&token);
    let secret = api
        .post(
            "/secrets",
            &json!({ "kind": "password", "name": "Lab controller", "value": "example-password-1" }),
        )
        .expect(201);
    let connector = api
        .post(
            "/connectors",
            &json!({
                "plugin": "unifi",
                "name": "Lab controller",
                "settings": {
                    "url": format!("http://{}", controller.addr),
                    "deployment": "self_hosted",
                    "username": "tenko-test",
                },
                "secrets": { "password": { "secret": secret["id"] } },
                "writes_enabled": true,
            }),
        )
        .expect(201);
    let connector = connector["id"].as_str().expect("an id");
    wait_until("the connector to run", || {
        let view = api.get(&format!("/connectors/{connector}")).ok();
        let state = view["health"]["process"]["state"].clone();
        if state == "running" {
            Ok(())
        } else {
            Err(state)
        }
    });
    let vlan = api
        .post("/vlans", &json!({ "vid": 60, "name": "Relay" }))
        .expect(201)["item"]["id"]
        .clone();

    // Nothing is said about the relay: the controller has the network as asked.
    let preview = api.post(PREVIEW, &json!({ "vlan": vlan })).expect(200);
    assert_eq!(preview["controller"]["mode"], "unchanged", "{preview}");
    assert_eq!(codes(&preview), Vec::<&str>::new(), "{preview}");

    // The same with another change: the write does not touch the relay.
    let rename = json!({ "vlan": vlan, "network_name": "Cameras" });
    let preview = api.post(PREVIEW, &rename).expect(200);
    let diff = preview["controller"]["diff"].as_array().expect("a diff");
    assert_eq!(diff.len(), 1, "{preview}");
    assert_eq!(diff[0]["path"], "networks/vlan-60/name", "{preview}");
    assert_eq!(codes(&preview), ["ipam.vlan.network_changes"], "{preview}");
    run(&api, &rename, &preview);
    assert_eq!(controller.state(), (json!("Cameras"), json!(true)));

    // An empty list switches the relay off, and the preview says so in a warning of its own.
    let off = json!({ "vlan": vlan, "network_name": "Cameras", "dhcp_relay": [] });
    let preview = api.post(PREVIEW, &off).expect(200);
    assert_eq!(
        preview["controller"]["diff"],
        json!([{ "path": DHCP, "before": "relay", "after": "disabled" }]),
        "{preview}"
    );
    assert_eq!(
        codes(&preview),
        ["ipam.vlan.network_changes", "ipam.vlan.relay_off"],
        "{preview}"
    );
    assert_eq!(
        preview["warnings"][1]["params"],
        json!({ "vid": "60", "name": "Cameras" }),
        "{preview}"
    );
    assert_eq!(
        preview["unacknowledged"],
        json!(["ipam.vlan.network_changes"]),
        "the acknowledgment stays the one of a changed network: {preview}"
    );
    run(&api, &off, &preview);
    assert_eq!(controller.state(), (json!("Cameras"), json!(false)));
}
