//! Installation from the UI on a single native node, against the real binary (OPS-24): a
//! mock release source serves a manifest and the release file; the test is the service
//! manager that starts the server again when it exits with status 12.
//!
//! The release is this same build installed as the next patch version: debug builds started with
//! `TENKO_TEST_VERSION_FROM_LAYOUT=1` take their version from the layout directory they run
//! from. Release builds ignore the variable.

#![cfg_attr(
    feature = "release-signatures",
    allow(
        dead_code,
        reason = "the install flows do not run while signatures are required"
    )
)]

mod serve_support;

use std::{
    io::{BufRead as _, BufReader, Write as _},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    sync::{Arc, LazyLock},
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use serve_support::{Node, Proc, api::Api, run, wait_for_setup_token};
use sha2::{Digest as _, Sha256};
use tenko_api::dto::release::{MAX_ASSET_BYTES, current_platform};
use tenko_core::testing::wait_until;

/// The version of this build, which the node runs before the install.
const OLD: &str = env!("CARGO_PKG_VERSION");

/// The version the test installs: the release of this build's pre-release, or this build's
/// version with the patch number raised by one. A later pre-release would not do: a node
/// is offered none unless the pre-release switch (TGL-45) is on.
static NEW: LazyLock<String> = LazyLock::new(|| {
    if let Some((release, _)) = OLD.split_once('-') {
        return release.to_owned();
    }
    let (rest, patch) = OLD.rsplit_once('.').expect("a SemVer version");
    let patch: u64 = patch.parse().expect("a numeric patch version");
    format!("{rest}.{}", patch + 1)
});

/// How long an install may take until the server exits for its restart.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(120);

fn binary_name() -> &'static str {
    if cfg!(windows) { "tenko.exe" } else { "tenko" }
}

fn asset_name() -> String {
    let extension = if cfg!(windows) { ".exe" } else { "" };
    format!("tenko-{}-{}{extension}", *NEW, current_platform())
}

/// A release source on the loopback interface: `/releases.json` and the release file.
struct ReleaseSource {
    port: u16,
}

impl ReleaseSource {
    fn start(manifest: Vec<u8>, file: Arc<Vec<u8>>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind the release source");
        let port = listener.local_addr().expect("address").port();
        let manifest = Arc::new(manifest);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (manifest, file) = (Arc::clone(&manifest), Arc::clone(&file));
                thread::spawn(move || serve_one(stream, &manifest, &file));
            }
        });
        Self { port }
    }

    fn manifest_url(&self) -> String {
        format!("http://127.0.0.1:{}/releases.json", self.port)
    }
}

fn serve_one(mut stream: TcpStream, manifest: &[u8], file: &[u8]) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request = String::new();
    if reader.read_line(&mut request).is_err() {
        return;
    }
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_or(true, |read| read == 0) || line == "\r\n" {
            break;
        }
    }
    let path = request.split_whitespace().nth(1).unwrap_or_default();
    let (status, body, kind) = if path == "/releases.json" {
        ("200 OK", manifest, "application/json")
    } else if path == format!("/{}", asset_name()) {
        ("200 OK", file, "application/octet-stream")
    } else {
        ("404 Not Found", &b"not found"[..], "text/plain")
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// The manifest that offers this build as the next patch version.
fn manifest(file: &[u8]) -> Vec<u8> {
    let sha256 = Sha256::digest(file)
        .iter()
        .fold(String::new(), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        });
    let document = json!({
        "schema": 1,
        "project": "tenko",
        "releases": [{
            "version": *NEW,
            "date": "2026-10-10",
            "notes": "### Fixed\n\n- A release for the install test.",
            "security": true,
            "assets": [{
                "platform": current_platform(),
                "name": asset_name(),
                "url": asset_name(),
                "sha256": sha256,
                "size": file.len(),
            }],
        }],
    });
    serde_json::to_vec_pretty(&document).expect("JSON")
}

/// The binary the service manager starts: `<data_dir>/updates/current/tenko`.
fn current_binary(node: &Node) -> PathBuf {
    node.data_dir()
        .join("updates")
        .join("current")
        .join(binary_name())
}

fn current_version(node: &Node) -> String {
    let target = std::fs::read_link(node.data_dir().join("updates").join("current"))
        .expect("the current link");
    target
        .file_name()
        .expect("a version directory")
        .to_string_lossy()
        .into_owned()
}

/// `tenko serve` from the layout, as the service manager runs it.
fn serve_from_layout(node: &Node) -> Proc {
    let mut command = Command::new(current_binary(node));
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("TENKO_")
            || matches!(
                upper.as_str(),
                "RUST_LOG" | "NOTIFY_SOCKET" | "INVOCATION_ID" | "HTTP_PROXY" | "HTTPS_PROXY"
            )
        {
            command.env_remove(&name);
        }
    }
    command
        .env("TENKO_SUPERVISED", "1")
        .env("TENKO_TEST_VERSION_FROM_LAYOUT", "1")
        .arg("serve")
        .arg("--config")
        .arg(node.config_path())
        .arg("--stop-on-eof");
    Proc::spawn(command)
}

#[track_caller]
fn wait_ready(server: &Proc) {
    assert!(
        server
            .wait_stdout_line(serve_support::READY_TIMEOUT, |line| line
                .contains(" ready at "))
            .is_some(),
        "the server did not become ready\n{}",
        server.diagnostics()
    );
}

/// A node that runs from the layout with the release source configured, signed in.
fn installed_node(source: &ReleaseSource) -> (Node, Proc, Api) {
    let node = Node::new();
    let mut layout = serve_support::tenko();
    layout
        .args(["upgrade", "layout", "--data-dir"])
        .arg(node.data_dir());
    let outcome = run(layout, None);
    outcome
        .assert_code(0)
        .assert_stdout_contains("created the layout");
    let config = format!(
        "{}\n[updates]\nsource_url = \"{}\"\nready_timeout_secs = 60\n",
        node.config_text(),
        source.manifest_url()
    );
    std::fs::write(node.config_path(), config).expect("write tenko.toml");
    let server = serve_from_layout(&node);
    wait_ready(&server);
    let mut api = Api::new(&node);
    api.setup(&wait_for_setup_token(&server));
    (node, server, api)
}

/// Checks the source and starts the install of the next version; returns the job id.
fn install(api: &Api) -> String {
    // A new manifest is one event on the `admin` topic, which the UI's notice follows.
    let mut events = api.events("topics=admin");
    let status = api.post("/system/updates/check", &json!({})).ok();
    let event = events.next_matching(Duration::from_secs(30), |event| event.event == "admin");
    assert!(event.is_some(), "no admin event for the new manifest");
    assert_eq!(status["running"], OLD, "{status}");
    assert_eq!(status["latest"], *NEW, "{status}");
    assert_eq!(status["update_available"], true);
    assert_eq!(status["security"], true);
    assert_eq!(status["install"]["policy"], "ui");
    assert_eq!(
        status["install"]["from_source"], true,
        "{}",
        status["install"]
    );
    let notes = status["releases"][0]["notes"].as_str().unwrap_or_default();
    assert!(notes.contains("install test"), "{notes}");
    // A fresh node has no backup: an install that does not answer is refused.
    assert_eq!(status["install"]["backup"]["max_age_seconds"], 3_600);
    let refused = api
        .post(
            "/system/updates/install",
            &json!({ "version": NEW.as_str() }),
        )
        .expect(409);
    assert_eq!(refused["code"], "update.backup_required", "{refused}");
    let started = api
        .post(
            "/system/updates/install",
            &json!({ "version": NEW.as_str(), "backup": "skip" }),
        )
        .expect(202);
    let audit = wait_for_audit(api, "sys.update.install");
    assert_eq!(
        audit["draft"]["details"]["context"]["backup"], "skipped",
        "{audit}"
    );
    assert_eq!(started["version"], *NEW);
    started["job_id"].as_str().expect("a job id").to_owned()
}

#[track_caller]
fn wait_for_audit(api: &Api, action: &str) -> Value {
    wait_until(&format!("an audit record {action}"), || {
        let audit = api.get(&format!("/audit?action={action}")).ok();
        audit["items"]
            .as_array()
            .and_then(|items| items.first())
            .cloned()
    })
}

fn exits_for_restart(server: &mut Proc) {
    let outcome = server.finish(INSTALL_TIMEOUT);
    assert_eq!(
        outcome.code,
        Some(12),
        "the server exits with status 12 to be restarted\n{}",
        outcome.diagnostics()
    );
}

/// This build as the release file. A Linux debug binary carries its DWARF and symbol table
/// in the file (326 of its 540 MB in December 2026), past the product's
/// cap on a download; a stripped copy runs the same. Windows keeps both in the PDB.
fn release_file() -> Arc<Vec<u8>> {
    let built = env!("CARGO_BIN_EXE_tenko");
    let file = if cfg!(target_os = "linux") {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let stripped = dir.path().join("tenko");
        let status = Command::new("strip")
            .arg("-o")
            .arg(&stripped)
            .arg(built)
            .status()
            .expect("run `strip` (binutils)");
        assert!(status.success(), "strip {built}: {status}");
        std::fs::read(&stripped).expect("the stripped binary")
    } else {
        std::fs::read(built).expect("the binary")
    };
    // Fail here, with the numbers, while there is still room; at the cap itself the
    // install fails later as an HTTP 502 `update.manifest.invalid`.
    let limit = MAX_ASSET_BYTES / 4 * 3;
    assert!(
        file.len() as u64 <= limit,
        "the test asset is {} bytes of the {MAX_ASSET_BYTES}-byte cap (warning line {limit}): \
         make the test asset smaller, never the cap larger",
        file.len()
    );
    Arc::new(file)
}

// With the feature `release-signatures` (on in `--all-features` runs) no release installs
// until signing exists (API-19); the last test covers that case instead.
#[cfg(not(feature = "release-signatures"))]
#[test]
fn a_release_is_installed_from_the_ui_and_confirmed() {
    let file = release_file();
    let source = ReleaseSource::start(manifest(&file), Arc::clone(&file));
    let (node, mut server, api) = installed_node(&source);
    let job = install(&api);
    exits_for_restart(&mut server);
    assert_eq!(current_version(&node), *NEW);
    assert!(
        node.data_dir()
            .join("updates")
            .join(NEW.as_str())
            .join("release.json")
            .is_file()
    );

    // The service manager starts the new version, which confirms itself once ready.
    let mut server = serve_from_layout(&node);
    wait_ready(&server);
    let mut api = Api::new(&node);
    api.login_password();
    let status = api.get("/system/updates").ok();
    assert_eq!(status["running"], *NEW, "{status}");
    assert_eq!(status["update_available"], false);
    assert_eq!(status["attempt"]["state"], "confirmed", "{status}");
    assert_eq!(status["attempt"]["from"], OLD);
    assert_eq!(status["attempt"]["job_id"], job.as_str());
    let finished = api.get(&format!("/jobs/{job}")).ok();
    assert_eq!(finished["job"]["state"], "succeeded", "{finished}");
    // The download is recorded with the URL the manifest named, the URL the file finally
    // came from and the digest of what arrived.
    let download = wait_for_audit(&api, "sys.update.download");
    let context = &download["draft"]["details"]["context"];
    let expected_url = source
        .manifest_url()
        .replace("releases.json", &asset_name());
    assert_eq!(context["url"], expected_url.as_str(), "{download}");
    assert_eq!(context["final_url"], expected_url.as_str(), "{download}");
    assert_eq!(
        context["sha256"].as_str().map(str::len),
        Some(64),
        "{download}"
    );
    assert_eq!(context["job"], job.as_str(), "{download}");
    let record = wait_for_audit(&api, "sys.update.confirm");
    assert_eq!(
        record["draft"]["details"]["context"]["to"], *NEW,
        "{record}"
    );
    // What is new for the administrator: they saw nothing before, so nothing is shown.
    let whats_new = api.get("/system/updates/whats-new").ok();
    assert_eq!(whats_new["running"], *NEW);
    assert_eq!(whats_new["show"], false);
    server.stop().assert_code(0);
}

#[cfg(not(feature = "release-signatures"))]
#[test]
fn a_release_that_does_not_start_is_switched_back() {
    let file = release_file();
    let source = ReleaseSource::start(manifest(&file), Arc::clone(&file));
    let (node, mut server, api) = installed_node(&source);
    install(&api);
    exits_for_restart(&mut server);
    assert_eq!(current_version(&node), *NEW);

    // The new version cannot bind its port: it switches back and asks for a restart.
    let blocker = TcpListener::bind(("127.0.0.1", node.port)).expect("hold the server port");
    let mut failing = serve_from_layout(&node);
    let outcome = failing.finish(serve_support::READY_TIMEOUT);
    assert_eq!(outcome.code, Some(12), "{}", outcome.diagnostics());
    assert!(
        outcome
            .stderr
            .contains("switched back to the previous version"),
        "{}",
        outcome.diagnostics()
    );
    drop(blocker);
    assert_eq!(current_version(&node), OLD);

    let mut server = serve_from_layout(&node);
    wait_ready(&server);
    let mut api = Api::new(&node);
    api.login_password();
    let status = api.get("/system/updates").ok();
    assert_eq!(status["running"], OLD, "{status}");
    assert_eq!(status["attempt"]["state"], "rolled_back", "{status}");
    assert_eq!(status["attempt"]["reason"], "start.api.bind", "{status}");
    assert_eq!(
        status["update_available"], true,
        "the release is still offered"
    );
    let record = wait_for_audit(&api, "sys.update.rollback");
    assert_eq!(
        record["draft"]["details"]["context"]["reason"],
        "start.api.bind"
    );
    server.stop().assert_code(0);
}

#[test]
fn a_release_with_the_wrong_checksum_is_not_switched_to() {
    let file = release_file();
    let mut manifest: Value = serde_json::from_slice(&manifest(&file)).expect("JSON");
    manifest["releases"][0]["assets"][0]["sha256"] = json!("0".repeat(64));
    let source = ReleaseSource::start(serde_json::to_vec(&manifest).expect("JSON"), file);
    let (node, mut server, api) = installed_node(&source);
    let job = install(&api);
    let finished = api.wait_for_job(&job, INSTALL_TIMEOUT);
    assert_eq!(finished["job"]["state"], "rolled_back", "{finished}");
    assert_eq!(
        finished["job"]["error"]["code"], "update.checksum_mismatch",
        "{finished}"
    );
    assert_eq!(current_version(&node), OLD);
    assert!(server.is_running(), "a failed install does not restart");
    let status = wait_until("the update attempt to fail", || {
        let status = api.get("/system/updates").ok();
        if status["attempt"]["state"] == "failed" {
            Ok(status)
        } else {
            Err(status)
        }
    });
    assert_eq!(status["attempt"]["state"], "failed", "{status}");
    assert_eq!(
        status["attempt"]["reason"], "update.checksum_mismatch",
        "{status}"
    );
    assert!(
        !node
            .data_dir()
            .join("updates")
            .join(NEW.as_str())
            .join(binary_name())
            .exists(),
        "a file that does not match is not kept"
    );
    server.stop().assert_code(0);
}

#[cfg(feature = "release-signatures")]
#[test]
fn without_verifiable_signatures_no_release_is_installed() {
    let file = release_file();
    let source = ReleaseSource::start(manifest(&file), Arc::clone(&file));
    let (node, mut server, api) = installed_node(&source);
    let job = install(&api);
    let finished = api.wait_for_job(&job, INSTALL_TIMEOUT);
    assert_eq!(finished["job"]["state"], "rolled_back", "{finished}");
    assert_eq!(
        finished["job"]["error"]["code"], "update.signature_unverified",
        "{finished}"
    );
    assert_eq!(current_version(&node), OLD);
    assert!(server.is_running(), "a refused release does not restart");
    server.stop().assert_code(0);
}
