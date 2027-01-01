//! Acceptance of backup and restore (OPS-07; `docs/backup.md`) against real `tenko serve`
//! processes, black box through the public API and the `tenko backup` commands.
//!
//! What it proves:
//!
//! - A backup written through `POST /system/backups` with a passphrase lands in the target
//!   directory, `GET /system/backups` and `GET /system/status` show its age, `tenko backup
//!   verify` accepts it, a dry run writes nothing, and `tenko backup restore` creates a new
//!   data directory on a new, empty host.
//! - The restored server starts without a setup token, signs the administrator in with the
//!   old password, reads back every object created before the backup, keeps an intact audit
//!   chain (through the API and `tenko audit verify`), and shows the restore notice and the
//!   warning `backup.restored` until the next good backup, which clears them.
//! - A backup is refused the way the documentation says: a wrong passphrase (exit status 6),
//!   a changed byte or a truncated file (9), a restore into a data directory that holds a
//!   store (2).
//! - An offline backup is written only with the keys that open it: with other key settings
//!   than the server's it is refused, names the missing key and leaves no file.
//! - An offline command that did not get the key settings of the service is refused before it
//!   asks for anything, and writes no key in clear unless a person asked for one. A key file in
//!   clear that is left is a finding until it is deleted, which loses no secret.

mod serve_support;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use serde_json::{Value, json};
use serve_support::{Node, Outcome, Proc, api::Api, run_tenko, wait_for_setup_token};
use tenko_vault::{
    KekConfig, KekInit,
    kek::{KekDir, PlainSealer},
    transfer::TransferredKek,
};

/// A passphrase of the tests (documentation value, 12 characters or more).
const PASSPHRASE: &str = "harbor-lantern-quartz-ember";

/// A key file for the file KEK provider of the new host: 64 hexadecimal digits.
const OTHER_KEK: &str = "5a1d0c93b7e24f6a8c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d";

/// The objects an operator created before the backup, by path.
fn populate(api: &Api) -> Vec<String> {
    let mut paths = Vec::new();
    api.post(
        "/custom-fields",
        &json!({ "key": "rack", "kind": { "type": "text" }, "applies_to": ["prefix", "host"] }),
    )
    .expect(201);
    paths.push("/custom-fields/rack".to_owned());
    let prefix = api
        .post(
            "/prefixes",
            &json!({
                "cidr": "192.0.2.0/24",
                "description": "office",
                "tags": ["lab", "wired"],
                "custom": { "rack": { "type": "text", "value": "R2" } },
            }),
        )
        .expect(201);
    let prefix_id = prefix["item"]["id"].as_str().expect("an id").to_owned();
    paths.push(format!("/prefixes/{prefix_id}"));
    let host = api
        .post(
            "/hosts",
            &json!({
                "name": "nas01",
                "mode": "static",
                "interfaces": [{ "name": "eth0", "mac": "00-00-5E-00-53-01" }],
            }),
        )
        .expect(201);
    let host_id = host["item"]["id"].as_str().expect("an id").to_owned();
    paths.push(format!("/hosts/{host_id}"));
    let interface = api.get(&format!("/hosts/{host_id}/interfaces")).expect(200)["items"][0]["id"]
        .as_str()
        .expect("an interface")
        .to_owned();
    let address = api
        .post(
            &format!("/prefixes/{prefix_id}/next-free-address"),
            &json!({ "interface": interface, "dns_name": "nas01.example.test" }),
        )
        .expect(201);
    let address_id = address["item"]["id"].as_str().expect("an id").to_owned();
    assert_eq!(address["item"]["ip"], "192.0.2.1");
    paths.push(format!("/addresses/{address_id}"));
    let revision =
        api.get(&format!("/prefixes/{prefix_id}")).expect(200)["meta"]["revision"].as_u64();
    api.patch(
        &format!("/prefixes/{prefix_id}"),
        &json!({ "description": "office, ground floor" }),
        revision,
    )
    .expect(200);
    paths.push(format!("/prefixes/{prefix_id}/history"));
    paths.push("/prefixes".to_owned());
    paths.push("/hosts".to_owned());
    paths
}

fn snapshot(api: &Api, paths: &[String]) -> Vec<Value> {
    paths.iter().map(|path| api.get(path).expect(200)).collect()
}

/// The parts of an answer that must not change across a restore: everything but the
/// revision a list was read at.
fn stable(value: &Value) -> Value {
    let mut value = value.clone();
    if let Some(object) = value.as_object_mut()
        && object.contains_key("items")
    {
        object.remove("revision");
    }
    value
}

/// A server that is set up and signed in as the administrator, with its objects.
struct Source {
    node: Node,
    server: Proc,
    api: Api,
    paths: Vec<String>,
    before: Vec<Value>,
    started: Instant,
}

fn source() -> Source {
    let started = Instant::now();
    let mut node = Node::new();
    let server = node.start();
    let token = wait_for_setup_token(&server);
    let mut api = Api::new(&node);
    api.setup(&token);
    let paths = populate(&api);
    let before = snapshot(&api, &paths);
    Source {
        node,
        server,
        api,
        paths,
        before,
        started,
    }
}

/// Writes a passphrase file next to the node's other files.
fn passphrase_file(node: &Node) -> PathBuf {
    let path = node.root().join("backup-passphrase");
    fs::write(&path, format!("{PASSPHRASE}\n")).expect("write the passphrase file");
    path
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// Writes a backup through the API and returns the run and the path of the file.
fn back_up(source: &Source) -> (Value, PathBuf) {
    let run = source
        .api
        .post("/system/backups", &json!({ "passphrase": PASSPHRASE }))
        .expect(201);
    assert_eq!(run["outcome"], "succeeded", "{run}");
    assert_eq!(run["reason"], "manual", "{run}");
    assert_eq!(run["slots"], json!(["passphrase"]), "{run}");
    let file = run["file"].as_str().expect("a file name");
    assert!(
        file.starts_with("tenko-backup-")
            && Path::new(file).extension().is_some_and(|e| e == "tkbk"),
        "{file}"
    );
    assert!(run["bytes"].as_u64().expect("a size") > 0, "{run}");
    // The default target directory is `backups/` in the data directory.
    let path = source.node.data_dir().join("backups").join(file);
    assert!(path.is_file(), "{} was written", path.display());
    (run, path)
}

/// A new, empty host: its own directory, port and key file, and a `tenko.toml`.
fn new_host() -> Node {
    let node = Node::new();
    node.write_config();
    fs::write(node.kek_path(), OTHER_KEK).expect("write the key file of the new host");
    assert!(
        !node.data_dir().exists(),
        "the new host has no data directory"
    );
    node
}

fn restore(file: &Path, host: &Node, passphrase: &Path, extra: &[&str]) -> Outcome {
    let config = host.config_path();
    let mut args = vec![
        "backup",
        "restore",
        text(file),
        "--config",
        text(&config),
        "--passphrase-file",
        text(passphrase),
    ];
    args.extend_from_slice(extra);
    run_tenko(&args, &[])
}

/// OPS-07: a backup written through the API is checked and restored on a new, empty host; the
/// restored server starts, reads back the objects, keeps an intact audit chain and shows the
/// age of the backup in the status.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn ops_07_a_backup_is_checked_restored_on_an_empty_host_and_reads_back_the_objects() {
    let mut source = source();
    let passphrase = passphrase_file(&source.node);

    // Before the first backup the status has no age and no good backup.
    let status = source.api.get("/system/backups").expect(200);
    assert!(status["last_good"].is_null(), "{status}");
    assert!(status["age_seconds"].is_null(), "{status}");
    assert_eq!(
        status["settings"]["enabled"], false,
        "off by default: {status}"
    );
    let system = source.api.get("/system/status").expect(200);
    assert!(
        system["backup"]["last_good_at"].is_null(),
        "no backup yet: {}",
        system["backup"]
    );
    let chain = source.api.get("/audit/verify").expect(200);
    assert_eq!(chain["intact"], true, "{chain}");
    let checked = chain["checked"].as_u64().expect("a count");

    let (run, file) = back_up(&source);

    // The status shows the backup and its age: present and plausible, never an absolute time.
    let plausible = source.started.elapsed().as_secs() + 5;
    let status = source.api.get("/system/backups").expect(200);
    assert_eq!(status["last_good"]["id"], run["id"], "{status}");
    assert_eq!(status["last_good"]["file"], run["file"], "{status}");
    assert_eq!(status["recent"][0]["id"], run["id"], "{status}");
    assert!(status["last_failed"].is_null(), "{status}");
    assert_eq!(status["running"], false, "{status}");
    let age = status["age_seconds"]
        .as_u64()
        .unwrap_or_else(|| panic!("the age of the last backup is shown: {status}"));
    assert!(
        age <= plausible,
        "age {age} s is more than the test has run"
    );
    let system = source.api.get("/system/status").expect(200);
    let summary = &system["backup"];
    assert_eq!(summary["schedule_enabled"], false, "{summary}");
    assert!(summary["last_good_at"].is_string(), "{summary}");
    let summary_age = summary["age_seconds"]
        .as_u64()
        .unwrap_or_else(|| panic!("the status fragment has an age: {summary}"));
    assert!(
        (age..=plausible).contains(&summary_age),
        "age {summary_age} s after {age} s, at most {plausible} s"
    );
    assert!(summary["last_failed_at"].is_null(), "{summary}");
    let warnings = status["warnings"].as_array().expect("warnings");
    assert!(
        warnings.iter().all(|w| w["code"] != "backup.failed"),
        "{status}"
    );

    // The backup is audited.
    let audited = source
        .api
        .get("/audit?action=sys.backup.create&limit=10")
        .expect(200);
    assert_eq!(
        audited["items"].as_array().map(Vec::len),
        Some(1),
        "{audited}"
    );

    // Verify: opens the slot, checks every part, installs the snapshot, verifies the chain.
    let verified = run_tenko(
        &[
            "backup",
            "verify",
            text(&file),
            "--passphrase-file",
            text(&passphrase),
            "--json",
        ],
        &[],
    );
    verified.assert_code(0);
    let report = verified.json();
    assert_eq!(report["digest_matches"], true, "{report}");
    assert_eq!(report["slots"], json!(["passphrase"]), "{report}");
    let backup_revision = report["manifest"]["revision"].as_u64();
    assert_eq!(backup_revision, run["revision"].as_u64(), "{report}");
    assert!(
        report["manifest"]["audit_head"].as_u64() >= Some(checked),
        "the backup holds the chain up to the objects: {report}"
    );
    let text_report = run_tenko(
        &[
            "backup",
            "verify",
            text(&file),
            "--passphrase-file",
            text(&passphrase),
        ],
        &[],
    );
    text_report.assert_code(0);
    text_report.assert_stderr_contains("restores");

    // The source can stop: a restore needs no running source.
    source.server.stop().assert_graceful_shutdown();

    // A dry run on the new host checks everything and writes nothing.
    let mut host = new_host();
    let dry = restore(&file, &host, &passphrase, &["--dry-run"]);
    dry.assert_code(0);
    assert!(
        !host.data_dir().exists(),
        "a dry run writes nothing\n{}",
        dry.diagnostics()
    );

    // The restore creates the data directory of the new host.
    let restored = restore(&file, &host, &passphrase, &["--json"]);
    restored.assert_code(0);
    let report = restored.json();
    assert_eq!(report["digest_matches"], true, "{report}");
    assert!(host.data_dir().is_dir(), "{}", restored.diagnostics());
    assert!(
        host.data_dir().join("restored.json").is_file(),
        "the restore leaves its notice for the first start"
    );

    // Restoring again into the directory that now holds a store is refused.
    let again = restore(&file, &host, &passphrase, &[]);
    again.assert_code(2);
    again.assert_stderr_contains("backup.restore.target_not_empty");

    // The restored server starts: setup stays closed and there is no setup token.
    let mut restored_server = host.start();
    assert!(
        !restored_server.stdout_text().contains("Setup token: "),
        "a restored node is set up\n{}",
        restored_server.diagnostics()
    );
    let mut api = Api::new(&host);
    assert_eq!(api.get("/setup").expect(200)["open"], false);
    // The administrator signs in with the password of the source.
    let session = api.login(None);
    assert_eq!(session["user"]["name"], "admin", "{session}");

    // Every object created before the backup reads back as it did.
    let after = snapshot(&api, &source.paths);
    for ((path, old), new) in source.paths.iter().zip(&source.before).zip(&after) {
        assert_eq!(
            stable(old),
            stable(new),
            "{path} differs on the restored server"
        );
    }

    // The audit chain verifies, through the API and the command, and holds the records of the
    // source (the restore is recorded on top of them).
    let chain = api.get("/audit/verify").expect(200);
    assert_eq!(chain["intact"], true, "{chain}");
    assert!(chain["checked"].as_u64() >= Some(checked), "{chain}");
    host.login().assert_code(0);
    let command = host.client(&["audit", "verify", "--json"]);
    command.assert_code(0);
    assert_eq!(command.json()["intact"], true);

    // The first start recorded the restore, removed its notice and shows the warning until
    // the next good backup.
    assert!(
        !host.data_dir().join("restored.json").exists(),
        "the first start consumes the restore notice"
    );
    let audited = api
        .get("/audit?action=sys.backup.restore&limit=10")
        .expect(200);
    assert_eq!(
        audited["items"].as_array().map(Vec::len),
        Some(1),
        "the restore is audited once: {audited}"
    );
    let status = api.get("/system/backups").expect(200);
    assert_eq!(
        status["restored"]["file"].as_str(),
        run["file"].as_str(),
        "{status}"
    );
    assert_eq!(status["restored"]["revision"].as_u64(), backup_revision);
    assert!(
        status["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|w| w["code"] == "backup.restored"),
        "{status}"
    );
    let system = api.get("/system/status").expect(200);
    assert!(
        system["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|w| w["code"] == "backup.restored"),
        "{}",
        system["warnings"]
    );

    // The restored server takes writes and a new backup clears the warning.
    api.post("/prefixes", &json!({ "cidr": "203.0.113.0/24" }))
        .expect(201);
    let next = api
        .post("/system/backups", &json!({ "passphrase": PASSPHRASE }))
        .expect(201);
    assert_eq!(next["outcome"], "succeeded", "{next}");
    let status = api.get("/system/backups").expect(200);
    assert!(
        status["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .all(|w| w["code"] != "backup.restored"),
        "{status}"
    );
    assert!(status["restored"].is_null(), "{status}");
    assert_eq!(
        api.get("/audit/verify").expect(200)["intact"],
        true,
        "the chain stays intact after new writes"
    );
    restored_server.stop().assert_graceful_shutdown();
}

/// OPS-07: a backup that cannot be trusted is refused: a wrong passphrase, a changed byte, a
/// truncated file and a restore into a data directory that holds a store.
#[test]
fn ops_07_a_wrong_passphrase_and_a_damaged_file_are_refused_and_nothing_is_restored() {
    let mut source = source();
    let passphrase = passphrase_file(&source.node);
    let (_, file) = back_up(&source);
    source.server.stop().assert_graceful_shutdown();

    // A wrong passphrase fails at the slot (exit status 6, `backup.key.refused`).
    let wrong = source.node.root().join("wrong-passphrase");
    fs::write(&wrong, "not-the-right-passphrase\n").expect("write");
    let refused = run_tenko(
        &[
            "backup",
            "verify",
            text(&file),
            "--passphrase-file",
            text(&wrong),
        ],
        &[],
    );
    refused.assert_code(6);
    refused.assert_stderr_contains("backup.key.refused");

    // A changed byte anywhere in the file fails the check (exit status 9).
    let bytes = fs::read(&file).expect("the backup");
    let mut changed = bytes.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 0x01;
    let damaged = source.node.root().join("damaged.tkbk");
    fs::write(&damaged, &changed).expect("write");
    let corrupt = run_tenko(
        &[
            "backup",
            "verify",
            text(&damaged),
            "--passphrase-file",
            text(&passphrase),
        ],
        &[],
    );
    corrupt.assert_code(9);
    corrupt.assert_stderr_contains("backup.archive.corrupt");

    // A truncated file fails as well.
    let short = source.node.root().join("short.tkbk");
    fs::write(&short, &bytes[..bytes.len() - 64]).expect("write");
    let truncated = run_tenko(
        &[
            "backup",
            "verify",
            text(&short),
            "--passphrase-file",
            text(&passphrase),
        ],
        &[],
    );
    truncated.assert_code(9);
    truncated.assert_stderr_contains("backup.archive.corrupt");

    // A damaged backup restores nothing: the new host stays without a data directory.
    let host = new_host();
    let failed = restore(&damaged, &host, &passphrase, &[]);
    failed.assert_code(9);
    assert!(
        !host.data_dir().exists()
            || fs::read_dir(host.data_dir()).is_ok_and(|mut d| d.next().is_none()),
        "a failed restore leaves nothing behind\n{}",
        failed.diagnostics()
    );

    // A restore never writes into a data directory that holds a store.
    let into_source = restore(&file, &source.node, &passphrase, &[]);
    into_source.assert_code(2);
    into_source.assert_stderr_contains("backup.restore.target_not_empty");
}

/// Every file under `dir`, with its bytes.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            let bytes = fs::read(&path).expect("a file");
            found.insert(path, bytes);
        }
    }
    found
}

/// OPS-07: beside a stopped server whose key was rotated, a command that loads the first key
/// alone (its key settings are not the server's) writes no backup, says which key is missing
/// and changes nothing. With the server's settings the backup is written and verifies.
#[test]
fn ops_07_an_offline_backup_without_the_active_key_is_refused_and_leaves_no_file() {
    let mut source = source();
    let passphrase = passphrase_file(&source.node);
    source.server.stop().assert_graceful_shutdown();
    let config = source.node.config_path();
    let rotated = run_tenko(&["kek", "rotate", "--config", text(&config)], &[]);
    rotated.assert_code(0);
    let active = rotated
        .stdout
        .strip_prefix("rotated to ")
        .and_then(|rest| rest.split(':').next())
        .unwrap_or_else(|| panic!("the new key is named\n{}", rotated.diagnostics()))
        .to_owned();

    let out = source.node.root().join("offline");
    fs::create_dir(&out).expect("the target directory");
    let create = |env: &[(&str, &str)]| {
        let args = [
            "backup",
            "create",
            "--config",
            text(&config),
            "--out",
            text(&out),
            "--passphrase-file",
            text(&passphrase),
        ];
        run_tenko(&args, env)
    };
    let before = files(&source.node.data_dir());
    let elsewhere = source.node.root().join("other-keys");
    let refused = create(&[("TENKO_KEK__DIR", text(&elsewhere))]);
    refused.assert_code(9);
    refused.assert_stderr_contains("backup.check_failed");
    refused.assert_stderr_contains(&active);
    assert!(files(&out).is_empty(), "{:?}", files(&out).keys());
    assert_eq!(
        fs::read_dir(&out).expect("the target directory").count(),
        0,
        "no work directory stays"
    );
    assert!(
        before == files(&source.node.data_dir()),
        "a refused backup changes nothing in the data directory"
    );

    create(&[]).assert_code(0);
    let written: Vec<PathBuf> = files(&out).into_keys().collect();
    assert_eq!(written.len(), 1, "{written:?}");
    let verified = run_tenko(
        &[
            "backup",
            "verify",
            text(&written[0]),
            "--passphrase-file",
            text(&passphrase),
            "--json",
        ],
        &[],
    );
    verified.assert_code(0);
    let report = verified.json();
    assert_eq!(report["manifest"]["kek"]["active"], active.as_str());
    assert!(report["envelopes"].as_u64() > Some(0), "{report}");
}

/// The warnings `vault.kek.downgrade` of the key status, as cause and file.
fn keys_in_clear(api: &Api) -> Vec<(String, String)> {
    let status = api.get("/system/kek").expect(200);
    status["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter(|w| w["code"] == "vault.kek.downgrade")
        .map(|w| {
            let param = |name| w["params"][name].as_str().unwrap_or_default().to_owned();
            (param("cause"), param("file"))
        })
        .collect()
}

/// What an earlier version left on a node whose backup came from the node itself: its root key
/// in clear in the key directory, while the status says nothing is wrong. The file is a finding
/// to act on. A rotation deletes no root key and names the file. Once it is deleted by hand the
/// finding ends without a restart, and the node starts and opens every secret.
#[test]
fn a_root_key_left_in_clear_is_named_and_can_be_deleted_after_a_rotation() {
    let mut source = source();
    let passphrase = passphrase_file(&source.node);
    let (_, file) = back_up(&source);
    source.server.stop().assert_graceful_shutdown();
    let config = source.node.config_path();
    let key = KekConfig::File {
        path: source.node.kek_path(),
        retired: Vec::new(),
    }
    .load(KekInit::Require)
    .expect("the key file");
    let root = TransferredKek {
        id: key.active().id().to_owned(),
        material: key.active().export_material().expect("the key"),
    };
    KekDir::new(source.node.kek_dir(), std::sync::Arc::new(PlainSealer))
        .import(&[root])
        .expect("the file an earlier version left");
    let left = source.node.kek_dir().join("kek-000001.plain");
    assert!(left.is_file());

    let rotated = run_tenko(&["kek", "rotate", "--config", text(&config)], &[]);
    rotated.assert_code(0);
    rotated.assert_stdout_contains("kek-000001.plain in the key directory still holds a key");
    rotated.assert_stdout_contains("in clear, and it is a root key");
    rotated.assert_stdout_contains("have the service account delete it");
    rotated.assert_stdout_contains("docs/secrets.md, section 8");
    assert!(left.is_file(), "a rotation deletes no root key");

    let mut server = source.node.start();
    source.api.login(None);
    assert_eq!(
        keys_in_clear(&source.api),
        [("plain_left".to_owned(), "kek-000001.plain".to_owned())]
    );
    let findings = source.api.get("/findings?source=health").expect(200);
    let finding = findings["items"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["code"] == "vault.kek.downgrade")
        .unwrap_or_else(|| panic!("the file is a finding: {findings}"));
    assert_eq!(finding["severity"], "act", "{finding}");

    fs::remove_file(&left).expect("deleted by hand");
    assert_eq!(keys_in_clear(&source.api), []);
    server.stop().assert_graceful_shutdown();
    let mut server = source.node.start();
    source.api.login(None);
    // A backup opens every secret.
    back_up(&source);
    server.stop().assert_graceful_shutdown();

    // The last line of a restore sends the reader to the notes above it.
    let restored = restore(&file, &new_host(), &passphrase, &[]);
    restored.assert_code(0);
    restored.assert_stdout_contains("note ");
    restored.assert_stderr_contains("Read the notes above");
    restored.assert_stderr_contains("The service account reads the files in");
}

/// On Linux, as `docs/backup.md` section 6 says: the commands that guess the key provider are
/// refused where the installer's sealed key lies beside the configuration, whatever
/// `systemd-creds` can do for the account, where the named credential is missing, and where a new
/// key would be a plain file, also when the tool stops after the check. A person who asks gets
/// the plain file. With the settings of the unit the commands work, name the file that was left,
/// and the root key can be replaced.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn an_offline_command_writes_no_key_in_clear_unasked() {
    use std::os::unix::fs::PermissionsExt as _;

    let mut source = source();
    let passphrase = passphrase_file(&source.node);
    let (_, file) = back_up(&source);
    source.server.stop().assert_graceful_shutdown();

    let host = Node::new().with_kek(serve_support::Kek::Platform);
    host.write_config();
    let config = host.config_path();
    let config = text(&config);
    // A tool that notes each call. It does as if it sealed for the first `SEALS` calls, none
    // unless told, and has no TPM2; a command asks it three times each time that it decides.
    let tool = host.root().join("creds-tool");
    let asked = host.root().join("creds-tool.asked");
    let script = r#"#!/bin/sh
echo >> "$0.asked"
[ "$1" != has-tpm2 ] && [ "$(wc -l < "$0.asked")" -le "${SEALS:-0}" ] || exit 1
cat
"#;
    fs::write(&tool, script).expect("the tool");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod");
    let tool = ("TENKO_KEK__TOOL", text(&tool));
    let sealed_key = host.root().join("kek.cred");
    let refused_with = |env: (&str, &str), args: &[&str], code: &str| {
        let _ = fs::remove_file(&asked);
        let outcome = run_tenko(args, &[tool, env]);
        outcome.assert_code(4);
        outcome.assert_stderr_contains(&format!("[{code}] "));
        outcome.assert_stderr_contains("docs/backup.md, section 6");
        let said = outcome.stderr.to_lowercase();
        assert!(!said.contains("allow_plain"), "{}", outcome.diagnostics());
    };
    let refused = |args: &[&str], code: &str| refused_with(("SEALS", "0"), args, code);
    // No passphrase and no token: a refusal that came after them would name them instead.
    let dry = [
        "backup",
        "restore",
        text(&file),
        "--config",
        config,
        "--dry-run",
    ];
    let join = [
        "cluster",
        "join",
        "--controller",
        "https://ddi.example.test:8443",
        "--address",
        "controller-2.example.test:8444",
        "--config",
        config,
    ];
    let writing: [&[&str]; 3] = [&dry, &dry[..5], &join];

    fs::write(&sealed_key, "sealed for the service manager").expect("the sealed key");
    for args in writing {
        refused(args, "vault.kek.unavailable");
    }
    assert!(!asked.exists(), "the tool is not asked");
    fs::remove_file(&sealed_key).expect("no sealed key");
    for args in writing {
        refused(args, "vault.kek.plain_refused");
    }
    assert!(asked.exists(), "the tool is asked");
    // The provider that the unit names, without the service manager: the dry run says it too.
    let named = ("TENKO_KEK__PROVIDER", "systemd_credential");
    for args in writing {
        refused_with(named, args, "vault.kek.unavailable");
    }
    assert!(!host.data_dir().exists(), "nothing was written");
    // The tool stops after the check: the write asks the same question.
    let real = [&dry[..5], &["--passphrase-file", text(&passphrase)]].concat();
    refused_with(("SEALS", "3"), &real, "vault.kek.plain_refused");
    assert!(!host.kek_dir().exists(), "no key was written");

    // Asked for: the plain file, and the report says so.
    let plain = ("TENKO_KEK__ALLOW_PLAIN", "true");
    let restored = run_tenko(&real, &[tool, plain]);
    restored.assert_code(0);
    restored.assert_stdout_contains("no OS protection");
    let kek_files = || -> Vec<String> {
        files(&host.kek_dir())
            .into_keys()
            .map(|path| {
                path.file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    };
    assert_eq!(kek_files(), ["kek-000001.plain"]);

    // A plain node still gets its backup unasked; a new key does not.
    let out = host.root().join("out");
    fs::create_dir(&out).expect("the target directory");
    let rotate = ["kek", "rotate", "--config", config];
    let create = ["backup", "create", "--config", config, "--out", text(&out)];
    let create = [&create[..], &["--passphrase-file", text(&passphrase)]].concat();
    refused(&rotate, "vault.kek.plain_refused");
    refused_with(("SEALS", "6"), &rotate, "vault.kek.plain_refused");
    assert_eq!(kek_files(), ["kek-000001.plain"]);
    refused_with(named, &create[..6], "vault.kek.unavailable");
    run_tenko(&create, &[tool]).assert_code(0);
    fs::write(&sealed_key, "sealed for the service manager").expect("the sealed key");
    refused(&rotate, "vault.kek.unavailable");
    refused(&create[..6], "vault.kek.unavailable");
    assert_eq!(kek_files(), ["kek-000001.plain"]);

    // The settings of the unit, on a host with the root key that the backup came from: the
    // file holds that root key, so the rotation leaves it and names it.
    let credentials = host.root().join("credentials");
    fs::create_dir(&credentials).expect("the credentials directory");
    fs::copy(source.node.kek_path(), credentials.join("tenko_kek")).expect("the root key");
    let unit = [
        tool,
        ("TENKO_KEK__PROVIDER", "systemd_credential"),
        ("TENKO_KEK__CREDENTIAL", "tenko_kek"),
        ("CREDENTIALS_DIRECTORY", text(&credentials)),
    ];
    let rotated = run_tenko(&rotate, &unit);
    rotated.assert_code(0);
    rotated.assert_stdout_contains("kek-000001.plain in the key directory still holds a key");
    rotated.assert_stdout_contains("in clear, and it is a root key");
    assert_eq!(kek_files(), ["kek-000001.plain", "kek-000002.wrap"]);
    fs::remove_file(host.kek_dir().join("kek-000001.plain")).expect("deleted by hand");
    // A backup opens every secret.
    run_tenko(&create, &unit).assert_code(0);

    // A new root key: the old one is given once more, under another name, for one rotation.
    let old = credentials.join("tenko_kek_old");
    fs::rename(credentials.join("tenko_kek"), &old).expect("the old root key");
    fs::write(credentials.join("tenko_kek"), OTHER_KEK).expect("a new root key");
    let both = [&unit[..], &[("TENKO_KEK__RETIRED", "tenko_kek_old")]].concat();
    run_tenko(&rotate, &both).assert_code(0);
    assert_eq!(kek_files(), ["kek-000003.wrap"]);
    fs::remove_file(&old).expect("the old root key is gone");
    run_tenko(&create, &unit).assert_code(0);
}
