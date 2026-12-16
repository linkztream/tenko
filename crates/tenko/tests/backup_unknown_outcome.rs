//! A backup whose record write has an unknown outcome keeps its archive: the write may
//! still land, and a record without its file would be worse than a spare file.
//!
//! The store's test hook `TENKO_TEST_REFUSE_WRITES_FILE` names a file whose presence makes
//! the store answer every write `NoQuorum` without applying it (an unknown outcome to the
//! caller, like `Timeout`). It is set on the server process only.

mod serve_support;

use std::{fs, path::Path};

use serde_json::json;
use serve_support::{Node, Proc, api::Api, wait_for_setup_token};

const PASSPHRASE: &str = "harbor-lantern-quartz-ember";

/// The record write of a written backup is refused as an unknown outcome and never
/// lands: the archive stays in the target directory.
#[test]
fn a_backup_whose_record_write_has_an_unknown_outcome_keeps_its_archive() {
    let mut node = Node::new();
    let refuse = node.root().join("refuse-writes");
    let server = node.start_by(|node| {
        node.write_config();
        let mut command = node.serve_command();
        command.env("TENKO_TEST_REFUSE_WRITES_FILE", &refuse);
        Proc::spawn(command)
    });
    let token = wait_for_setup_token(&server);
    let mut api = Api::new(&node);
    api.setup(&token);
    fs::write(&refuse, b"").expect("refuse the writes");
    let reply = api.post("/system/backups", &json!({ "passphrase": PASSPHRASE }));
    fs::remove_file(&refuse).expect("writes again");
    assert_eq!(
        reply.code().as_deref(),
        Some("sys.store.no_quorum"),
        "the record write failed: {}",
        reply.text
    );
    let archives: Vec<String> = fs::read_dir(node.data_dir().join("backups"))
        .map(|entries| {
            entries
                .map_while(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| {
                    Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("tkbk"))
                })
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(archives.len(), 1, "the archive is kept: {archives:?}");
    drop(server);
}
