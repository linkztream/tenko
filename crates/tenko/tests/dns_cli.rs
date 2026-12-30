//! The DNS commands of the client (`tenko dns ...`) against a real `tenko serve`, in
//! separate processes: zones, records with and without `--dry-run`, zone file import and
//! export (MIG-15), access lists and TSIG keys.

mod serve_support;

use std::fs;

use serve_support::{Node, Outcome, api::Api};

const ZONE: &str = "example.test";
const COPY: &str = "copy.test";

/// A zone file with `$ORIGIN`, `$TTL`, a `$GENERATE` line, and a record of class CH, which
/// the import cannot take and reports as a loss.
const ZONE_FILE: &str = "\
$ORIGIN example.test.
$TTL 600
@ IN SOA ns1.example.test. hostmaster.example.test. 1 3600 900 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.53
@ IN MX 10 mail
mail IN A 192.0.2.25
$GENERATE 1-3 host$ A 192.0.2.$
@ IN TXT \"v=spf1 -all\"
chaos CH TXT \"version\"
";

/// The records of `dns record list --json`, as `name type data` lines.
fn record_lines(outcome: &Outcome) -> Vec<String> {
    outcome.assert_code(0);
    let mut lines = Vec::new();
    for line in outcome.stdout.lines().skip(1) {
        let cells: Vec<&str> = line.split_whitespace().collect();
        lines.push(format!(
            "{} {} {}",
            cells[0],
            cells[1],
            cells[3..cells.len() - 1].join(" ")
        ));
    }
    lines
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn zones_records_and_zone_files() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);

    // Zones.
    node.client(&["dns", "zone", "list"])
        .assert_code(0)
        .assert_stdout_contains("NAME");
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--kind",
        "primary",
        "--ns",
        "ns1",
        "--ns",
        "ns2.example.test",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
        "--serial",
        "counter",
        "--ttl",
        "300",
        "--description",
        "test zone",
    ])
    .assert_code(0)
    .assert_stdout_contains("created zone example.test (");
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
    ])
    .assert_code(5)
    .assert_stderr_contains("tenko dns zone create: error[dns.zone.exists]");
    node.client(&["dns", "zone", "list"])
        .assert_code(0)
        .assert_stdout_contains(ZONE)
        .assert_stdout_contains("primary");
    let by_name = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    by_name.assert_code(0);
    let id = by_name.json()["id"].as_str().expect("an id").to_owned();
    assert_eq!(by_name.json()["soa"]["mname"], "ns1.example.test");
    assert_eq!(by_name.json()["serial"], "counter");
    node.client(&["dns", "zone", "get", &id])
        .assert_code(0)
        .assert_stdout_contains("name           example.test")
        .assert_stdout_contains("test zone");
    node.client(&["dns", "zone", "get", "missing.test"])
        .assert_code(5)
        .assert_stderr_contains("error[dns.zone.not_found]");
    node.client(&[
        "dns",
        "zone",
        "update",
        ZONE,
        "--refresh",
        "7200",
        "--description",
        "changed",
    ])
    .assert_code(0)
    .assert_stdout_contains("updated zone example.test");
    let updated = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    assert_eq!(updated.json()["soa"]["refresh"], 7200);
    assert_eq!(updated.json()["soa"]["mname"], "ns1.example.test");
    assert_eq!(updated.json()["description"], "changed");
    node.client(&[
        "dns",
        "zone",
        "update",
        ZONE,
        "--description",
        "x",
        "--if-match",
        "1",
    ])
    .assert_code(5)
    .assert_stderr_contains("(HTTP 412)");
    node.client(&["dns", "zone", "update", ZONE]).assert_code(2);
    // Protected first labels: checked by the server, kept beside the rest of the policy.
    node.client(&[
        "dns",
        "zone",
        "update",
        ZONE,
        "--protected-labels",
        "proxy,wpad",
    ])
    .assert_code(5)
    .assert_stderr_contains("update.protected_labels: wpad is always protected");
    node.client(&[
        "dns",
        "zone",
        "update",
        ZONE,
        "--protected-labels",
        "proxy, intranet",
    ])
    .assert_code(0);
    let protected = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    assert_eq!(
        protected.json()["update"]["protected_labels"],
        serde_json::json!(["proxy", "intranet"])
    );
    assert_eq!(protected.json()["update"]["require_tsig"], true);
    node.client(&["dns", "zone", "update", ZONE, "--protected-labels", ""])
        .assert_code(0);
    let cleared = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    assert!(cleared.json()["update"].get("protected_labels").is_none());

    // Records: the apex has the NS set already.
    let before = record_lines(&node.client(&["dns", "record", "list", ZONE]));
    assert!(
        before
            .iter()
            .any(|l| l.starts_with("example.test NS ns1.example.test")),
        "{before:?}"
    );

    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "www",
        "A",
        "192.0.2.80",
        "--dry-run",
    ])
    .assert_code(0)
    .assert_stdout_contains("+ www.example.test 300 A 192.0.2.80")
    .assert_stdout_contains("dry run: nothing was written");
    assert_eq!(
        record_lines(&node.client(&["dns", "record", "list", ZONE])),
        before
    );

    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "www",
        "A",
        "192.0.2.80",
        "--ttl",
        "120",
    ])
    .assert_code(0)
    .assert_stdout_contains("+ www.example.test 120 A 192.0.2.80")
    .assert_stdout_contains("applied 1 change(s), serial ");
    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "www.example.test.",
        "A",
        "192.0.2.81",
    ])
    .assert_code(0);
    node.client(&["dns", "record", "add", ZONE, "@", "MX", "10", "mail"])
        .assert_code(0);
    node.client(&["dns", "record", "add", ZONE, "@", "TXT", "v=spf1 -all"])
        .assert_code(0);
    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "_sip._tcp",
        "SRV",
        "0 5 5060 sip.example.test",
    ])
    .assert_code(0);
    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "@",
        "CAA",
        "0 issue \"ca.example.test\"",
    ])
    .assert_code(0);
    node.client(&["dns", "record", "add", ZONE, "v6", "AAAA", "2001:db8::6"])
        .assert_code(0);
    node.client(&["dns", "record", "add", ZONE, "alias", "CNAME", "www"])
        .assert_code(0);
    node.client(&[
        "dns",
        "record",
        "add",
        ZONE,
        "1.2.0.192.in-addr",
        "PTR",
        "www",
    ])
    .assert_code(0);
    node.client(&["dns", "record", "add", ZONE, "www", "A", "not-an-address"])
        .assert_code(2)
        .assert_stderr_contains("is not an IPv4 address");

    let listed = record_lines(&node.client(&["dns", "record", "list", ZONE]));
    for wanted in [
        "www.example.test A 192.0.2.80",
        "www.example.test A 192.0.2.81",
        "example.test MX 10 mail.example.test",
        "example.test TXT \"v=spf1 -all\"",
        "_sip._tcp.example.test SRV 0 5 5060 sip.example.test",
        "example.test CAA 0 issue \"ca.example.test\"",
        "v6.example.test AAAA 2001:db8::6",
        "alias.example.test CNAME www.example.test",
    ] {
        assert!(
            listed.iter().any(|l| l == wanted),
            "{wanted} is missing: {listed:?}"
        );
    }
    let only_a = record_lines(&node.client(&["dns", "record", "list", ZONE, "--type", "A"]));
    assert_eq!(only_a.len(), 2, "{only_a:?}");
    let prefixed = record_lines(&node.client(&["dns", "record", "list", ZONE, "--name", "www"]));
    assert_eq!(prefixed.len(), 2, "{prefixed:?}");
    let paged = node.client(&["dns", "record", "list", ZONE, "--limit", "1"]);
    paged
        .assert_code(0)
        .assert_stderr_contains("more records follow");
    let json = node.client(&["dns", "record", "list", ZONE, "--json", "--type", "MX"]);
    assert_eq!(
        json.json()["items"][0]["records"][0]["exchange"],
        "mail.example.test"
    );

    // Replace, remove and delete, each with a dry run first.
    node.client(&[
        "dns",
        "record",
        "replace",
        ZONE,
        "www",
        "A",
        "192.0.2.90",
        "--dry-run",
    ])
    .assert_code(0)
    .assert_stdout_contains("- www.example.test 120 A 192.0.2.80")
    .assert_stdout_contains("+ www.example.test 120 A 192.0.2.90");
    assert_eq!(
        record_lines(&node.client(&["dns", "record", "list", ZONE])),
        listed
    );
    node.client(&["dns", "record", "replace", ZONE, "www", "A", "192.0.2.90"])
        .assert_code(0);
    let after_replace =
        record_lines(&node.client(&["dns", "record", "list", ZONE, "--name", "www"]));
    assert_eq!(after_replace, ["www.example.test A 192.0.2.90"]);

    node.client(&["dns", "record", "add", ZONE, "www", "A", "192.0.2.91"])
        .assert_code(0);
    node.client(&["dns", "record", "remove", ZONE, "www", "A", "192.0.2.90"])
        .assert_code(0);
    let after_remove =
        record_lines(&node.client(&["dns", "record", "list", ZONE, "--name", "www"]));
    assert_eq!(after_remove, ["www.example.test A 192.0.2.91"]);

    node.client(&["dns", "record", "delete", ZONE, "www", "A", "--dry-run"])
        .assert_code(0)
        .assert_stdout_contains("- www.example.test 120 A 192.0.2.91");
    assert_eq!(
        record_lines(&node.client(&["dns", "record", "list", ZONE, "--name", "www"])).len(),
        1
    );
    node.client(&["dns", "record", "delete", ZONE, "www", "A"])
        .assert_code(0);
    assert_eq!(
        record_lines(&node.client(&["dns", "record", "list", ZONE, "--name", "www"])),
        Vec::<String>::new()
    );
    node.client(&["dns", "record", "delete", ZONE, "alias", "CNAME", "www"])
        .assert_code(2);
    node.client(&["dns", "record", "add", ZONE, "x", "A"])
        .assert_code(2);

    // Import: the preview writes nothing, the real import reports the same.
    let dir = node.root().to_path_buf();
    let file = dir.join("in.zone");
    fs::write(&file, ZONE_FILE).expect("write the zone file");
    let file = file.to_str().expect("UTF-8 path").to_owned();
    let preview = node.client(&["dns", "import", ZONE, &file, "--replace", "--dry-run"]);
    preview
        .assert_code(0)
        .assert_stdout_contains("preview:")
        .assert_stdout_contains("records per type:")
        .assert_stdout_contains("losses: ")
        .assert_stdout_contains("line 10: [dns.zonefile.class]");
    let preview_json = node.client(&[
        "dns",
        "import",
        ZONE,
        &file,
        "--replace",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(preview_json.json()["dry_run"], true);
    assert!(
        preview_json.json()["losses"]
            .as_array()
            .is_some_and(|l| !l.is_empty())
    );
    let unchanged = record_lines(&node.client(&["dns", "record", "list", ZONE]));
    assert!(
        unchanged.iter().any(|l| l.starts_with("example.test CAA ")),
        "{unchanged:?}"
    );

    let imported = node.client(&["dns", "import", ZONE, &file, "--replace"]);
    imported
        .assert_code(0)
        .assert_stdout_contains("imported:")
        .assert_stdout_contains("line 10: [dns.zonefile.class]");
    let after = record_lines(&node.client(&["dns", "record", "list", ZONE]));
    for wanted in [
        "host1.example.test A 192.0.2.1",
        "host3.example.test A 192.0.2.3",
        "mail.example.test A 192.0.2.25",
        "example.test MX 10 mail.example.test",
    ] {
        assert!(
            after.iter().any(|l| l == wanted),
            "{wanted} is missing: {after:?}"
        );
    }
    assert!(
        !after.iter().any(|l| l.starts_with("example.test CAA ")),
        "{after:?}"
    );

    // Export, twice: the same bytes. Written to a file, they are the server's bytes.
    let export_a = dir.join("a.zone");
    let export_a_path = export_a.to_str().expect("UTF-8 path").to_owned();
    node.client(&["dns", "export", ZONE, "--file", &export_a_path])
        .assert_code(0)
        .assert_stderr_contains("byte(s) written to");
    let first = fs::read(&export_a).expect("the export");
    let on_stdout = node.client(&["dns", "export", ZONE]);
    on_stdout.assert_code(0);
    assert_eq!(on_stdout.stdout.as_bytes(), first.as_slice());
    let text = String::from_utf8(first.clone()).expect("UTF-8");
    assert!(text.contains("$ORIGIN example.test."), "{text}");

    // The export imports back into the same zone and exports the same bytes ...
    node.client(&["dns", "import", ZONE, &export_a_path, "--replace"])
        .assert_code(0)
        .assert_stdout_contains("losses: none");
    let again = node.client(&["dns", "export", ZONE]);
    // An import that changes nothing leaves the serial alone (MIG-15).
    assert_eq!(again.stdout, text, "{}", again.stdout);

    // ... and into a second zone, whose export is the first with the names changed.
    node.client(&[
        "dns",
        "zone",
        "create",
        COPY,
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@copy.test",
        "--serial",
        "counter",
    ])
    .assert_code(0);
    let copy_file = dir.join("copy-in.zone");
    fs::write(&copy_file, text.replace(ZONE, COPY)).expect("write the copy");
    let copy_file = copy_file.to_str().expect("UTF-8 path").to_owned();
    node.client(&["dns", "import", COPY, &copy_file, "--replace"])
        .assert_code(0)
        .assert_stdout_contains("losses: none");
    let copy_export = node.client(&["dns", "export", COPY]);
    copy_export.assert_code(0);
    // The file's serial is newer than the new zone's, so it is kept.
    assert_eq!(copy_export.stdout, text.replace(ZONE, COPY));
    node.client(&["dns", "import", ZONE, "/no/such/file", "--dry-run"])
        .assert_code(2);

    // Delete: by name, then by identifier.
    node.client(&["dns", "zone", "delete", COPY])
        .assert_code(0)
        .assert_stdout_contains("deleted zone copy.test");
    node.client(&["dns", "zone", "delete", &id])
        .assert_code(0)
        .assert_stdout_contains("deleted zone example.test");
    node.client(&["dns", "zone", "get", ZONE]).assert_code(5);

    server.stop().assert_graceful_shutdown();
}

/// `make-static` lists the names that an approved Windows import left open, and changes
/// nothing: a token cannot, so without `--dry-run` the command names the web interface.
#[test]
fn the_open_names_of_a_zone_are_listed() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
    ])
    .assert_code(0);
    let file = node.root().join("windows.zone");
    let text = "files 1200 IN A 192.0.2.80\npc01 [AGE:3660412] 1200 A 192.0.2.21\n";
    fs::write(&file, text).expect("write the zone file");
    let file = file.to_str().expect("UTF-8 path").to_owned();
    let import = ["dns", "import", ZONE, &file, "--windows"];
    let preview = node.client(&[&import[..], &["--dry-run", "--json"]].concat());
    preview.assert_code(0);
    let digest = preview.json()["claimable_digest"].clone();
    let digest = digest.as_str().expect("a digest");
    node.client(&[&import[..], &["--approve-claimable", digest]].concat())
        .assert_code(0);

    let act = ["dns", "zone", "make-static", ZONE];
    let list = [&act[..], &["--dry-run"]].concat();
    let listed = node.client(&list);
    listed
        .assert_code(0)
        .assert_stdout_contains("pc01.example.test  A     1200  192.0.2.21  default")
        .assert_stdout_contains(
            "example.test: 1 record sets would become static and 0 would go to the owner of their name; 1 of these came from an approved Windows import",
        )
        .assert_stdout_contains(
            "0 dynamic record sets at names without an owner would stay open; 0 record sets wait for a next round",
        );
    assert!(!listed.stdout.contains("files"), "{}", listed.stdout);
    let json = node.client(&[&list[..], &["--json"]].concat());
    json.assert_code(0);
    assert_eq!(json.json()["sets"][0]["name"], "pc01.example.test");

    node.client(&act)
        .assert_code(2)
        .assert_stderr_contains("Make names static on the zone's page in the web interface");
    node.client(&[&list[..], &["--dynamic"]].concat())
        .assert_code(5)
        .assert_stderr_contains("error[dns.owner.off]");
    assert_eq!(node.client(&list).stdout, listed.stdout, "nothing changed");
    server.stop().assert_graceful_shutdown();
}

/// The records that answer for other names, as an update could write them before every zone
/// guarded them.
const GUARDED_FILE: &str = "\
$ORIGIN example.test.
$TTL 600
@ IN SOA ns1.example.test. hostmaster.example.test. 1 3600 900 1209600 300
@ IN NS ns1
@ IN NS ns.other.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
_tcp IN NS ns.other.test.
branch IN DNAME other.test.
signed IN NS ns1.signed
signed IN DS 1 13 2 0707070707070707070707070707070707070707070707070707070707070707
wpad IN A 192.0.2.66
* IN A 192.0.2.66
";

/// What the changelog tells an administrator to search for and remove: by type, or by the
/// start of the name where the name is what gives it away.
#[test]
fn records_that_answer_for_other_names_are_found_and_removed() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    let file = node.root().join("guarded.zone");
    fs::write(&file, GUARDED_FILE).expect("write the zone file");
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--kind",
        "primary",
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
    ])
    .assert_code(0);
    let file = file.to_str().expect("a path");
    node.client(&["dns", "import", ZONE, file, "--replace"])
        .assert_code(0);

    let list = |by: &str, what: &str| {
        record_lines(&node.client(&["dns", "record", "list", ZONE, by, what]))
    };
    assert_eq!(
        list("--type", "NS"),
        [
            "example.test NS ns1.example.test",
            "example.test NS ns.other.test",
            "_tcp.example.test NS ns.other.test",
            "signed.example.test NS ns1.signed.example.test",
        ]
    );
    assert_eq!(
        list("--type", "DNAME"),
        ["branch.example.test DNAME other.test"]
    );
    let signed = list("--type", "DS");
    assert!(
        signed.len() == 1 && signed[0].starts_with("signed.example.test DS "),
        "{signed:?}"
    );
    assert_eq!(list("--name", "wpad"), ["wpad.example.test A 192.0.2.66"]);
    assert_eq!(list("--name", "*"), ["*.example.test A 192.0.2.66"]);

    let own = "ns1.example.test";
    node.client(&[
        "dns",
        "record",
        "replace",
        ZONE,
        "@",
        "NS",
        own,
        "--take-over",
    ])
    .assert_code(0);
    for (name, rtype) in [
        ("_tcp", "NS"),
        ("branch", "DNAME"),
        ("wpad", "A"),
        ("*", "A"),
    ] {
        node.client(&["dns", "record", "delete", ZONE, name, rtype, "--take-over"])
            .assert_code(0);
    }
    assert_eq!(
        list("--type", "NS"),
        [
            "example.test NS ns1.example.test",
            "signed.example.test NS ns1.signed.example.test",
        ]
    );
    assert_eq!(list("--type", "DNAME"), [""; 0]);
    assert_eq!(
        list("--type", "A"),
        [
            "ns1.example.test A 192.0.2.53",
            "www.example.test A 192.0.2.80",
        ]
    );

    server.stop().assert_graceful_shutdown();
}

/// Creates [`ZONE`] with a default TTL of 300 seconds.
fn create_zone(node: &Node) {
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
        "--ttl",
        "300",
    ])
    .assert_code(0);
}

/// DS, TLSA, SVCB and HTTPS from the command line: what the server took is listed as it was
/// typed, a changed record leaves the TTL and the other records alone, and a refusal says why.
#[test]
fn digests_and_service_bindings_are_added_changed_and_removed() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    create_zone(&node);

    let record = |op: &str, name: &str, rtype: &str, data: &[&str]| {
        let mut args = vec!["dns", "record", op, ZONE, name, rtype];
        args.extend(data);
        node.client(&args)
    };
    let list =
        |rtype: &str| record_lines(&node.client(&["dns", "record", "list", ZONE, "--type", rtype]));
    let (one, two, three) = ("AB".repeat(32), "CD".repeat(32), "EF".repeat(32));

    record("add", "lab", "NS", &["ns1.lab"]).assert_code(0);
    let old = format!("12345 13 2 {one}");
    record("add", "lab", "DS", &[&old, "--ttl", "120"]).assert_code(0);
    record(
        "add",
        "lab",
        "DS",
        &["12346", "13", "2", &two.to_lowercase()],
    )
    .assert_code(0);
    assert_eq!(
        list("DS"),
        [
            format!("lab.example.test DS {old}"),
            format!("lab.example.test DS 12346 13 2 {two}"),
        ]
    );
    // The key of the child changed: the new DS comes, the old one goes, the other stays.
    record("add", "lab", "DS", &["12347", "13", "2", &three])
        .assert_code(0)
        .assert_stdout_contains(&format!("+ lab.example.test 120 DS 12347 13 2 {three}"))
        .assert_stdout_contains(&format!("+ lab.example.test 120 DS 12346 13 2 {two}"));
    record("remove", "lab", "DS", &[&old]).assert_code(0);
    assert_eq!(
        list("DS"),
        [
            format!("lab.example.test DS 12346 13 2 {two}"),
            format!("lab.example.test DS 12347 13 2 {three}"),
        ]
    );
    record("add", "lab", "DS", &["12348", "13", "2", &one[..40]])
        .assert_code(2)
        .assert_stderr_contains("64 hexadecimal digits");
    record("add", "@", "DS", &[&old])
        .assert_code(5)
        .assert_stderr_contains("DS belongs to the parent zone, not the apex");

    let tlsa = format!("3 1 1 {one}");
    record("add", "_25._tcp.mail", "TLSA", &[&tlsa]).assert_code(0);
    assert_eq!(
        list("TLSA"),
        [format!("_25._tcp.mail.example.test TLSA {tlsa}")]
    );
    record(
        "add",
        "www",
        "HTTPS",
        &["1", ".", "alpn=h3,h2", "port=8443"],
    )
    .assert_code(0);
    record("add", "_dns", "SVCB", &["1 dns alpn=dot"]).assert_code(0);
    assert_eq!(
        list("HTTPS"),
        ["www.example.test HTTPS 1 . alpn=h3,h2 port=8443"]
    );
    assert_eq!(
        list("SVCB"),
        ["_dns.example.test SVCB 1 dns.example.test. alpn=dot"]
    );
    record("remove", "www", "HTTPS", &["1 . port=8443 alpn=h3,h2"]).assert_code(0);
    assert_eq!(list("HTTPS"), [""; 0]);

    server.stop().assert_graceful_shutdown();
}

/// `--dhcp-updates` changes one field: the clients that may update the zone, its protected
/// labels and its Kerberos settings stay.
#[test]
fn dhcp_updates_are_switched_without_the_rest_of_the_update_policy() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    create_zone(&node);
    let acl = node.client(&[
        "dns",
        "acl",
        "create",
        "lan",
        "--entry",
        "192.0.2.0/24",
        "--json",
    ]);
    acl.assert_code(0);
    let zone = || node.client(&["dns", "zone", "get", ZONE, "--json"]).json();
    let mut policy = serde_json::json!({
        "allowed": [acl.json()["id"]],
        "require_tsig": true,
        "may_replace_ipam": true,
        "protected_labels": ["proxy"],
        "kerberos": {
            "realms": ["CORP.EXAMPLE.TEST"],
            "ownership": "windows",
            "owner_hold_days": 21,
            "privileged": ["S-1-5-21-1000-2000-3000-512"],
        },
    });
    let mut api = Api::new(&node);
    api.login_password();
    let path = format!("/dns/zones/{}", zone()["id"].as_str().expect("an id"));
    api.patch(&path, &serde_json::json!({ "update": policy }), None)
        .ok();
    assert_eq!(zone()["update"], policy);

    for value in ["true", "false"] {
        node.client(&["dns", "zone", "update", ZONE, "--dhcp-updates", value])
            .assert_code(0);
        policy["dhcp"] = serde_json::json!(value == "true");
        assert_eq!(zone()["update"], policy);
    }
    // Both parts of the policy in one command.
    node.client(&[
        "dns",
        "zone",
        "update",
        ZONE,
        "--dhcp-updates",
        "true",
        "--protected-labels",
        "intranet",
    ])
    .assert_code(0);
    policy["dhcp"] = serde_json::json!(true);
    policy["protected_labels"] = serde_json::json!(["intranet"]);
    assert_eq!(zone()["update"], policy);

    server.stop().assert_graceful_shutdown();
}

#[test]
fn access_lists_and_keys() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);

    node.client(&[
        "dns",
        "acl",
        "create",
        "lan",
        "--entry",
        "192.0.2.0/24",
        "--entry",
        "2001:db8::/32,deny",
        "--entry",
        "any,deny",
        "--description",
        "the lan",
    ])
    .assert_code(0)
    .assert_stdout_contains("created access list lan (");
    node.client(&["dns", "acl", "create", "bad", "--entry", "nonsense"])
        .assert_code(2);
    node.client(&["dns", "acl", "list"])
        .assert_code(0)
        .assert_stdout_contains("lan")
        .assert_stdout_contains("192.0.2.0/24 2001:db8::/32,deny any,deny");
    let by_name = node.client(&["dns", "acl", "get", "lan", "--json"]);
    by_name.assert_code(0);
    let id = by_name.json()["id"].as_str().expect("an id").to_owned();
    node.client(&["dns", "acl", "get", &id])
        .assert_code(0)
        .assert_stdout_contains("name         lan")
        .assert_stdout_contains("entry 2      2001:db8::/32,deny");
    node.client(&[
        "dns",
        "acl",
        "update",
        "lan",
        "--entry",
        "198.51.100.0/24",
        "--name",
        "office",
    ])
    .assert_code(0)
    .assert_stdout_contains("updated access list office");
    node.client(&["dns", "acl", "get", "office"])
        .assert_code(0)
        .assert_stdout_contains("198.51.100.0/24");
    node.client(&["dns", "acl", "get", "lan"])
        .assert_code(5)
        .assert_stderr_contains("error[dns.acl.not_found]");
    node.client(&["dns", "acl", "delete", "office"])
        .assert_code(0)
        .assert_stdout_contains("deleted access list office");
    assert!(
        !node
            .client(&["dns", "acl", "list"])
            .stdout
            .contains("office"),
        "the list is deleted"
    );

    // Keys: the server lets only an interactive session create or delete a TSIG key
    // (ADR 0017), so the API token of the client is refused; reading works.
    node.client(&["dns", "key", "list"])
        .assert_code(0)
        .assert_stdout_contains("ALGORITHM");
    node.client(&["dns", "key", "create", "transfer-key"])
        .assert_code(5)
        .assert_stderr_contains("tenko dns key create: error[auth.forbidden]")
        .assert_stderr_contains("(HTTP 403)");
    node.client(&["dns", "key", "delete", "transfer-key"])
        .assert_code(5)
        .assert_stderr_contains("error[auth.forbidden]");
    node.client(&["dns", "key", "get", "transfer-key"])
        .assert_code(5)
        .assert_stderr_contains("error[dns.key.not_found]");
    let empty = node.client(&["dns", "key", "list", "--json"]);
    assert_eq!(empty.json()["items"], serde_json::json!([]));

    server.stop().assert_graceful_shutdown();
}

/// The client's API token turns a zone's signing on and off end to end, since its owner, the
/// administrator, has `dns.keys`. The command line has no confirm command: the DS at the parent
/// is confirmed on the job page or through the jobs route.
#[test]
fn signing_is_turned_on_and_off_with_a_token_and_there_is_no_confirm_command() {
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    node.client(&[
        "dns",
        "zone",
        "create",
        ZONE,
        "--kind",
        "primary",
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
    ])
    .assert_code(0);

    node.client(&["dns", "dnssec", "enable", ZONE, "--csk"])
        .assert_code(0)
        .assert_stdout_contains("dnssec online");
    let zone = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    zone.assert_code(0);
    assert_eq!(zone.json()["dnssec"]["mode"], "online", "{}", zone.stdout);
    assert_eq!(zone.json()["dnssec"]["csk"], true, "{}", zone.stdout);
    node.client(&["dns", "dnssec", "disable", ZONE])
        .assert_code(0);
    let zone = node.client(&["dns", "zone", "get", ZONE, "--json"]);
    assert_eq!(zone.json()["dnssec"]["mode"], "off", "{}", zone.stdout);

    node.client(&["dns", "dnssec", "confirm", ZONE])
        .assert_code(2);

    server.stop().assert_graceful_shutdown();
}

/// The peak resident memory of a process in bytes: `VmHWM` on Linux, the peak working set
/// on Windows.
fn peak_memory(pid: u32) -> Option<u64> {
    if cfg!(target_os = "linux") {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kib * 1024)
    } else if cfg!(windows) {
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).PeakWorkingSet64"),
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&output.stdout).trim().parse().ok()
    } else {
        None
    }
}

/// The zone file named by `TENKO_ZONE_FILE` (a file of `example.test`, such as the 1 M-record
/// file of `phase2-dns zonegen --records 1000000`) through a real server: import, export,
/// import of the export into a second server's zone, export again, the bytes compared, the
/// times and the server's peak memory printed. A measurement, not a check: `cargo test -p
/// tenko --release --test dns_cli a_large_zone_file -- --ignored --nocapture`.
#[test]
#[ignore = "needs TENKO_ZONE_FILE; a measurement"]
fn a_large_zone_file_round_trips_through_the_server() {
    use std::time::Instant;
    let path = std::env::var("TENKO_ZONE_FILE").expect("TENKO_ZONE_FILE");
    let mut node = Node::new();
    let mut server = node.start();
    node.setup_and_login(&server);
    let create = [
        "dns",
        "zone",
        "create",
        ZONE,
        "--ns",
        "ns1",
        "--mname",
        "ns1",
        "--rname",
        "hostmaster@example.test",
        "--serial",
        "counter",
    ];
    node.client(&create).assert_code(0);
    let started = Instant::now();
    node.client(&[
        "dns",
        "import",
        ZONE,
        &path,
        "--replace",
        "--wait-secs",
        "3600",
    ])
    .assert_code(0);
    let imported = started.elapsed();
    let dir = node.data_dir().join("measure");
    fs::create_dir_all(&dir).expect("dir");
    let first = dir.join("first.zone");
    let first_path = first.to_str().expect("UTF-8").to_owned();
    let started = Instant::now();
    node.client(&["dns", "export", ZONE, "--file", &first_path])
        .assert_code(0);
    let exported = started.elapsed();
    let peak = peak_memory(server.id());
    let first_bytes = fs::read(&first).expect("export");
    println!(
        "import {imported:?}, export {exported:?} ({} bytes), server peak memory {:?} MiB",
        first_bytes.len(),
        peak.map(|bytes| bytes / (1024 * 1024))
    );
    let _ = server.stop();
    drop(server);

    let mut node2 = Node::new();
    let mut server2 = node2.start();
    node2.setup_and_login(&server2);
    node2.client(&create).assert_code(0);
    let started = Instant::now();
    node2
        .client(&[
            "dns",
            "import",
            ZONE,
            &first_path,
            "--replace",
            "--wait-secs",
            "3600",
        ])
        .assert_code(0);
    let reimported = started.elapsed();
    let second = node2.client(&["dns", "export", ZONE]);
    second.assert_code(0);
    println!(
        "import of the export {reimported:?}, second server peak memory {:?} MiB",
        peak_memory(server2.id()).map(|bytes| bytes / (1024 * 1024))
    );
    assert!(
        second.stdout.as_bytes() == first_bytes.as_slice(),
        "the export imported again exports to the same bytes"
    );
    let _ = server2.stop();
}
