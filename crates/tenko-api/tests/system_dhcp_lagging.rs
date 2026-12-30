//! The warning `dhcp.role.lagging` of the system status (WP14.2 T4d-a, the lease fence): a
//! dhcp role that decides on an image the store has left, because a change set of its
//! tables waited more than 60 s or because the fence warned about a scope within 600 s. The
//! warning carries the node, the seconds behind (0 when only the fence warned) and, for the
//! fence, the scopes by their network; its severity
//! is a warning; the start page has its text in both languages and the documentation names
//! it.

use std::collections::BTreeMap;

use tenko_api::{
    dto::system::{FindingSeverity, StatusWarning},
    routes::system::{DHCP_ROLE_LAGGING, dhcp_role_warnings, diagnostics::severity_of},
};
use tenko_core::{NodeId, PrefixId, Revision, Timestamp, dhcp::BindingState};
use tenko_dhcp::{
    ra::RaReport,
    role::{DhcpStatus, Lagging},
};

/// The status of a serving dhcp role on node 7 with `lagging` and nothing else to report.
fn status(lagging: Option<Lagging>) -> DhcpStatus {
    let none = [
        (BindingState::Free, 0),
        (BindingState::Active, 0),
        (BindingState::Expired, 0),
        (BindingState::Released, 0),
        (BindingState::Abandoned, 0),
        (BindingState::Reset, 0),
        (BindingState::Backup, 0),
    ];
    DhcpStatus {
        node: NodeId(7),
        serving: true,
        accepting: true,
        refusal: None,
        derived: None,
        probe: true,
        probe_expected: false,
        listeners: Vec::new(),
        scopes: 1,
        leases: none,
        last_commit: None,
        revision: Revision(40),
        lag: 0,
        started: Timestamp::UNIX_EPOCH,
        installs: 0,
        proxies: Vec::new(),
        listeners6: Vec::new(),
        scopes6: 0,
        leases6: none,
        ra: RaReport::default(),
        server_duid: None,
        relays: tenko_dhcp::relay::RelayReport::default(),
        limits: tenko_dhcp::limits::LimitReport::default(),
        lagging,
        heard: Vec::new(),
    }
}

fn lagging_of(status: &DhcpStatus) -> Vec<StatusWarning> {
    dhcp_role_warnings(status)
        .into_iter()
        .filter(|warning| warning.code == DHCP_ROLE_LAGGING)
        .collect()
}

#[test]
fn f12_the_code_is_dhcp_role_lagging_with_the_severity_of_a_warning() {
    assert_eq!(DHCP_ROLE_LAGGING, "dhcp.role.lagging");
    assert_eq!(severity_of(DHCP_ROLE_LAGGING), FindingSeverity::Warning);
}

#[test]
fn f12_a_role_that_decides_on_the_stores_image_gets_no_lagging_warning() {
    assert_eq!(lagging_of(&status(None)), Vec::new());
}

#[test]
fn f12a_a_change_set_waiting_more_than_60_s_warns_with_node_and_behind_secs() {
    let warnings = lagging_of(&status(Some(Lagging {
        behind_secs: 75,
        scopes: Vec::new(),
        networks: Vec::new(),
    })));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let expected: BTreeMap<String, String> = [("node", "7"), ("behind_secs", "75")]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    assert_eq!(warnings[0].params, expected, "exactly these params");
    assert_ne!(warnings[0].detail, "");
}

#[test]
fn f12b_a_fence_warning_names_its_scopes_by_network_in_the_params() {
    let (a, b) = (PrefixId::generate(), PrefixId::generate());
    let warnings = lagging_of(&status(Some(Lagging {
        behind_secs: 0,
        scopes: vec![a, b],
        networks: vec!["192.0.2.0/24".to_owned(), "198.51.100.0/24".to_owned()],
    })));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let params = &warnings[0].params;
    assert_eq!(
        params.keys().map(String::as_str).collect::<Vec<_>>(),
        ["behind_secs", "node", "scopes"],
        "exactly these params"
    );
    assert_eq!(params["node"], "7");
    assert_eq!(params["behind_secs"], "0");
    assert_eq!(params["scopes"], "192.0.2.0/24,198.51.100.0/24");
    // What the start page says: no wait, and "since then" after the old rows.
    let detail = &warnings[0].detail;
    assert!(!detail.contains("waited"), "{detail}");
    assert!(
        detail.contains("the scopes 192.0.2.0/24, 198.51.100.0/24 decided on an old row of each. These scopes changed since then and lease nothing new;"),
        "{detail}"
    );
}

/// A file of the repository.
fn repository_file(path: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The unit of `key` in an XLIFF file.
fn unit<'a>(xlf: &'a str, key: &str) -> Option<&'a str> {
    let start = xlf.find(&format!("<unit id=\"{key}\">"))?;
    let end = xlf[start..].find("</unit>")?;
    Some(&xlf[start..start + end])
}

#[test]
fn f12b_the_start_page_has_the_text_in_both_languages_and_the_docs_name_the_warning() {
    let key = "dashboard.finding.health.dhcp.role.lagging";
    let english = repository_file("ui/i18n/en.d/dashboard.xlf");
    let english = unit(&english, key).unwrap_or_else(|| panic!("{key} in English"));
    // What to do: read the log for the role's lines, restart the service.
    assert!(english.contains("log"), "{english}");
    assert!(english.contains("restart"), "{english}");
    let swedish = repository_file("ui/i18n/sv.d/dashboard.xlf");
    let swedish = unit(&swedish, key).unwrap_or_else(|| panic!("{key} in Swedish"));
    assert!(swedish.contains("<target>"), "{swedish}");
    assert!(swedish.contains("starta om"), "{swedish}");

    let dhcp = repository_file("docs/dhcp.md");
    let section = dhcp
        .split("\n### ")
        .find(|section| section.starts_with("10.6 "))
        .expect("docs/dhcp.md section 10.6");
    assert!(section.contains("dhcp.role.lagging"), "docs/dhcp.md 10.6");
    assert!(
        repository_file("docs/observability.md").contains("dhcp.role.lagging"),
        "docs/observability.md"
    );
}
