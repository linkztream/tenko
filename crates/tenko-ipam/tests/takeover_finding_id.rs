//! Row O4 of the takeover findings (WP14.2, T4f-a): the finding index's identifier of a
//! status warning of the takeover findings is its code, `case`, `mirrors` and `ids`; the new
//! params `scopes`, `takeovers`, `evidence`, `deadline` and `silent_since` measure it, as
//! `severity`, `raised_at` and `count` do. Documentation addresses (RFC 2544).

use std::collections::BTreeMap;

use tenko_ipam::findings::{FindingLevel, HealthItem};

fn item(params: &[(&str, &str)]) -> HealthItem {
    HealthItem {
        code: "migrate.takeover.both_silent".to_owned(),
        detail: String::new(),
        params: params
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect::<BTreeMap<_, _>>(),
        level: FindingLevel::Review,
    }
}

const IDS: &str = "01a27a99-2aaf-75ed-b82a-71410a792b05";

fn first() -> HealthItem {
    item(&[
        ("case", "window"),
        ("mirrors", "dhcp1 (0a792b05)"),
        ("ids", IDS),
        ("count", "1"),
        ("scopes", "198.18.0.0/24"),
        ("takeovers", "01a27a99-2ab3-73ee-ab53-3c3cfb31bf1a"),
        (
            "evidence",
            "push 2026-10-09T12:00:00Z seq 2: bound 192.0.2.21; off",
        ),
        ("severity", "review"),
        ("silent_since", "2026-10-09T12:00:00Z"),
        ("deadline", "2026-10-09T12:10:00Z"),
    ])
}

#[test]
fn o4_a_joining_scope_a_level_change_or_a_new_push_keeps_the_id() {
    let later = item(&[
        ("case", "window"),
        ("mirrors", "dhcp1 (0a792b05)"),
        ("ids", IDS),
        ("count", "1"),
        ("scopes", "198.18.0.0/24,198.18.1.0/24"),
        (
            "takeovers",
            "01a27a99-2ab3-73ee-ab53-3c3cfb31bf1a,01a27a99-2ab3-73ee-ab53-3c3cfb31bf1b",
        ),
        (
            "evidence",
            "push 2026-10-09T12:01:00Z seq 3: bound; off 192.0.2.21",
        ),
        ("severity", "error"),
        ("silent_since", "2026-10-09T11:59:10Z"),
        ("deadline", "2026-10-09T12:08:20Z"),
        ("raised_at", "2026-10-09T12:02:00Z"),
    ]);
    assert_eq!(first().id(), later.id());
}

#[test]
fn o4_another_case_mirror_or_id_is_another_finding() {
    for (name, value) in [
        ("case", "rolling_back"),
        ("mirrors", "dhcp2 (0a792b06)"),
        ("ids", "01a27a99-2aaf-75ed-b82a-71410a792b06"),
    ] {
        let mut other = first();
        other.params.insert(name.to_owned(), value.to_owned());
        assert_ne!(first().id(), other.id(), "{name}");
    }
}
