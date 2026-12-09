//! The name a lease gets (plan section 2.9, ADR 0020 point 3).
//!
//! - The name of option 81 (RFC 4702) goes under the scope's forward zone: a single label
//!   becomes `label.zone`; a name below the zone stays as it is; a name outside the zone
//!   is cut to its first label under the zone, or refused when the scope's policy says
//!   `refuse_foreign`. A name below the apex that another primary zone holds, or that
//!   lies below a delegation of the forward zone, is outside the zone as well: the planner
//!   checks that against the zones ([`super::plan::desired`]) and applies the same rule.
//! - A client without option 81 that sends option 12 gets its host name under the zone
//!   when the scope serves legacy clients (`legacy_clients`, DHCP-13); a host name with
//!   dots counts by its first label.
//! - A client with neither gets no name.
//!
//! Every label keeps to the host-name rules (RFC 952 and RFC 1123: letters, digits and
//! hyphens, 1 to 63 octets, no hyphen at either end); a name with another label is refused
//! rather than rewritten. Names are lowercase.
//!
//! A name whose first label the zone protects (`wpad`, `isatap` and the other well-known
//! service names, and the zone's own list: [`UpdatePolicy::protects`]) is refused, as the
//! DNS update path refuses it to anyone not privileged.

use tenko_core::{
    dhcp::DdnsPolicy,
    dns::{DnsName, UpdatePolicy, is_host_label},
};

/// Why a lease gets no name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameRefusal {
    /// The client sent no usable name (or option 12 only, and the scope serves no legacy
    /// clients). Not an error: the lease simply has no name.
    #[error("the client sent no name")]
    NoName,
    /// The name lies outside the forward zone and the scope refuses such names.
    #[error("the name {0} lies outside the zone {1}")]
    Foreign(String, String),
    /// The name lies in another primary zone below the forward zone's apex, and the scope
    /// refuses such names.
    #[error("the name {0} lies in the zone {1}, not in the scope's forward zone")]
    OtherZone(String, String),
    /// The name lies below a delegation of the forward zone, and the scope refuses such
    /// names.
    #[error("the name {0} lies below the delegation {1}")]
    Delegated(String, String),
    /// A label breaks the host-name rules.
    #[error("the name {0} is not a valid host name")]
    Invalid(String),
    /// The name is protected in the zone: no client may claim it.
    #[error("the name {0} is a protected name that no client may claim")]
    Service(String),
}

/// `label` under `zone`, lowercase, held to the host-name rules.
///
/// # Errors
///
/// [`NameRefusal::Invalid`] when the label breaks the rules.
pub fn under(zone: &DnsName, label: &str) -> Result<DnsName, NameRefusal> {
    let label = label.to_ascii_lowercase();
    if !is_host_label(&label) {
        return Err(NameRefusal::Invalid(label));
    }
    zone.child(&label)
        .map_err(|_| NameRefusal::Invalid(format!("{label}.{}", zone.as_str())))
}

/// The name at which a takeover adopts the records of a lease whose source host name is
/// `hostname` (plan section 2.9): a name below `zone` is kept, lowercase; a bare label goes
/// under `zone`; any other name gives none. Unlike [`forward_name`], a foreign name is never
/// cut to its first label: the record Windows wrote is at the name itself, and the label
/// under `zone` could be another client's record.
pub fn adopted_name(hostname: &str, zone: &DnsName) -> Option<DnsName> {
    let text = hostname.trim();
    let text = text.strip_suffix('.').unwrap_or(text);
    if !text.contains('.') {
        return under(zone, text).ok();
    }
    let name = DnsName::new(text).ok()?;
    (name != *zone && name.is_subdomain_of(zone) && name.labels().all(is_host_label))
        .then_some(name)
}

/// The forward name of a lease: from option 81 (`fqdn`), else option 12 (`hostname`),
/// under `zone`, unless the zone's update policy `update` protects it.
///
/// # Errors
///
/// [`NameRefusal`] when the lease gets no name.
pub fn forward_name(
    fqdn: Option<&str>,
    hostname: Option<&str>,
    policy: &DdnsPolicy,
    zone: &DnsName,
    update: &UpdatePolicy,
) -> Result<DnsName, NameRefusal> {
    // Every later cut of the name (here and in the planner) keeps its first label.
    let name = client_name(fqdn, hostname, policy, zone)?;
    if update.protects(&name) {
        return Err(NameRefusal::Service(name.as_str().to_owned()));
    }
    Ok(name)
}

fn client_name(
    fqdn: Option<&str>,
    hostname: Option<&str>,
    policy: &DdnsPolicy,
    zone: &DnsName,
) -> Result<DnsName, NameRefusal> {
    let fqdn = fqdn
        .map(str::trim)
        .filter(|name| !name.is_empty() && *name != ".");
    if let Some(text) = fqdn {
        let text = text.strip_suffix('.').unwrap_or(text);
        let labels: Vec<&str> = text.split('.').collect();
        if labels.len() == 1 {
            return under(zone, labels[0]);
        }
        let Ok(name) = DnsName::new(text) else {
            return Err(NameRefusal::Invalid(text.to_ascii_lowercase()));
        };
        if !name.labels().all(is_host_label) {
            return Err(NameRefusal::Invalid(name.as_str().to_owned()));
        }
        if name != *zone && name.is_subdomain_of(zone) {
            return Ok(name);
        }
        if policy.refuse_foreign {
            return Err(NameRefusal::Foreign(
                name.as_str().to_owned(),
                zone.as_str().to_owned(),
            ));
        }
        return under(zone, labels[0]);
    }
    if !policy.legacy_clients {
        return Err(NameRefusal::NoName);
    }
    let host = hostname
        .map(str::trim)
        .and_then(|name| name.split('.').next())
        .filter(|label| !label.is_empty());
    match host {
        Some(label) => under(zone, label),
        None => Err(NameRefusal::NoName),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> DnsName {
        DnsName::new("lan.example.test").expect("zone")
    }

    fn named(fqdn: Option<&str>, hostname: Option<&str>, policy: &DdnsPolicy) -> String {
        named_in(fqdn, hostname, policy, &UpdatePolicy::default())
    }

    fn named_in(
        fqdn: Option<&str>,
        hostname: Option<&str>,
        policy: &DdnsPolicy,
        update: &UpdatePolicy,
    ) -> String {
        match forward_name(fqdn, hostname, policy, &zone(), update) {
            Ok(name) => name.as_str().to_owned(),
            Err(refusal) => format!("refused: {refusal}"),
        }
    }

    #[test]
    fn an_adopted_name_is_kept_under_the_zone_and_never_cut() {
        let adopted = |hostname: &str| adopted_name(hostname, &zone()).map(|n| n.to_string());
        assert_eq!(
            adopted("Laptop").as_deref(),
            Some("laptop.lan.example.test")
        );
        assert_eq!(
            adopted(" PC1.Lan.Example.Test. ").as_deref(),
            Some("pc1.lan.example.test")
        );
        assert_eq!(
            adopted("a.b.lan.example.test").as_deref(),
            Some("a.b.lan.example.test")
        );
        for none in [
            "laptop.other.example.test",
            "lan.example.test",
            "ESP_3A1F2B",
            "bad_label.lan.example.test",
            "",
        ] {
            assert_eq!(adopted(none), None, "{none:?}");
        }
    }

    #[test]
    fn option_81_goes_under_the_zone() {
        let policy = DdnsPolicy::default();
        assert_eq!(
            named(Some("Laptop"), None, &policy),
            "laptop.lan.example.test"
        );
        assert_eq!(
            named(Some("laptop.lan.example.test."), Some("other"), &policy),
            "laptop.lan.example.test"
        );
        assert_eq!(
            named(Some("a.b.lan.example.test"), None, &policy),
            "a.b.lan.example.test"
        );
        // Outside the zone: cut to the first label, or refused.
        assert_eq!(
            named(Some("laptop.corp.example.test"), None, &policy),
            "laptop.lan.example.test"
        );
        let strict = DdnsPolicy {
            refuse_foreign: true,
            ..DdnsPolicy::default()
        };
        assert_eq!(
            named(Some("laptop.corp.example.test"), None, &strict),
            "refused: the name laptop.corp.example.test lies outside the zone lan.example.test"
        );
        // The apex itself is not a host's name.
        assert_eq!(
            named(Some("lan.example.test"), None, &policy),
            "lan.lan.example.test"
        );
    }

    #[test]
    fn legacy_clients_use_option_12() {
        let policy = DdnsPolicy::default();
        assert_eq!(
            named(None, Some("printer"), &policy),
            "printer.lan.example.test"
        );
        assert_eq!(
            named(None, Some("printer.home"), &policy),
            "printer.lan.example.test"
        );
        assert_eq!(
            named(Some(""), Some("printer"), &policy),
            "printer.lan.example.test"
        );
        let modern = DdnsPolicy {
            legacy_clients: false,
            ..DdnsPolicy::default()
        };
        assert_eq!(
            named(None, Some("printer"), &modern),
            "refused: the client sent no name"
        );
        assert_eq!(
            named(None, None, &policy),
            "refused: the client sent no name"
        );
    }

    #[test]
    fn labels_keep_to_the_host_name_rules() {
        let policy = DdnsPolicy::default();
        assert!(named(Some("my_laptop"), None, &policy).starts_with("refused"));
        assert!(named(None, Some("-bad"), &policy).starts_with("refused"));
        assert!(named(None, Some(&"a".repeat(64)), &policy).starts_with("refused"));
        assert!(named(Some("x_y.lan.example.test"), None, &policy).starts_with("refused"));
        assert!(is_host_label("host-1"));
    }

    #[test]
    fn protected_names_are_refused() {
        let policy = DdnsPolicy::default();
        let refused = |name: &str| {
            format!("refused: the name {name} is a protected name that no client may claim")
        };
        for (fqdn, hostname, name) in [
            (Some("wpad"), None, "wpad.lan.example.test"),
            (Some("ISATAP"), None, "isatap.lan.example.test"),
            (
                Some("wpad.lan.example.test."),
                None,
                "wpad.lan.example.test",
            ),
            (
                Some("wpad.sub.lan.example.test"),
                None,
                "wpad.sub.lan.example.test",
            ),
            (
                Some("WPAD.corp.example.test"),
                None,
                "wpad.lan.example.test",
            ),
            (None, Some("IsaTap.home"), "isatap.lan.example.test"),
            (Some("AutoDiscover"), None, "autodiscover.lan.example.test"),
        ] {
            assert_eq!(named(fqdn, hostname, &policy), refused(name));
        }
        assert_eq!(
            named(Some("wpad-laptop"), None, &policy),
            "wpad-laptop.lan.example.test"
        );
        // A label the zone protects beside the built-in ones.
        let zone = UpdatePolicy {
            protected_labels: vec!["proxy".to_owned()],
            ..UpdatePolicy::default()
        };
        assert_eq!(
            named(Some("Proxy"), None, &policy),
            "proxy.lan.example.test"
        );
        assert_eq!(
            named_in(Some("Proxy"), None, &policy, &zone),
            refused("proxy.lan.example.test")
        );
        assert_eq!(
            named_in(None, Some("proxy.home"), &policy, &zone),
            refused("proxy.lan.example.test")
        );
    }
}
