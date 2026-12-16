//! The limits of one client query on the resolver's whole path (the rows of the contract
//! "a validation cut short fails closed"): they belong to that query and to no other. A
//! query that spends its signature checks on zones of its own leaves no healthy zone failed
//! for the next client (C14); the parts of an answer validated in several routes count
//! against one pair of caps (C15); an answer combined over two routes fails closed when
//! either part is cut short (C12); a sub-query that the node's own clock stops, shared or
//! remembered, fails the walks that wait on it alone and holds no zone failed (C13); one clock
//! covers a forwarded client query (invariant 2); each limit is named in the extended error,
//! the metric and one log line; and what stays as today (C6 to C9).

use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::Semaphore;

use tenko_core::dns::{
    DnsName, DnssecAlgorithm, ForwardRule, ForwardRuleId, ForwardTransport, RecordData, Rtype,
    RuleMode,
};

use super::super::{
    CHILD, Keys, LabKeys, ROOT, TLD, Window, ZONE, a, apex, cname, harness_over, lab_ip, name, ns,
    sign, soa,
};
use super::{
    A, DEEP, Forged, Node, SERVFAIL, Script, client_socket, deep, forwarding, forwarding_lab,
    forwarding_with, harness, lab_on, loopback, recursion_lab, recursion_over, recursion_over_with,
    upstream, variant,
};
use crate::{
    recurse::Question,
    recursion::{MemAuthority, MemZone, ValidationCaps, Validator as _, WorkBudget},
    respond::Intake,
    validate::{chain::MAX_FETCHES, keys::BOGUS_HOLD},
    wire,
};

/// The type of the healthy zones' TXT records.
const TXT_TYPE: u16 = Rtype::TXT.0;

/// The extended error of a reply (RFC 8914), read from its OPT record.
fn ede_of(reply: &[u8]) -> Option<u16> {
    fn skip_name(message: &[u8], mut pos: usize) -> Option<usize> {
        loop {
            let len = *message.get(pos)?;
            if len & 0xc0 == 0xc0 {
                return Some(pos + 2);
            }
            pos += 1 + usize::from(len);
            if len == 0 {
                return Some(pos);
            }
        }
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([reply[at], reply[at + 1]]));
    let mut pos = skip_name(reply, wire::HEADER_LEN)? + 4;
    let records = count(6) + count(8) + count(10);
    for _ in 0..records {
        pos = skip_name(reply, pos)?;
        let rtype = u16::from_be_bytes([*reply.get(pos)?, *reply.get(pos + 1)?]);
        let len = usize::from(u16::from_be_bytes([
            *reply.get(pos + 8)?,
            *reply.get(pos + 9)?,
        ]));
        let data = reply.get(pos + 10..pos + 10 + len)?;
        pos += 10 + len;
        if rtype != wire::TYPE_OPT {
            continue;
        }
        let mut at = 0;
        while at + 4 <= data.len() {
            let code = u16::from_be_bytes([data[at], data[at + 1]]);
            let option_len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
            if code == wire::OPTION_EXTENDED_ERROR && option_len >= 2 {
                return Some(u16::from_be_bytes([data[at + 4], data[at + 5]]));
            }
            at += 4 + option_len;
        }
    }
    None
}

/// The rcode, AD and extended error of `reply`.
fn verdict(reply: &[u8]) -> (u16, bool, Option<u16>) {
    let header = wire::parse_header(reply).expect("header");
    (u16::from(header.rcode), header.ad, ede_of(reply))
}

fn glue_at(ip: fn(u8) -> IpAddr, last: u8) -> RecordData {
    match ip(last) {
        IpAddr::V4(address) => a(address.octets()),
        IpAddr::V6(_) => unreachable!("the lab is IPv4"),
    }
}

/// A forwarding rule for `suffix` to the upstream at `address`, validated.
fn rule(suffix: &str, address: std::net::SocketAddr) -> ForwardRule {
    ForwardRule {
        id: ForwardRuleId::generate(),
        suffix: name(suffix),
        upstreams: vec![tenko_core::dns::Upstream {
            address: address.ip(),
            port: Some(address.port()),
            path: None,
        }],
        transport: ForwardTransport::Plain,
        tls_name: None,
        view: None,
        mode: RuleMode::Forward,
        validate: true,
        description: None,
    }
}

impl Node {
    /// `qname`/`qtype` answers NOERROR with AD.
    async fn assert_secure(&self, qname: &str, qtype: u16, after: &str) {
        let reply = self.ask(qname, qtype, false).await;
        let (rcode, ad, ede) = verdict(&reply);
        assert!(
            rcode == 0 && ad,
            "{qname} after {after}: rcode {rcode}, AD {ad}, extended error {ede:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// C14: the client query's signature checks spent on zones of its own.

/// The CNAME links of the chain that spends the checks: each link's RRset carries
/// `per_rrset - 1` spoiled signatures before its good one, so it costs `per_rrset` checks;
/// together they cost at least `per_query`.
fn spending_links() -> usize {
    let caps = ValidationCaps::DEFAULT;
    let links = caps.per_query.div_ceil(caps.per_rrset);
    let links = usize::try_from(links).expect("links");
    assert!(
        links <= usize::from(WorkBudget::DEFAULT.restarts),
        "{links} links do not fit the chain budget; the lab needs another way to spend checks"
    );
    links
}

/// Puts `count` spoiled copies of the signature over the CNAME at `owner` before it.
fn spoil_before(zone: &mut MemZone, owner: &str, count: u32) {
    let owner = name(owner);
    let at = zone
        .records
        .iter()
        .position(|(name, _, data)| {
            *name == owner
                && matches!(data, RecordData::Rrsig { type_covered, .. } if *type_covered == Rtype::CNAME)
        })
        .expect("the CNAME's signature");
    let good = zone.records[at].clone();
    for index in 0..count {
        let mut spoiled = good.clone();
        if let RecordData::Rrsig { signature, .. } = &mut spoiled.2 {
            let byte = usize::try_from(index).expect("index") % signature.0.len();
            signature.0[byte] ^= 0x55;
        }
        zone.records.insert(at, spoiled);
    }
}

/// The root, `test`, the healthy zone `healthy` (a child of `test`, or a top-level domain
/// when it has one label) and the client's own signed zone `own.test`, whose chain
/// `q0.own.test` -> ... ends at `www.<healthy>`. Keys: the lab's root and `tld` keys for
/// the root and `test`, `example` for the healthy zone.
fn spending_lab(keys: &LabKeys, own: &Keys, healthy: &str, ip: fn(u8) -> IpAddr) -> MemAuthority {
    let top_level = !healthy.contains('.');
    let healthy_ns = format!("ns.{healthy}");
    let delegate = |zone: MemZone| {
        zone.record(name(healthy), 3600, ns(&healthy_ns))
            .record(name(&healthy_ns), 3600, glue_at(ip, ZONE))
            .record(name(healthy), 3600, keys.example.ds(&name(healthy)))
    };
    let mut root = MemZone::new(DnsName::root())
        .record(DnsName::root(), 86_400, soa(""))
        .record(DnsName::root(), 86_400, ns("a.root.test"))
        .record(name("a.root.test"), 86_400, glue_at(ip, ROOT))
        .record(name("test"), 3600, ns("ns.test"))
        .record(name("ns.test"), 3600, glue_at(ip, TLD))
        .record(name("test"), 3600, keys.tld.ds(&name("test")));
    if top_level {
        root = delegate(root);
    }
    let mut tld = apex("test", "ns.test")
        .record(name("ns.test"), 3600, glue_at(ip, TLD))
        .record(name("own.test"), 3600, ns("ns.own.test"))
        .record(name("ns.own.test"), 3600, glue_at(ip, CHILD))
        .record(name("own.test"), 3600, own.ds(&name("own.test")));
    if !top_level {
        tld = delegate(tld);
    }
    let healthy_zone = apex(healthy, &healthy_ns)
        .record(name(&healthy_ns), 3600, glue_at(ip, ZONE))
        .record(name(&format!("www.{healthy}")), 300, a([192, 0, 2, 1]))
        .record(
            name(&format!("txt.{healthy}")),
            300,
            RecordData::Txt {
                strings: vec![tenko_core::dns::TextBytes::from_text("hello")],
            },
        );
    let links = spending_links();
    let mut own_zone =
        apex("own.test", "ns.own.test").record(name("ns.own.test"), 3600, glue_at(ip, CHILD));
    for link in 0..links {
        let target = if link + 1 < links {
            format!("q{}.own.test", link + 1)
        } else {
            format!("www.{healthy}")
        };
        own_zone = own_zone.record(name(&format!("q{link}.own.test")), 300, cname(&target));
    }
    let mut own_zone = sign(own_zone, own, Window::valid());
    for link in 0..links {
        spoil_before(
            &mut own_zone,
            &format!("q{link}.own.test"),
            ValidationCaps::DEFAULT.per_rrset - 1,
        );
    }
    MemAuthority::new()
        .serve(ip(ROOT), sign(root, &keys.root, Window::valid()))
        .serve(ip(TLD), sign(tld, &keys.tld, Window::valid()))
        .serve(ip(ZONE), sign(healthy_zone, &keys.example, Window::valid()))
        .serve(ip(CHILD), own_zone)
}

fn spending_recursion(keys: &LabKeys, healthy: &str) -> Node {
    let own = Keys::new(DnssecAlgorithm::EcdsaP256Sha256);
    recursion_over(
        keys,
        spending_lab(keys, &own, healthy, loopback),
        Script::default(),
        WorkBudget::DEFAULT,
        &[],
    )
}

/// The client query whose checks run out, then another client in the healthy zone.
async fn assert_spent_checks_harm_no_other_client(node: &Node, healthy: &str) {
    let spender = node.ask("q0.own.test", A, false).await;
    let (rcode, _, ede) = verdict(&spender);
    assert_eq!(
        (rcode, ede),
        (SERVFAIL, Some(6)),
        "the query that spent its checks"
    );
    node.assert_secure(
        &format!("txt.{healthy}"),
        TXT_TYPE,
        "a query that spent its checks",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_spent_checks_leave_a_healthy_zone_secure_for_the_next_client() {
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "example.test");
    assert_spent_checks_harm_no_other_client(&node, "example.test").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_spent_checks_leave_a_healthy_top_level_domain_secure() {
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "x");
    assert_spent_checks_harm_no_other_client(&node, "x").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_spent_checks_leave_a_healthy_zone_secure_for_the_next_client() {
    let keys = LabKeys::new();
    let own = Keys::new(DnssecAlgorithm::EcdsaP256Sha256);
    let harness = harness_over(spending_lab(&keys, &own, "example.test", lab_ip), &keys).await;
    let address = upstream(harness, Arc::new(Script::default()));
    let node = forwarding(&keys, address, &[]);
    assert_spent_checks_harm_no_other_client(&node, "example.test").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_spent_checks_harm_no_zone_already_known_secure() {
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "example.test");
    node.assert_secure("txt.example.test", TXT_TYPE, "nothing")
        .await;
    let spender = node.ask("q0.own.test", A, false).await;
    assert_eq!(
        verdict(&spender).0,
        SERVFAIL,
        "the query that spent its checks"
    );
    node.assert_secure("www.example.test", A, "a query that spent its checks")
        .await;
    node.assert_secure(
        "txt.example.test",
        TXT_TYPE,
        "a query that spent its checks",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_healthy_zone_failed_by_spent_checks_heals_after_the_hold() {
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "example.test");
    let spender = node.ask("q0.own.test", A, false).await;
    assert_eq!(
        verdict(&spender).0,
        SERVFAIL,
        "the query that spent its checks"
    );
    let started = std::time::Instant::now();
    tenko_core::testing::wait_until_async_within(
        "the healthy zone answers secure again",
        BOGUS_HOLD + Duration::from_secs(30),
        || async {
            let (rcode, ad, ede) = verdict(&node.ask("txt.example.test", TXT_TYPE, false).await);
            if rcode == 0 && ad {
                Ok(())
            } else {
                Err(format!("rcode {rcode}, AD {ad}, extended error {ede:?}"))
            }
        },
    )
    .await;
    println!(
        "MEASURE the healthy zone answered secure again after {:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------------------
// C15: an answer validated in several parts counts against one pair of caps.

/// The keys of two chains of nested signed zones, `a.test` and `b.test` downwards.
struct Nested {
    a: Vec<Keys>,
    b: Vec<Keys>,
}

impl Nested {
    fn new(zones: usize) -> Self {
        let keys = || {
            (0..zones)
                .map(|_| Keys::new(DnssecAlgorithm::EcdsaP256Sha256))
                .collect()
        };
        Self {
            a: keys(),
            b: keys(),
        }
    }

    /// The apexes of chain `top` (`a` or `b`), top down: `top.test`, `n1.top.test`, ...
    fn apexes(&self, top: &str) -> Vec<String> {
        let mut apexes = vec![format!("{top}.test")];
        for depth in 1..self.a.len() {
            let below = format!("n{depth}.{}", apexes[depth - 1]);
            apexes.push(below);
        }
        apexes
    }

    /// The client's question: a CNAME in the deepest `a` zone to the deepest `b` zone.
    fn question(&self) -> (String, String) {
        let deepest = |top: &str| self.apexes(top).pop().expect("a zone");
        (format!("x.{}", deepest("a")), format!("y.{}", deepest("b")))
    }

    /// The lab: the root, `test` and both chains, each zone on the other server than its
    /// parent's (.30 and .40 in turn), so that a parent answers its child's DS.
    fn lab(&self, keys: &LabKeys, ip: fn(u8) -> IpAddr) -> MemAuthority {
        let root = MemZone::new(DnsName::root())
            .record(DnsName::root(), 86_400, soa(""))
            .record(DnsName::root(), 86_400, ns("a.root.test"))
            .record(name("a.root.test"), 86_400, glue_at(ip, ROOT))
            .record(name("test"), 3600, ns("ns.test"))
            .record(name("ns.test"), 3600, glue_at(ip, TLD))
            .record(name("test"), 3600, keys.tld.ds(&name("test")));
        let mut tld = apex("test", "ns.test").record(name("ns.test"), 3600, glue_at(ip, TLD));
        let server = |depth: usize| if depth.is_multiple_of(2) { ZONE } else { CHILD };
        let (qname, target) = self.question();
        let mut authority =
            MemAuthority::new().serve(ip(ROOT), sign(root, &keys.root, Window::valid()));
        for (top, chain_keys) in [("a", &self.a), ("b", &self.b)] {
            let apexes = self.apexes(top);
            let host = |depth: usize| format!("ns.{}", apexes[depth]);
            tld = tld
                .record(name(&apexes[0]), 3600, ns(&host(0)))
                .record(name(&host(0)), 3600, glue_at(ip, server(0)))
                .record(name(&apexes[0]), 3600, chain_keys[0].ds(&name(&apexes[0])));
            for depth in 0..apexes.len() {
                let mut zone = apex(&apexes[depth], &host(depth)).record(
                    name(&host(depth)),
                    3600,
                    glue_at(ip, server(depth)),
                );
                if let Some(child) = apexes.get(depth + 1) {
                    zone = zone
                        .record(name(child), 3600, ns(&host(depth + 1)))
                        .record(name(&host(depth + 1)), 3600, glue_at(ip, server(depth + 1)))
                        .record(name(child), 3600, chain_keys[depth + 1].ds(&name(child)));
                } else if top == "a" {
                    zone = zone.record(name(&qname), 300, cname(&target));
                } else {
                    zone = zone.record(name(&target), 300, a([192, 0, 2, 7]));
                }
                authority = authority.serve(
                    ip(server(depth)),
                    sign(zone, &chain_keys[depth], Window::valid()),
                );
            }
        }
        authority.serve(ip(TLD), sign(tld, &keys.tld, Window::valid()))
    }
}

/// How the two parts of the chain are routed.
#[derive(Debug, Clone, Copy)]
enum Routes {
    /// `a.test` by recursion, `b.test` by a forwarding rule.
    RecursionThenRule,
    /// `a.test` by a forwarding rule, `b.test` by recursion.
    RuleThenRecursion,
    /// Both by forwarding rules, no recursion.
    TwoRules,
}

/// The cap of one client query a C15 case passes; the other is lifted out of reach.
#[derive(Debug, Clone, Copy)]
enum Cap {
    /// The sub-queries (`MAX_FETCHES`), the signature checks unbounded.
    Fetches,
    /// The signature checks, at [`CHECKS`]; the sub-queries stay far under their cap.
    Checks,
}

/// The signature checks of one client query in the [`Cap::Checks`] cases.
const CHECKS: u32 = 24;

impl Cap {
    /// The validator's caps.
    fn caps(self) -> ValidationCaps {
        let per_query = match self {
            Cap::Fetches => u32::MAX,
            Cap::Checks => CHECKS,
        };
        ValidationCaps {
            per_query,
            ..ValidationCaps::DEFAULT
        }
    }

    /// The metric's reason for this cap.
    fn reason(self) -> &'static str {
        match self {
            Cap::Fetches => "fetch_cap",
            Cap::Checks => "cap",
        }
    }

    /// Zones per chain: each part alone under the cap, both together past it. Part `a`
    /// costs the root's DNSKEY, `test`'s DS and DNSKEY and two per zone (sub-queries;
    /// checks one more for the CNAME); part `b` two per zone (one more check for the
    /// address).
    fn zones(self) -> usize {
        match self {
            Cap::Fetches => {
                let cap = usize::try_from(MAX_FETCHES).expect("cap");
                (cap - 5) / 2
            }
            Cap::Checks => {
                let zones = 8;
                let cap = usize::try_from(CHECKS).expect("cap");
                let fetches = usize::try_from(MAX_FETCHES).expect("cap");
                assert!(
                    4 + 2 * zones < cap && 5 + 4 * zones > cap && 3 + 4 * zones < fetches,
                    "the lab fits the cap {cap} and stays under {fetches} sub-queries"
                );
                zones
            }
        }
    }
}

/// The node over `nested` with the parts routed as `routes`, cold for the node's validator.
async fn nested_node(
    keys: &LabKeys,
    nested: &Nested,
    routes: Routes,
    caps: ValidationCaps,
) -> Node {
    let harness = harness_over(nested.lab(keys, lab_ip), keys).await;
    // The upstream knows the delegations already: its own budget never stops it.
    let (qname, target) = nested.question();
    for asked in [&qname, &target] {
        let wire = name(asked).to_wire();
        harness
            .engine
            .resolve(Question {
                qname: &wire,
                qtype: A,
                qclass: 1,
                view: None,
            })
            .await;
    }
    let address = upstream(harness, Arc::new(Script::default()));
    // Room for the resolutions of two chains of zones: only the caps may stop the walk.
    let budget = WorkBudget {
        queries: 200,
        ..WorkBudget::DEFAULT
    };
    match routes {
        Routes::RecursionThenRule => recursion_over_with(
            keys,
            nested.lab(keys, loopback),
            Script::default(),
            budget,
            &[rule("b.test", address)],
            caps,
        ),
        Routes::RuleThenRecursion => recursion_over_with(
            keys,
            nested.lab(keys, loopback),
            Script::default(),
            budget,
            &[rule("a.test", address)],
            caps,
        ),
        Routes::TwoRules => forwarding_with(
            keys,
            address,
            &[rule("a.test", address), rule("b.test", address)],
            caps,
        ),
    }
}

/// Each part alone, asked of a cold node, stays under `cap`; together, in one client
/// query, they pass it: SERVFAIL with extended error 6, counted under the cap's reason.
async fn assert_parts_count_together(routes: Routes, cap: Cap) {
    let zones = cap.zones();
    let keys = LabKeys::new();
    let nested = Nested::new(zones);
    let (qname, target) = nested.question();
    let cold = || nested_node(&keys, &nested, routes, cap.caps());
    // The first part alone (the CNAME itself), then the second alone.
    cold()
        .await
        .assert_secure(&qname, Rtype::CNAME.0, "nothing: the first part alone")
        .await;
    cold()
        .await
        .assert_secure(&target, A, "nothing: the second part alone")
        .await;
    let node = cold().await;
    let before = validation_count(Some(cap.reason())).unwrap_or(0);
    let reply = node.ask(&qname, A, false).await;
    let (rcode, ad, ede) = verdict(&reply);
    let after = validation_count(Some(cap.reason()));
    assert!(
        rcode == SERVFAIL && ede == Some(6) && after == Some(before + 1),
        "{routes:?}, {cap:?}: parts of {zones} zones each: rcode {rcode}, AD {ad}, extended \
         error {ede:?}; reason {}: {before} before, {after:?} after",
        cap.reason()
    );
    // Another client, for the second part alone: neither stopped by the first client's
    // count nor left a failed zone.
    node.assert_secure(&target, A, "a query past the caps")
        .await;
}

/// The same chain just under the caps: the data, secure.
async fn assert_parts_under_the_caps_are_secure(routes: Routes) {
    let cap = usize::try_from(MAX_FETCHES.min(ValidationCaps::DEFAULT.per_query)).expect("cap");
    let zones = (cap - 6) / 4;
    let keys = LabKeys::new();
    let nested = Nested::new(zones);
    let node = nested_node(&keys, &nested, routes, ValidationCaps::DEFAULT).await;
    let (qname, _) = nested.question();
    node.assert_secure(&qname, A, "nothing").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_then_rule_parts_count_against_one_fetch_cap() {
    assert_parts_count_together(Routes::RecursionThenRule, Cap::Fetches).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_then_recursion_parts_count_against_one_fetch_cap() {
    assert_parts_count_together(Routes::RuleThenRecursion, Cap::Fetches).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rules_parts_count_against_one_fetch_cap() {
    assert_parts_count_together(Routes::TwoRules, Cap::Fetches).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_then_rule_parts_count_against_one_check_cap() {
    assert_parts_count_together(Routes::RecursionThenRule, Cap::Checks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_then_recursion_parts_count_against_one_check_cap() {
    assert_parts_count_together(Routes::RuleThenRecursion, Cap::Checks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rules_parts_count_against_one_check_cap() {
    assert_parts_count_together(Routes::TwoRules, Cap::Checks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_then_rule_parts_under_the_caps_are_secure() {
    assert_parts_under_the_caps_are_secure(Routes::RecursionThenRule).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_then_recursion_parts_under_the_caps_are_secure() {
    assert_parts_under_the_caps_are_secure(Routes::RuleThenRecursion).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rules_parts_under_the_caps_are_secure() {
    assert_parts_under_the_caps_are_secure(Routes::TwoRules).await;
}

// ---------------------------------------------------------------------------------------
// C12: an answer combined over two routes, a limit in either part.

/// The client gets SERVFAIL with extended error 6, and the next client finds nothing kept
/// for any of `kept_nowhere` (the combined answer, and the part the limit cut short when it
/// has an entry of its own).
async fn assert_cut_short_and_kept_nowhere(node: &Node, qname: &str, kept_nowhere: &[&str]) {
    let reply = node.ask(qname, A, false).await;
    let (rcode, ad, ede) = verdict(&reply);
    let kept: Vec<String> = kept_nowhere
        .iter()
        .map(|name| format!("{name}: {:?}", node.next_client(name, A).0))
        .collect();
    assert!(
        rcode == SERVFAIL
            && ede == Some(6)
            && kept_nowhere
                .iter()
                .all(|name| matches!(node.next_client(name, A).0, Intake::Forward)),
        "{qname}: rcode {rcode}, AD {ad}, extended error {ede:?}; the next client: {kept:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alias_whose_first_part_is_cut_short_is_servfail_and_kept_nowhere() {
    // The first part by recursion: an unsigned CNAME deep in the signed zone, past the cap
    // on sub-queries; the second part, its target, by a rule, honest.
    let keys = LabKeys::new();
    let qname = deep(DEEP);
    let address = upstream(harness(&keys, variant()).await, Arc::new(Script::default()));
    let node = recursion_over(
        &keys,
        lab_on(&keys, variant(), loopback),
        Script::forge(&qname, Forged::Cname("www.example.test".to_owned())),
        WorkBudget::DEFAULT,
        &[rule("www.example.test", address)],
    );
    let before = validation_count(Some("fetch_cap")).unwrap_or(0);
    assert_cut_short_and_kept_nowhere(&node, &qname, &[&qname]).await;
    assert_eq!(
        validation_count(Some("fetch_cap")),
        Some(before + 1),
        "the cap on sub-queries stopped the first part"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alias_whose_second_part_is_cut_short_is_servfail_and_kept_nowhere() {
    // The first part by a rule: the honest signed CNAME; the second part, its target, by
    // recursion: an unsigned address whose walk the client query's clock stops.
    let keys = LabKeys::new();
    let address = upstream(harness(&keys, variant()).await, Arc::new(Script::default()));
    let script = Script {
        hold_ds: Some(Duration::from_millis(600)),
        ..Script::forge("www.example.test", Forged::Data(1))
    };
    let budget = WorkBudget {
        wall: Duration::from_millis(300),
        ..WorkBudget::DEFAULT
    };
    let node = recursion_over(
        &keys,
        lab_on(&keys, variant(), loopback),
        script,
        budget,
        &[rule("alias.example.test", address)],
    );
    assert_cut_short_and_kept_nowhere(
        &node,
        "alias.example.test",
        &["alias.example.test", "www.example.test"],
    )
    .await;
}

// ---------------------------------------------------------------------------------------
// C13: a sub-query that the node's own clock stops.

/// The node recursing from the lab under a clock of `wall`, the DS question of example.test
/// held until the test lets it go: the node, the DS questions that arrived and the gate.
fn gated_ds(keys: &LabKeys, wall: Duration) -> (Arc<Node>, Arc<AtomicU32>, Arc<Semaphore>) {
    let arrived = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(Semaphore::new(0));
    let script = Script {
        gate_ds: Some((
            name("example.test").to_wire(),
            Arc::clone(&arrived),
            Arc::clone(&gate),
        )),
        ..Script::default()
    };
    let budget = WorkBudget {
        wall,
        ..WorkBudget::DEFAULT
    };
    let node = Arc::new(recursion_over(
        keys,
        lab_on(keys, variant(), loopback),
        script,
        budget,
        &[],
    ));
    (node, arrived, gate)
}

/// A client's question through the node in a task of its own.
fn spawn_ask(
    node: &Arc<Node>,
    qname: &'static str,
    qtype: u16,
) -> tokio::task::JoinHandle<Vec<u8>> {
    let (node, client) = (Arc::clone(node), client_socket(Duration::from_secs(10)));
    tokio::spawn(async move {
        node.ask_from(&client, qname, qtype, false)
            .await
            .expect("a reply")
    })
}

/// The gate opened, the zone answers secure again once the failure cache lets the DS
/// question go (`FAILURE_MIN`), long before a zone held bogus would (`BOGUS_HOLD`).
async fn assert_zone_secure_again(node: &Node, gate: &Semaphore) {
    gate.add_permits(10_000);
    tenko_core::testing::wait_until_async_within(
        "an honest answer of the zone is secure again",
        BOGUS_HOLD / 3,
        || async {
            verdict(&node.ask("txt.example.test", TXT_TYPE, false).await) == (0, true, None)
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_walk_that_waits_on_a_sub_query_the_node_s_clock_stops_fails_alone() {
    // The first client starts the DS question of example.test; the second comes halfway
    // through the first one's clock and waits on it. The first client's clock ends its
    // wait; the node's clock, as long and started later, ends the question while the
    // second still waits. The second gets that stop as a limit (SERVFAIL, extended error
    // 6), never as an unreachable zone held bogus for every client (extended error 9).
    let keys = LabKeys::new();
    let wall = Duration::from_millis(600);
    let (node, arrived, gate) = gated_ds(&keys, wall);
    let engine = Arc::clone(node.forwarder.engine().expect("the engine"));
    let started = Instant::now();
    let first = spawn_ask(&node, "www.example.test", A);
    tenko_core::testing::wait_until_async("the first walk asks for the DS", || async {
        arrived.load(Ordering::SeqCst) > 0
    })
    .await;
    tenko_core::testing::wait_until_async("half the first client's clock", || async {
        started.elapsed() >= wall / 2
    })
    .await;
    let joined = engine.counters().joined;
    let second = spawn_ask(&node, "txt.example.test", TXT_TYPE);
    let (first, second) = (first.await.expect("joins"), second.await.expect("joins"));
    assert!(
        engine.counters().joined > joined,
        "the second walk waited on the first one's DS question"
    );
    assert_eq!(
        (verdict(&first), verdict(&second)),
        ((SERVFAIL, false, Some(6)), (SERVFAIL, false, Some(6))),
        "the first client (its own clock) and the second (the node's clock)"
    );
    assert_zone_secure_again(&node, &gate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_walk_that_meets_a_remembered_stop_of_the_node_s_clock_fails_alone() {
    // The node's clock stops the DS question of the first client's walk, and the failure
    // cache keeps that stop for the question. The next client's walk meets it there: a
    // limit (SERVFAIL, extended error 6), never an unreachable zone held bogus.
    let keys = LabKeys::new();
    let (node, _, gate) = gated_ds(&keys, Duration::from_millis(400));
    let engine = Arc::clone(node.forwarder.engine().expect("the engine"));
    let first = node.ask("www.example.test", A, false).await;
    let ds = crate::cache::CacheKey::new(
        None,
        &name("example.test").to_wire(),
        crate::recurse::message::types::DS,
        1,
    );
    tenko_core::testing::wait_until_async("the stop of the DS question is remembered", || {
        let remembered = engine.failures().lookup(&ds, Instant::now()).is_some();
        async move { remembered }
    })
    .await;
    let second = node.ask("txt.example.test", TXT_TYPE, false).await;
    assert_eq!(
        (verdict(&first), verdict(&second)),
        ((SERVFAIL, false, Some(6)), (SERVFAIL, false, Some(6))),
        "the first client (its own clock) and the second (the remembered stop)"
    );
    assert_zone_secure_again(&node, &gate).await;
}

// ---------------------------------------------------------------------------------------
// Invariant 2: one clock per client query, in forwarding as well.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_an_alias_chain_ends_at_the_client_query_clock() {
    // Two parts by two routes, each walk asking six DS questions the upstream holds 1.5 s
    // (under the forwarder's time-out): 9 s each, 18 s together, past the clock.
    let keys = LabKeys::new();
    let (first, second) = (deep(4), deep(10));
    let hold = Duration::from_millis(1_500);
    let script = Script {
        forged: vec![
            (name(&first).to_wire(), Forged::Cname(second.clone())),
            (name(&second).to_wire(), Forged::Data(1)),
        ],
        hold_ds: Some(hold),
        ..Script::default()
    };
    let address = upstream(harness(&keys, variant()).await, Arc::new(script));
    let node = forwarding(&keys, address, &[rule(&second, address)]);
    assert_eq!(
        WorkBudget::DEFAULT.wall,
        Duration::from_secs(10),
        "the clock of a forwarded client query (the owner's decision)"
    );
    let client = client_socket(Duration::from_secs(25));
    let started = Instant::now();
    let reply = node.ask_from(&client, &first, A, false).await;
    let took = started.elapsed();
    let rcode = reply.as_ref().map(|reply| verdict(reply).0);
    assert!(
        matches!(rcode, Ok(SERVFAIL)) && took < Duration::from_secs(14),
        "{first}: {rcode:?} after {took:?}; the held answers sum to {:?}",
        hold * 12
    );
}

// ---------------------------------------------------------------------------------------
// The diagnostics: the extended error, the metric's reason and one log line per limit.

/// The value of `tenko_dns_validation_total` for state bogus and `reason`, or every
/// series together without a reason.
pub(super) fn validation_count(reason: Option<&str>) -> Option<u64> {
    let registry = tenko_core::metrics::Registry::new();
    crate::metrics::register_recursion(&registry);
    let mut text = String::new();
    tenko_core::metrics::encode(&registry.snapshot(), &mut text);
    let values = text
        .lines()
        .filter(|line| line.starts_with("tenko_dns_validation_total{"))
        .filter(|line| {
            reason.is_none_or(|reason| {
                line.contains("state=\"bogus\"") && line.contains(&format!("reason=\"{reason}\""))
            })
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok());
    let mut sum = None;
    for value in values {
        // The counters are whole numbers.
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a count"
        )]
        let value = value as u64;
        sum = Some(sum.unwrap_or(0) + value);
    }
    sum
}

/// The events every thread logs in this test process, each as its fields.
fn log_lines() -> &'static Mutex<Vec<String>> {
    struct Capture;
    struct Fields<'a>(&'a mut String);
    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = format!("{} ", event.metadata().level());
            event.record(&mut Fields(&mut line));
            LINES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        // Another subscriber in the same process (a test run without nextest) wins.
        let _ = tracing::subscriber::set_global_default(Capture);
    });
    &LINES
}

/// The log lines that name `qname` and `limit`.
fn lines_naming(qname: &str, limit: &str) -> usize {
    log_lines()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|line| line.contains(qname) && line.contains(limit))
        .count()
}

/// The client query `qname` cut short by `limit` gets extended error 6, is counted under
/// the reason `limit` and is named once in the log.
async fn assert_diagnosed(node: &Node, qname: &str, qtype: u16, limit: &str) {
    let before = validation_count(Some(limit)).unwrap_or(0);
    let reply = node.ask(qname, qtype, false).await;
    let (rcode, _, ede) = verdict(&reply);
    let after = validation_count(Some(limit));
    let logged = lines_naming(qname, limit);
    assert!(
        rcode == SERVFAIL && ede == Some(6) && after == Some(before + 1) && logged == 1,
        "{qname} cut short by {limit}: rcode {rcode}, extended error {ede:?}; metric \
         reason {limit}: {before} before, {after:?} after; log lines naming both: {logged}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_the_fetch_cap_is_diagnosed_once_a_minute() {
    log_lines();
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = recursion_lab(
        &keys,
        Script::forge(&name, Forged::Data(1)),
        WorkBudget::DEFAULT,
    );
    assert_diagnosed(&node, &name, A, "fetch_cap").await;
    // The same limit again within the minute: counted, not logged again.
    let reply = node.ask(&name, A, false).await;
    assert_eq!(
        (verdict(&reply).0, lines_naming(&name, "fetch_cap")),
        (SERVFAIL, 1),
        "the second query cut short by the same limit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_the_fetch_cap_is_diagnosed() {
    log_lines();
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = forwarding_lab(&keys, Script::forge(&name, Forged::Data(1)), &[]).await;
    assert_diagnosed(&node, &name, A, "fetch_cap").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_the_quota_is_diagnosed() {
    log_lines();
    let keys = LabKeys::new();
    let name = deep(20);
    let budget = WorkBudget {
        queries: 6,
        ..WorkBudget::DEFAULT
    };
    let node = recursion_lab(&keys, Script::forge(&name, Forged::Data(1)), budget);
    assert_diagnosed(&node, &name, A, "quota").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_the_wall_clock_is_diagnosed() {
    log_lines();
    let keys = LabKeys::new();
    let name = "www.example.test";
    let script = Script {
        hold_ds: Some(Duration::from_millis(600)),
        ..Script::forge(name, Forged::Data(1))
    };
    let budget = WorkBudget {
        wall: Duration::from_millis(300),
        ..WorkBudget::DEFAULT
    };
    let node = recursion_lab(&keys, script, budget);
    assert_diagnosed(&node, name, A, "wall_clock").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_an_unparsed_answer_is_diagnosed() {
    log_lines();
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = forwarding_lab(&keys, Script::forge(name, Forged::Data(513)), &[]).await;
    assert_diagnosed(&node, name, A, "unparsed").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_spent_checks_are_diagnosed() {
    log_lines();
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "example.test");
    assert_diagnosed(&node, "q0.own.test", A, "cap").await;
}

// ---------------------------------------------------------------------------------------
// C6 to C9: what stays as today.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_cd_past_the_fetch_cap_has_no_extended_error_and_no_count() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = recursion_lab(
        &keys,
        Script::forge(&name, Forged::Data(1)),
        WorkBudget::DEFAULT,
    );
    let before = validation_count(None);
    let (rcode, ad, ede) = verdict(&node.ask(&name, A, true).await);
    assert_eq!(
        (rcode, ad, ede, validation_count(None)),
        (0, false, None, before),
        "the CD client: rcode, AD, extended error, validation outcomes counted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_cd_past_the_fetch_cap_has_no_extended_error_and_no_count() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = forwarding_lab(&keys, Script::forge(&name, Forged::Data(1)), &[]).await;
    let before = validation_count(None);
    let (rcode, ad, ede) = verdict(&node.ask(&name, A, true).await);
    assert_eq!(
        (rcode, ad, ede, validation_count(None)),
        (0, false, None, before),
        "the CD client: rcode, AD, extended error, validation outcomes counted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_rule_without_validation_caches_the_data_uncounted() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let address = upstream(
        harness(&keys, variant()).await,
        Arc::new(Script::forge(&name, Forged::Data(1))),
    );
    let mut unvalidated = rule("example.test", address);
    unvalidated.validate = false;
    let node = forwarding(&keys, address, &[unvalidated]);
    let before = validation_count(None);
    let (rcode, ad, ede) = verdict(&node.ask(&name, A, false).await);
    let (intake, _) = node.next_client(&name, A);
    assert!(
        (rcode, ad, ede, validation_count(None)) == (0, false, None, before)
            && matches!(intake, Intake::Answered { .. }),
        "rcode {rcode}, AD {ad}, extended error {ede:?}, counted {before:?} -> {:?}; the next \
         client: {intake:?}",
        validation_count(None)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_an_answer_over_512_records_keeps_its_extended_error() {
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = recursion_lab(
        &keys,
        Script::forge(name, Forged::Data(513)),
        WorkBudget::DEFAULT,
    );
    let (rcode, _, ede) = verdict(&node.ask(name, A, false).await);
    println!(
        "MEASURE an answer over 512 records by recursion: rcode {rcode}, extended error {ede:?}"
    );
    assert_eq!((rcode, ede), (SERVFAIL, Some(22)), "measured 2026-12-16");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_an_rcode_other_than_noerror_or_nxdomain_is_relayed_uncached_uncounted() {
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = forwarding_lab(&keys, Script::forge(name, Forged::Rcode(5)), &[]).await;
    let before = validation_count(None);
    let (rcode, ad, _) = verdict(&node.ask(name, A, false).await);
    let (intake, _) = node.next_client(name, A);
    assert!(
        (rcode, ad, validation_count(None)) == (5, false, before)
            && matches!(intake, Intake::Forward),
        "rcode {rcode}, AD {ad}, counted {before:?} -> {:?}; the next client: {intake:?}",
        validation_count(None)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_spent_checks_hold_a_healthy_zone_for_the_key_hold_alone() {
    // As the healing test, but every check asks a name not asked before: the failure cache
    // (5 s, doubling on each repeat of one name) holds none of them twice, so the time is
    // the key table's hold alone.
    let keys = LabKeys::new();
    let node = spending_recursion(&keys, "example.test");
    let spender = node.ask("q0.own.test", A, false).await;
    assert_eq!(
        verdict(&spender).0,
        SERVFAIL,
        "the query that spent its checks"
    );
    let started = Instant::now();
    let asked = std::sync::atomic::AtomicU32::new(0);
    tenko_core::testing::wait_until_async_within(
        "a new name in the healthy zone answers secure",
        BOGUS_HOLD + Duration::from_secs(30),
        || async {
            let fresh = format!("p{}.example.test", asked.fetch_add(1, Ordering::Relaxed));
            let (rcode, ad, ede) = verdict(&node.ask(&fresh, TXT_TYPE, false).await);
            if ad {
                Ok(())
            } else {
                Err(format!(
                    "{fresh}: rcode {rcode}, AD {ad}, extended error {ede:?}"
                ))
            }
        },
    )
    .await;
    println!(
        "MEASURE a new name in the healthy zone answered secure again after {:?} ({} names)",
        started.elapsed(),
        asked.load(Ordering::Relaxed)
    );
}

// ---------------------------------------------------------------------------------------
// C15, the other clients: a result one client's query shared is neither stopped by its
// count nor charged to the next.

async fn assert_a_capped_query_stops_no_other_client(routes: Routes) {
    let keys = LabKeys::new();
    let nested = Nested::new(Cap::Fetches.zones());
    let node = nested_node(&keys, &nested, routes, ValidationCaps::DEFAULT).await;
    let (qname, target) = nested.question();
    // The first client's query, past the caps together (C15 judges its reply).
    node.ask(&qname, A, false).await;
    // The second part alone, and the whole chain again over what the first one learned.
    node.assert_secure(&target, A, "a query past the caps")
        .await;
    node.assert_secure(&qname, A, "a query past the caps").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_then_rule_a_capped_query_stops_no_other_client() {
    assert_a_capped_query_stops_no_other_client(Routes::RecursionThenRule).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_rules_a_capped_query_stops_no_other_client() {
    assert_a_capped_query_stops_no_other_client(Routes::TwoRules).await;
}

// ---------------------------------------------------------------------------------------
// C16: the validation yields to the runtime after every RRset whose signatures it checked.

#[tokio::test]
async fn a_validation_from_the_key_table_yields_between_the_rrsets_it_checks() {
    // A current-thread runtime: the counting task runs only when the validation yields.
    let keys = LabKeys::new();
    let lab = harness(&keys, variant()).await;
    let qname = name("alias.example.test");
    let wire = qname.to_wire();
    let resolved = lab
        .engine
        .resolve(Question {
            qname: &wire,
            qtype: A,
            qclass: 1,
            view: None,
        })
        .await;
    let fetch = crate::validate::EngineFetch::new(Arc::clone(&lab.engine));
    let root = DnsName::root();
    let ctx = crate::recursion::ChainContext {
        qname: &qname,
        qtype: A,
        zone: &root,
        cd: false,
        anchors: &lab.anchors,
        infra: lab.infra.as_ref(),
        fetch: &fetch,
        now: std::time::SystemTime::now(),
        caps: lab.caps,
    };
    let cold = lab.validator.validate(&resolved.message, &ctx).await;
    let parsed = crate::recurse::message::parse(&resolved.message).expect("parses");
    let signed = crate::validate::rrset::group(&parsed.answer)
        .iter()
        .filter(|set| !set.sigs.is_empty())
        .count();
    assert!(
        cold.state == tenko_core::dns::SecurityState::Secure && signed >= 2,
        "the cold validation fills the key table: {cold:?}, {signed} signed RRsets"
    );
    let turns = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let counter = {
        let (turns, stop) = (Arc::clone(&turns), Arc::clone(&stop));
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                turns.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        })
    };
    tokio::task::yield_now().await;
    let before = turns.load(Ordering::SeqCst);
    let warm = lab.validator.validate(&resolved.message, &ctx).await;
    let during = turns.load(Ordering::SeqCst) - before;
    stop.store(true, Ordering::SeqCst);
    counter.await.expect("the counting task ends");
    assert!(
        warm.state == tenko_core::dns::SecurityState::Secure
            && usize::try_from(during).expect("turns") + 1 >= signed,
        "{signed} signed RRsets judged from the key table ({warm:?}): the counting task had \
         {during} turns"
    );
}
