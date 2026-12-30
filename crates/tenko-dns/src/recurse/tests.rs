//! The engine against the scripted lab (E36, M40), before a socket is involved.
//!
//! The lab of these tests has the zones of the compose lab (`deploy/compose/lab-dns`, the
//! profile `recursion`) spread over servers of their own, so that every referral of the
//! Internet happens: the root at .10, the TLD `test` at .20, `example.test` at .30 with the
//! children the E36 cases need, BIND's copy of `example.test` at .2 (the target of the lame
//! delegation), the quirk servers at .11, .12, .13 and .14, `elsewhere.test` at .41, `ring1.test`
//! and `ring2.test` (`half1` and `half2`), each served by a host of the other, at .51 and .52, and a silent
//! server at .250 for the TLD `unreachable`. The addresses are 203.0.113.0/24.
//!
//! Every case starts from a primed engine with nothing else learned and records the queries
//! sent ([`CASES`]): the figures of M40, documented in `docs/dns-resolver.md` section 10.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use tenko_core::dns::{DnsName, ExtendedError, RecordData};

use super::*;
use crate::{
    cache::Failures,
    recursion::failure::{FAILURE_BOUND, FAILURE_MAX},
};
use crate::{
    infra::Infra,
    recursion::{InfraBounds, MemAuthority, MemZone, Quirks, infra::EdnsSupport},
    wire,
};

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn wire_name(text: &str) -> Vec<u8> {
    name(text).to_wire()
}

fn lab_ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

fn ns(host: &str) -> RecordData {
    RecordData::Ns { host: name(host) }
}

fn a(address: [u8; 4]) -> RecordData {
    RecordData::A {
        address: Ipv4Addr::from(address),
    }
}

fn glue(last: u8) -> RecordData {
    a([203, 0, 113, last])
}

fn cname(target: &str) -> RecordData {
    RecordData::Cname {
        target: name(target),
    }
}

fn soa(zone: &str) -> RecordData {
    RecordData::Soa {
        mname: name(&format!("ns.{zone}")),
        rname: name(&format!("hostmaster.{zone}")),
        serial: 1,
        refresh: 3600,
        retry: 900,
        expire: 1_209_600,
        minimum: 60,
    }
}

const ROOT: u8 = 10;
const TLD: u8 = 20;
const ZONE: u8 = 30;
const BIND: u8 = 2;
const NO_EDNS: u8 = 11;
const OPTLESS: u8 = 12;
const CASE: u8 = 13;
const TRUNCATE: u8 = 14;
const ELSEWHERE: u8 = 41;
const RING1: u8 = 51;
const RING2: u8 = 52;
const ATTACKER: u8 = 66;
const SILENT: u8 = 250;
// WP10.3: the server that is not RFC 8020 clean.
const BROKEN: u8 = 15;

/// A zone at `apex` with its SOA and NS.
fn zone(apex: &str, server: &str) -> MemZone {
    MemZone::new(name(apex))
        .record(name(apex), 3600, soa(apex))
        .record(name(apex), 3600, ns(server))
}

/// The scripted lab; see the module documentation.
#[allow(
    clippy::too_many_lines,
    reason = "the zone data of the lab, read top to bottom"
)]
fn lab() -> MemAuthority {
    let root = MemZone::new(DnsName::root())
        .record(DnsName::root(), 86_400, soa("root.test"))
        .record(DnsName::root(), 86_400, ns("a.root.test"))
        .record(name("a.root.test"), 86_400, glue(ROOT))
        .record(name("test"), 3600, ns("ns.test"))
        .record(name("ns.test"), 3600, glue(TLD))
        .record(name("unreachable"), 3600, ns("ns.unreachable"))
        .record(name("ns.unreachable"), 3600, glue(SILENT));
    let tld = zone("test", "ns.test")
        .record(name("example.test"), 3600, ns("ns.example.test"))
        .record(name("ns.example.test"), 3600, glue(ZONE))
        .record(name("elsewhere.test"), 3600, ns("ns.elsewhere.test"))
        .record(name("ns.elsewhere.test"), 3600, glue(ELSEWHERE))
        // Each the other's name server, with glue.
        .record(name("ring1.test"), 3600, ns("ns.ring2.test"))
        .record(name("ns.ring2.test"), 3600, glue(RING1))
        .record(name("ring2.test"), 3600, ns("ns.ring1.test"))
        .record(name("ns.ring1.test"), 3600, glue(RING2))
        // The same, but neither zone knows the name of its server.
        .record(name("half1.test"), 3600, ns("ns.half2.test"))
        .record(name("ns.half2.test"), 3600, glue(RING1))
        .record(name("half2.test"), 3600, ns("ns.half1.test"))
        .record(name("ns.half1.test"), 3600, glue(RING2))
        // A server in the zone itself, and no glue for it.
        .record(name("noglue.test"), 3600, ns("ns.noglue.test"))
        // Each server found through the next zone alone, and no glue for any of them.
        .record(name("both.test"), 3600, ns("host.far1.test"))
        .record(name("both.test"), 3600, ns("ns.far2.test"))
        .record(name("far1.test"), 3600, ns("ns.far2.test"))
        .record(name("far2.test"), 3600, ns("ns.far3.test"))
        .record(name("far3.test"), 3600, ns("ns2.elsewhere.test"))
        // A name of its own below a name that is no delegation.
        .record(name("www.flat.test"), 300, a([192, 0, 2, 20]));
    let mut example = zone("example.test", "ns.example.test")
        .record(name("ns.example.test"), 3600, glue(ZONE))
        .record(name("www.example.test"), 300, a([192, 0, 2, 1]))
        .record(name("*.wild.example.test"), 300, a([192, 0, 2, 2]))
        .record(name("alias.example.test"), 300, cname("www.example.test"))
        .record(
            name("loop1.cname.example.test"),
            300,
            cname("loop2.cname.example.test"),
        )
        .record(
            name("loop2.cname.example.test"),
            300,
            cname("loop1.cname.example.test"),
        )
        // A lame delegation: BIND serves example.test, not lame.example.test.
        .record(name("lame.example.test"), 3600, ns("bind.example.test"))
        .record(name("bind.example.test"), 3600, glue(BIND))
        // Each the other's name server, no glue.
        .record(name("loop.example.test"), 3600, ns("ns.loop2.example.test"))
        .record(name("loop2.example.test"), 3600, ns("ns.loop.example.test"))
        // The quirk servers, delegated with glue.
        .record(
            name("noedns.quirk.example.test"),
            3600,
            ns("ns.noedns.quirk.example.test"),
        )
        .record(name("ns.noedns.quirk.example.test"), 3600, glue(NO_EDNS))
        .record(
            name("optless.quirk.example.test"),
            3600,
            ns("ns.optless.quirk.example.test"),
        )
        .record(name("ns.optless.quirk.example.test"), 3600, glue(OPTLESS))
        .record(
            name("case.quirk.example.test"),
            3600,
            ns("ns.case.quirk.example.test"),
        )
        .record(name("ns.case.quirk.example.test"), 3600, glue(CASE))
        .record(
            name("tc.quirk.example.test"),
            3600,
            ns("ns.tc.quirk.example.test"),
        )
        .record(name("ns.tc.quirk.example.test"), 3600, glue(TRUNCATE))
        // A delegation to a name that does not exist.
        .record(name("dead.example.test"), 3600, ns("gone.elsewhere.test"))
        // A delegation to a name whose own server is silent.
        .record(name("mute.example.test"), 3600, ns("host.unreachable"))
        // A delegation whose name server is outside the bailiwick.
        .record(name("oob.example.test"), 3600, ns("ns.elsewhere.test"))
        // WP10.3: a server that answers NXDOMAIN for its empty non-terminals.
        .record(
            name("broken.example.test"),
            3600,
            ns("ns.broken.example.test"),
        )
        .record(name("ns.broken.example.test"), 3600, glue(BROKEN));
    // A chain of ten.
    for link in 1..=10 {
        let target = if link == 10 {
            "www.example.test".to_owned()
        } else {
            format!("c{}.cname.example.test", link + 1)
        };
        example = example.record(
            name(&format!("c{link}.cname.example.test")),
            300,
            cname(&target),
        );
    }
    example = example
        .record(
            name("short1.cname.example.test"),
            300,
            cname("short2.cname.example.test"),
        )
        .record(
            name("short2.cname.example.test"),
            300,
            cname("www.example.test"),
        );
    // Answers above 1,232 octets.
    for index in 0..80u16 {
        let [high, low] = index.to_be_bytes();
        example = example.record(
            name("big.example.test"),
            300,
            RecordData::Aaaa {
                address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, u16::from(high), u16::from(low)),
            },
        );
    }
    // The server of example.test also holds a zone it uses to give out-of-bailiwick glue
    // for ns.elsewhere.test, pointing at an address nobody serves.
    let poison = MemZone::new(name("elsewhere.test")).record(
        name("ns.elsewhere.test"),
        3600,
        glue(ATTACKER),
    );
    let elsewhere = zone("elsewhere.test", "ns.elsewhere.test")
        .record(name("ns.elsewhere.test"), 3600, glue(ELSEWHERE))
        .record(name("ns2.elsewhere.test"), 3600, glue(ELSEWHERE));
    let oob = zone("oob.example.test", "ns.elsewhere.test").record(
        name("www.oob.example.test"),
        300,
        a([192, 0, 2, 66]),
    );
    let bind = zone("example.test", "bind.example.test").record(
        name("www.example.test"),
        300,
        a([192, 0, 2, 99]),
    );
    let quirk = |apex: &str, server: &str| {
        zone(apex, server).record(name(&format!("www.{apex}")), 300, a([192, 0, 2, 7]))
    };
    MemAuthority::new()
        .serve(lab_ip(ROOT), root)
        .serve(lab_ip(TLD), tld)
        .serve(lab_ip(ZONE), example)
        .serve(lab_ip(ZONE), poison)
        .serve(lab_ip(ELSEWHERE), elsewhere)
        .serve(lab_ip(ELSEWHERE), oob)
        .serve(
            lab_ip(ELSEWHERE),
            zone("both.test", "ns.far2.test").record(
                name("www.both.test"),
                300,
                a([192, 0, 2, 25]),
            ),
        )
        .serve(
            lab_ip(ELSEWHERE),
            zone("far1.test", "ns.far2.test").record(name("host.far1.test"), 3600, glue(ELSEWHERE)),
        )
        .serve(
            lab_ip(ELSEWHERE),
            zone("far2.test", "ns.far3.test").record(name("ns.far2.test"), 3600, glue(ELSEWHERE)),
        )
        .serve(
            lab_ip(ELSEWHERE),
            zone("far3.test", "ns2.elsewhere.test").record(
                name("ns.far3.test"),
                3600,
                glue(ELSEWHERE),
            ),
        )
        .serve(lab_ip(BIND), bind)
        .serve(
            lab_ip(RING1),
            zone("ring1.test", "ns.ring2.test")
                .record(name("ns.ring1.test"), 3600, glue(RING2))
                .record(name("www.ring1.test"), 300, a([192, 0, 2, 21])),
        )
        .serve(
            lab_ip(RING1),
            zone("half1.test", "ns.half2.test").record(
                name("www.half1.test"),
                300,
                a([192, 0, 2, 23]),
            ),
        )
        .serve(
            lab_ip(RING2),
            zone("half2.test", "ns.half1.test").record(
                name("www.half2.test"),
                300,
                a([192, 0, 2, 24]),
            ),
        )
        .serve(
            lab_ip(RING2),
            zone("ring2.test", "ns.ring1.test")
                .record(name("ns.ring2.test"), 3600, glue(RING1))
                .record(name("www.ring2.test"), 300, a([192, 0, 2, 22])),
        )
        .serve(
            lab_ip(NO_EDNS),
            quirk("noedns.quirk.example.test", "ns.noedns.quirk.example.test"),
        )
        .quirks(
            lab_ip(NO_EDNS),
            Quirks {
                formerr_on_edns: true,
                ..Quirks::default()
            },
        )
        .serve(
            lab_ip(OPTLESS),
            quirk(
                "optless.quirk.example.test",
                "ns.optless.quirk.example.test",
            ),
        )
        .quirks(
            lab_ip(OPTLESS),
            Quirks {
                optless_nxdomain: true,
                ..Quirks::default()
            },
        )
        .serve(
            lab_ip(CASE),
            quirk("case.quirk.example.test", "ns.case.quirk.example.test"),
        )
        .quirks(
            lab_ip(CASE),
            Quirks {
                case_broken: true,
                ..Quirks::default()
            },
        )
        .serve(
            lab_ip(TRUNCATE),
            quirk("tc.quirk.example.test", "ns.tc.quirk.example.test"),
        )
        .quirks(
            lab_ip(TRUNCATE),
            Quirks {
                truncate_udp: true,
                ..Quirks::default()
            },
        )
        .quirks(
            lab_ip(SILENT),
            Quirks {
                silent: true,
                ..Quirks::default()
            },
        )
        .serve(
            lab_ip(BROKEN),
            zone("broken.example.test", "ns.broken.example.test")
                .record(name("ns.broken.example.test"), 3600, glue(BROKEN))
                .record(name("www.a.b.broken.example.test"), 300, a([192, 0, 2, 15]))
                .record(name("www.c.broken.example.test"), 300, a([192, 0, 2, 16])),
        )
        .quirks(
            lab_ip(BROKEN),
            Quirks {
                nxdomain_for_ent: true,
                ..Quirks::default()
            },
        )
}

/// The lab's hints file.
const LAB_HINTS: &str = ".  3600000 NS a.root.test.\na.root.test. 3600000 A 203.0.113.10\n";

fn settings() -> EngineSettings {
    EngineSettings {
        recursion: RecursionSettings {
            outbound: Outbound::V4,
            ..RecursionSettings::default()
        },
        hints: None,
        local_zones_except: vec![name("test")],
        metrics: false,
        authority_port: 53,
        unwanted_flush: false,
    }
}

type Lab = Engine<Arc<MemAuthority>>;

impl Authority for Arc<MemAuthority> {
    fn exchange<'a>(
        &'a self,
        query: &'a AuthorityQuery<'a>,
        answer: &'a mut Vec<u8>,
    ) -> impl Future<Output = Result<crate::recursion::Exchange, AuthorityError>> + Send + 'a {
        self.as_ref().exchange(query, answer)
    }
}

fn engine_with(lab: &Arc<MemAuthority>, settings: &EngineSettings) -> Arc<Lab> {
    engine_over(
        lab,
        settings,
        &Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
    )
}

/// The engine over `lab` with the server figures of `servers`.
fn engine_over(
    lab: &Arc<MemAuthority>,
    settings: &EngineSettings,
    servers: &Arc<ServerTable>,
) -> Arc<Lab> {
    Arc::new(Engine::new(
        Arc::clone(lab),
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::clone(servers),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        settings,
    ))
}

async fn primed(lab: &Arc<MemAuthority>) -> Arc<Lab> {
    let engine = engine_with(lab, &settings());
    engine.prime().await.expect("primed");
    lab.clear_log();
    engine
}

fn question(qname: &[u8], qtype: u16) -> Question<'_> {
    Question {
        qname,
        qtype,
        qclass: 1,
        view: None,
    }
}

/// The records of a message: (section, owner, type).
fn records(message: &[u8]) -> Vec<(usize, String, u16)> {
    let parsed = message::parse(message).expect("parses");
    let mut out = Vec::new();
    for (section, list) in [parsed.answer, parsed.authority, parsed.additional]
        .into_iter()
        .enumerate()
    {
        for rr in list {
            let owner = DnsName::from_wire(&rr.owner).expect("owner").0;
            out.push((section, owner.as_str().to_owned(), rr.rtype));
        }
    }
    out
}

/// What a case expects.
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// NOERROR with records of the type asked.
    Answer,
    /// NOERROR without data.
    Nodata,
    /// NXDOMAIN.
    Nxdomain,
    /// SERVFAIL with this extended error.
    Servfail(ExtendedError),
}

/// One case of E36 and the resolutions around it: the name, the type, the outcome and the
/// queries sent to authorities (logged by the scripted servers, the fallback ladder's
/// retries included), from a primed engine with a cold infrastructure cache.
struct Case {
    what: &'static str,
    qname: &'static str,
    qtype: u16,
    expect: Expect,
    /// WP10.3: the queries sent with QNAME minimization relaxed, strict and off (M40).
    queries: [usize; 3],
}

// WP10.3: the modes of the case table, in the order of `Case::queries`.
const MODES: [Minimization; 3] = [
    Minimization::Relaxed,
    Minimization::Strict,
    Minimization::Off,
];

/// The cases and their query counts (M40).
const CASES: &[Case] = &[
    Case {
        what: "a name three labels down: root, TLD, zone",
        qname: "www.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [3, 3, 3],
    },
    Case {
        what: "a wildcard",
        qname: "any.wild.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [4, 4, 3],
    },
    Case {
        what: "NXDOMAIN",
        qname: "nothing.example.test",
        qtype: types::A,
        expect: Expect::Nxdomain,
        queries: [3, 3, 3],
    },
    Case {
        what: "NODATA",
        qname: "www.example.test",
        qtype: types::AAAA,
        expect: Expect::Nodata,
        queries: [3, 3, 3],
    },
    Case {
        what: "a CNAME within the zone, asked again for the target",
        qname: "alias.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [4, 4, 4],
    },
    Case {
        what: "a chain of two",
        qname: "short1.cname.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [6, 6, 5],
    },
    Case {
        what: "a lame delegation (NS at BIND, which serves the parent)",
        qname: "www.lame.example.test",
        qtype: types::A,
        expect: Expect::Servfail(ExtendedError::NO_REACHABLE_AUTHORITY),
        queries: [4, 4, 4],
    },
    Case {
        what: "a delegation whose name servers point at each other without glue",
        qname: "www.loop.example.test",
        qtype: types::A,
        expect: Expect::Servfail(ExtendedError::NO_REACHABLE_AUTHORITY),
        queries: [4, 4, 4],
    },
    Case {
        what: "a CNAME loop",
        qname: "loop1.cname.example.test",
        qtype: types::A,
        expect: Expect::Servfail(ExtendedError::NO_REACHABLE_AUTHORITY),
        queries: [5, 5, 4],
    },
    Case {
        what: "a chain of ten, over the eight restarts",
        qname: "c1.cname.example.test",
        qtype: types::A,
        expect: Expect::Servfail(ExtendedError::NO_REACHABLE_AUTHORITY),
        queries: [12, 12, 11],
    },
    Case {
        what: "a TLD whose server does not answer",
        qname: "www.unreachable",
        qtype: types::A,
        expect: Expect::Servfail(ExtendedError::NO_REACHABLE_AUTHORITY),
        queries: [4, 4, 4],
    },
    Case {
        what: "a server that breaks 0x20, asked again in lower case",
        qname: "www.case.quirk.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [6, 6, 5],
    },
    Case {
        what: "a server that answers FORMERR to EDNS, asked again without",
        qname: "www.noedns.quirk.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [6, 6, 5],
    },
    Case {
        what: "a server that truncates everything, asked again over TCP",
        qname: "www.tc.quirk.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [6, 6, 5],
    },
    Case {
        what: "a referral with out-of-bailiwick glue, the glue ignored",
        qname: "www.oob.example.test",
        qtype: types::A,
        expect: Expect::Answer,
        queries: [6, 6, 6],
    },
    Case {
        what: "an answer above 1,232 octets, over TCP",
        qname: "big.example.test",
        qtype: types::AAAA,
        expect: Expect::Answer,
        queries: [4, 4, 4],
    },
];

#[tokio::test]
async fn every_case_of_e36_ends_within_the_budget_with_its_query_count() {
    let mut report = Vec::new();
    let mut wrong = Vec::new();
    // WP10.3: every case under each minimization mode.
    for (mode_index, mode) in MODES.into_iter().enumerate() {
        for case in CASES {
            let lab = Arc::new(lab());
            let mut settings = settings();
            settings.recursion.minimization = mode;
            let engine = engine_with(&lab, &settings);
            engine.prime().await.expect("primed");
            lab.clear_log();
            let qname = wire_name(case.qname);
            let resolved = engine.resolve(question(&qname, case.qtype)).await;
            let asked = lab.asked();
            let sent = asked.len();
            report.push(format!("{mode:?} {:>2} {}", sent, case.what));
            if sent != case.queries[mode_index] {
                wrong.push(format!(
                    "{mode:?} {}: {sent} sent, {} expected: {:?}",
                    case.what,
                    case.queries[mode_index],
                    asked
                        .iter()
                        .map(|asked| (asked.server, asked.qname.as_str().to_owned(), asked.qtype))
                        .collect::<Vec<_>>()
                ));
            }
            check_case(case, &lab, &engine, &qname, &resolved).await;
            assert!(
                usize::from(resolved.subqueries) <= usize::from(WorkBudget::DEFAULT.queries),
                "{}",
                case.what
            );
            assert_eq!(
                usize::from(resolved.subqueries),
                sent,
                "{}: the budget counts what was sent",
                case.what
            );
        }
    }
    println!(
        "queries per case (M40):
{}",
        report.join(
            "
"
        )
    );
    assert!(
        wrong.is_empty(),
        "{}",
        wrong.join(
            "
"
        )
    );
}

/// The outcome of one case.
async fn check_case(
    case: &Case,
    lab: &Arc<MemAuthority>,
    engine: &Arc<Lab>,
    qname: &[u8],
    resolved: &Resolved,
) {
    let found = records(&resolved.message);
    let header = wire::parse_header(&resolved.message).expect("header");
    match case.expect {
        Expect::Answer => {
            assert_eq!(header.rcode, 0, "{}", case.what);
            assert!(
                found
                    .iter()
                    .any(|(section, _, rtype)| *section == 0 && *rtype == case.qtype),
                "{}: {found:?}",
                case.what
            );
            assert_eq!(resolved.outcome, Outcome::Answered, "{}", case.what);
        }
        Expect::Nodata | Expect::Nxdomain => {
            let rcode = if matches!(case.expect, Expect::Nxdomain) {
                3
            } else {
                0
            };
            assert_eq!(header.rcode, rcode, "{}", case.what);
            assert!(
                found
                    .iter()
                    .any(|(section, _, rtype)| *section == 1 && *rtype == types::SOA),
                "{}: the SOA for the negative cache",
                case.what
            );
            assert!(
                !found.iter().any(|(section, _, _)| *section == 0),
                "{}",
                case.what
            );
        }
        Expect::Servfail(ede) => {
            assert_eq!(header.rcode, 2, "{}", case.what);
            assert_eq!(resolved.ede(), Some(ede), "{}", case.what);
            // The failure is cached (RFC 9520): the second ask sends nothing.
            lab.clear_log();
            let again = engine.resolve(question(qname, case.qtype)).await;
            assert_eq!(lab.asked().len(), 0, "{}: cached", case.what);
            assert!(
                matches!(again.outcome, Outcome::Failed { cached: true, .. }),
                "{}",
                case.what
            );
        }
    }
}

#[tokio::test]
async fn priming_from_a_hints_file_and_again_before_the_root_expires() {
    let lab = Arc::new(lab());
    let engine = engine_with(&lab, &settings());
    assert!(engine.priming_due(Instant::now()), "at start");
    let took = engine.prime().await.expect("the lab root answers");
    assert!(took < Duration::from_millis(100), "{took:?}");
    assert_eq!(lab.asked().len(), 1, "one query");
    let report = engine.report();
    assert!(report.priming.is_some_and(|priming| priming.ok));
    assert_eq!(report.problems, Vec::<String>::new());
    assert_eq!(report.root.len(), 1);
    assert_eq!(report.root[0].address, lab_ip(ROOT));
    // The root's NS set lives 86,400 s: the next priming is a tenth earlier, at most an
    // hour, so 23 hours from now.
    let now = Instant::now();
    assert!(!engine.priming_due(now + Duration::from_secs(22 * 3600)));
    assert!(engine.priming_due(now + Duration::from_secs(23 * 3600 + 1)));
    assert!(
        report
            .root_expires_in
            .is_some_and(|left| left > Duration::from_secs(86_000))
    );
    // A flush drops the root and the next query primes again.
    engine.flush_infra(None);
    assert!(engine.priming_due(Instant::now()));
    assert_eq!(engine.infra().sizes().cuts, 1, "the hints are back");
}

#[tokio::test]
async fn priming_fails_with_unreachable_hints_and_names_the_problem() {
    let lab = Arc::new(MemAuthority::new());
    let engine = Arc::new(Engine::new(
        Arc::clone(&lab),
        Arc::new(Infra::default()),
        Arc::new(ServerTable::new(100, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        Hints::shipped(),
        &EngineSettings {
            metrics: false,
            ..EngineSettings::default()
        },
    ));
    assert_eq!(
        engine.prime().await,
        Err(FailureCause::NoReachableAuthority)
    );
    assert_eq!(lab.asked().len(), 0, "unknown servers are unreachable");
    let report = engine.report();
    assert_eq!(report.problems, ["priming_failed"]);
    assert_eq!(report.hints_source, "shipped");
    assert!(!engine.priming_due(Instant::now()), "the back-off runs");
    let qname = wire_name("www.example.com");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.rcode, 2);
    assert!(matches!(
        resolved.ede(),
        Some(ExtendedError::NO_REACHABLE_AUTHORITY | ExtendedError::NETWORK_ERROR)
    ));
}

#[tokio::test]
async fn an_answer_without_opt_to_a_query_with_edns_leaves_the_edns_state_alone() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    for qname in [
        "a.optless.quirk.example.test",
        "b.optless.quirk.example.test",
    ] {
        let qname = wire_name(qname);
        engine.resolve(question(&qname, types::A)).await;
    }
    // Only the ladder's FORMERR or NOTIMP retry marks a server as taking no EDNS.
    assert_eq!(
        engine.infra().server(lab_ip(OPTLESS), Instant::now()).edns,
        EdnsSupport::Unknown
    );
    let asked: Vec<bool> = lab
        .asked()
        .iter()
        .filter(|asked| asked.server == lab_ip(OPTLESS))
        .map(|asked| asked.edns)
        .collect();
    assert!(asked.len() >= 2, "{asked:?}");
    assert!(asked.iter().all(|edns| *edns), "{asked:?}");
}

#[tokio::test]
async fn the_ladder_and_the_bailiwick_leave_their_marks_in_the_caches() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let now = Instant::now();
    for qname in ["www.noedns.quirk.example.test", "www.oob.example.test"] {
        let qname = wire_name(qname);
        assert_eq!(engine.resolve(question(&qname, types::A)).await.rcode, 0);
    }
    assert_eq!(
        engine.infra().server(lab_ip(NO_EDNS), now).edns,
        EdnsSupport::No
    );
    // The out-of-bailiwick glue was never cached nor asked.
    assert_eq!(lab.asked_of(lab_ip(ATTACKER)), 0);
    let elsewhere = engine
        .infra()
        .name_server(&name("ns.elsewhere.test"), Instant::now())
        .expect("learned");
    assert!(
        elsewhere
            .addresses
            .iter()
            .all(|address| address.address == lab_ip(ELSEWHERE)),
        "{elsewhere:?}"
    );
    // A server that truncates three answers in a row is asked over TCP from the start.
    for qname in [
        "www.tc.quirk.example.test",
        "a.tc.quirk.example.test",
        "b.tc.quirk.example.test",
    ] {
        let qname = wire_name(qname);
        engine.resolve(question(&qname, types::A)).await;
    }
    assert!(
        engine
            .infra()
            .server(lab_ip(TRUNCATE), Instant::now())
            .tcp_only
    );
    lab.clear_log();
    let qname = wire_name("c.tc.quirk.example.test");
    engine.resolve(question(&qname, types::A)).await;
    assert!(
        lab.asked()
            .iter()
            .all(|asked| asked.transport == crate::recursion::AuthorityTransport::Tcp),
        "{:?}",
        lab.asked()
    );
    // The lame server is lame for its zone.
    let qname = wire_name("www.lame.example.test");
    engine.resolve(question(&qname, types::A)).await;
    assert!(
        engine
            .infra()
            .server(lab_ip(BIND), Instant::now())
            .is_lame(&name("lame.example.test"), Instant::now())
    );
    let page = engine.infra_page(Some(&name("example.test")), None, 100);
    assert!(page.iter().any(|cut| cut.zone == name("lame.example.test")));
    assert!(engine.counters().subqueries > 0);
}

#[tokio::test]
async fn a_warm_cache_asks_only_the_zone_and_the_budget_bounds_the_rest() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let qname = wire_name("www.example.test");
    engine.resolve(question(&qname, types::A)).await;
    lab.clear_log();
    let other = wire_name("any.wild.example.test");
    let resolved = engine.resolve(question(&other, types::A)).await;
    // WP10.3: the cut is known; minimized, its server is asked for `wild.example.test`
    // first and then the name.
    assert_eq!(
        (resolved.rcode, lab.asked().len()),
        (0, 2),
        "the cut is known"
    );
    // WP10.3: `wild.example.test` is known to exist without a cut now: the next name
    // under it costs one query.
    lab.clear_log();
    let next = wire_name("next.wild.example.test");
    let resolved = engine.resolve(question(&next, types::A)).await;
    assert_eq!((resolved.rcode, lab.asked().len()), (0, 1), "remembered");
    // The flush of the infrastructure cache forgets it.
    engine.flush_infra(Some(&name("example.test")));
    engine.prime().await.expect("primed");
    lab.clear_log();
    let after = wire_name("after.wild.example.test");
    engine.resolve(question(&after, types::A)).await;
    assert!(
        lab.asked()
            .iter()
            .any(|asked| asked.qname.as_str() == "wild.example.test"),
        "asked again after the flush"
    );

    // Two queries allowed: the root and the TLD, then the bound.
    let lab = Arc::new(self::lab());
    let mut tight = settings();
    tight.recursion.budget.queries = 2;
    let engine = engine_with(&lab, &tight);
    engine.prime().await.expect("primed");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.rcode, 2);
    assert_eq!(
        resolved.outcome,
        Outcome::Failed {
            cause: FailureCause::Budget(BudgetBound::Queries),
            cached: false
        }
    );
    assert_eq!(engine.counters().bound_queries, 1);
    assert_eq!(engine.counters().budget, 1);

    // No time left at all: the wall clock bound.
    let lab = Arc::new(self::lab());
    let mut hurried = settings();
    hurried.recursion.budget.wall = Duration::ZERO;
    let engine = engine_with(&lab, &hurried);
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(
        resolved.outcome,
        Outcome::Failed {
            cause: FailureCause::Budget(BudgetBound::Time),
            cached: false
        }
    );
    assert_eq!(engine.counters().timeout, 1);
}

#[tokio::test]
async fn locally_served_names_never_reach_an_authority() {
    let lab = Arc::new(lab());
    let engine = engine_with(
        &lab,
        &EngineSettings {
            local_zones_except: Vec::new(),
            ..settings()
        },
    );
    for (qname, rcode) in [
        ("printer.local", 3),
        ("www.example.test", 3),
        ("1.0.168.192.in-addr.arpa", 3),
        ("host.home.arpa", 3),
    ] {
        let wire = wire_name(qname);
        let resolved = engine.resolve(question(&wire, types::A)).await;
        assert_eq!(
            (resolved.rcode, resolved.outcome),
            (rcode, Outcome::Local),
            "{qname}"
        );
        assert!(
            records(&resolved.message)
                .iter()
                .any(|(_, _, rtype)| *rtype == types::SOA)
        );
    }
    let apex = wire_name("168.192.in-addr.arpa");
    let resolved = engine.resolve(question(&apex, types::SOA)).await;
    assert_eq!(resolved.rcode, 0);
    assert_eq!(lab.asked().len(), 0);
    assert_eq!(engine.counters().local, 5);
}

#[tokio::test]
async fn ipv6_addresses_without_a_route_are_marked_and_skipped() {
    // Under `auto` an IPv6 address that cannot be reached is marked for six hours.
    let lab = Arc::new(lab());
    let mut auto = settings();
    auto.recursion.outbound = Outbound::Auto;
    let engine = engine_with(&lab, &auto);
    engine.prime().await.expect("primed");
    let now = Instant::now();
    let v6: IpAddr = "2001:db8::53".parse().expect("address");
    engine.infra().put_addresses(
        &name("ns.example.test"),
        &[(v6, 3600)],
        AddressOrigin::Authoritative,
        now,
    );
    engine.infra().put_cut(
        &name("example.test"),
        vec![name("ns.example.test")],
        3600,
        now,
    );
    let qname = wire_name("www.example.test");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.rcode, 2, "the only address has no route");
    assert!(
        engine
            .infra()
            .server(v6, Instant::now())
            .is_unreachable(Instant::now())
    );
    // Under `v4` it is never tried.
    let engine = engine_with(&lab, &settings());
    engine.prime().await.expect("primed");
    engine.infra().put_addresses(
        &name("ns.example.test"),
        &[(v6, 3600)],
        AddressOrigin::Authoritative,
        now,
    );
    engine.infra().put_cut(
        &name("example.test"),
        vec![name("ns.example.test")],
        3600,
        now,
    );
    lab.clear_log();
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    // A zone without an address of the family in force: its parent is asked for it again.
    assert_eq!(sent(&lab), [to(ROOT, "test"), to(TLD, "example.test")]);
    assert_eq!(engine.infra().server(v6, Instant::now()).last_failure, None);
}

#[tokio::test]
async fn answers_carry_the_delegation_for_the_rpz_triggers() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    assert!(
        engine.note_ns_triggers(true, Instant::now()),
        "the carry turns on"
    );
    let qname = wire_name("www.case.quirk.example.test");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let found = records(&resolved.message);
    assert!(
        found.contains(&(1, "case.quirk.example.test".to_owned(), types::NS)),
        "{found:?}"
    );
    assert!(
        found.contains(&(2, "ns.case.quirk.example.test".to_owned(), types::A)),
        "{found:?}"
    );
}

#[tokio::test]
async fn a_negative_answer_of_a_quirk_zone_carries_its_delegation_when_asked_to() {
    // The lab row rec.rpz.nsdname: a name that does not exist under the zone of the server
    // that breaks 0x20, resolved after the trigger reached the catalog but before the
    // housekeeping noted it. The forwarder passes the catalog's view as `carry`.
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    assert!(!engine.carries());
    let warm = wire_name("www.case.quirk.example.test");
    let resolved = engine.resolve(question(&warm, types::A)).await;
    assert!(!resolved.carried);
    let qname = wire_name("other.case.quirk.example.test");
    let resolved = engine
        .resolve_carrying(question(&qname, types::A), true, None, None)
        .await;
    assert_eq!(resolved.rcode, 3, "NXDOMAIN");
    assert!(resolved.carried);
    let found = records(&resolved.message);
    assert!(
        found.contains(&(1, "case.quirk.example.test".to_owned(), types::NS)),
        "{found:?}"
    );
    assert!(
        found.contains(&(2, "ns.case.quirk.example.test".to_owned(), types::A)),
        "{found:?}"
    );
    // Without the carry the same answer has no NS record, and says so.
    let other = wire_name("more.case.quirk.example.test");
    let resolved = engine.resolve(question(&other, types::A)).await;
    assert!(!resolved.carried);
    assert!(
        !records(&resolved.message)
            .iter()
            .any(|(_, _, rtype)| *rtype == types::NS)
    );
}

#[test]
fn the_carry_turns_on_once_and_is_held_after_the_last_trigger() {
    let lab = Arc::new(lab());
    let engine = engine_with(&lab, &settings());
    let start = Instant::now();
    assert!(
        !engine.note_ns_triggers(false, start),
        "no trigger, no carry"
    );
    assert!(!engine.carries());
    assert!(
        engine.note_ns_triggers(true, start),
        "the first trigger turns it on"
    );
    assert!(engine.carries());
    assert!(!engine.note_ns_triggers(true, start + Duration::from_secs(1)));
    // A trigger set that comes and goes within the hold never turns it on again, so the
    // forwarder never flushes the answer cache again for it.
    let gone = start + Duration::from_secs(2);
    for step in 0..100u64 {
        let now = gone + Duration::from_millis(200 * step);
        assert!(!engine.note_ns_triggers(step % 2 == 0, now), "step {step}");
        assert!(engine.carries());
    }
    let last = gone + Duration::from_millis(200 * 98);
    assert!(!engine.note_ns_triggers(
        false,
        last + CARRY_HOLD.saturating_sub(Duration::from_secs(1))
    ));
    assert!(engine.carries(), "held until the hold has passed");
    assert!(!engine.note_ns_triggers(false, last + CARRY_HOLD));
    assert!(!engine.carries(), "off one hold after the last trigger");
    assert!(
        engine.note_ns_triggers(true, last + CARRY_HOLD + Duration::from_secs(1)),
        "on again: a flush is due"
    );
}

#[tokio::test]
async fn the_reference_infrastructure_cache_runs_the_engine_as_well() {
    let lab = Arc::new(lab());
    let settings = settings();
    let engine = Arc::new(Engine::new(
        Arc::clone(&lab),
        Arc::new(Infra::new(InfraBounds::HOME)),
        Arc::new(ServerTable::new(100, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        &settings,
    ));
    let qname = wire_name("www.example.test");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.rcode, 0);
    assert_eq!(lab.asked().len(), 3, "from the hints, unprimed");
}

#[test]
fn cookies_are_per_server_and_the_extended_error_goes_into_the_opt_record() {
    let lab = Arc::new(MemAuthority::new());
    let engine = engine_with(&lab, &settings());
    let first = engine.client_cookie(lab_ip(1));
    assert_eq!(first, engine.client_cookie(lab_ip(1)));
    assert_ne!(first, engine.client_cookie(lab_ip(2)));
    let message = message::compose(&Composed {
        qname: &wire_name("www.example.test"),
        qtype: 1,
        qclass: 1,
        rcode: 2,
        ..Composed::default()
    });
    let mut with = message.clone();
    add_ede(&mut with, ExtendedError::NO_REACHABLE_AUTHORITY);
    assert_eq!(with.len(), message.len() + 6);
    assert_eq!(&with[with.len() - 6..], &[0, 15, 0, 2, 0, 22]);
    let mut name = wire_name("www.example.test");
    mix_case(&mut name);
    assert!(name.eq_ignore_ascii_case(&wire_name("www.example.test")));
}

// WP10.3: QNAME minimization (E35, M40).
fn asked_of(lab: &MemAuthority, server: u8) -> Vec<String> {
    lab.asked()
        .iter()
        .filter(|asked| asked.server == lab_ip(server))
        .map(|asked| asked.qname.as_str().to_owned())
        .collect()
}

async fn engine_in(lab: &Arc<MemAuthority>, mode: Minimization) -> Arc<Lab> {
    let mut settings = settings();
    settings.recursion.minimization = mode;
    let engine = engine_with(lab, &settings);
    engine.prime().await.expect("primed");
    lab.clear_log();
    engine
}

#[tokio::test]
async fn the_tld_sees_only_the_labels_minimization_sends() {
    // Three labels below the TLD.
    let qname = wire_name("any.wild.example.test");
    for (mode, root, tld, zone) in [
        (
            Minimization::Relaxed,
            vec!["test"],
            vec!["example.test"],
            vec!["wild.example.test", "any.wild.example.test"],
        ),
        (
            Minimization::Strict,
            vec!["test"],
            vec!["example.test"],
            vec!["wild.example.test", "any.wild.example.test"],
        ),
        (
            Minimization::Off,
            vec!["any.wild.example.test"],
            vec!["any.wild.example.test"],
            vec!["any.wild.example.test"],
        ),
    ] {
        let lab = Arc::new(lab());
        let engine = engine_in(&lab, mode).await;
        let resolved = engine.resolve(question(&qname, types::A)).await;
        assert_eq!(resolved.outcome, Outcome::Answered, "{mode:?}");
        assert_eq!(asked_of(&lab, ROOT), root, "{mode:?}");
        assert_eq!(asked_of(&lab, TLD), tld, "{mode:?}");
        assert_eq!(asked_of(&lab, ZONE), zone, "{mode:?}");
        // The original type, A here, on every minimized question.
        assert!(lab.asked().iter().all(|asked| asked.qtype == types::A));
        let expected = if mode == Minimization::Off { 0 } else { 3 };
        assert_eq!(engine.minimization_counters(), [expected, 0, 0], "{mode:?}");
    }
}

#[tokio::test]
async fn relaxed_minimization_falls_back_for_a_server_that_denies_its_empty_non_terminals() {
    let qname = wire_name("www.a.b.broken.example.test");
    let broken = name("broken.example.test");

    // Relaxed: the NXDOMAIN for `b.broken.example.test` is asked again with the full name,
    // which exists: the zone is asked with full names from now on.
    let lab = Arc::new(lab());
    let engine = engine_in(&lab, Minimization::Relaxed).await;
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.outcome, Outcome::Answered);
    assert_eq!(
        asked_of(&lab, BROKEN),
        vec!["b.broken.example.test", "www.a.b.broken.example.test"]
    );
    assert_eq!(lab.asked().len(), 5);
    assert_eq!(engine.minimization_counters()[1..], [1, 1]);
    let cut = engine
        .infra()
        .cut(&broken, Instant::now())
        .expect("the cut");
    assert!(cut.minimize_fallback.is_some(), "remembered");
    lab.clear_log();
    let other = wire_name("www.c.broken.example.test");
    let resolved = engine.resolve(question(&other, types::A)).await;
    assert_eq!(resolved.outcome, Outcome::Answered);
    assert_eq!(asked_of(&lab, BROKEN), vec!["www.c.broken.example.test"]);
    assert_eq!(lab.asked().len(), 1, "the full name at once");

    // Strict: the NXDOMAIN stands (RFC 8020) and nothing falls back.
    let lab = Arc::new(self::lab());
    let engine = engine_in(&lab, Minimization::Strict).await;
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let header = wire::parse_header(&resolved.message).expect("header");
    assert_eq!(header.rcode, 3);
    assert_eq!(asked_of(&lab, BROKEN), vec!["b.broken.example.test"]);
    assert_eq!(lab.asked().len(), 4);
    assert_eq!(engine.minimization_counters()[1..], [0, 0]);
    let cut = engine
        .infra()
        .cut(&broken, Instant::now())
        .expect("the cut");
    assert!(cut.minimize_fallback.is_none());

    // Off: the full name everywhere.
    let lab = Arc::new(self::lab());
    let engine = engine_in(&lab, Minimization::Off).await;
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.outcome, Outcome::Answered);
    assert!(
        lab.asked()
            .iter()
            .all(|asked| asked.qname.as_str() == "www.a.b.broken.example.test")
    );
    assert_eq!(lab.asked().len(), 4);
}

#[tokio::test]
async fn a_clean_nxdomain_under_relaxed_minimization_costs_one_query_and_no_fallback() {
    let qname = wire_name("x.nothing.example.test");
    let lab = Arc::new(lab());
    let engine = engine_in(&lab, Minimization::Relaxed).await;
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let header = wire::parse_header(&resolved.message).expect("header");
    assert_eq!(header.rcode, 3);
    assert_eq!(
        asked_of(&lab, ZONE),
        vec!["nothing.example.test", "x.nothing.example.test"]
    );
    assert_eq!(engine.minimization_counters()[1..], [1, 0]);
    let cut = engine
        .infra()
        .cut(&name("example.test"), Instant::now())
        .expect("the cut");
    assert!(cut.minimize_fallback.is_none(), "the server is clean");

    let lab = Arc::new(self::lab());
    let engine = engine_in(&lab, Minimization::Strict).await;
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let header = wire::parse_header(&resolved.message).expect("header");
    assert_eq!(header.rcode, 3);
    assert_eq!(asked_of(&lab, ZONE), vec!["nothing.example.test"]);
}

#[test]
fn the_minimizer_adds_one_label_four_times_then_more_and_stops_at_ten() {
    let mut labels: Vec<String> = (0..20).map(|index| format!("l{index}")).collect();
    labels.push("test".to_owned());
    let qname = wire_name(&labels.join("."));
    let mut minimizer = Minimizer::new(Minimization::Relaxed, &qname, types::AAAA);
    let root = DnsName::root().to_wire();
    let mut steps = Vec::new();
    loop {
        let (asked, qtype) = minimizer.next(&root, false, &|_| false);
        steps.push(name::label_count(asked));
        assert_eq!(qtype, types::AAAA, "the original type");
        if asked.len() == qname.len() {
            break;
        }
    }
    assert_eq!(steps, vec![1, 2, 3, 4, 7, 10, 13, 16, 19, 21]);
    assert!(steps.len() - 1 <= usize::from(MAX_MINIMIZE));

    // A referral starts again from the delegated zone; the names known to exist are
    // skipped; a fallback (relaxed) and the mode off ask the full name.
    let qname = wire_name("a.b.c.example.test");
    let mut minimizer = Minimizer::new(Minimization::Relaxed, &qname, types::DS);
    assert_eq!(
        minimizer.next(&root, false, &|_| false),
        (&wire_name("test")[..], types::A)
    );
    minimizer.referred(&wire_name("example.test"));
    let known_name = wire_name("c.example.test");
    let known = |name: &[u8]| name == known_name.as_slice();
    let (asked, _) = minimizer.next(&wire_name("example.test"), false, &known);
    assert_eq!(asked, wire_name("b.c.example.test"));
    let mut minimizer = Minimizer::new(Minimization::Relaxed, &qname, types::A);
    assert_eq!(minimizer.next(&root, true, &|_| false).0, &qname[..]);
    let mut minimizer = Minimizer::new(Minimization::Strict, &qname, types::A);
    assert_eq!(minimizer.next(&root, true, &|_| false).0, wire_name("test"));
    let mut minimizer = Minimizer::new(Minimization::Off, &qname, types::A);
    assert_eq!(minimizer.next(&root, false, &|_| false).0, &qname[..]);
    assert_eq!(minimized_type(types::ANY), types::A);
    assert_eq!(minimized_type(types::AAAA), types::AAAA);
}
// WP10.3: end.

#[tokio::test]
async fn the_sub_queries_of_a_validation_share_the_client_query_quota() {
    use crate::recursion::KeyFetch;
    // Four queries per resolution, so sixteen for the client query in all.
    let lab = Arc::new(lab());
    let mut settings = settings();
    settings.recursion.budget = WorkBudget {
        queries: 4,
        ..WorkBudget::DEFAULT
    };
    let engine = engine_with(&lab, &settings);
    engine.prime().await.expect("primed");
    let warm = wire_name("www.example.test");
    assert_eq!(engine.resolve(question(&warm, types::A)).await.rcode, 0);
    lab.clear_log();
    // Each name below example.test costs one query of its own: twenty of them through one
    // fetcher, as a validation's DS and DNSKEY sub-queries go, each a resolution within
    // its own budget of four.
    let quota = Quota::for_client(&settings.recursion.budget, Instant::now());
    assert_eq!(quota.left(), 16);
    let fetch =
        crate::validate::EngineFetch::new(Arc::clone(&engine)).with_quota(Arc::clone(&quota));
    let mut answered = 0;
    let mut stopped = Vec::new();
    for n in 0..20 {
        let name = name(&format!("gone{n}.example.test"));
        match fetch.fetch(&name, tenko_core::dns::Rtype(types::A)).await {
            Ok(_) => answered += 1,
            Err(_) => stopped.push(name),
        }
    }
    // A name starts its resolution only while the quota pays for a whole one (four and
    // two retries): eleven of them, five queries left that no resolution may take.
    assert_eq!(
        lab.asked().len(),
        11,
        "one client query, never past its sixteen queries"
    );
    assert_eq!((answered, stopped.len()), (11, 9));
    assert_eq!(quota.left(), 5);
    // A name the quota stopped failed for that client query only: another query asks it.
    let again = stopped[0].to_wire();
    let resolved = engine.resolve(question(&again, types::A)).await;
    assert_eq!(resolved.rcode, 3, "{resolved:?}");
    assert_eq!(lab.asked().len(), 12);
}

#[tokio::test]
async fn a_fetch_the_client_quota_stops_is_the_budget_not_an_unreachable_zone() {
    use crate::recursion::{
        KeyFetch,
        validator::{FetchError, Limit},
    };
    let lab = Arc::new(lab());
    let mut settings = settings();
    settings.recursion.budget = WorkBudget {
        queries: 4,
        ..WorkBudget::DEFAULT
    };
    let engine = engine_with(&lab, &settings);
    engine.prime().await.expect("primed");
    let warm = wire_name("www.example.test");
    assert_eq!(engine.resolve(question(&warm, types::A)).await.rcode, 0);
    lab.clear_log();
    // Sixteen queries for the client query: eleven names of one query each leave five,
    // less than a whole resolution (four and two retries), so the next one starts none.
    let quota = Quota::for_client(&settings.recursion.budget, Instant::now());
    let fetch =
        crate::validate::EngineFetch::new(Arc::clone(&engine)).with_quota(Arc::clone(&quota));
    for n in 0..11 {
        let name = name(&format!("gone{n}.example.test"));
        assert!(
            fetch
                .fetch(&name, tenko_core::dns::Rtype(types::A))
                .await
                .is_ok()
        );
    }
    let deep = name("www.tc.quirk.example.test");
    let stopped = fetch.fetch(&deep, tenko_core::dns::Rtype(types::A)).await;
    assert!(
        matches!(stopped, Err(FetchError::Budget(Limit::Quota))),
        "{:?}",
        stopped.err()
    );
    assert_eq!(quota.left(), 5);
    // Spent: the next fetch sends nothing.
    let asked = lab.asked().len();
    let next = fetch
        .fetch(&name("more.example.test"), tenko_core::dns::Rtype(types::A))
        .await;
    assert!(matches!(next, Err(FetchError::Budget(Limit::Quota))));
    assert_eq!(lab.asked().len(), asked);
    // The client query's wall clock bounds its fetches as well.
    let late = Quota::for_client(
        &WorkBudget {
            wall: Duration::ZERO,
            ..WorkBudget::DEFAULT
        },
        Instant::now(),
    );
    let fetch = crate::validate::EngineFetch::new(Arc::clone(&engine)).with_quota(late);
    let timed_out = fetch
        .fetch(&name("late.example.test"), tenko_core::dns::Rtype(types::A))
        .await;
    assert!(matches!(
        timed_out,
        Err(FetchError::Budget(Limit::WallClock))
    ));
    assert_eq!(lab.asked().len(), asked, "nothing sent past the deadline");
}

#[tokio::test]
async fn a_wait_the_resolution_s_clock_cuts_short_is_no_failure_of_the_server() {
    // Invariant 1: a resolution whose clock ends an exchange before the server's own
    // time-out learns nothing about the server, so it backs the server off for no other
    // query; a server silent for its whole time-out still is backed off.
    let lab = Arc::new(lab());
    let servers = Arc::new(ServerTable::new(1_000, Duration::from_secs(900)));
    let silent = lab_ip(SILENT);
    let asked = |lab: &MemAuthority| {
        lab.asked()
            .iter()
            .filter(|asked| asked.server == silent)
            .count()
    };
    let mut hurried = settings();
    hurried.recursion.budget.wall = Duration::from_millis(300);
    let engine = engine_over(&lab, &hurried, &servers);
    engine.prime().await.expect("primed");
    assert!(
        hurried.recursion.budget.wall < servers.timeout(silent, engine.settings.timeout),
        "the resolution's clock ends before the server's time-out"
    );
    for n in 0..4 {
        let qname = wire_name(&format!("short{n}.unreachable"));
        engine.resolve(question(&qname, types::A)).await;
    }
    assert!(
        asked(&lab)
            >= usize::try_from(crate::infra::servers::FAILURES_BEFORE_BACKOFF).expect("small"),
        "the silent server was asked: {}",
        asked(&lab)
    );
    assert!(!servers.down(silent, Instant::now()), "no back-off");
    // The server's own time-out, three in a row: backed off for every query.
    let engine = engine_over(&lab, &settings(), &servers);
    for n in 0..4 {
        let qname = wire_name(&format!("long{n}.unreachable"));
        engine.resolve(question(&qname, types::A)).await;
    }
    assert!(servers.down(silent, Instant::now()), "backed off");
}

/// The lab's servers as a real one is: a silent server holds each exchange until its
/// deadline.
struct Hanging(Arc<MemAuthority>);

impl Authority for Hanging {
    async fn exchange<'a>(
        &'a self,
        query: &'a AuthorityQuery<'a>,
        answer: &'a mut Vec<u8>,
    ) -> Result<crate::recursion::Exchange, AuthorityError> {
        let result = self.0.exchange(query, answer).await;
        if matches!(result, Err(AuthorityError::Timeout)) {
            // test-lint: allow sleep a silent server answers at the query's deadline
            tokio::time::sleep_until(query.deadline.into()).await;
        }
        result
    }
}

/// The silent server of the TLD `half`, before the live one by address.
const QUIET: u8 = 5;
const LIVE: u8 = 6;

/// The names `n0.half` to `n199.half`, each asked once: a cold resolution each.
const COLD: usize = 200;

/// A primed engine over the TLD `half`, served by a silent and a live server, with a clock
/// of `wall` for each resolution.
async fn half_with(wall: Duration) -> (Arc<MemAuthority>, Arc<Engine<Hanging>>) {
    let servers = |zone: MemZone| {
        zone.record(name("half"), 3600, ns("ns1.half"))
            .record(name("ns1.half"), 3600, glue(QUIET))
            .record(name("half"), 3600, ns("ns2.half"))
            .record(name("ns2.half"), 3600, glue(LIVE))
    };
    let root = servers(
        MemZone::new(DnsName::root())
            .record(DnsName::root(), 86_400, soa("root.test"))
            .record(DnsName::root(), 86_400, ns("a.root.test"))
            .record(name("a.root.test"), 86_400, glue(ROOT)),
    );
    let half = (0..COLD).fold(
        servers(MemZone::new(name("half")).record(name("half"), 3600, soa("half"))).record(
            name("www.half"),
            300,
            a([192, 0, 2, 6]),
        ),
        |zone, n| zone.record(name(&format!("n{n}.half")), 300, a([192, 0, 2, 6])),
    );
    let lab = Arc::new(
        MemAuthority::new()
            .serve(lab_ip(ROOT), root)
            .serve(lab_ip(LIVE), half)
            .quirks(
                lab_ip(QUIET),
                Quirks {
                    silent: true,
                    ..Quirks::default()
                },
            ),
    );
    let mut settings = settings();
    settings.recursion.budget.wall = wall;
    let engine = Arc::new(Engine::new(
        Hanging(Arc::clone(&lab)),
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        &settings,
    ));
    engine.prime().await.expect("primed");
    (lab, engine)
}

async fn half() -> (Arc<MemAuthority>, Arc<Engine<Hanging>>) {
    half_with(WorkBudget::DEFAULT.wall).await
}

fn quota(wall: Duration) -> Arc<Quota> {
    Quota::for_client(
        &WorkBudget {
            wall,
            ..WorkBudget::DEFAULT
        },
        Instant::now(),
    )
}

#[tokio::test]
async fn a_silent_server_costs_resolutions_with_a_short_clock_no_lasting_share() {
    // A resolution's clock no longer than the attempt at a server never measured ends every
    // wait on it, so the silent server is never charged a failure. The random choice (the
    // real source) must still not send a lasting share of cold queries to it. The clock is
    // as long as that allows: a live answer from memory has all of it.
    let quiet = lab_ip(QUIET);
    let wall =
        ServerTable::new(1, Duration::from_secs(900)).timeout(quiet, settings().recursion.timeout);
    let (lab, engine) = half_with(wall).await;
    let mut failed = Vec::new();
    for n in 0..COLD {
        let qname = wire_name(&format!("n{n}.half"));
        let resolved = engine.resolve(question(&qname, types::A)).await;
        if !matches!(resolved.outcome, Outcome::Answered) {
            failed.push(n);
        }
        // A query whose clock ended as its resolution's did may return first: the next one
        // starts after the resolution noted what it waited.
        no_run(&engine).await;
    }
    assert!(lab.asked_of(quiet) > 0, "the silent server was waited on");
    let figures = engine.servers.figures(quiet, Instant::now());
    assert!(figures.failures == 0 && !figures.down, "{figures:?}");
    // The first asks the silent server, never measured, first; none after it fails.
    assert_eq!(failed, [0], "the cold queries that failed");
}

#[tokio::test]
async fn the_random_choice_explores_only_what_the_clock_affords_and_is_not_backed_off() {
    let (_lab, engine) = half().await;
    let (quiet, live) = (lab_ip(QUIET), lab_ip(LIVE));
    let now = Instant::now();
    engine.servers.answered(live, Duration::from_millis(1), now);
    // Slow and working: its attempt is 1.2 s.
    engine
        .servers
        .answered(quiet, Duration::from_millis(300), now);
    let candidates = [(quiet, 0), (live, 0)];
    let picks = |deadline: Instant| {
        (0..4_000)
            .filter(|_| engine.choose(&candidates, now, deadline) == Some(quiet))
            .count()
    };
    // The live server's attempt is 300 ms.
    assert_eq!(
        picks(now + Duration::from_millis(1_300)),
        0,
        "its attempt fits, but not with one more at the live server"
    );
    assert!(
        picks(now + Duration::from_millis(1_600)) > 0,
        "a slow server that works is explored"
    );
    // A server that failed and came back is found again.
    let attempt = engine.servers.timeout(quiet, engine.settings.timeout);
    engine.servers.failed(quiet, attempt, now);
    assert!(
        picks(now + Duration::from_secs(10)) > 0,
        "a server that failed, not in back-off"
    );
    for _ in 1..crate::infra::servers::FAILURES_BEFORE_BACKOFF {
        engine.servers.failed(quiet, attempt, now);
    }
    assert_eq!(picks(now + Duration::from_secs(10)), 0, "in back-off");
}

/// The live server of `half` in back-off for the longest back-off (a minute, far past any
/// of these tests): the silent one is asked first, with no random choice, and the live one
/// after it.
fn behind_silent(engine: &Engine<Hanging>) {
    for _ in 0..crate::infra::servers::FAILURES_BEFORE_BACKOFF + 6 {
        engine
            .servers
            .failed(lab_ip(LIVE), engine.settings.timeout, Instant::now());
    }
    let later = Instant::now() + crate::infra::servers::MAX_BACKOFF / 2;
    assert!(
        engine.servers.down(lab_ip(LIVE), later),
        "the live server's back-off outlasts the test"
    );
}

/// `www.half` under a clock of `wall`.
async fn ask_www(engine: &Arc<Engine<Hanging>>, wall: Duration) -> Arc<Resolved> {
    let www = wire_name("www.half");
    engine
        .resolve_carrying(question(&www, types::A), false, Some(quota(wall)), None)
        .await
}

/// Waits until the resolution in flight waits on the silent server.
async fn silent_asked(lab: &MemAuthority) {
    tenko_core::testing::wait_until_async("the run waits on the silent server", async || {
        lab.asked_of(lab_ip(QUIET)) > 0
    })
    .await;
}

/// Waits until no resolution is in flight.
async fn no_run(engine: &Arc<Engine<Hanging>>) {
    tenko_core::testing::wait_until_async("no resolution in flight", async || {
        engine.joins.is_empty()
    })
    .await;
}

const SHORT: Duration = Duration::from_millis(300);

#[tokio::test]
async fn a_run_goes_on_when_its_starter_leaves_and_answers_a_later_query() {
    // The starter's task is dropped while its resolution waits on the silent server; the
    // resolution is the node's, not the starter's: a later query subscribes to it and gets
    // its answer, and the silent server is asked once.
    let (lab, engine) = half().await;
    behind_silent(&engine);
    let starter = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { ask_www(&engine, WorkBudget::DEFAULT.wall).await }
    });
    silent_asked(&lab).await;
    starter.abort();
    assert!(starter.await.is_err_and(|error| error.is_cancelled()));
    let later = ask_www(&engine, WorkBudget::DEFAULT.wall).await;
    assert!(
        matches!(later.outcome, Outcome::Answered),
        "{:?}",
        later.outcome
    );
    assert_eq!(engine.counters.joined.load(Ordering::Relaxed), 1);
    assert_eq!(lab.asked_of(lab_ip(QUIET)), 1, "one resolution");
    no_run(&engine).await;
}

#[tokio::test]
async fn a_starter_s_short_clock_ends_its_wait_not_the_run_and_late_arrivals_share_it() {
    // The starter's clock ends while the resolution waits on the silent server: the starter
    // fails alone, the resolution goes on under the node's clock, and a query that waited
    // before the stop and one that came after it both get its answer.
    let (lab, engine) = half().await;
    behind_silent(&engine);
    let starter = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { ask_www(&engine, SHORT).await }
    });
    silent_asked(&lab).await;
    let early = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { ask_www(&engine, WorkBudget::DEFAULT.wall).await }
    });
    let starter = starter.await.expect("the starter");
    assert!(starter.stopped_by_quota, "{:?}", starter.outcome);
    let www = CacheKey::new(None, &wire_name("www.half"), types::A, 1);
    assert_eq!(engine.failures.lookup(&www, Instant::now()), None);
    let late = ask_www(&engine, WorkBudget::DEFAULT.wall).await;
    let early = early.await.expect("the early one");
    for resolved in [&early, &late] {
        assert!(
            matches!(resolved.outcome, Outcome::Answered),
            "{:?}",
            resolved.outcome
        );
    }
    assert_eq!(engine.counters.joined.load(Ordering::Relaxed), 2);
    assert_eq!(lab.asked_of(lab_ip(QUIET)), 1, "one resolution");
    no_run(&engine).await;
}

#[tokio::test]
async fn two_attackers_short_of_clock_ahead_of_the_client_never_fail_it() {
    // Both stop on their clocks; the client that came after them gets the answer of the
    // one resolution, never one of their stops.
    let (lab, engine) = half().await;
    behind_silent(&engine);
    let first = ask_www(&engine, SHORT);
    let rest = async {
        silent_asked(&lab).await;
        tokio::join!(
            ask_www(&engine, SHORT + Duration::from_millis(150)),
            ask_www(&engine, WorkBudget::DEFAULT.wall),
        )
    };
    let (first, (second, client)) = tokio::join!(first, rest);
    assert!(first.stopped_by_quota && second.stopped_by_quota);
    assert!(
        matches!(client.outcome, Outcome::Answered),
        "{:?}",
        client.outcome
    );
}

/// A resolution's most: the budget and the two retries of its last exchange.
fn whole() -> u32 {
    u32::from(WorkBudget::DEFAULT.queries) + 2
}

/// A client query's quota with `left` queries.
fn quota_left(left: u32) -> Arc<Quota> {
    let quota = quota(WorkBudget::DEFAULT.wall);
    let all = quota.left();
    assert!(quota.take(all - left, Instant::now()));
    quota
}

#[tokio::test]
async fn a_quota_that_cannot_pay_a_whole_run_starts_none_and_one_that_can_pays_what_it_sent() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let www = wire_name("www.example.test");
    let short = quota_left(whole() - 1);
    let resolved = engine
        .resolve_carrying(
            question(&www, types::A),
            false,
            Some(Arc::clone(&short)),
            None,
        )
        .await;
    assert!(resolved.stopped_by_quota, "{:?}", resolved.outcome);
    assert_eq!(resolved.rcode, 2);
    assert!(lab.asked().is_empty(), "nothing sent");
    assert_eq!(short.left(), whole() - 1, "nothing taken");
    let key = CacheKey::new(None, &www, types::A, 1);
    assert_eq!(engine.failures.lookup(&key, Instant::now()), None);
    // Exactly a whole run: the run starts with nothing left to the client query, and no
    // count of the client query stops it.
    let exact = quota_left(whole());
    let resolved = engine
        .resolve_carrying(
            question(&www, types::A),
            false,
            Some(Arc::clone(&exact)),
            None,
        )
        .await;
    assert!(
        matches!(resolved.outcome, Outcome::Answered),
        "{:?}",
        resolved.outcome
    );
    assert!(resolved.subqueries > 0);
    assert_eq!(
        exact.left(),
        whole() - u32::from(resolved.subqueries),
        "what was not sent is given back"
    );
}

#[tokio::test]
async fn a_quota_that_cannot_pay_a_whole_run_shares_one_in_flight() {
    let (lab, engine) = half().await;
    behind_silent(&engine);
    let starter = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { ask_www(&engine, WorkBudget::DEFAULT.wall).await }
    });
    silent_asked(&lab).await;
    let www = wire_name("www.half");
    let poor = engine
        .resolve_carrying(question(&www, types::A), false, Some(quota_left(1)), None)
        .await;
    let starter = starter.await.expect("the starter");
    assert!(
        matches!(poor.outcome, Outcome::Answered) && matches!(starter.outcome, Outcome::Answered),
        "{:?} {:?}",
        poor.outcome,
        starter.outcome
    );
}

#[tokio::test]
async fn a_stream_of_queries_for_a_silent_name_holds_one_run_and_each_ends_on_its_clock() {
    // Forty queries for a name whose only server is silent, one each 30 ms, each with a
    // clock of 200 ms: one resolution at a time serves them all, the table holds at most
    // its key, the runtime at most its task, and every query ends on its own clock.
    let lab = Arc::new(lab());
    let mut settings = settings();
    settings.recursion.budget.wall = Duration::from_secs(30);
    let engine = Arc::new(Engine::new(
        Hanging(Arc::clone(&lab)),
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        &settings,
    ));
    engine.prime().await.expect("primed");
    lab.clear_log();
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let before = tasks();
    let qname = wire_name("www.unreachable");
    let mut pace = tokio::time::interval(Duration::from_millis(30));
    let mut queries = Vec::new();
    let mut most = (0, 0);
    for _ in 0..40 {
        pace.tick().await;
        let (asking, qname) = (Arc::clone(&engine), qname.clone());
        queries.push(tokio::spawn(async move {
            asking
                .resolve_carrying(
                    question(&qname, types::A),
                    false,
                    Some(quota(Duration::from_millis(200))),
                    None,
                )
                .await
        }));
        let waiting = queries.iter().filter(|query| !query.is_finished()).count();
        most = (
            most.0.max(engine.joins.len()),
            most.1.max(tasks().saturating_sub(before + waiting)),
        );
    }
    let mut ended = 0;
    for query in queries {
        let resolved = query.await.expect("a query");
        ended += usize::from(resolved.stopped_by_quota);
    }
    assert!(
        lab.asked_of(lab_ip(SILENT)) <= usize::from(WorkBudget::DEFAULT.attempts),
        "one resolution's attempts at the silent server, not one per query: {}",
        lab.asked_of(lab_ip(SILENT))
    );
    assert_eq!(ended, 40, "each on its own clock");
    assert!(
        most.0 <= 1 && most.1 <= 1,
        "one key and one run in flight at most: {most:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runs_in_flight_stay_within_twice_the_queries_in_work() {
    // Each of `SLOTS` queries in work (the forwarder's permits, scaled down) is followed at
    // once by the next. Every other one starts its run at the last moment of its clock
    // (its own work took the rest) and leaves the run behind; the next starts its own run
    // at once. Every name is new and its only server silent, so each run lasts its whole
    // clock: the most a stream of distinct names can hold in flight.
    const SLOTS: usize = 32;
    const ROUNDS: usize = 6;
    let wall = Duration::from_millis(400);
    let lab = Arc::new(lab());
    let mut settings = settings();
    settings.recursion.budget.wall = wall;
    let engine = Arc::new(Engine::new(
        Hanging(Arc::clone(&lab)),
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        &settings,
    ));
    engine.prime().await.expect("primed");
    let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sampling = Arc::new(AtomicBool::new(true));
    let sampler = tokio::spawn({
        let (engine, most, sampling) = (
            Arc::clone(&engine),
            Arc::clone(&most),
            Arc::clone(&sampling),
        );
        async move {
            let mut pace = tokio::time::interval(Duration::from_millis(5));
            while sampling.load(Ordering::Relaxed) {
                pace.tick().await;
                most.fetch_max(engine.joins.len(), Ordering::Relaxed);
            }
        }
    });
    let slots: Vec<_> = (0..SLOTS)
        .map(|slot| {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                let mut left = 0;
                for round in 0..ROUNDS {
                    let quota = quota(wall);
                    if round % 2 == 0 {
                        // test-lint: allow sleep the query's own work before its run
                        tokio::time::sleep_until(
                            quota
                                .deadline
                                .checked_sub(Duration::from_millis(30))
                                .expect("a deadline")
                                .into(),
                        )
                        .await;
                    }
                    let qname = wire_name(&format!("s{slot}r{round}.unreachable"));
                    let resolved = engine
                        .resolve_carrying(question(&qname, types::A), false, Some(quota), None)
                        .await;
                    left += usize::from(resolved.stopped_by_quota);
                }
                left
            })
        })
        .collect();
    let mut left = 0;
    for slot in slots {
        left += slot.await.expect("a slot");
    }
    sampling.store(false, Ordering::Relaxed);
    sampler.await.expect("the sampler");
    let most = most.load(Ordering::Relaxed);
    #[allow(clippy::cast_precision_loss, reason = "a small count")]
    let factor = most as f64 / SLOTS as f64;
    println!(
        "RUNS|queries in work {SLOTS}|left on their clocks {left}|most runs in flight {most}|factor {factor:.2}"
    );
    assert!(
        left >= SLOTS * ROUNDS / 2,
        "every query that started its run late left it on its clock: {left}"
    );
    assert!(
        most <= 2 * SLOTS,
        "{most} runs in flight for {SLOTS} queries in work"
    );
    no_run(&engine).await;
}

/// The lab's authority, panicking in its next exchange once armed.
struct Panicking {
    lab: Arc<MemAuthority>,
    armed: std::sync::atomic::AtomicBool,
}

impl Authority for Panicking {
    async fn exchange<'a>(
        &'a self,
        query: &'a AuthorityQuery<'a>,
        answer: &'a mut Vec<u8>,
    ) -> Result<crate::recursion::Exchange, AuthorityError> {
        assert!(
            !self.armed.swap(false, Ordering::Relaxed),
            "the authority panics"
        );
        self.lab.exchange(query, answer).await
    }
}

#[tokio::test]
async fn a_run_that_panics_takes_its_key_out_and_fails_only_its_subscribers() {
    use crate::recursion::{
        KeyFetch,
        validator::{FetchError, Limit},
    };
    let lab = Arc::new(lab());
    let settings = settings();
    let engine = Arc::new(Engine::new(
        Panicking {
            lab: Arc::clone(&lab),
            armed: std::sync::atomic::AtomicBool::new(false),
        },
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(LAB_HINTS).expect("hints"),
        &settings,
    ));
    engine.prime().await.expect("primed");
    engine.authority.armed.store(true, Ordering::Relaxed);
    let www = wire_name("www.example.test");
    let failed = engine
        .resolve_carrying(
            question(&www, types::A),
            false,
            Some(quota(WorkBudget::DEFAULT.wall)),
            None,
        )
        .await;
    // A panic is no limit of the query's own: its quota and clock were not spent.
    assert!(!failed.stopped_by_quota && failed.rcode == 2, "{failed:?}");
    tenko_core::testing::wait_until_async("the key is out", async || engine.joins.is_empty()).await;
    let key = CacheKey::new(None, &www, types::A, 1);
    assert_eq!(engine.failures.lookup(&key, Instant::now()), None);
    let next = engine.resolve(question(&www, types::A)).await;
    assert!(
        matches!(next.outcome, Outcome::Answered),
        "{:?}",
        next.outcome
    );
    // A validation's fetch whose resolution panics stops the walk on the node's bound, not
    // on the client query's quota, and no zone is unreachable.
    engine.authority.armed.store(true, Ordering::Relaxed);
    let fetch = crate::validate::EngineFetch::new(Arc::clone(&engine))
        .with_quota(quota(WorkBudget::DEFAULT.wall));
    let fetched = fetch
        .fetch(
            &name("other.example.test"),
            tenko_core::dns::Rtype(types::A),
        )
        .await;
    assert!(
        matches!(fetched, Err(FetchError::Budget(Limit::WallClock))),
        "{:?}",
        fetched.err()
    );
}

#[tokio::test]
async fn two_runs_that_need_each_other_end_without_waiting_on_each_other() {
    // loop.example.test and loop2.example.test each name a server of the other, without
    // glue: each resolution needs the other's name, which it looks up inside itself.
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let (one, two) = (
        wire_name("www.loop.example.test"),
        wire_name("www.loop2.example.test"),
    );
    let (one, two) = tokio::join!(
        engine.resolve(question(&one, types::A)),
        engine.resolve(question(&two, types::A)),
    );
    for resolved in [one, two] {
        assert_eq!(
            (resolved.rcode, resolved.ede(), resolved.stopped_by_quota),
            (2, Some(ExtendedError::NO_REACHABLE_AUTHORITY), false),
            "{resolved:?}"
        );
    }
    assert!(engine.joins.is_empty());
}

// ---------------------------------------------------------------------------------------
// A cut that outlives every address of its servers

/// A primed engine that has asked for `names`, and its log empty.
async fn warmed(lab: &Arc<MemAuthority>, names: &[&str]) -> Arc<Lab> {
    let engine = primed(lab).await;
    for qname in names {
        let resolved = engine.resolve(question(&wire_name(qname), types::A)).await;
        assert_eq!(resolved.rcode, 0, "{qname}");
    }
    lab.clear_log();
    engine
}

/// Ends the addresses of `hosts`; the cuts they serve live on, as with glue whose TTL is
/// shorter than the NS set's.
fn end_addresses(engine: &Lab, hosts: &[impl AsRef<str>]) {
    for host in hosts {
        engine.infra().flush(Some(&name(host.as_ref())));
    }
}

/// The queries sent, each the last octet of the server and the name.
fn sent(lab: &MemAuthority) -> Vec<(u8, String)> {
    lab.asked()
        .iter()
        .map(|asked| {
            let IpAddr::V4(server) = asked.server else {
                panic!("the lab is IPv4");
            };
            (server.octets()[3], asked.qname.as_str().to_owned())
        })
        .collect()
}

fn to(server: u8, qname: &str) -> (u8, String) {
    (server, qname.to_owned())
}

async fn resolve_a(engine: &Arc<Lab>, qname: &str) -> Arc<Resolved> {
    engine.resolve(question(&wire_name(qname), types::A)).await
}

#[tokio::test]
async fn a_zone_whose_own_servers_lost_their_addresses_is_renewed_by_its_parent() {
    let lab = Arc::new(lab());
    let engine = warmed(&lab, &["alias.example.test"]).await;
    end_addresses(&engine, &["ns.example.test"]);
    // What lives on of the other family helps nobody here.
    engine.infra().put_addresses(
        &name("ns.example.test"),
        &[("2001:db8::53".parse().expect("address"), 3600)],
        AddressOrigin::Glue,
        Instant::now(),
    );
    let resolved = resolve_a(&engine, "www.example.test").await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(
        sent(&lab),
        [to(TLD, "example.test"), to(ZONE, "www.example.test")]
    );
    // The zone is whole again.
    lab.clear_log();
    assert_eq!(resolve_a(&engine, "big.example.test").await.rcode, 0);
    assert_eq!(sent(&lab), [to(ZONE, "big.example.test")]);
}

#[tokio::test]
async fn the_parent_of_a_zone_without_addresses_sees_what_a_fresh_walk_sends() {
    let lab = Arc::new(lab());
    let qname = "www.a.b.broken.example.test";
    let engine = warmed(&lab, &["www.c.broken.example.test"]).await;
    end_addresses(&engine, &["ns.broken.example.test"]);
    assert_eq!(resolve_a(&engine, qname).await.rcode, 0);
    let seen = asked_of(&lab, ZONE);
    // The same question from an engine that knows the parent's cut alone.
    lab.clear_log();
    let fresh = warmed(&lab, &["www.example.test"]).await;
    assert_eq!(resolve_a(&fresh, qname).await.rcode, 0);
    assert_eq!(seen, asked_of(&lab, ZONE));
    assert_eq!(seen.len(), 1, "{seen:?}");
}

#[tokio::test]
async fn two_zones_that_serve_each_other_come_back_through_their_parents_glue() {
    let lab = Arc::new(lab());
    // In the second ring the glue is all there is: neither zone knows its server's name.
    let zones = ["ring1.test", "ring2.test", "half1.test", "half2.test"];
    let engine = warmed(
        &lab,
        &[
            "www.ring1.test",
            "www.ring2.test",
            "www.half1.test",
            "www.half2.test",
        ],
    )
    .await;
    end_addresses(&engine, &zones.map(|zone| format!("ns.{zone}")));
    for zone in ["ring1.test", "half1.test"] {
        let resolved = resolve_a(&engine, &format!("www.{zone}")).await;
        assert_eq!(resolved.rcode, 0, "{zone}: {:?}", resolved.outcome);
    }
    for zone in zones {
        let asked = asked_of(&lab, TLD)
            .iter()
            .filter(|name| *name == zone)
            .count();
        assert!(asked <= 1, "{zone}: {:?}", sent(&lab));
    }
}

#[tokio::test]
async fn two_zones_that_serve_each_other_without_glue_cost_their_parent_one_query_each() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let first = resolve_a(&engine, "www.loop.example.test").await;
    assert_eq!((first.rcode, lab.asked().len()), (2, 4), "as before");
    lab.clear_log();
    engine.flush_failures(None);
    let again = resolve_a(&engine, "www.loop.example.test").await;
    assert_eq!(again.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let mut seen = sent(&lab);
    seen.sort();
    assert_eq!(
        seen,
        [
            to(ZONE, "loop.example.test"),
            to(ZONE, "loop2.example.test")
        ]
    );
}

#[tokio::test]
async fn servers_outside_the_zone_are_looked_up_and_their_own_zone_is_renewed() {
    // The measured case: the servers' own zone lost its addresses with them. One server
    // outside is enough: the rest may lie in the zone itself.
    for servers in [
        &["ns.elsewhere.test"][..],
        &["ns.elsewhere.test", "ns.oob.example.test"],
    ] {
        let lab = Arc::new(lab());
        let engine = warmed(&lab, &["www.oob.example.test"]).await;
        engine.infra().put_cut(
            &name("oob.example.test"),
            servers.iter().map(|server| name(server)).collect(),
            3600,
            Instant::now(),
        );
        end_addresses(&engine, servers);
        let qname = wire_name("www.oob.example.test");
        let resolved = engine.resolve(question(&qname, types::AAAA)).await;
        assert_eq!(resolved.rcode, 0, "{servers:?}: {:?}", resolved.outcome);
        assert_eq!(
            sent(&lab),
            [
                to(TLD, "elsewhere.test"),
                to(ELSEWHERE, "ns.elsewhere.test"),
                to(ELSEWHERE, "www.oob.example.test"),
            ],
            "{servers:?}: the zone's own parent is not asked"
        );
    }
}

#[tokio::test]
async fn servers_whose_names_are_gone_are_replaced_by_the_parents_word() {
    let lab = Arc::new(lab());
    let engine = warmed(&lab, &["ns.elsewhere.test", "www.example.test"]).await;
    engine.infra().put_cut(
        &name("oob.example.test"),
        vec![name("gone.elsewhere.test")],
        3600,
        Instant::now(),
    );
    let resolved = resolve_a(&engine, "www.oob.example.test").await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(
        sent(&lab),
        [
            to(ELSEWHERE, "gone.elsewhere.test"),
            to(ZONE, "oob.example.test"),
            to(ELSEWHERE, "www.oob.example.test"),
        ]
    );
    // The parent names the same dead server: nothing is asked twice.
    lab.clear_log();
    let dead = resolve_a(&engine, "www.dead.example.test").await;
    assert_eq!(dead.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let first = sent(&lab);
    lab.clear_log();
    engine.flush_failures(None);
    let again = resolve_a(&engine, "www.dead.example.test").await;
    assert_eq!(again.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let mut seen = sent(&lab);
    seen.reverse();
    assert_eq!(seen, first, "the parent, once, after the lookup");
    assert_eq!(first.len(), 2);
}

#[tokio::test]
async fn a_name_server_the_parent_names_again_is_not_looked_up_again() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    resolve_a(&engine, "www.mute.example.test").await;
    lab.clear_log();
    engine.flush_failures(None);
    let again = resolve_a(&engine, "www.mute.example.test").await;
    assert_eq!(again.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let attempts = usize::from(WorkBudget::DEFAULT.attempts);
    let mut expected = vec![to(SILENT, "host.unreachable"); attempts];
    expected.push(to(ZONE, "mute.example.test"));
    assert_eq!(sent(&lab), expected);
}

#[tokio::test]
async fn a_name_server_that_was_out_of_reach_deep_in_a_lookup_is_looked_up_nearer() {
    // Under the first server, three lookups down, no lookup is left for the last of the
    // chain; the second server is one step nearer.
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    let resolved = resolve_a(&engine, "www.both.test").await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
}

#[tokio::test]
async fn one_resolution_asks_for_a_delegation_once_and_never_after_its_referral() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    // The walk that meets the referral has nothing more to ask the parent.
    let resolved = resolve_a(&engine, "www.noglue.test").await;
    assert_eq!(resolved.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    assert_eq!(sent(&lab), [to(ROOT, "test"), to(TLD, "noglue.test")]);
    // Held (RFC 9520), then one question to the parent again.
    lab.clear_log();
    assert_eq!(resolve_a(&engine, "www.noglue.test").await.rcode, 2);
    assert_eq!(sent(&lab), []);
    engine.flush_failures(None);
    assert_eq!(resolve_a(&engine, "www.noglue.test").await.rcode, 2);
    assert_eq!(sent(&lab), [to(TLD, "noglue.test")]);
}

#[tokio::test]
async fn names_under_a_zone_without_addresses_cost_the_parent_what_a_missing_name_does() {
    let lab = Arc::new(lab());
    let engine = primed(&lab).await;
    resolve_a(&engine, "www.noglue.test").await;
    for n in 0..5 {
        lab.clear_log();
        resolve_a(&engine, &format!("n{n}.missing{n}.test")).await;
        let missing = asked_of(&lab, TLD).len();
        lab.clear_log();
        assert_eq!(
            resolve_a(&engine, &format!("n{n}.noglue.test")).await.rcode,
            2
        );
        assert_eq!(sent(&lab), [to(TLD, "noglue.test")]);
        assert!(missing >= 1, "a name that does not exist costs {missing}");
    }
}

#[tokio::test]
async fn a_silent_parent_of_a_zone_without_addresses_gets_its_attempts_once() {
    let lab = Arc::new(lab());
    let engine = warmed(&lab, &["www.example.test"]).await;
    end_addresses(&engine, &["ns.example.test", "ns.test"]);
    engine.infra().put_addresses(
        &name("ns.test"),
        &[(lab_ip(SILENT), 3600)],
        AddressOrigin::Glue,
        Instant::now(),
    );
    let resolved = resolve_a(&engine, "alias.example.test").await;
    assert_eq!(resolved.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let attempts = usize::from(WorkBudget::DEFAULT.attempts);
    assert_eq!(sent(&lab), vec![to(SILENT, "example.test"); attempts]);
    assert!(
        engine
            .infra()
            .cut(&name("example.test"), Instant::now())
            .is_some(),
        "nobody said that the zone is gone"
    );
}

#[tokio::test]
async fn a_zone_the_parent_no_longer_delegates_is_forgotten() {
    // The parent says NXDOMAIN, or answers the name itself.
    for (zone, qname, rcode) in [
        ("gone.test", "www.gone.test", 3),
        ("flat.test", "www.flat.test", 0),
        ("flat.test", "txt.flat.test", 3),
    ] {
        let lab = Arc::new(lab());
        let engine = warmed(&lab, &["www.example.test"]).await;
        let host = format!("ns.{zone}");
        engine
            .infra()
            .put_cut(&name(zone), vec![name(&host)], 3600, Instant::now());
        let resolved = resolve_a(&engine, qname).await;
        assert_eq!(resolved.rcode, rcode, "{qname}: {:?}", resolved.outcome);
        assert_eq!(
            engine.infra().cut(&name(zone), Instant::now()),
            None,
            "{qname}"
        );
        // An address found later serves no zone the parent has taken back.
        engine.infra().put_addresses(
            &name(&host),
            &[(lab_ip(ATTACKER), 3600)],
            AddressOrigin::Authoritative,
            Instant::now(),
        );
        let later = resolve_a(&engine, &format!("later.{zone}")).await;
        assert_eq!(later.rcode, 3, "{zone}: {:?}", later.outcome);
    }
}

#[tokio::test]
async fn a_parent_without_addresses_is_renewed_by_its_own_parent_up_to_the_hints() {
    let lab = Arc::new(lab());
    let engine = warmed(&lab, &["alias.example.test"]).await;
    let walk = [
        to(ROOT, "test"),
        to(TLD, "example.test"),
        to(ZONE, "www.example.test"),
    ];
    end_addresses(&engine, &["ns.example.test", "ns.test"]);
    let resolved = resolve_a(&engine, "www.example.test").await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(sent(&lab), walk);
    // The root's servers as well: the hints, and a priming at once.
    lab.clear_log();
    end_addresses(&engine, &["ns.example.test", "ns.test", "a.root.test"]);
    assert!(!engine.priming_due(Instant::now()));
    let resolved = resolve_a(&engine, "www.example.test").await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(sent(&lab), walk);
    assert!(engine.priming_due(Instant::now()));
    // The hints stay in use until the priming.
    assert!(
        engine
            .infra()
            .cut(&DnsName::root(), Instant::now())
            .is_some()
    );
}

#[tokio::test]
async fn an_address_without_a_route_keeps_no_zone_from_being_renewed() {
    // Under `auto` on a node without IPv6: the A record of the server ended first.
    let mut auto = settings();
    auto.recursion.outbound = Outbound::Auto;
    let v6: IpAddr = "2001:db8::53".parse().expect("address");
    for (host, qname, renewed) in [
        (
            "ns.example.test",
            "www.example.test",
            &[to(TLD, "example.test")][..],
        ),
        (
            "ns.elsewhere.test",
            "www.oob.example.test",
            &[
                to(TLD, "elsewhere.test"),
                to(ELSEWHERE, "ns.elsewhere.test"),
            ],
        ),
    ] {
        let lab = Arc::new(lab());
        let engine = engine_with(&lab, &auto);
        engine.prime().await.expect("primed");
        assert_eq!(resolve_a(&engine, qname).await.rcode, 0, "{qname}");
        end_addresses(&engine, &[host]);
        engine.infra().put_addresses(
            &name(host),
            &[(v6, 3600)],
            AddressOrigin::Glue,
            Instant::now(),
        );
        lab.clear_log();
        let wire = wire_name(qname);
        let resolved = engine.resolve(question(&wire, types::AAAA)).await;
        assert_eq!(resolved.rcode, 0, "{qname}: {:?}", resolved.outcome);
        let seen = sent(&lab);
        assert_eq!(seen[..seen.len() - 1], *renewed, "{qname}");
    }
}

// ---------------------------------------------------------------------------------------
// A silent server beside servers whose address is not known

/// The servers of `four.test`: its own, with glue, and three in the TLD `far`, whose
/// addresses no referral of `test` carries.
const OWN: u8 = 71;
const OWN2: u8 = 72;
const FAR: u8 = 80;
const SECOND: u8 = 81;
const THIRD: u8 = 82;
const THIRD2: u8 = 83;

fn lab_ip6(last: u8) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)))
}

/// `four.test` on its own servers `own` and on those in `far`; the servers in `silent` do
/// not answer. Every server has an address of both families.
fn four(own: &[u8], silent: &[u8]) -> Arc<MemAuthority> {
    let host = |zone: MemZone, host: &str, last: u8| {
        let IpAddr::V6(address) = lab_ip6(last) else {
            unreachable!("an IPv6 address");
        };
        zone.record(name(host), 3600, glue(last)).record(
            name(host),
            3600,
            RecordData::Aaaa { address },
        )
    };
    let far = [
        ("ns.second.far", SECOND),
        ("ns1.third.far", THIRD),
        ("ns2.third.far", THIRD2),
    ];
    let delegation = |zone: MemZone| {
        let zone = own.iter().fold(zone, |zone, last| {
            let server = format!("ns{last}.four.test");
            host(
                zone.record(name("four.test"), 3600, ns(&server)),
                &server,
                *last,
            )
        });
        far.iter().fold(zone, |zone, (server, _)| {
            zone.record(name("four.test"), 3600, ns(server))
        })
    };
    let below = |zone: MemZone| {
        let zone = zone.record(name("second.far"), 3600, ns("ns.second.far"));
        let zone = zone.record(name("third.far"), 3600, ns("ns1.third.far"));
        let zone = zone.record(name("third.far"), 3600, ns("ns2.third.far"));
        far.iter()
            .fold(zone, |zone, (server, last)| host(zone, server, *last))
    };
    let root = MemZone::new(DnsName::root())
        .record(DnsName::root(), 86_400, soa("root.test"))
        .record(DnsName::root(), 86_400, ns("a.root.test"))
        .record(name("test"), 3600, ns("ns.test"))
        .record(name("far"), 3600, ns("ns.far"));
    let root = host(root, "a.root.test", ROOT);
    let root = host(host(root, "ns.test", TLD), "ns.far", FAR);
    let mut zones = vec![
        (ROOT, root),
        (TLD, delegation(zone("test", "ns.test"))),
        (FAR, below(zone("far", "ns.far"))),
        (
            SECOND,
            host(zone("second.far", "ns.second.far"), "ns.second.far", SECOND),
        ),
    ];
    for last in [THIRD, THIRD2] {
        let third = zone("third.far", "ns1.third.far");
        let third = host(third, "ns1.third.far", THIRD);
        zones.push((last, host(third, "ns2.third.far", THIRD2)));
    }
    for last in own.iter().copied().chain([SECOND, THIRD, THIRD2]) {
        let four = MemZone::new(name("four.test")).record(name("four.test"), 3600, soa("test"));
        zones.push((
            last,
            delegation(four).record(name("www.four.test"), 300, a([192, 0, 2, 4])),
        ));
    }
    let mut lab = MemAuthority::new();
    for address in [lab_ip, lab_ip6] {
        for (last, zone) in &zones {
            lab = lab.serve(address(*last), zone.clone());
        }
        for last in silent {
            lab = lab.quirks(
                address(*last),
                Quirks {
                    silent: true,
                    ..Quirks::default()
                },
            );
        }
    }
    Arc::new(lab)
}

/// The queries sent, each the last part of the server's address and the name.
fn sent_to(lab: &MemAuthority) -> Vec<(u8, String)> {
    lab.asked()
        .iter()
        .map(|asked| {
            let last = match asked.server {
                IpAddr::V4(server) => server.octets()[3],
                IpAddr::V6(server) => server.octets()[15],
            };
            (last, asked.qname.as_str().to_owned())
        })
        .collect()
}

/// A primed engine over `authority`, a lab of [`four`], whose attempts have at most
/// `timeout`, with an empty log.
async fn four_engine<A: Authority>(
    lab: &MemAuthority,
    authority: A,
    outbound: Outbound,
    timeout: Duration,
) -> Arc<Engine<A>> {
    let mut settings = settings();
    settings.recursion.outbound = outbound;
    settings.recursion.timeout = timeout;
    let hints = format!("{LAB_HINTS}a.root.test. 3600000 AAAA {}\n", lab_ip6(ROOT));
    let engine = Arc::new(Engine::new(
        authority,
        Arc::new(Infra::new(settings.recursion.infra)),
        Arc::new(ServerTable::new(1_000, Duration::from_secs(900))),
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(&hints).expect("hints"),
        &settings,
    ));
    engine.prime().await.expect("primed");
    lab.clear_log();
    engine
}

/// The lab with silent servers that hang, and `server` as `loses` says.
struct Losing {
    lab: Hanging,
    server: IpAddr,
    loses: Loses,
    seen: std::sync::Mutex<Vec<Vec<u8>>>,
}

/// The queries a [`Losing`] server leaves unanswered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loses {
    /// The first for each name.
    First,
    /// Those whose wait the resolution's clock ends, not the server's own time-out: its
    /// answers take nearly all of that.
    Hurried,
}

impl Losing {
    fn new(lab: &Arc<MemAuthority>, server: u8, loses: Loses) -> Self {
        Self {
            lab: Hanging(Arc::clone(lab)),
            server: lab_ip(server),
            loses,
            seen: std::sync::Mutex::default(),
        }
    }

    fn loses(&self, query: &AuthorityQuery<'_>) -> bool {
        if query.server.ip() != self.server {
            return false;
        }
        if self.loses == Loses::Hurried {
            return query.deadline >= query.clock;
        }
        let name = query.qname.to_ascii_lowercase();
        let mut seen = self.seen.lock().expect("the names");
        let first = !seen.contains(&name);
        seen.push(name);
        first
    }
}

impl Authority for Losing {
    async fn exchange<'a>(
        &'a self,
        query: &'a AuthorityQuery<'a>,
        answer: &'a mut Vec<u8>,
    ) -> Result<crate::recursion::Exchange, AuthorityError> {
        let result = self.lab.exchange(query, answer).await;
        if self.loses(query) {
            // test-lint: allow sleep a lost query ends at its deadline
            tokio::time::sleep_until(query.deadline.into()).await;
            return Err(AuthorityError::Timeout);
        }
        result
    }
}

/// The shortest attempt the engine makes, for a silent server that holds each one up.
const SHORTEST: Duration = crate::infra::servers::MIN_TIMEOUT;
/// An attempt no answer from memory is ever late for.
const AMPLE: Duration = WorkBudget::DEFAULT.wall;

const FOUR: &str = "www.four.test";

#[tokio::test]
async fn after_one_silence_another_server_is_looked_up_and_asked() {
    // The measured case: the referral carries the address of one server of four, and that
    // server is silent.
    let referral = [to(ROOT, "test"), to(TLD, "four.test")];
    let other = [
        to(ROOT, "far"),
        to(FAR, "second.far"),
        to(SECOND, "ns.second.far"),
        to(SECOND, FOUR),
    ];
    for outbound in [Outbound::V4, Outbound::V6] {
        let lab = four(&[OWN], &[OWN]);
        let engine = four_engine(&lab, Arc::clone(&lab), outbound, AMPLE).await;
        let resolved = resolve_a(&engine, FOUR).await;
        assert_eq!(resolved.rcode, 0, "{outbound:?}: {:?}", resolved.outcome);
        assert_eq!(
            sent_to(&lab),
            [&referral[..], &[to(OWN, FOUR)], &other].concat(),
            "{outbound:?}"
        );
    }
    // Every server with a known address goes before a lookup.
    let lab = four(&[OWN, OWN2], &[OWN, OWN2]);
    let engine = four_engine(&lab, Arc::clone(&lab), Outbound::V4, AMPLE).await;
    assert_eq!(resolve_a(&engine, FOUR).await.rcode, 0);
    let mut seen = sent_to(&lab);
    // Which of the two is first is chance now and then.
    seen[2..4].sort();
    assert_eq!(
        seen,
        [&referral[..], &[to(OWN, FOUR), to(OWN2, FOUR)], &other].concat()
    );
    // A first server that answers costs no lookup.
    let lab = four(&[OWN], &[]);
    let engine = four_engine(&lab, Arc::clone(&lab), Outbound::V4, AMPLE).await;
    assert_eq!(resolve_a(&engine, FOUR).await.rcode, 0);
    assert_eq!(
        sent_to(&lab),
        [&referral[..], &[to(OWN, FOUR)]].concat(),
        "no more than before"
    );
}

#[tokio::test]
async fn a_lookup_that_meets_silence_keeps_a_lost_query_waiting_one_attempt() {
    // The first query to the only server with a known address is lost, and the others can
    // not be found: their TLD is silent. The server is asked again when the lookup has had
    // the time of one attempt, not when it has given up.
    let lab = four(&[OWN], &[FAR]);
    let losing = Losing::new(&lab, OWN, Loses::First);
    let engine = four_engine(&lab, losing, Outbound::V4, SHORTEST).await;
    let qname = wire_name(FOUR);
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    let seen = sent_to(&lab);
    assert_eq!(
        (lab.asked_of(lab_ip(OWN)), seen.last()),
        (2, Some(&to(OWN, FOUR)))
    );
    assert!(lab.asked_of(lab_ip(FAR)) <= 1, "{seen:?}");
}

#[tokio::test]
async fn a_lookup_cut_short_asks_the_parent_of_its_zone_again() {
    // The servers' own zone lost its address and is renewed by its parent, which loses the
    // first query for it.
    let lab = four(&[OWN], &[OWN, THIRD, THIRD2]);
    let losing = Losing::new(&lab, FAR, Loses::First);
    let engine = four_engine(&lab, losing, Outbound::V4, SHORTEST).await;
    let (infra, now) = (engine.infra(), Instant::now());
    let far = [(lab_ip(FAR), 3600)];
    infra.put_cut(&name("far"), vec![name("ns.far")], 3600, now);
    infra.put_addresses(&name("ns.far"), &far, AddressOrigin::Glue, now);
    infra.put_cut(&name("second.far"), vec![name("ns.second.far")], 3600, now);
    let qname = wire_name(FOUR);
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(
        resolved.rcode,
        0,
        "{:?}: {:?}",
        resolved.outcome,
        sent_to(&lab)
    );
}

#[tokio::test]
async fn lookups_cut_short_leave_a_server_one_whole_attempt() {
    // The TLD of the other servers answers in nearly the whole time of an attempt, which a
    // lookup before another attempt does not have. More servers with a known address make
    // more such lookups.
    let own = [OWN, OWN2, 73];
    let lab = four(&own, &own);
    let losing = Losing::new(&lab, FAR, Loses::Hurried);
    let engine = four_engine(&lab, losing, Outbound::V4, SHORTEST).await;
    let qname = wire_name(FOUR);
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let seen = sent_to(&lab);
    assert_eq!(resolved.rcode, 0, "{:?}: {seen:?}", resolved.outcome);
    let attempts = usize::from(WorkBudget::DEFAULT.attempts);
    for name in ["second.far", "third.far"] {
        let asked = seen.iter().filter(|asked| **asked == to(FAR, name));
        assert!(asked.count() <= attempts, "{seen:?}");
    }
}

#[tokio::test]
async fn a_server_that_answers_between_its_losses_is_asked_on() {
    // One server, and one question for each label below its zone: it loses the first query
    // for every one.
    let lab = Arc::new(lab());
    let engine = four_engine(
        &lab,
        Losing::new(&lab, ZONE, Loses::First),
        Outbound::V4,
        SHORTEST,
    )
    .await;
    let qname = wire_name("a.b.c.wild.example.test");
    let resolved = engine.resolve(question(&qname, types::A)).await;
    let losses = lab.asked_of(lab_ip(ZONE)) / 2;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert!(
        losses >= usize::from(WorkBudget::DEFAULT.attempts),
        "{losses}"
    );
}

#[tokio::test]
async fn a_server_that_leaves_three_queries_unanswered_is_asked_no_more() {
    // The TLD of the other servers is silent as well: its lookup is cut short twice and
    // then goes on with the attempt that is left, and no other lookup asks it.
    let lab = four(&[OWN], &[OWN, FAR]);
    let engine = four_engine(&lab, Hanging(Arc::clone(&lab)), Outbound::V4, SHORTEST).await;
    let qname = wire_name(FOUR);
    let resolved = engine.resolve(question(&qname, types::A)).await;
    assert_eq!(resolved.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
    let mut seen = sent_to(&lab);
    seen.sort();
    let attempts = usize::from(WorkBudget::DEFAULT.attempts);
    let mut expected = vec![to(ROOT, "far"), to(ROOT, "test"), to(TLD, "four.test")];
    expected.extend(vec![to(OWN, FOUR); attempts]);
    expected.extend(vec![to(FAR, "second.far"); attempts]);
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn the_most_queries_silent_servers_draw_are_the_budget() {
    // One known server and three to look up: five referrals and three queries for each of
    // the four servers. As many known servers as a referral is followed with: the budget.
    let many: Vec<u8> = (101..=113).collect();
    let budget = usize::from(WorkBudget::DEFAULT.queries);
    for (own, most) in [(&[OWN][..], 5 + 3 * 4), (&many, budget)] {
        let lab = four(own, &[own, &[SECOND, THIRD, THIRD2]].concat());
        let engine = four_engine(&lab, Arc::clone(&lab), Outbound::V4, AMPLE).await;
        let resolved = resolve_a(&engine, FOUR).await;
        assert_eq!(resolved.ede(), Some(ExtendedError::NO_REACHABLE_AUTHORITY));
        assert_eq!(lab.asked().len(), most, "{:?}", sent_to(&lab));
    }
}
