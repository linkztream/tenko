//! The validator's verdict on the resolver's whole path: a question into the forwarder (the
//! engine recursing from the lab's authorities on loopback addresses, or an upstream that
//! resolves from the lab), the reply to the client, and what the next client gets from the
//! caches. Each case is an answer of the signed lab that arrives without its signatures,
//! where the walk that should judge it is cut short: by the cap on sub-queries, by the
//! client query's quota or wall clock, or by a message the parser refuses. Such an answer
//! is SERVFAIL, kept in no cache (docs/dns-resolver.md, "The client query's quota"); a
//! query with CD and a rule that switches validation off get the data as before.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use tenko_core::dns::{
    DnsName, ForwardRule, ForwardRuleId, ForwardTransport, QueryTransport, RecordData, Rtype,
    RuleMode, SecurityState,
};
use tokio_util::sync::CancellationToken;

use super::{
    A, AAAA, CHILD, Harness, LabKeys, ROOT, TLD, Variant, ZONE, harness, lab_on, name, root_anchor,
    soa,
};
use crate::{
    Request,
    authoritative::rcode::SERVFAIL,
    catalog::{Catalog, CatalogHandle},
    codec::{Codec, DomainCodec},
    feed::DnsData,
    forward::{ForwardSettings, Forwarder, RecursionDefault, RecursionPolicy, ValidationSettings},
    log::{QueryLogEntry, QueryLogSink, Resolution},
    pool::UpstreamSpec,
    recurse::{EngineSettings, Question, message::types::DS},
    recursion::{
        Authority, AuthorityQuery, KeyFetch, MemAuthority, Minimization, Outbound,
        RecursionSettings, ValidationCaps, WorkBudget,
        validator::{FetchError, Fetched},
    },
    respond::{ForwardQuery, ForwardSink, Intake, IntakeQuery, ReplyPath},
    validate::{EngineFetch, chain::DNSKEY},
    wire,
};

fn loopback(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
}

/// The deepest name of the lab's example zone, as many labels below `example.test` as
/// `DEEP`; every name between is an empty non-terminal. Its walk asks the root's DNSKEY,
/// two questions each for `test` and `example.test` and one DS question per label: past the
/// cap on sub-queries (`MAX_FETCHES`, 64), and with `x.` before it still a name of at most
/// 255 octets. The tests that need the cap prove that it was the cap that stopped the walk.
const DEEP: usize = 62;

/// The last `labels` labels of the lab's deepest name below `example.test`: a name that
/// exists, `labels` labels below the zone's apex.
fn deep(labels: usize) -> String {
    let labels: Vec<String> = (DEEP - labels..DEEP)
        .map(|label| format!("l{label}"))
        .collect();
    format!("{}.example.test", labels.join("."))
}

/// The lab with its deep name.
fn variant() -> Variant {
    Variant {
        deep: DEEP,
        ..Variant::default()
    }
}

/// What an answer that lost its signatures on the way says.
#[derive(Debug, Clone)]
enum Forged {
    /// NOERROR with these A records of the question's name, unsigned.
    Data(usize),
    /// NXDOMAIN with an unsigned SOA owned by this apex.
    Nxdomain(String),
    /// NOERROR with an unsigned CNAME of the question's name to this target.
    Cname(String),
    /// This RCODE, no records.
    Rcode(u8),
}

/// What happens to every question for a DNSKEY set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFault {
    /// SERVFAIL.
    Fails,
    /// The answer is held this long.
    Late(Duration),
}

/// What the lab does besides answering from its zones.
#[derive(Debug, Clone, Default)]
struct Script {
    /// The fault of the DNSKEY sets, which a test turns on and off.
    keys: Arc<std::sync::Mutex<Option<KeyFault>>>,
    /// The forged answers to A at these names (lower-case wire form).
    forged: Vec<(Vec<u8>, Forged)>,
    /// Every answer to DS is held this long.
    hold_ds: Option<Duration>,
    /// Every answer to DS at this name (lower-case wire form) waits for a permit of the
    /// gate; the count is of the questions that arrived.
    gate_ds: Option<(Vec<u8>, Arc<AtomicU32>, Arc<tokio::sync::Semaphore>)>,
}

impl Script {
    fn forge(qname: &str, forged: Forged) -> Self {
        Self {
            forged: vec![(name(qname).to_wire(), forged)],
            ..Self::default()
        }
    }

    fn key_fault(&self, qtype: u16) -> Option<KeyFault> {
        (qtype == DNSKEY)
            .then(|| {
                *self
                    .keys
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            })
            .flatten()
    }

    /// The forged answer to `qtype` at `qname`, if any.
    fn forged_for(&self, qname: &[u8], qtype: u16) -> Option<&Forged> {
        if self.key_fault(qtype) == Some(KeyFault::Fails) {
            return Some(&Forged::Rcode(2));
        }
        let lower = qname.to_ascii_lowercase();
        self.forged
            .iter()
            .find(|(forged_name, _)| qtype == A && *forged_name == lower)
            .map(|(_, forged)| forged)
    }

    /// Waits as the script holds an answer to `qtype` at `qname`.
    async fn hold(&self, qname: &[u8], qtype: u16) {
        if let Some(KeyFault::Late(hold)) = self.key_fault(qtype) {
            tokio::time::sleep(hold).await;
        }
        if qtype != DS {
            return;
        }
        if let Some(hold) = self.hold_ds {
            tokio::time::sleep(hold).await;
        }
        if let Some((held, arrived, gate)) = &self.gate_ds
            && qname.to_ascii_lowercase() == *held
        {
            arrived.fetch_add(1, Ordering::SeqCst);
            drop(gate.acquire().await);
        }
    }
}

/// The question of `query`: its name as sent, its type, and where it ends.
fn question(query: &[u8]) -> Option<(Vec<u8>, u16, usize)> {
    let mut pos = wire::HEADER_LEN;
    loop {
        let len = usize::from(*query.get(pos)?);
        pos += 1 + len;
        if len == 0 {
            break;
        }
    }
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    Some((query[wire::HEADER_LEN..pos].to_vec(), qtype, pos + 4))
}

fn push_record(out: &mut Vec<u8>, owner: &[u8], data: &RecordData) {
    out.extend_from_slice(owner);
    out.extend_from_slice(&data.rtype().0.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    let mut rdata = Vec::new();
    data.write_wire(&mut rdata);
    out.extend_from_slice(&u16::try_from(rdata.len()).expect("rdata").to_be_bytes());
    out.extend_from_slice(&rdata);
}

/// The forged answer to `query`, with AA and RA, an OPT record with DO.
fn forged_answer(query: &[u8], forged: &Forged) -> Vec<u8> {
    let (qname, _, end) = question(query).expect("a question");
    let (rcode, answers, authority) = match forged {
        Forged::Data(count) => (0u8, *count, 0usize),
        Forged::Nxdomain(_) => (3, 0, 1),
        Forged::Cname(_) => (0, 1, 0),
        Forged::Rcode(rcode) => (*rcode, 0, 0),
    };
    let mut out = query[..2].to_vec();
    out.push(0x84 | (query[2] & 0x01));
    out.push(0x80 | rcode);
    for count in [1, answers, authority, 1] {
        out.extend_from_slice(&u16::try_from(count).expect("count").to_be_bytes());
    }
    out.extend_from_slice(&query[wire::HEADER_LEN..end]);
    // Documentation addresses only: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.
    let prefixes = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];
    if let Forged::Cname(target) = forged {
        push_record(
            &mut out,
            &qname,
            &RecordData::Cname {
                target: name(target),
            },
        );
    }
    for index in 0..answers {
        if matches!(forged, Forged::Cname(_)) {
            break;
        }
        let [x, y, z] = prefixes[index / 256];
        let address = Ipv4Addr::new(x, y, z, u8::try_from(index % 256).expect("octet"));
        push_record(&mut out, &qname, &RecordData::A { address });
    }
    if let Forged::Nxdomain(apex) = forged {
        push_record(&mut out, &name(apex).to_wire(), &soa("example.test"));
    }
    out.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    out
}

/// Binds the lab's four servers on loopback addresses, all on one port, and answers from
/// `lab`; the zone's server (.30) answers the forged A of `script`. Returns the port.
fn authorities(lab: &Arc<MemAuthority>, script: &Arc<Script>) -> u16 {
    let servers = [ROOT, TLD, ZONE, CHILD];
    let (port, sockets) = (0..20)
        .find_map(|_| {
            let first = std::net::UdpSocket::bind((loopback(ROOT), 0)).ok()?;
            let port = first.local_addr().ok()?.port();
            let mut sockets = vec![first];
            for last in &servers[1..] {
                sockets.push(std::net::UdpSocket::bind((loopback(*last), port)).ok()?);
            }
            Some((port, sockets))
        })
        .expect("the lab's loopback addresses");
    for (socket, last) in sockets.into_iter().zip(servers) {
        socket.set_nonblocking(true).expect("non-blocking");
        let socket = Arc::new(tokio::net::UdpSocket::from_std(socket).expect("tokio socket"));
        let (lab, script) = (Arc::clone(lab), Arc::clone(script));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (len, from) = match socket.recv_from(&mut buf).await {
                    Ok(received) => received,
                    // Windows reports a late answer to a client port already closed (an
                    // exchange its deadline ended) at the next receive: the server goes on.
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                let query = buf[..len].to_vec();
                let (socket, lab, script) =
                    (Arc::clone(&socket), Arc::clone(&lab), Arc::clone(&script));
                tokio::spawn(async move {
                    let reply = authority_answer(&lab, &script, last, port, &query).await;
                    if let Some(reply) = reply {
                        let _ = socket.send_to(&reply, from).await;
                    }
                });
            }
        });
    }
    port
}

async fn authority_answer(
    lab: &MemAuthority,
    script: &Script,
    last: u8,
    port: u16,
    query: &[u8],
) -> Option<Vec<u8>> {
    let (qname, qtype, _) = question(query)?;
    script.hold(&qname, qtype).await;
    if last == ZONE
        && let Some(forged) = script.forged_for(&qname, qtype)
    {
        return Some(forged_answer(query, forged));
    }
    let asked = AuthorityQuery {
        server: SocketAddr::new(loopback(last), port),
        qname: &qname,
        qtype,
        qclass: 1,
        edns: u16::from_be_bytes([query[10], query[11]]) > 0,
        tcp: false,
        mix_case: false,
        client_cookie: None,
        server_cookie: None,
        sends_cookies: false,
        cookie_optional: false,
        fresh_port: false,
        deadline: Instant::now() + Duration::from_secs(1),
        clock: Instant::now() + Duration::from_secs(30),
        sent: &AtomicU16::new(0),
    };
    let mut out = Vec::new();
    lab.exchange(&asked, &mut out).await.ok()?;
    out[..2].copy_from_slice(&query[..2]);
    Some(out)
}

/// An upstream resolver on a loopback address that resolves from the lab (its engine,
/// `harness`), and answers the forged A of `script` itself. Returns its address.
fn upstream(harness: Harness, script: Arc<Script>) -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the upstream");
    let address = socket.local_addr().expect("address");
    socket.set_nonblocking(true).expect("non-blocking");
    let socket = Arc::new(tokio::net::UdpSocket::from_std(socket).expect("tokio socket"));
    let engine = Arc::clone(&harness.engine);
    tokio::spawn(async move {
        let _harness = harness;
        let mut buf = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let query = buf[..len].to_vec();
            let (socket, engine, script) = (
                Arc::clone(&socket),
                Arc::clone(&engine),
                Arc::clone(&script),
            );
            tokio::spawn(async move {
                let Some((qname, qtype, end)) = question(&query) else {
                    return;
                };
                script.hold(&qname, qtype).await;
                let reply = if let Some(forged) = script.forged_for(&qname, qtype) {
                    forged_answer(&query, forged)
                } else {
                    // The lab's zones match names in lower case only.
                    let lower = qname.to_ascii_lowercase();
                    let resolved = engine
                        .resolve(Question {
                            qname: &lower,
                            qtype,
                            qclass: 1,
                            view: None,
                        })
                        .await;
                    let mut message = resolved.message.clone();
                    message[..2].copy_from_slice(&query[..2]);
                    // The question as asked (the forwarder randomizes its case).
                    if message.len() >= end {
                        message[wire::HEADER_LEN..end]
                            .copy_from_slice(&query[wire::HEADER_LEN..end]);
                    }
                    message[2] |= query[2] & 0x01;
                    message[3] |= 0x80;
                    message
                };
                let _ = socket.send_to(&reply, from).await;
            });
        }
    });
    address
}

/// The query log's entries: name (lower-case wire form), type, RCODE, validation state,
/// extended error and how the answer was found.
type Entry = (
    Vec<u8>,
    u16,
    u16,
    Option<SecurityState>,
    Option<u16>,
    Option<Resolution>,
);

/// A query log that keeps its entries.
#[derive(Default)]
struct Logged(std::sync::Mutex<Vec<Entry>>);

impl QueryLogSink for Logged {
    fn record(&self, entry: &QueryLogEntry<'_>) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                entry.qname.to_vec(),
                entry.qtype,
                entry.rcode,
                entry.validation,
                entry.ede,
                entry.resolution,
            ));
    }

    fn dropped(&self) -> u64 {
        0
    }
}

/// The node: the forwarder with a cache and the validator over the lab root's anchor.
struct Node {
    forwarder: Arc<Forwarder>,
    log: Arc<Logged>,
    client: Arc<std::net::UdpSocket>,
    stop: CancellationToken,
    _hints: Option<tempfile::TempDir>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn catalog(keys: &LabKeys, rules: &[ForwardRule]) -> CatalogHandle {
    let mut data = DnsData::at(tenko_core::Revision(1));
    data.trust_anchors
        .insert(DnsName::root(), root_anchor(keys));
    for rule in rules {
        data.forwarders.insert(rule.id, rule.clone());
    }
    CatalogHandle::new(Catalog::build(&data))
}

fn start(
    settings: ForwardSettings,
    catalog: CatalogHandle,
    hints: Option<tempfile::TempDir>,
) -> Node {
    let stop = CancellationToken::new();
    let log = Arc::new(Logged::default());
    let (forwarder, _task) = Forwarder::start(
        settings,
        catalog,
        Some(Arc::clone(&log) as Arc<dyn QueryLogSink>),
        Arc::new(RecursionPolicy::new(RecursionDefault::KnownPrefixes)),
        stop.clone(),
    );
    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the client");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    Node {
        forwarder,
        log,
        client: Arc::new(client),
        stop,
        _hints: hints,
    }
}

/// The node recursing from the lab's authorities on `port` within `budget`, under `rules`,
/// the validator under `caps`.
fn recursing(
    keys: &LabKeys,
    port: u16,
    budget: WorkBudget,
    rules: &[ForwardRule],
    caps: ValidationCaps,
) -> Node {
    let (settings, hints) = recursing_settings(port, budget, caps);
    start(settings, catalog(keys, rules), Some(hints))
}

/// The settings of [`recursing`] and the directory of its hints file.
fn recursing_settings(
    port: u16,
    budget: WorkBudget,
    caps: ValidationCaps,
) -> (ForwardSettings, tempfile::TempDir) {
    let hints = tempfile::tempdir().expect("a directory");
    let path = hints.path().join("root.hints");
    std::fs::write(
        &path,
        format!(
            ". 3600000 NS a.root.test.\na.root.test. 3600000 A {}\n",
            loopback(ROOT)
        ),
    )
    .expect("the hints");
    let settings = ForwardSettings {
        timeout: Duration::from_millis(1_000),
        // The validation outcomes are counted (a test process has its own counters).
        metrics: true,
        cache: Some(crate::cache::CacheSettings::default()),
        recursion: Some(EngineSettings {
            recursion: RecursionSettings {
                outbound: Outbound::V4,
                minimization: Minimization::Off,
                timeout: Duration::from_millis(1_000),
                budget,
                ..RecursionSettings::default()
            },
            hints: Some(path),
            local_zones_except: vec![name("test")],
            metrics: false,
            authority_port: port,
            unwanted_flush: false,
        }),
        validation: Some(ValidationSettings {
            caps,
            ..ValidationSettings::default()
        }),
        ..ForwardSettings::default()
    };
    (settings, hints)
}

/// The node forwarding to `upstream`, under `rules`.
fn forwarding(keys: &LabKeys, upstream: SocketAddr, rules: &[ForwardRule]) -> Node {
    forwarding_with(keys, upstream, rules, ValidationCaps::DEFAULT)
}

/// As [`forwarding`], the validator under `caps`.
fn forwarding_with(
    keys: &LabKeys,
    upstream: SocketAddr,
    rules: &[ForwardRule],
    caps: ValidationCaps,
) -> Node {
    start(
        forwarding_settings(upstream, caps),
        catalog(keys, rules),
        None,
    )
}

/// The settings of [`forwarding_with`].
fn forwarding_settings(upstream: SocketAddr, caps: ValidationCaps) -> ForwardSettings {
    ForwardSettings {
        upstreams: vec![UpstreamSpec {
            address: upstream,
            transport: ForwardTransport::Plain,
            tcp_only: false,
            tls_name: None,
            path: None,
        }],
        timeout: Duration::from_millis(2_000),
        metrics: true,
        cache: Some(crate::cache::CacheSettings::default()),
        validation: Some(ValidationSettings {
            caps,
            ..ValidationSettings::default()
        }),
        ..ForwardSettings::default()
    }
}

/// A query with RD and AD, EDNS 1232; CD when `cd`.
fn query(qname: &str, qtype: u16, cd: bool) -> Vec<u8> {
    let mut out = Vec::new();
    wire::write_query(&mut out, 0x5150, qname, qtype, Some(1232));
    out[2] |= 0x01;
    out[3] |= 0x20 | if cd { 0x10 } else { 0 };
    out
}

/// A client socket that waits `wait` for a reply.
fn client_socket(wait: Duration) -> Arc<std::net::UdpSocket> {
    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the client");
    client.set_read_timeout(Some(wait)).expect("timeout");
    Arc::new(client)
}

impl Node {
    /// The reply to the client through the forwarder's runtime.
    async fn ask(&self, qname: &str, qtype: u16, cd: bool) -> Vec<u8> {
        self.ask_from(&self.client, qname, qtype, cd)
            .await
            .expect("an answer")
    }

    /// The reply to a query from `client`, or the error of a wait that got none.
    async fn ask_from(
        &self,
        client: &Arc<std::net::UdpSocket>,
        qname: &str,
        qtype: u16,
        cd: bool,
    ) -> std::io::Result<Vec<u8>> {
        self.forwarder.submit(ForwardQuery {
            message: query(qname, qtype, cd),
            client: client.local_addr().expect("address"),
            transport: QueryTransport::Udp,
            view: None,
            rule: None,
            cookie: None,
            reply: ReplyPath::Udp(Arc::new(
                std::net::UdpSocket::bind("127.0.0.1:0").expect("bind node"),
            )),
        });
        let client = Arc::clone(client);
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 65_535];
            let (len, _) = client.recv_from(&mut buf)?;
            buf.truncate(len);
            Ok(buf)
        })
        .await
        .expect("joins")
    }

    /// What the next client (no CD, over TCP) gets from the caches alone.
    fn next_client(&self, qname: &str, qtype: u16) -> (Intake, Vec<u8>) {
        let message = query(qname, qtype, false);
        let mut request = Request::default();
        DomainCodec::new()
            .parse(&message, &mut request)
            .expect("parses");
        let mut out = Vec::with_capacity(65_535);
        let intake = self.forwarder.intake(
            &IntakeQuery {
                message: &message,
                request: &request,
                client: "127.0.0.1:4000".parse().expect("client"),
                transport: QueryTransport::Tcp,
                view: None,
                rule: None,
                max_len: 65_535,
                udp_size: wire::SERVER_UDP_PAYLOAD,
                cookie: None,
                now: Instant::now(),
            },
            &mut out,
        );
        (intake, out)
    }

    /// The query log's first entry for `qname`/`qtype`: RCODE, state, extended error.
    async fn logged(&self, qname: &str, qtype: u16) -> (u16, Option<SecurityState>, Option<u16>) {
        let wire = name(qname).to_wire();
        tenko_core::testing::wait_until_async("the query log's entry", || {
            let found = self
                .log
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|entry| entry.0 == wire && entry.1 == qtype)
                .map(|entry| (entry.2, entry.3, entry.4));
            async move { found }
        })
        .await
    }

    /// The wanted outcome of a validation cut short: SERVFAIL to the client, logged as
    /// bogus with extended error 6, and nothing for the next one in the answer cache, the
    /// failure cache or the denial cache (another type at the same name, a name below it).
    async fn assert_failed_and_kept_nowhere(&self, qname: &str) {
        let reply = self.ask(qname, A, false).await;
        assert_eq!(
            self.logged(qname, A).await,
            (SERVFAIL, Some(SecurityState::Bogus), Some(6)),
            "{qname}: the query log's RCODE, state and extended error"
        );
        let header = wire::parse_header(&reply).expect("header");
        let (intake, _) = self.next_client(qname, A);
        let (other, _) = self.next_client(qname, AAAA);
        let (below, _) = self.next_client(&format!("x.{qname}"), A);
        assert!(
            u16::from(header.rcode) == SERVFAIL
                && matches!(intake, Intake::Forward)
                && matches!(other, Intake::Forward)
                && matches!(below, Intake::Forward),
            "{qname}: the client got rcode {} with {} answers (tc {}); the next client's \
             A: {intake:?}, AAAA: {other:?}, A below: {below:?}",
            header.rcode,
            header.ancount,
            header.tc,
        );
    }

    /// As [`Self::assert_failed_and_kept_nowhere`], and the cap on sub-queries is what
    /// stopped the walk: the client query is counted once under the reason `fetch_cap`.
    async fn assert_capped_and_kept_nowhere(&self, qname: &str) {
        let before = limits::validation_count(Some("fetch_cap")).unwrap_or(0);
        self.assert_failed_and_kept_nowhere(qname).await;
        let after = limits::validation_count(Some("fetch_cap"));
        assert_eq!(
            after,
            Some(before + 1),
            "{qname}: the reason fetch_cap, counted before and after"
        );
    }

    /// The zone itself is not remembered as failed: an honest answer of it is secure.
    async fn assert_zone_still_secure(&self) {
        let reply = self.ask("txt.example.test", 16, false).await;
        let header = wire::parse_header(&reply).expect("header");
        assert!(
            header.rcode == 0 && header.ad,
            "an honest answer after the case: rcode {}, AD {}",
            header.rcode,
            header.ad
        );
    }
}

/// The lab on loopback addresses with `script`, and the node recursing from it.
fn recursion_lab(keys: &LabKeys, script: Script, budget: WorkBudget) -> Node {
    recursion_over(keys, lab_on(keys, variant(), loopback), script, budget, &[])
}

/// The authorities of `lab` on loopback addresses with `script`, and the node recursing
/// from them under `rules`.
fn recursion_over(
    keys: &LabKeys,
    lab: MemAuthority,
    script: Script,
    budget: WorkBudget,
    rules: &[ForwardRule],
) -> Node {
    recursion_over_with(keys, lab, script, budget, rules, ValidationCaps::DEFAULT)
}

/// As [`recursion_over`], the validator under `caps`.
fn recursion_over_with(
    keys: &LabKeys,
    lab: MemAuthority,
    script: Script,
    budget: WorkBudget,
    rules: &[ForwardRule],
    caps: ValidationCaps,
) -> Node {
    let port = authorities(&Arc::new(lab), &Arc::new(script));
    recursing(keys, port, budget, rules, caps)
}

/// The upstream over the lab with `script`, and the node forwarding to it.
async fn forwarding_lab(keys: &LabKeys, script: Script, rules: &[ForwardRule]) -> Node {
    let harness = harness(keys, variant()).await;
    let address = upstream(harness, Arc::new(script));
    forwarding(keys, address, rules)
}

// ---------------------------------------------------------------------------------------
// The control: a walk that finishes judges the unsigned answer bogus today.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_an_unsigned_answer_the_walk_judges_is_servfail() {
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = recursion_lab(
        &keys,
        Script::forge(name, Forged::Data(1)),
        WorkBudget::DEFAULT,
    );
    let reply = node.ask(name, A, false).await;
    assert_eq!(
        u16::from(wire::parse_header(&reply).expect("header").rcode),
        SERVFAIL
    );
}

// ---------------------------------------------------------------------------------------
// The cap on sub-queries (64 per client query).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_walk_past_the_fetch_cap_is_servfail_and_kept_nowhere() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = recursion_lab(
        &keys,
        Script::forge(&name, Forged::Data(1)),
        WorkBudget::DEFAULT,
    );
    node.assert_capped_and_kept_nowhere(&name).await;
    node.assert_zone_still_secure().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_walk_past_the_fetch_cap_is_servfail_and_kept_nowhere() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = forwarding_lab(&keys, Script::forge(&name, Forged::Data(1)), &[]).await;
    node.assert_capped_and_kept_nowhere(&name).await;
    node.assert_zone_still_secure().await;
}

// ---------------------------------------------------------------------------------------
// The client query's quota and wall clock (recursion only: the forwarder's sub-queries
// count against neither).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_walk_the_quota_stops_is_servfail_and_kept_nowhere() {
    // 20 labels: 25 sub-queries, under the cap of 64; a quota of 4 x 6 = 24 queries.
    let keys = LabKeys::new();
    let name = deep(20);
    let budget = WorkBudget {
        queries: 6,
        ..WorkBudget::DEFAULT
    };
    let node = recursion_lab(&keys, Script::forge(&name, Forged::Data(1)), budget);
    node.assert_failed_and_kept_nowhere(&name).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_walk_the_wall_clock_stops_is_servfail_and_kept_nowhere() {
    // The answers to DS come after the client query's 300 ms: a shallow name suffices.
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
    node.assert_failed_and_kept_nowhere(name).await;
}

// ---------------------------------------------------------------------------------------
// An answer the validator's parser refuses (more than 512 records).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_an_answer_over_512_records_never_reaches_the_validator() {
    // The engine parses every authority's answer with the same cap (recurse.rs): the
    // resolution fails as with a lame server, and only that failure is remembered (RFC 9520).
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = recursion_lab(
        &keys,
        Script::forge(name, Forged::Data(513)),
        WorkBudget::DEFAULT,
    );
    let reply = node.ask(name, A, false).await;
    let header = wire::parse_header(&reply).expect("header");
    assert_eq!((u16::from(header.rcode), header.ancount), (SERVFAIL, 0));
    let (intake, out) = node.next_client(name, A);
    match intake {
        Intake::Forward => {}
        Intake::Answered { .. } => {
            let header = wire::parse_header(&out).expect("header");
            assert_eq!(
                (u16::from(header.rcode), header.ancount),
                (SERVFAIL, 0),
                "{intake:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_an_answer_over_512_records_is_servfail_and_kept_nowhere() {
    let keys = LabKeys::new();
    let name = "www.example.test";
    let node = forwarding_lab(&keys, Script::forge(name, Forged::Data(513)), &[]).await;
    node.assert_failed_and_kept_nowhere(name).await;
}

// ---------------------------------------------------------------------------------------
// NXDOMAIN the same way, and the denial cache.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_name_error_past_the_fetch_cap_is_servfail_and_kept_nowhere() {
    // The SOA claims a cut one label up: the walk to it passes the cap, and the denial
    // cache would deny every name below the question.
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = recursion_lab(
        &keys,
        Script::forge(&name, Forged::Nxdomain(deep(DEEP - 1))),
        WorkBudget::DEFAULT,
    );
    node.assert_capped_and_kept_nowhere(&name).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_name_error_past_the_fetch_cap_is_servfail_and_kept_nowhere() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = forwarding_lab(
        &keys,
        Script::forge(&name, Forged::Nxdomain(deep(DEEP - 1))),
        &[],
    )
    .await;
    node.assert_capped_and_kept_nowhere(&name).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_name_error_the_wall_clock_stops_is_servfail_and_kept_nowhere() {
    let keys = LabKeys::new();
    // An existing name denied, the zone's own apex in the SOA.
    let name = "www.example.test";
    let script = Script {
        hold_ds: Some(Duration::from_millis(600)),
        ..Script::forge(name, Forged::Nxdomain("example.test".to_owned()))
    };
    let budget = WorkBudget {
        wall: Duration::from_millis(300),
        ..WorkBudget::DEFAULT
    };
    let node = recursion_lab(&keys, script, budget);
    node.assert_failed_and_kept_nowhere(name).await;
}

// ---------------------------------------------------------------------------------------
// What stays: CD gets the data and keeps it out of the shared entry; a rule that switches
// validation off gets the data.

async fn assert_cd_gets_the_data_alone(node: &Node, name: &str) {
    let reply = node.ask(name, A, true).await;
    let header = wire::parse_header(&reply).expect("header");
    assert_eq!(
        (header.rcode, header.ancount),
        (0, 1),
        "the CD client gets the data"
    );
    let (intake, _) = node.next_client(name, A);
    assert!(
        matches!(intake, Intake::Forward),
        "the shared entry: {intake:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_cd_gets_the_data_and_the_shared_entry_stays_empty() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = recursion_lab(
        &keys,
        Script::forge(&name, Forged::Data(1)),
        WorkBudget::DEFAULT,
    );
    assert_cd_gets_the_data_alone(&node, &name).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_cd_gets_the_data_and_the_shared_entry_stays_empty() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let node = forwarding_lab(&keys, Script::forge(&name, Forged::Data(1)), &[]).await;
    assert_cd_gets_the_data_alone(&node, &name).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_rule_without_validation_gives_the_data() {
    let keys = LabKeys::new();
    let name = deep(DEEP);
    let rule = ForwardRule {
        id: ForwardRuleId::generate(),
        suffix: tenko_core::dns::DnsName::new("example.test").expect("suffix"),
        upstreams: Vec::new(),
        transport: ForwardTransport::Plain,
        tls_name: None,
        view: None,
        mode: RuleMode::Forward,
        validate: false,
        description: None,
    };
    let harness = harness(&keys, variant()).await;
    let address = upstream(harness, Arc::new(Script::forge(&name, Forged::Data(1))));
    let rule = ForwardRule {
        upstreams: vec![tenko_core::dns::Upstream {
            address: address.ip(),
            port: Some(address.port()),
            path: None,
        }],
        ..rule
    };
    let node = forwarding(&keys, address, &[rule]);
    let reply = node.ask(&name, A, false).await;
    let header = wire::parse_header(&reply).expect("header");
    assert_eq!(
        (header.rcode, header.ancount),
        (0, 1),
        "the data, as before"
    );
}

// ---------------------------------------------------------------------------------------
// The cost of an honest cold validation, in sub-queries (the cap's unit) and in queries
// to authorities (the quota's unit).

/// A [`KeyFetch`] that counts the sub-queries it passes on.
struct Counting<'a> {
    inner: &'a dyn KeyFetch,
    fetches: AtomicU32,
}

#[async_trait::async_trait]
impl KeyFetch for Counting<'_> {
    async fn fetch(&self, name: &DnsName, rtype: Rtype) -> Result<Fetched, FetchError> {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch(name, rtype).await
    }
}

/// The nibble labels of `2001:db8::1` from the right, as many as `count`, and `ip6.arpa`.
fn nibbles(count: usize) -> String {
    let all = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2";
    let labels: Vec<&str> = all.split('.').collect();
    let mut out: Vec<&str> = labels[labels.len() - count..].to_vec();
    out.push("ip6.arpa");
    out.join(".")
}

/// One measured case: the zones from the root down, each signed or not, and the question.
struct Case {
    what: &'static str,
    /// Apexes below the root, top down; `true` when signed (with its DS in the parent).
    zones: Vec<(String, bool)>,
    qname: String,
    qtype: u16,
    state: SecurityState,
}

#[allow(
    clippy::too_many_lines,
    reason = "one lab, zone by zone, then the walk"
)]
async fn measure(case: &Case) -> (SecurityState, u32, u16) {
    use super::{Keys, Window, apex, glue, lab_ip, ns, sign};
    use crate::recursion::{ChainContext, MemAnchors, MemZone, Validator};
    use tenko_core::dns::DnssecAlgorithm;
    let root_keys = LabKeys::new();
    let keys: Vec<Keys> = case
        .zones
        .iter()
        .map(|_| Keys::new(DnssecAlgorithm::EcdsaP256Sha256))
        .collect();
    // Zone i is served at .(11 + i); the root at .10.
    let mut zones: Vec<MemZone> = Vec::new();
    let mut root = MemZone::new(DnsName::root())
        .record(DnsName::root(), 86_400, soa(""))
        .record(DnsName::root(), 86_400, ns("a.root.test"))
        .record(name("a.root.test"), 86_400, glue(ROOT));
    for (index, (apex_name, signed)) in case.zones.iter().enumerate() {
        let server = format!("ns.{apex_name}");
        let address = u8::try_from(11 + index).expect("address");
        let parent = (0..index)
            .rev()
            .find(|&up| name(apex_name).is_subdomain_of(&name(&case.zones[up].0)));
        let delegation = |zone: MemZone| {
            let zone = zone.record(name(apex_name), 3600, ns(&server)).record(
                name(&server),
                3600,
                glue(address),
            );
            if *signed {
                zone.record(name(apex_name), 3600, keys[index].ds(&name(apex_name)))
            } else {
                zone
            }
        };
        match parent {
            Some(up) => {
                zones[up] = delegation(std::mem::replace(
                    &mut zones[up],
                    MemZone::new(DnsName::root()),
                ));
            }
            None => root = delegation(root),
        }
        zones.push(apex(apex_name, &server).record(name(&server), 3600, glue(address)));
    }
    // The leaf: the question's data in the deepest zone.
    let leaf = zones.len() - 1;
    zones[leaf].records.push((
        name(&case.qname),
        300,
        if case.qtype == 12 {
            RecordData::Ptr {
                target: name("host.example.test"),
            }
        } else {
            RecordData::A {
                address: Ipv4Addr::new(192, 0, 2, 1),
            }
        },
    ));
    let root = sign(root, &root_keys.root, Window::valid());
    let mut authority = MemAuthority::new().serve(lab_ip(ROOT), root);
    for (index, zone) in zones.into_iter().enumerate() {
        let zone = if case.zones[index].1 {
            sign(zone, &keys[index], Window::valid())
        } else {
            zone
        };
        authority = authority.serve(lab_ip(u8::try_from(11 + index).expect("address")), zone);
    }
    let lab = super::harness_over(authority, &root_keys).await;
    let wire = name(&case.qname).to_wire();
    let resolved = lab
        .engine
        .resolve(Question {
            qname: &wire,
            qtype: case.qtype,
            qclass: 1,
            view: None,
        })
        .await;
    let engine_fetch = EngineFetch::new(Arc::clone(&lab.engine));
    let counting = Counting {
        inner: &engine_fetch,
        fetches: AtomicU32::new(0),
    };
    let qname = name(&case.qname);
    let anchors = MemAnchors::new();
    anchors.set(root_anchor(&root_keys));
    let root_name = DnsName::root();
    let ctx = ChainContext {
        qname: &qname,
        qtype: case.qtype,
        zone: &root_name,
        cd: false,
        anchors: &anchors,
        infra: lab.infra.as_ref(),
        fetch: &counting,
        now: std::time::SystemTime::now(),
        caps: lab.caps,
    };
    let validation = lab.validator.validate(&resolved.message, &ctx).await;
    (
        validation.state,
        counting.fetches.load(Ordering::Relaxed),
        engine_fetch.subqueries(),
    )
}

#[tokio::test]
async fn the_sub_queries_of_an_honest_cold_validation() {
    let signed = |apex: &str| (apex.to_owned(), true);
    let unsigned = |apex: &str| (apex.to_owned(), false);
    let ptr = nibbles(32);
    let cases = [
        Case {
            what: "(a) www.example.test, signed",
            zones: vec![signed("test"), signed("example.test")],
            qname: "www.example.test".to_owned(),
            qtype: A,
            state: SecurityState::Secure,
        },
        Case {
            what: "(b) an unsigned zone 10 labels under a signed one",
            zones: vec![signed("test"), signed("example.test"), unsigned(&deep(10))],
            qname: format!("www.{}", deep(10)),
            qtype: A,
            state: SecurityState::Insecure,
        },
        Case {
            what: "(c) PTR of 32 nibbles, signed /32 and /48",
            zones: vec![
                signed("arpa"),
                signed("ip6.arpa"),
                signed(&nibbles(8)),
                signed(&nibbles(12)),
            ],
            qname: ptr.clone(),
            qtype: 12,
            state: SecurityState::Secure,
        },
        Case {
            what: "(c') PTR of 32 nibbles, signed /32, /48 and /64",
            zones: vec![
                signed("arpa"),
                signed("ip6.arpa"),
                signed(&nibbles(8)),
                signed(&nibbles(12)),
                signed(&nibbles(16)),
            ],
            qname: ptr.clone(),
            qtype: 12,
            state: SecurityState::Secure,
        },
        Case {
            what: "(c'') PTR of 32 nibbles, signed /32 and a signed /124",
            zones: vec![
                signed("arpa"),
                signed("ip6.arpa"),
                signed(&nibbles(8)),
                signed(&nibbles(31)),
            ],
            qname: ptr.clone(),
            qtype: 12,
            state: SecurityState::Secure,
        },
        Case {
            what: "(d) PTR of 32 nibbles, signed /32, unsigned /48",
            zones: vec![
                signed("arpa"),
                signed("ip6.arpa"),
                signed(&nibbles(8)),
                unsigned(&nibbles(12)),
            ],
            qname: ptr.clone(),
            qtype: 12,
            state: SecurityState::Insecure,
        },
        Case {
            what: "(d') PTR of 32 nibbles, signed /32, unsigned /124",
            zones: vec![
                signed("arpa"),
                signed("ip6.arpa"),
                signed(&nibbles(8)),
                unsigned(&nibbles(31)),
            ],
            qname: ptr,
            qtype: 12,
            state: SecurityState::Insecure,
        },
    ];
    let mut wrong = Vec::new();
    for case in &cases {
        let (state, fetches, queries) = measure(case).await;
        println!(
            "MEASURE {}: {fetches} sub-queries, {queries} queries to authorities, {state:?}",
            case.what
        );
        if state != case.state {
            wrong.push(format!(
                "{}: {state:?} after {fetches} sub-queries",
                case.what
            ));
        }
    }
    assert!(wrong.is_empty(), "honest answers not judged: {wrong:?}");
}

mod kept;
mod limits;
