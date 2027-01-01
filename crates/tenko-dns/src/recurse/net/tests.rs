//! The authority on the network against a scripted UDP and TCP server on loopback: the
//! query it builds, the cookie rules of its answers, and the fallback ladder of an
//! exchange (EDNS, TCP, BADCOOKIE), with the unwanted answers it counts and the 0x20 case
//! it checks.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tenko_core::dns::DnsName;
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

use super::*;
use crate::{
    cache::Failures,
    infra::Infra,
    metrics,
    recurse::{Engine, EngineSettings, Question, Resolved, hints},
    recursion::{
        AddressOrigin, Minimization, Outbound, RecursionSettings, ServerState, WorkBudget,
        failure::{FAILURE_BOUND, FAILURE_MAX},
    },
};

const CLIENT: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const OLD_COOKIE: [u8; 16] = [0x10; 16];
const NEW_COOKIE: [u8; 16] = [0x20; 16];
const A: u16 = 1;
const IN: u16 = 1;

// ---------------------------------------------------------------------------------------
// Helpers

fn wire_name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text.split('.') {
        out.push(u8::try_from(label.len()).expect("a short label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// An EDNS cookie option: the client cookie and the server cookie (possibly empty).
fn cookie_option(client: &[u8], server: &[u8]) -> Vec<u8> {
    let len = u16::try_from(client.len() + server.len()).expect("a short cookie");
    let mut out = OPTION_COOKIE.to_be_bytes().to_vec();
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(client);
    out.extend_from_slice(server);
    out
}

fn query_to(server: SocketAddr, qname: &[u8]) -> AuthorityQuery<'_> {
    AuthorityQuery {
        server,
        qname,
        qtype: A,
        qclass: IN,
        edns: true,
        tcp: false,
        mix_case: false,
        client_cookie: Some(CLIENT),
        server_cookie: None,
        sends_cookies: None,
        fresh_port: true,
        deadline: in_ms(3_000),
        clock: in_ms(30_000),
        sent: &SENT,
    }
}

/// The count of the queries, for the tests that read the server's log instead.
static SENT: AtomicU16 = AtomicU16::new(0);

fn in_ms(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

fn unused_server() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 53))
}

/// The cookie option value of a query's OPT record: the client cookie and any server cookie.
fn query_cookie(query: &[u8]) -> Option<Vec<u8>> {
    let opt = opt_of(query)?;
    wire::options(opt)
        .find(|(code, _)| *code == OPTION_COOKIE)
        .map(|(_, value)| value.to_vec())
}

/// An answer the scripted server writes.
#[derive(Clone, Default)]
struct Reply {
    /// The full RCODE (the upper bits go to the OPT record).
    rcode: u16,
    tc: bool,
    /// The options of an OPT record; `None` writes no OPT record.
    options: Option<Vec<u8>>,
    /// An id other than the query's.
    id: Option<u16>,
    /// The question in lower case, whatever case came.
    lower_case: bool,
    /// One A record in the answer section.
    answer: bool,
}

impl Reply {
    fn answer() -> Self {
        Self {
            answer: true,
            ..Self::default()
        }
    }

    /// The answer with the cookie option `client` + `server`.
    fn with_cookie(client: &[u8], server: &[u8]) -> Self {
        Self {
            options: Some(cookie_option(client, server)),
            ..Self::answer()
        }
    }

    /// The answer to `query`.
    fn to(&self, query: &[u8]) -> Vec<u8> {
        let header = wire::parse_header(query).expect("a query header");
        let question_end = wire::questions_end(query, 1).expect("a question");
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.unwrap_or(header.id).to_be_bytes());
        out.push(0x80 | 0x04 | if self.tc { 0x02 } else { 0 });
        out.push(u8::try_from(self.rcode & 0x0f).expect("four bits"));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&u16::from(self.answer).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&u16::from(self.options.is_some()).to_be_bytes());
        let question = out.len();
        out.extend_from_slice(&query[HEADER_LEN..question_end]);
        if self.lower_case {
            let name_end = out.len() - 4;
            out[question..name_end].make_ascii_lowercase();
        }
        if self.answer {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&A.to_be_bytes());
            out.extend_from_slice(&IN.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
        }
        if let Some(options) = &self.options {
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&AUTHORITY_UDP_SIZE.to_be_bytes());
            let upper = u32::from(self.rcode >> 4) << 24;
            out.extend_from_slice(&upper.to_be_bytes());
            out.extend_from_slice(
                &u16::try_from(options.len())
                    .expect("short options")
                    .to_be_bytes(),
            );
            out.extend_from_slice(options);
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Udp,
    Tcp,
}

/// A query a scripted server received.
#[derive(Clone)]
struct Seen {
    server: IpAddr,
    via: Via,
    from: SocketAddr,
    query: Vec<u8>,
}

type Handler = Arc<dyn Fn(&Seen) -> Vec<Vec<u8>> + Send + Sync>;

/// Servers on 127.0.0.1 and up answering on one port over UDP and TCP; the handler gives the
/// messages (zero or more) to write for each query.
struct Lab {
    /// The first server.
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Lab {
    fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn ip(&self) -> IpAddr {
        self.addr.ip()
    }
}

fn record(log: &Mutex<Vec<Seen>>, seen: &Seen) {
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(seen.clone());
}

async fn lab(handler: impl Fn(&Seen) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Lab {
    fleet(1, Duration::ZERO, true, handler).await
}

/// `count` servers, each answer held for `hold`; without `tcp` nothing listens there.
async fn fleet(
    count: u8,
    hold: Duration,
    tcp: bool,
    handler: impl Fn(&Seen) -> Vec<Vec<u8>> + Send + Sync + 'static,
) -> Lab {
    let handler: Handler = Arc::new(handler);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut error = None;
    // A port from the shared pool, checked for both protocols: an ephemeral UDP port can lie in
    // a range Windows excludes for TCP, and the ephemeral allocator walks such a range in order.
    'ports: for _ in 0..20 {
        let port = tenko_core::testing::free_port().release();
        let mut sockets = Vec::new();
        for last in 1..=count {
            let addr = SocketAddr::from(([127, 0, 0, last], port));
            match (UdpSocket::bind(addr).await, TcpListener::bind(addr).await) {
                (Ok(udp), Ok(tcp)) => sockets.push((addr.ip(), udp, tcp)),
                (udp, tcp) => {
                    error = tcp.err().or(udp.err());
                    continue 'ports;
                }
            }
        }
        let mut tasks = Vec::new();
        for (server, udp, listener) in sockets {
            tasks.push(tokio::spawn(serve_udp(
                server,
                udp,
                hold,
                Arc::clone(&handler),
                Arc::clone(&log),
            )));
            if tcp {
                tasks.push(tokio::spawn(serve_tcp(
                    server,
                    listener,
                    hold,
                    Arc::clone(&handler),
                    Arc::clone(&log),
                )));
            }
        }
        return Lab {
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            seen: log,
            tasks,
        };
    }
    panic!("no free port for the scripted servers: {error:?}");
}

async fn serve_udp(
    server: IpAddr,
    udp: UdpSocket,
    hold: Duration,
    handler: Handler,
    log: Arc<Mutex<Vec<Seen>>>,
) {
    let mut buf = vec![0u8; MAX_MESSAGE_LEN];
    loop {
        let (len, from) = match udp.recv_from(&mut buf).await {
            Ok(got) => got,
            // Windows reports an ICMP error of an earlier send on the next read.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                continue;
            }
            Err(_) => return,
        };
        let seen = Seen {
            server,
            via: Via::Udp,
            from,
            query: buf[..len].to_vec(),
        };
        record(&log, &seen);
        // test-lint: allow sleep the round trip of the scripted server
        tokio::time::sleep(hold).await;
        for reply in handler(&seen) {
            let _ = udp.send_to(&reply, from).await;
        }
    }
}

async fn serve_tcp(
    server: IpAddr,
    tcp: TcpListener,
    hold: Duration,
    handler: Handler,
    log: Arc<Mutex<Vec<Seen>>>,
) {
    loop {
        let Ok((mut stream, from)) = tcp.accept().await else {
            return;
        };
        let (handler, log) = (Arc::clone(&handler), Arc::clone(&log));
        tokio::spawn(async move {
            loop {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                let seen = Seen {
                    server,
                    via: Via::Tcp,
                    from,
                    query,
                };
                record(&log, &seen);
                // test-lint: allow sleep the round trip of the scripted server
                tokio::time::sleep(hold).await;
                for reply in handler(&seen) {
                    let len = u16::try_from(reply.len()).expect("a short reply");
                    let mut framed = len.to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    if stream.write_all(&framed).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

fn authority() -> (NetAuthority, Arc<ServerTable>) {
    let servers = Arc::new(ServerTable::new(64, Duration::from_secs(3_600)));
    (NetAuthority::new(Arc::clone(&servers)), servers)
}

/// A query built the way the exchange builds it, for the answers of the cookie tests.
fn built_query(client: Option<[u8; 8]>) -> Vec<u8> {
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        client_cookie: client,
        ..query_to(unused_server(), &qname)
    };
    let mut out = Vec::new();
    build(&mut out, 0x1234, &query, true, None);
    out
}

fn server_cookie(bytes: &[u8]) -> ServerCookie {
    ServerCookie::new(bytes).expect("a server cookie of 8 to 32 octets")
}

// ---------------------------------------------------------------------------------------
// build

#[test]
fn build_writes_a_query_without_rd_and_with_the_question_as_given() {
    let qname = wire_name("WwW.ExAmPle.TeSt");
    let query = query_to(unused_server(), &qname);
    let mut out = vec![0xee; 40];
    let end = build(&mut out, 0xabcd, &query, true, None);
    let header = wire::parse_header(&out).expect("a header");
    assert_eq!(header.id, 0xabcd);
    assert!(
        !header.qr && !header.rd,
        "a query without recursion desired"
    );
    assert_eq!(header.opcode, 0);
    assert_eq!(
        (
            header.qdcount,
            header.ancount,
            header.nscount,
            header.arcount
        ),
        (1, 0, 0, 1)
    );
    assert_eq!(
        &out[HEADER_LEN..end - 4],
        &qname[..],
        "the case is the caller's (0x20 is the engine's)"
    );
    assert_eq!(&out[end - 4..end], &[0, 1, 0, 1], "A, IN");
    let opt = wire::read_record(&out, end).expect("the OPT record");
    assert_eq!(opt.rtype, TYPE_OPT);
    assert_eq!(opt.class, 1_232, "the one EDNS size of authority queries");
    assert_eq!(opt.ttl & 0x8000, 0x8000, "DO");
    assert_eq!(opt.ttl >> 24, 0, "no extended RCODE");
    assert_eq!(opt.end(), out.len(), "nothing after the OPT record");
    let options: Vec<_> = wire::options(opt.data(&out)).collect();
    assert_eq!(options, vec![(OPTION_COOKIE, &CLIENT[..])]);
}

#[test]
fn build_without_edns_writes_no_opt_record() {
    let qname = wire_name("www.example.test");
    let query = query_to(unused_server(), &qname);
    let mut out = Vec::new();
    let end = build(&mut out, 7, &query, false, None);
    let header = wire::parse_header(&out).expect("a header");
    assert_eq!(header.arcount, 0);
    assert_eq!(end, out.len(), "the message ends with the question");
}

#[test]
fn build_carries_the_server_cookie_after_the_client_cookie() {
    let qname = wire_name("www.example.test");
    let query = query_to(unused_server(), &qname);
    let mut out = Vec::new();
    let end = build(&mut out, 7, &query, true, Some(server_cookie(&OLD_COOKIE)));
    let opt = wire::read_record(&out, end).expect("the OPT record");
    let options: Vec<_> = wire::options(opt.data(&out)).collect();
    let mut expected = CLIENT.to_vec();
    expected.extend_from_slice(&OLD_COOKIE);
    assert_eq!(options, vec![(OPTION_COOKIE, &expected[..])]);
    // The shortest and the longest server cookie.
    for len in [8usize, 32] {
        let cookie = server_cookie(&vec![0x33; len]);
        build(&mut out, 7, &query, true, Some(cookie));
        let opt = wire::read_record(&out, end).expect("the OPT record");
        assert_eq!(opt.rdlen, 4 + 8 + len);
    }
}

#[test]
fn build_without_a_client_cookie_writes_an_empty_opt_record_and_no_server_cookie() {
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        client_cookie: None,
        ..query_to(unused_server(), &qname)
    };
    let mut out = Vec::new();
    let end = build(&mut out, 7, &query, true, Some(server_cookie(&OLD_COOKIE)));
    let opt = wire::read_record(&out, end).expect("the OPT record");
    assert_eq!(opt.rdlen, 0, "a server cookie alone is not sent");
}

// ---------------------------------------------------------------------------------------
// answer_cookie and full_rcode

fn answer_with(options: Option<Vec<u8>>) -> Vec<u8> {
    Reply {
        options,
        ..Reply::answer()
    }
    .to(&built_query(Some(CLIENT)))
}

#[test]
fn an_answer_without_a_cookie_is_fine() {
    assert_eq!(answer_cookie(&answer_with(None), Some(CLIENT)), Ok(None));
    assert_eq!(
        answer_cookie(&answer_with(Some(Vec::new())), Some(CLIENT)),
        Ok(None),
        "an OPT record without options"
    );
    assert_eq!(
        answer_cookie(&answer_with(None), None),
        Ok(None),
        "no cookie asked, none given"
    );
    let other_option = [0, 15, 0, 2, 0, 22];
    assert_eq!(
        answer_cookie(&answer_with(Some(other_option.to_vec())), Some(CLIENT)),
        Ok(None),
        "an option that is not a cookie"
    );
}

#[test]
fn an_answer_with_our_client_cookie_gives_the_server_cookie() {
    let answer = answer_with(Some(cookie_option(&CLIENT, &NEW_COOKIE)));
    assert_eq!(
        answer_cookie(&answer, Some(CLIENT)),
        Ok(Some(server_cookie(&NEW_COOKIE)))
    );
    let echo = answer_with(Some(cookie_option(&CLIENT, &[])));
    assert_eq!(
        answer_cookie(&echo, Some(CLIENT)),
        Ok(None),
        "the client cookie alone carries no server cookie"
    );
    for len in [8usize, 32] {
        let answer = answer_with(Some(cookie_option(&CLIENT, &vec![5; len])));
        assert_eq!(
            answer_cookie(&answer, Some(CLIENT)),
            Ok(Some(server_cookie(&vec![5; len]))),
            "a server cookie of {len} octets"
        );
    }
}

#[test]
fn an_answer_with_another_client_cookie_is_not_ours() {
    let answer = answer_with(Some(cookie_option(&[9; 8], &NEW_COOKIE)));
    assert_eq!(
        answer_cookie(&answer, Some(CLIENT)),
        Err("another client cookie")
    );
}

#[test]
fn an_answer_with_a_cookie_to_a_query_without_one_is_not_ours() {
    let answer = answer_with(Some(cookie_option(&CLIENT, &[])));
    assert!(answer_cookie(&answer, None).is_err());
}

#[test]
fn a_cookie_option_of_a_bad_length_or_a_broken_option_is_refused() {
    // 4 octets of server cookie, 33 octets, a client cookie cut short.
    for (what, option) in [
        ("a short server cookie", cookie_option(&CLIENT, &[1; 4])),
        ("a long server cookie", cookie_option(&CLIENT, &[1; 33])),
        ("a short client cookie", cookie_option(&CLIENT[..5], &[])),
    ] {
        let answer = answer_with(Some(option));
        assert!(answer_cookie(&answer, Some(CLIENT)).is_err(), "{what}");
    }
    // An option that claims more octets than the OPT record holds.
    let broken = [0, 10, 0, 16, 1, 2, 3];
    let answer = answer_with(Some(broken.to_vec()));
    assert_eq!(
        answer_cookie(&answer, Some(CLIENT)),
        Err("malformed EDNS options")
    );
}

#[test]
fn full_rcode_joins_the_header_bits_and_the_opt_records_upper_bits() {
    let query = built_query(Some(CLIENT));
    let badcookie = Reply {
        rcode: 23,
        options: Some(Vec::new()),
        ..Reply::default()
    }
    .to(&query);
    assert_eq!(full_rcode(&badcookie), Some(23));
    let refused = Reply {
        rcode: 5,
        options: Some(Vec::new()),
        ..Reply::default()
    }
    .to(&query);
    assert_eq!(full_rcode(&refused), Some(5));
    let nxdomain = Reply {
        rcode: 3,
        ..Reply::default()
    }
    .to(&query);
    assert_eq!(full_rcode(&nxdomain), Some(3), "without an OPT record");
    assert_eq!(full_rcode(&nxdomain[..HEADER_LEN - 1]), None, "no header");
    assert_eq!(
        full_rcode(&badcookie[..badcookie.len() - 1]),
        None,
        "a cut OPT record"
    );
}

// ---------------------------------------------------------------------------------------
// exchange

/// What the plain scripted server answers: the cookie the query sent with `NEW_COOKIE`.
fn answer_with_a_cookie(seen: &Seen) -> Vec<Vec<u8>> {
    let sent = query_cookie(&seen.query).expect("a cookie in the query");
    vec![Reply::with_cookie(&sent[..8], &NEW_COOKIE).to(&seen.query)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_exchange_answers_over_udp_with_edns_and_returns_the_server_cookie() {
    let lab = lab(answer_with_a_cookie).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        server_cookie: Some(server_cookie(&OLD_COOKIE)),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("the exchange succeeds");
    assert_eq!(exchange.transport, AuthorityTransport::Udp);
    assert!(exchange.edns, "the answer carries an OPT record");
    assert!(!exchange.truncated);
    assert!(
        exchange.rtt > Duration::ZERO,
        "the round-trip time is measured"
    );
    assert_eq!(exchange.server_cookie, Some(server_cookie(&NEW_COOKIE)));
    let parsed = message::parse(&answer).expect("the answer parses");
    assert_eq!((parsed.rcode, parsed.answer.len()), (0, 1));
    let seen = lab.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].via, Via::Udp);
    let sent = wire::parse_header(&seen[0].query).expect("the query");
    assert!(!sent.rd, "recursion is not desired of an authority");
    let mut cookie = CLIENT.to_vec();
    cookie.extend_from_slice(&OLD_COOKIE);
    assert_eq!(
        query_cookie(&seen[0].query),
        Some(cookie),
        "the query carried both cookies"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_without_edns_or_cookies_sends_a_bare_query() {
    let lab = lab(|seen| vec![Reply::answer().to(&seen.query)]).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        edns: false,
        client_cookie: None,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("the exchange succeeds");
    assert!(!exchange.edns);
    assert_eq!(exchange.server_cookie, None);
    assert!(opt_of(&lab.seen()[0].query).is_none(), "no OPT record sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn formerr_without_opt_to_an_edns_query_is_asked_again_without_edns() {
    let lab = lab(|seen| {
        let reply = if opt_of(&seen.query).is_some() {
            Reply {
                rcode: 1,
                ..Reply::default()
            }
        } else {
            Reply::answer()
        };
        vec![reply.to(&seen.query)]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("the retry succeeds");
    assert!(!exchange.edns, "the answer came to a query without EDNS");
    assert!(exchange.edns_retried);
    assert_eq!(exchange.server_cookie, None);
    assert_eq!(full_rcode(&answer), Some(0));
    let seen = lab.seen();
    assert_eq!(seen.len(), 2, "one retry");
    assert!(opt_of(&seen[0].query).is_some());
    assert!(opt_of(&seen[1].query).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nxdomain_without_opt_to_an_edns_query_is_not_retried() {
    let lab = lab(|seen| {
        vec![
            Reply {
                rcode: 3,
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("an NXDOMAIN answer is an answer");
    assert!(!exchange.edns, "no OPT record in the answer");
    assert!(!exchange.edns_retried, "only FORMERR or NOTIMP is retried");
    assert_eq!(full_rcode(&answer), Some(3));
    assert_eq!(lab.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_formerr_is_not_retried_again() {
    let lab = lab(|seen| {
        vec![
            Reply {
                rcode: 1,
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("a FORMERR answer is an answer");
    assert!(!exchange.edns);
    assert_eq!(full_rcode(&answer), Some(1));
    assert_eq!(lab.seen().len(), 2, "one retry, no more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncated_udp_answer_is_followed_over_tcp() {
    let lab = lab(|seen| {
        let reply = match seen.via {
            Via::Udp => Reply {
                tc: true,
                ..Reply::default()
            },
            Via::Tcp => Reply::with_cookie(&CLIENT, &NEW_COOKIE),
        };
        vec![reply.to(&seen.query)]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("the TCP exchange succeeds");
    assert!(exchange.truncated);
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert!(exchange.edns);
    assert_eq!(exchange.server_cookie, Some(server_cookie(&NEW_COOKIE)));
    assert_eq!(
        message::parse(&answer).expect("the answer").answer.len(),
        1,
        "the TCP answer, not the truncated one"
    );
    let vias: Vec<_> = lab.seen().iter().map(|seen| seen.via).collect();
    assert_eq!(vias, vec![Via::Udp, Via::Tcp]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_that_asks_for_tcp_goes_straight_to_tcp() {
    let lab = lab(|seen| vec![Reply::with_cookie(&CLIENT, &NEW_COOKIE).to(&seen.query)]).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        tcp: true,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("the TCP exchange succeeds");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert!(!exchange.truncated);
    let vias: Vec<_> = lab.seen().iter().map(|seen| seen.via).collect();
    assert_eq!(vias, vec![Via::Tcp]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn badcookie_is_asked_again_with_the_server_cookie_it_carried() {
    let lab = lab(|seen| {
        let sent = query_cookie(&seen.query).expect("a cookie in the query");
        let reply = if sent.len() == 8 {
            Reply {
                rcode: 23,
                options: Some(cookie_option(&sent[..8], &NEW_COOKIE)),
                ..Reply::default()
            }
        } else {
            Reply::with_cookie(&sent[..8], &sent[8..])
        };
        vec![reply.to(&seen.query)]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("the retry with the new cookie succeeds");
    assert_eq!(exchange.server_cookie, Some(server_cookie(&NEW_COOKIE)));
    assert_eq!(full_rcode(&answer), Some(0));
    let seen = lab.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(query_cookie(&seen[0].query), Some(CLIENT.to_vec()));
    let mut retried = CLIENT.to_vec();
    retried.extend_from_slice(&NEW_COOKIE);
    assert_eq!(
        query_cookie(&seen[1].query),
        Some(retried),
        "the retry carried the new server cookie"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn badcookie_twice_is_an_error() {
    let lab = lab(|seen| {
        let sent = query_cookie(&seen.query).expect("a cookie in the query");
        vec![
            Reply {
                rcode: 23,
                options: Some(cookie_option(&sent[..8], &NEW_COOKIE)),
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let error = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect_err("BADCOOKIE after the retries");
    assert_eq!(error, AuthorityError::BadCookie);
    assert_eq!(
        vias(&lab),
        [Via::Udp, Via::Udp, Via::Tcp],
        "one retry on each transport"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn badcookie_without_a_server_cookie_is_not_retried() {
    let lab = lab(|seen| {
        vec![
            Reply {
                rcode: 23,
                options: Some(Vec::new()),
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let error = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect_err("BADCOOKIE with nothing to retry with");
    assert_eq!(error, AuthorityError::BadCookie);
    assert_eq!(lab.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_with_another_id_is_unwanted_and_the_right_one_after_it_is_taken() {
    let lab = lab(|seen| {
        let id = wire::parse_header(&seen.query).expect("a header").id;
        vec![
            Reply {
                id: Some(id ^ 1),
                ..Reply::answer()
            }
            .to(&seen.query),
            Reply::answer().to(&seen.query),
        ]
    })
    .await;
    let (net, servers) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    net.exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("the right answer is taken");
    assert_eq!(
        servers.figures(lab.ip(), Instant::now()).unwanted,
        1,
        "the answer with the other id is counted for the server"
    );
    assert_eq!(servers.unwanted_total(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_whose_question_comes_back_in_another_case_is_a_0x20_failure() {
    let lab = lab(|seen| {
        vec![
            Reply {
                lower_case: true,
                ..Reply::answer()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    // The engine mixes the case before it calls; the query here arrives mixed.
    let qname = wire_name("WwW.ExAmPle.TeSt");
    let query = AuthorityQuery {
        mix_case: true,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("the case is broken");
    assert_eq!(error, AuthorityError::Malformed("0x20"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_case_is_only_checked_when_the_query_mixes_it() {
    let lab = lab(|seen| {
        vec![
            Reply {
                lower_case: true,
                ..Reply::answer()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("WwW.ExAmPle.TeSt");
    let mut answer = Vec::new();
    net.exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("a lower-case answer to a query that did not mix is fine");
    // A server that echoes the case exactly passes the check.
    let echo = self::lab(|seen| vec![Reply::answer().to(&seen.query)]).await;
    let query = AuthorityQuery {
        mix_case: true,
        ..query_to(echo.addr, &qname)
    };
    net.exchange(&query, &mut answer)
        .await
        .expect("an exact echo passes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_0x20_check_holds_over_tcp_as_well() {
    let lab = lab(|seen| {
        vec![
            Reply {
                lower_case: true,
                ..Reply::answer()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("WwW.ExAmPle.TeSt");
    let query = AuthorityQuery {
        mix_case: true,
        tcp: true,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("the case is broken");
    assert_eq!(error, AuthorityError::Malformed("0x20"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_with_another_client_cookie_is_ignored_until_the_deadline() {
    let lab = lab(|seen| vec![Reply::with_cookie(&[9; 8], &NEW_COOKIE).to(&seen.query)]).await;
    let (net, servers) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        deadline: in_ms(300),
        ..query_to(lab.addr, &qname)
    };
    let started = Instant::now();
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("no answer of ours came");
    assert_eq!(error, AuthorityError::Timeout);
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "the exchange waited for the deadline"
    );
    assert_eq!(servers.figures(lab.ip(), Instant::now()).unwanted, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_with_another_client_cookie_over_tcp_is_malformed() {
    let lab = lab(|seen| vec![Reply::with_cookie(&[9; 8], &NEW_COOKIE).to(&seen.query)]).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        tcp: true,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("another client cookie");
    assert_eq!(error, AuthorityError::Malformed("another client cookie"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_is_a_timeout_within_the_deadline() {
    let lab = lab(|_| Vec::new()).await;
    let (net, servers) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        deadline: in_ms(250),
        ..query_to(lab.addr, &qname)
    };
    let started = Instant::now();
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("the server is silent");
    let waited = started.elapsed();
    assert_eq!(error, AuthorityError::Timeout);
    assert!(waited >= Duration::from_millis(240), "waited {waited:?}");
    assert!(waited < Duration::from_secs(2), "waited {waited:?}");
    assert_eq!(lab.seen().len(), 1, "a timeout is not retried without EDNS");
    assert_eq!(servers.figures(lab.ip(), Instant::now()).unwanted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_over_tcp_is_a_timeout_within_the_deadline() {
    let lab = lab(|_| Vec::new()).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        tcp: true,
        deadline: in_ms(250),
        ..query_to(lab.addr, &qname)
    };
    let started = Instant::now();
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("the server is silent");
    assert_eq!(error, AuthorityError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_port_exchange_leaves_from_a_new_port_every_time() {
    let lab = lab(|seen| vec![Reply::answer().to(&seen.query)]).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    for _ in 0..2 {
        net.exchange(&query_to(lab.addr, &qname), &mut answer)
            .await
            .expect("the exchange succeeds");
    }
    let seen = lab.seen();
    assert_eq!(seen.len(), 2);
    assert_ne!(
        seen[0].from.port(),
        seen[1].from.port(),
        "two exchanges, two source ports"
    );
    assert_eq!(
        net.socket_counts(),
        (2, 0),
        "two sockets opened, none reused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_without_a_fresh_port_may_reuse_the_socket_of_the_set() {
    let lab = lab(|seen| vec![Reply::answer().to(&seen.query)]).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        fresh_port: false,
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    for _ in 0..4 {
        net.exchange(&query, &mut answer)
            .await
            .expect("the exchange succeeds");
    }
    let ports: std::collections::HashSet<u16> =
        lab.seen().iter().map(|seen| seen.from.port()).collect();
    assert!(
        ports.len() < 4,
        "the shared set hands the idle socket on: {} ports for 4 exchanges",
        ports.len()
    );
    assert_eq!(
        net.socket_counts(),
        (0, 0),
        "the fresh-port set was not used"
    );
}

// ---------------------------------------------------------------------------------------
// Servers that refuse a cookie

/// Server cookies that hold for the port they were sent to: with another one the answer is
/// BADCOOKIE and a new cookie, without one it is an answer.
fn bound_to_the_port(seen: &Seen) -> Vec<Vec<u8>> {
    let sent = query_cookie(&seen.query).expect("a cookie in the query");
    let [high, low] = seen.from.port().to_be_bytes();
    let good = [high, low, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a];
    let refused = sent.len() > 8 && sent[8..] != good;
    vec![
        Reply {
            rcode: if refused { BADCOOKIE } else { 0 },
            answer: !refused,
            options: Some(cookie_option(&sent[..8], &good)),
            ..Reply::default()
        }
        .to(&seen.query),
    ]
}

/// BADCOOKIE with a new cookie, whatever cookie was sent; without one when none was.
fn refused(seen: &Seen) -> Vec<Vec<u8>> {
    let cookie = query_cookie(&seen.query).map(|sent| cookie_option(&sent[..8], &NEW_COOKIE));
    vec![
        Reply {
            rcode: BADCOOKIE,
            options: Some(cookie.unwrap_or_default()),
            ..Reply::default()
        }
        .to(&seen.query),
    ]
}

fn vias(lab: &Lab) -> Vec<Via> {
    lab.seen().iter().map(|seen| seen.via).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_bound_to_the_port_is_asked_again_from_that_port() {
    let lab = lab(bound_to_the_port).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        server_cookie: Some(server_cookie(&OLD_COOKIE)),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    for round in 1..=4 {
        let exchange = net
            .exchange(&query, &mut answer)
            .await
            .expect("the retry from the same port is answered");
        assert_eq!(exchange.transport, AuthorityTransport::Udp);
        assert_eq!(full_rcode(&answer), Some(0));
        assert_eq!(lab.seen().len(), 2 * round, "two queries an exchange");
    }
    let seen = lab.seen();
    assert!(
        seen.chunks(2).all(|pair| pair[0].from == pair[1].from),
        "the retry leaves from the port of the refused query"
    );
    assert!(
        seen.chunks(2)
            .any(|pair| pair[0].query[..2] != pair[1].query[..2]),
        "with a new id"
    );
    assert_ne!(seen[0].from, seen[2].from, "the next exchange has its own");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_refused_twice_is_asked_once_over_tcp() {
    let lab = lab(|seen| match seen.via {
        Via::Udp => refused(seen),
        Via::Tcp => answer_with_a_cookie(seen),
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("TCP answers");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert!(!exchange.truncated, "no mark of a server that truncates");
    assert_eq!(full_rcode(&answer), Some(0));
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp, Via::Tcp]);
    let mut newest = CLIENT.to_vec();
    newest.extend_from_slice(&NEW_COOKIE);
    assert_eq!(query_cookie(&lab.seen()[2].query), Some(newest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_refused_twice_without_tcp_is_a_refused_cookie() {
    let lab = fleet(1, Duration::ZERO, false, refused).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let error = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect_err("nothing answers over TCP");
    assert_eq!(
        error,
        AuthorityError::BadCookie,
        "not an unreachable server"
    );
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_ends_at_its_third_query_whatever_the_server_mixes() {
    #[derive(Debug, Clone, Copy)]
    enum Says {
        BadCookie,
        FormErr,
        Truncated,
    }
    const ALL: [Says; 3] = [Says::BadCookie, Says::FormErr, Says::Truncated];
    let script: Arc<Mutex<Vec<Says>>> = Arc::default();
    let says = Arc::clone(&script);
    let lab = lab(move |seen| {
        let mut says = says.lock().unwrap_or_else(PoisonError::into_inner);
        let reply = match says.pop() {
            Some(Says::BadCookie) => return refused(seen),
            Some(Says::FormErr) => Reply {
                rcode: FORMERR,
                ..Reply::default()
            },
            Some(Says::Truncated) => Reply {
                tc: true,
                ..Reply::default()
            },
            None => Reply::answer(),
        };
        vec![reply.to(&seen.query)]
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut wrong = Vec::new();
    for first in ALL {
        for second in ALL {
            for third in ALL {
                let mix = [first, second, third];
                *script.lock().unwrap_or_else(PoisonError::into_inner) =
                    mix.iter().rev().copied().collect();
                let before = lab.seen().len();
                let mut answer = Vec::new();
                let result = net.exchange(&query_to(lab.addr, &qname), &mut answer).await;
                let sent = lab.seen().len() - before;
                let cut = result.is_ok_and(|exchange| {
                    exchange.transport == AuthorityTransport::Udp
                        && wire::parse_header(&answer).is_some_and(|header| header.tc)
                });
                if sent > 3 || cut {
                    wrong.push(format!("{mix:?}: {sent} sent, truncated answer {cut}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(
        lab.tasks.iter().filter(|task| task.is_finished()).count(),
        0,
        "the scripted server answered to the end"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_cookie_retry_keeps_its_port() {
    let lab = lab(|seen| match query_cookie(&seen.query) {
        Some(sent) if sent.len() == 8 => refused(seen),
        // The retry with the new cookie: this server takes no EDNS after all.
        Some(_) => vec![
            Reply {
                rcode: FORMERR,
                ..Reply::default()
            }
            .to(&seen.query),
        ],
        None => vec![Reply::answer().to(&seen.query)],
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    // The new cookie is due in the second answer; TCP does not settle it here.
    let query = AuthorityQuery {
        sends_cookies: Some(false),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    net.exchange(&query, &mut answer)
        .await
        .expect("answered without EDNS");
    let ports: Vec<u16> = lab.seen().iter().map(|seen| seen.from.port()).collect();
    assert_eq!(ports.len(), 3);
    assert_eq!(ports[0], ports[1], "the cookie retry");
    assert_ne!(ports[1], ports[2], "the retry without EDNS: a fresh port");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tcp_step_after_a_refused_cookie_has_an_attempt_of_its_own() {
    // Three round trips and the connection against a server a second away: the first two end
    // within the attempt's three seconds, the third after them.
    let lab = fleet(1, Duration::from_millis(1_100), true, |seen| {
        match seen.via {
            Via::Udp => refused(seen),
            Via::Tcp => answer_with_a_cookie(seen),
        }
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("TCP answers in its own time");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
}

/// BADCOOKIE over UDP, silence over TCP.
fn refused_then_silent(seen: &Seen) -> Vec<Vec<u8>> {
    match seen.via {
        Via::Udp => refused(seen),
        Via::Tcp => Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silence_over_tcp_after_two_refusals_is_a_refused_cookie() {
    let lab = lab(refused_then_silent).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        deadline: in_ms(1_000),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("nothing answers over TCP");
    assert_eq!(error, AuthorityError::BadCookie);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tcp_step_after_a_refused_cookie_never_passes_the_resolution_s_clock() {
    let lab = lab(refused_then_silent).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        deadline: in_ms(60_000),
        clock: in_ms(1_500),
        ..query_to(lab.addr, &qname)
    };
    let started = Instant::now();
    let mut answer = Vec::new();
    let error = net
        .exchange(&query, &mut answer)
        .await
        .expect_err("nothing answers over TCP");
    assert_eq!(error, AuthorityError::Timeout, "the server is not blamed");
    assert!(started.elapsed() < Duration::from_secs(30));
}

// ---------------------------------------------------------------------------------------
// The same through the engine

/// The engine over the first `count` servers of `lab`, all of them the servers of
/// `example.test`; an attempt to a server not measured has half of `timeout`.
fn engine(lab: &Lab, count: u8, timeout: Duration) -> Arc<Engine<NetAuthority>> {
    engine_within(lab, count, timeout, WorkBudget::DEFAULT.wall)
}

/// As [`engine`], a resolution within `wall`.
fn engine_within(
    lab: &Lab,
    count: u8,
    timeout: Duration,
    wall: Duration,
) -> Arc<Engine<NetAuthority>> {
    let settings = EngineSettings {
        recursion: RecursionSettings {
            outbound: Outbound::V4,
            minimization: Minimization::Off,
            timeout,
            budget: WorkBudget {
                wall,
                ..WorkBudget::DEFAULT
            },
            ..RecursionSettings::default()
        },
        local_zones_except: vec![name("test")],
        authority_port: lab.addr.port(),
        ..EngineSettings::default()
    };
    let (net, servers) = authority();
    let engine = Engine::new(
        net,
        Arc::new(Infra::default()),
        servers,
        Arc::new(Failures::new(FAILURE_MAX, FAILURE_BOUND)),
        hints::parse(". 3600000 NS a.root.test.\na.root.test. 3600000 A 127.0.0.1\n")
            .expect("hints"),
        &settings,
    );
    let now = Instant::now();
    let hosts: Vec<DnsName> = (1..=count)
        .map(|last| name(&format!("ns{last}.example.test")))
        .collect();
    for (last, host) in (1..=count).zip(&hosts) {
        let address = IpAddr::from([127, 0, 0, last]);
        engine
            .infra()
            .put_addresses(host, &[(address, 3_600)], AddressOrigin::Glue, now);
    }
    engine
        .infra()
        .put_cut(&name("example.test"), hosts, 3_600, now);
    Arc::new(engine)
}

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

/// Every server of `engine` holds a server cookie that is no longer good.
fn plant_dead_cookies(engine: &Engine<NetAuthority>, count: u8) {
    for last in 1..=count {
        engine.infra().update_server(
            IpAddr::from([127, 0, 0, last]),
            Instant::now(),
            &mut |state| state.cookie = Some(server_cookie(&OLD_COOKIE)),
        );
    }
}

/// A question of its own for each `n`. The figures of the servers are forgotten first: an
/// attempt then has its long time again, whatever the load of the machine.
async fn ask(engine: &Arc<Engine<NetAuthority>>, n: usize) -> Arc<Resolved> {
    engine.servers().clear();
    ask_as_measured(engine, n).await
}

/// As [`ask`], with the figures of the servers as they are.
async fn ask_as_measured(engine: &Arc<Engine<NetAuthority>>, n: usize) -> Arc<Resolved> {
    let qname = name(&format!("n{n}.example.test")).to_wire();
    engine
        .resolve(Question {
            qname: &qname,
            qtype: A,
            qclass: IN,
            view: None,
        })
        .await
}

/// The exchanges counted as `outcome`, over UDP and over TCP. The counters are
/// process-wide: nextest runs each test in a process of its own.
fn counted(outcome: &str) -> (u64, u64) {
    let over = |tcp| {
        metrics::AUTHORITY_QUERY_COUNTER
            .get(metrics::authority_index(tcp, outcome).expect("series"))
    };
    (over(false), over(true))
}

/// Ten seconds: five for an attempt.
const PATIENT: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zone_whose_cookies_hold_for_a_port_answers_every_question() {
    let lab = lab(bound_to_the_port).await;
    let engine = engine(&lab, 1, PATIENT);
    let mut costs = Vec::new();
    for n in 0..4 {
        let before = lab.seen().len();
        let resolved = ask(&engine, n).await;
        assert_eq!(resolved.rcode, 0, "question {n}: {:?}", resolved.outcome);
        costs.push(lab.seen().len() - before);
    }
    // A cookie that was refused is not kept: the next question goes without.
    assert_eq!(costs, [1, 2, 1, 2]);
    assert_eq!(counted("badcookie"), (2, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_server_asked_answers_when_every_server_refuses_its_cookie() {
    let lab = fleet(5, Duration::ZERO, true, bound_to_the_port).await;
    let engine = engine(&lab, 5, PATIENT);
    plant_dead_cookies(&engine, 5);
    let resolved = ask(&engine, 0).await;
    let seen = lab.seen();
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].server, seen[1].server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_met_with_silence_is_not_sent_again() {
    let queries = AtomicUsize::new(0);
    let lab = lab(move |seen| match queries.fetch_add(1, Ordering::SeqCst) {
        1 => Vec::new(),
        _ => answer_with_a_cookie(seen),
    })
    .await;
    let engine = engine(&lab, 1, Duration::from_millis(600));
    assert_eq!(ask(&engine, 0).await.rcode, 0);
    ask(&engine, 1).await;
    let sent: Vec<usize> = lab
        .seen()
        .iter()
        .take(3)
        .map(|seen| query_cookie(&seen.query).expect("a cookie").len())
        .collect();
    assert_eq!(
        sent,
        [8, 24, 8],
        "the client cookie alone after the silence"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_badcookie_without_a_cookie_plants_nothing() {
    let lab = lab(|seen| {
        vec![
            Reply {
                rcode: BADCOOKIE,
                options: Some(Vec::new()),
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    })
    .await;
    let engine = engine(&lab, 1, PATIENT);
    know_cookies(&engine, 1);
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 2);
    // The cookie is due and missing on both transports; then one query without the demand.
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp, Via::Udp]);
    assert_eq!(engine.infra().server(lab.ip(), Instant::now()).cookie, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_demands_cookies_costs_one_query_once_it_is_known() {
    let lab = lab(|seen| {
        let sent = query_cookie(&seen.query).expect("a cookie in the query");
        if sent[8..] == NEW_COOKIE {
            answer_with_a_cookie(seen)
        } else {
            refused(seen)
        }
    })
    .await;
    let engine = engine(&lab, 1, PATIENT);
    let mut costs = Vec::new();
    for n in 0..3 {
        let before = lab.seen().len();
        assert_eq!(ask(&engine, n).await.rcode, 0);
        costs.push(lab.seen().len() - before);
    }
    assert_eq!(costs, [2, 1, 1]);
    assert_eq!(
        counted("badcookie"),
        (0, 0),
        "no cookie of the server's was refused"
    );
    // A server asked over TCP alone that no longer takes the kept cookie.
    plant_dead_cookies(&engine, 1);
    engine
        .infra()
        .update_server(lab.ip(), Instant::now(), &mut |state| state.tcp_only = true);
    assert_eq!(ask(&engine, 3).await.rcode, 0);
    assert_eq!(counted("badcookie"), (0, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_refuses_over_tcp_too_is_done_for_the_question() {
    let lab = lab(refused).await;
    let engine = engine(&lab, 1, PATIENT);
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 2);
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp, Via::Tcp]);
    assert_eq!(
        usize::from(resolved.subqueries),
        lab.seen().len(),
        "every query of a failed exchange is counted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_server_is_asked_after_one_that_refuses_every_cookie() {
    let refuser = IpAddr::from([127, 0, 0, 1]);
    let lab = fleet(2, Duration::ZERO, true, move |seen| {
        if seen.server == refuser {
            refused(seen)
        } else {
            answer_with_a_cookie(seen)
        }
    })
    .await;
    let engine = engine(&lab, 2, PATIENT);
    // One choice in 16 is made at random: twenty questions meet the refuser.
    let mut met = 0;
    for n in 0..20 {
        let before = lab.seen().len();
        assert_eq!(ask(&engine, n).await.rcode, 0, "question {n}");
        let seen = lab.seen();
        let of = |server: bool| {
            seen[before..]
                .iter()
                .filter(|seen| (seen.server == refuser) == server)
                .count()
        };
        assert!(matches!(of(true), 0 | 3), "{} to the refuser", of(true));
        assert_eq!(of(false), 1);
        met += of(true) / 3;
    }
    assert!(met > 0, "the refuser was asked");
}

/// The most one exchange can be made to send: a refused cookie, a truncated answer, FORMERR
/// over TCP, and there an answer that is not ours.
fn drawn_out(seen: &Seen) -> Vec<Vec<u8>> {
    let cookie = query_cookie(&seen.query);
    let reply = match (seen.via, cookie) {
        (Via::Udp, Some(sent)) if sent[8..] != NEW_COOKIE => return refused(seen),
        (Via::Udp, _) => Reply {
            tc: true,
            ..Reply::default()
        },
        (Via::Tcp, Some(_)) => Reply {
            rcode: FORMERR,
            ..Reply::default()
        },
        (Via::Tcp, None) => Reply {
            id: Some(!wire::parse_header(&seen.query).expect("a header").id),
            ..Reply::answer()
        },
    };
    vec![reply.to(&seen.query)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resolution_sends_its_budget_and_two_at_most_whatever_the_servers_do() {
    for (what, handler) in [
        ("refuse every cookie", refused as fn(&Seen) -> Vec<Vec<u8>>),
        ("draw every exchange out", drawn_out),
    ] {
        let lab = fleet(13, Duration::ZERO, true, handler).await;
        let engine = engine(&lab, 13, PATIENT);
        let resolved = ask(&engine, 0).await;
        let sent = lab.seen().len();
        println!("one resolution, 13 servers that {what}: {sent} queries");
        assert_eq!(resolved.rcode, 2, "{what}");
        assert!(
            sent <= usize::from(WorkBudget::DEFAULT.queries) + 2,
            "{what}: {sent} sent"
        );
        assert_eq!(usize::from(resolved.subqueries), sent, "{what}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_resolution_s_clock_ends_the_tcp_step_and_blames_no_server() {
    let lab = fleet(1, Duration::from_millis(600), true, refused_then_silent).await;
    // An attempt of two seconds, the two refusals 1.2 of them; TCP could go on to 3.2.
    let (timeout, wall) = (Duration::from_secs(4), Duration::from_millis(2_500));
    let engine = engine_within(&lab, 1, timeout, wall);
    let started = Instant::now();
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 2);
    assert!(started.elapsed() >= Duration::from_millis(2_400));
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp, Via::Tcp]);
    assert_eq!(
        engine.servers().figures(lab.ip(), Instant::now()).failures,
        0
    );
}

// ---------------------------------------------------------------------------------------
// A server cookie that is due and missing (RFC 7873 section 5.3)

/// The address in [`Reply::answer`], and the one in [`forged`].
const RIGHT: [u8; 4] = [192, 0, 2, 1];
const FORGED: [u8; 4] = [203, 0, 113, 66];

type Says = fn(&Seen) -> Vec<Vec<u8>>;

/// An answer without a cookie, with `address`.
fn plain_with(seen: &Seen, address: [u8; 4]) -> Vec<Vec<u8>> {
    let mut answer = Reply::answer().to(&seen.query);
    let at = answer.len() - address.len();
    answer[at..].copy_from_slice(&address);
    vec![answer]
}

/// An answer without a cookie and with another address than the server gives.
fn forged(seen: &Seen) -> Vec<Vec<u8>> {
    plain_with(seen, FORGED)
}

/// The server's answer without a cookie.
fn plain(seen: &Seen) -> Vec<Vec<u8>> {
    vec![Reply::answer().to(&seen.query)]
}

/// `rcode` without a record and without an OPT record.
fn bare(rcode: u16) -> Reply {
    Reply {
        rcode,
        ..Reply::default()
    }
}

fn formerr(seen: &Seen) -> Vec<Vec<u8>> {
    vec![bare(FORMERR).to(&seen.query)]
}

/// REFUSED, the RCODE.
fn refusal(seen: &Seen) -> Vec<Vec<u8>> {
    vec![bare(5).to(&seen.query)]
}

/// An answer with another id.
fn not_ours(seen: &Seen) -> Vec<Vec<u8>> {
    let id = wire::parse_header(&seen.query).expect("a header").id;
    vec![
        Reply {
            id: Some(!id),
            ..Reply::answer()
        }
        .to(&seen.query),
    ]
}

fn silent(_: &Seen) -> Vec<Vec<u8>> {
    Vec::new()
}

/// `udp` over UDP and `tcp` over TCP.
fn by_transport(udp: Says, tcp: Says) -> impl Fn(&Seen) -> Vec<Vec<u8>> + Send + Sync + 'static {
    move |seen| match seen.via {
        Via::Udp => udp(seen),
        Via::Tcp => tcp(seen),
    }
}

/// The data of the first record of an answer.
fn address_in(answer: &[u8]) -> Option<Vec<u8>> {
    let parsed = message::parse(answer)?;
    parsed.answer.first().map(|rr| rr.data.clone())
}

/// The first `count` servers of `engine` sent a cookie in their last answer.
fn know_cookies(engine: &Engine<NetAuthority>, count: u8) {
    plant_dead_cookies(engine, count);
    for last in 1..=count {
        engine.infra().update_server(
            IpAddr::from([127, 0, 0, last]),
            Instant::now(),
            &mut |state| sends_over_udp(state),
        );
    }
}

/// What a UDP answer with a cookie taught.
fn sends_over_udp(state: &mut ServerState) {
    state.sends_cookies = Some(true);
    state.cookie_over_udp = true;
}

fn failures(engine: &Engine<NetAuthority>, server: IpAddr) -> u32 {
    engine.servers().figures(server, Instant::now()).failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_answer_without_the_cookie_that_is_due_is_not_used() {
    for (what, reply) in [
        ("an answer", Reply::answer()),
        ("NXDOMAIN", bare(NXDOMAIN)),
        ("REFUSED", bare(5)),
        ("FORMERR without an OPT record", bare(FORMERR)),
        ("the client cookie alone", Reply::with_cookie(&CLIENT, &[])),
    ] {
        let lab = lab(move |seen| match seen.via {
            Via::Udp => vec![reply.to(&seen.query)],
            Via::Tcp => answer_with_a_cookie(seen),
        })
        .await;
        let (net, _) = authority();
        let qname = wire_name("www.example.test");
        let kept = Some(server_cookie(&OLD_COOKIE));
        for (sends_cookies, server_cookie) in [(Some(true), None), (Some(true), kept)] {
            let what = format!("{what}, known {sends_cookies:?}, kept {server_cookie:?}");
            let query = AuthorityQuery {
                server_cookie,
                sends_cookies,
                ..query_to(lab.addr, &qname)
            };
            let before = lab.seen().len();
            let mut answer = Vec::new();
            let exchange = net
                .exchange(&query, &mut answer)
                .await
                .unwrap_or_else(|error| panic!("{what}: {error}"));
            assert_eq!(exchange.transport, AuthorityTransport::Tcp, "{what}");
            assert!(exchange.edns && !exchange.edns_retried, "{what}");
            assert!(!exchange.truncated, "{what}");
            assert_eq!(address_in(&answer), Some(RIGHT.to_vec()), "{what}");
            assert_eq!(vias(&lab)[before..], [Via::Udp, Via::Tcp], "{what}");
            let seen = lab.seen();
            assert_eq!(
                query_cookie(&seen[before + 1].query),
                query_cookie(&seen[before].query),
                "{what}: the same cookies over TCP"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_tcp_step_after_a_missing_cookie_has_an_attempt_of_its_own() {
    // Three round trips of 1.6 seconds, each within an attempt of three: UDP, TCP with EDNS
    // and TCP without.
    let lab = fleet(1, Duration::from_millis(1_600), true, |seen| {
        if seen.via == Via::Tcp && opt_of(&seen.query).is_none() {
            plain(seen)
        } else {
            formerr(seen)
        }
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        sends_cookies: Some(true),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("TCP answers without EDNS");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert!(exchange.edns_retried, "learned from the TCP answer");
    assert_eq!(address_in(&answer), Some(RIGHT.to_vec()));
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp, Via::Tcp]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_cookie_that_tcp_does_not_settle_is_a_malformed_answer() {
    let foreign: Says = |seen| vec![Reply::with_cookie(&[9; 8], &NEW_COOKIE).to(&seen.query)];
    let servfail: Says = |seen| vec![bare(2).to(&seen.query)];
    for (what, tcp, says) in [
        ("no connection", false, silent as Says),
        ("silence", true, silent),
        ("another id", true, not_ours),
        ("another client cookie", true, foreign),
        ("REFUSED", true, refusal),
        ("SERVFAIL", true, servfail),
        ("FORMERR to the last query", true, formerr),
        ("BADCOOKIE to the last query", true, refused),
    ] {
        let lab = fleet(1, Duration::ZERO, tcp, by_transport(forged, says)).await;
        let (net, _) = authority();
        let qname = wire_name("www.example.test");
        let query = AuthorityQuery {
            sends_cookies: Some(true),
            ..query_to(lab.addr, &qname)
        };
        let started = Instant::now();
        let mut answer = Vec::new();
        let result = net.exchange(&query, &mut answer).await;
        assert_eq!(
            result.err(),
            Some(AuthorityError::Malformed("no cookie")),
            "{what}"
        );
        // TCP has an attempt of three seconds, not half of the clock's thirty.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "{what}: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nxdomain_over_tcp_settles_a_missing_cookie() {
    let nxdomain: Says = |seen| vec![bare(NXDOMAIN).to(&seen.query)];
    let lab = lab(by_transport(forged, nxdomain)).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        sends_cookies: Some(true),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("the name does not exist");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert_eq!(full_rcode(&answer), Some(NXDOMAIN));
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_cookie_is_due_to_a_query_without_edns() {
    let lab = lab(by_transport(plain, silent)).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        edns: false,
        sends_cookies: Some(true),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let result = net.exchange(&query, &mut answer).await;
    assert_eq!(
        result.map(|exchange| exchange.transport),
        Ok(AuthorityTransport::Udp)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncated_answer_needs_no_cookie() {
    let truncated: Says = |seen| {
        vec![
            Reply {
                tc: true,
                ..Reply::default()
            }
            .to(&seen.query),
        ]
    };
    let lab = lab(by_transport(truncated, refusal)).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let query = AuthorityQuery {
        sends_cookies: Some(true),
        ..query_to(lab.addr, &qname)
    };
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query, &mut answer)
        .await
        .expect("REFUSED is an answer after a truncation");
    assert!(exchange.truncated, "counted for the server");
    assert_eq!(full_rcode(&answer), Some(5));
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp]);
}

/// BADCOOKIE with a new cookie to the client cookie alone; to the new cookie an answer
/// without one.
fn refused_then_plain(seen: &Seen) -> Vec<Vec<u8>> {
    match query_cookie(&seen.query) {
        Some(sent) if sent.len() == 8 => refused(seen),
        _ => plain(seen),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_is_due_after_a_badcookie_that_brought_one() {
    let lab = lab(by_transport(refused_then_plain, answer_with_a_cookie)).await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let mut answer = Vec::new();
    let exchange = net
        .exchange(&query_to(lab.addr, &qname), &mut answer)
        .await
        .expect("TCP answers");
    assert_eq!(exchange.transport, AuthorityTransport::Tcp);
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp, Via::Tcp]);
    let mut newest = CLIENT.to_vec();
    newest.extend_from_slice(&NEW_COOKIE);
    assert_eq!(query_cookie(&lab.seen()[2].query), Some(newest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tcp_answer_without_a_cookie_ends_the_demand() {
    let lab = lab(by_transport(forged, plain)).await;
    let engine = engine(&lab, 1, PATIENT);
    know_cookies(&engine, 1);
    let resolved = ask(&engine, 0).await;
    assert_eq!(address_in(&resolved.message), Some(RIGHT.to_vec()));
    let state = engine.infra().server(lab.ip(), Instant::now());
    assert_eq!((state.cookie, state.sends_cookies), (None, Some(false)));
    assert_eq!(ask(&engine, 1).await.rcode, 0);
    assert_eq!(
        vias(&lab),
        [Via::Udp, Via::Tcp, Via::Udp],
        "the next question costs one query"
    );
    let sent = query_cookie(&lab.seen()[2].query).expect("a cookie");
    assert_eq!(sent.len(), 8, "the client cookie alone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_servers_that_stopped_sending_cookies_cost_one_tcp_step() {
    let lab = fleet(2, Duration::ZERO, true, by_transport(plain, silent)).await;
    // An attempt of three seconds. The clock cannot pay for two, so no choice is random.
    let (timeout, wall) = (Duration::from_secs(6), Duration::from_millis(5_900));
    let engine = engine_within(&lab, 2, timeout, wall);
    know_cookies(&engine, 2);
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp, Via::Udp]);
    let seen = lab.seen();
    assert!(seen.iter().all(|query| query.server == seen[0].server));
    for last in 1..=2 {
        assert_eq!(failures(&engine, IpAddr::from([127, 0, 0, last])), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_demand_ends_for_one_server_alone() {
    // The first server says REFUSED without a cookie on both transports.
    let first = IpAddr::from([127, 0, 0, 1]);
    let lab = fleet(2, Duration::ZERO, true, move |seen| {
        if seen.server == first {
            refusal(seen)
        } else {
            by_transport(forged, answer_with_a_cookie)(seen)
        }
    })
    .await;
    // The clock cannot pay for two attempts, so no choice is random: the first goes first.
    let (timeout, wall) = (Duration::from_secs(6), Duration::from_millis(5_900));
    let engine = engine_within(&lab, 2, timeout, wall);
    know_cookies(&engine, 2);
    let resolved = ask(&engine, 0).await;
    assert_eq!(address_in(&resolved.message), Some(RIGHT.to_vec()));
    assert_eq!(
        vias(&lab),
        [Via::Udp, Via::Tcp, Via::Udp, Via::Udp, Via::Tcp]
    );
}

/// A truncated answer over UDP, with a cookie or without one.
fn truncated(seen: &Seen, cookie: bool) -> Vec<Vec<u8>> {
    let sent = query_cookie(&seen.query).expect("a cookie in the query");
    let server: &[u8] = if cookie { &NEW_COOKIE } else { &[] };
    vec![
        Reply {
            tc: true,
            answer: false,
            ..Reply::with_cookie(&sent[..8], server)
        }
        .to(&seen.query),
    ]
}

/// A server, and one question for each letter of `questions`: what it says over UDP is a
/// cookie (`c`), none (`p`), a truncated answer with a cookie (`T`) or without one (`t`, `n`),
/// or BADCOOKIE to the client cookie alone and then none (`b`). TCP always gives a cookie, but
/// for `n`. Returns the queries of each question; an answer that is used without the cookie
/// has the address [`FORGED`].
async fn costs_of(questions: &str) -> (Lab, Vec<usize>) {
    let asked = Arc::new(Mutex::new('c'));
    let current = Arc::clone(&asked);
    let lab = lab(move |seen| {
        let question = *current.lock().unwrap_or_else(PoisonError::into_inner);
        match (seen.via, question) {
            (Via::Tcp, 'n') => plain(seen),
            (Via::Tcp, _) | (Via::Udp, 'c') => answer_with_a_cookie(seen),
            (Via::Udp, 'T') => truncated(seen, true),
            (Via::Udp, 't' | 'n') => truncated(seen, false),
            (Via::Udp, 'b') if query_cookie(&seen.query).is_some_and(|sent| sent.len() == 8) => {
                refused(seen)
            }
            _ => forged(seen),
        }
    })
    .await;
    let engine = engine(&lab, 1, PATIENT);
    let mut costs = Vec::new();
    for (n, question) in questions.chars().enumerate() {
        *asked.lock().unwrap_or_else(PoisonError::into_inner) = question;
        let before = lab.seen().len();
        let resolved = ask(&engine, n).await;
        assert_eq!(resolved.rcode, 0, "{questions}, question {n}");
        let cost = lab.seen().len() - before;
        let unchecked = question == 'p' && cost == 1;
        assert_eq!(
            address_in(&resolved.message),
            Some(if unchecked { FORGED } else { RIGHT }.to_vec()),
            "{questions}, question {n}"
        );
        costs.push(cost);
    }
    (lab, costs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_over_tcp_alone_makes_none_due_over_udp() {
    // The TCP answer with a cookie comes again and again and changes nothing.
    for (questions, costs) in [("tpp", vec![2, 1, 1]), ("tptpp", vec![2, 1, 2, 1, 1])] {
        let (lab, cost) = costs_of(questions).await;
        assert_eq!(cost, costs, "{questions}");
        let sent = query_cookie(&lab.seen()[2].query).expect("a cookie");
        assert_eq!(
            sent[8..],
            NEW_COOKIE,
            "{questions}: it is sent all the same"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_over_udp_is_due_from_then_on_in_any_order() {
    for (questions, costs) in [
        ("cpp", vec![1, 2, 2]),
        ("ctpp", vec![1, 2, 2, 2]),
        ("tcpp", vec![2, 1, 2, 2]),
        ("cptp", vec![1, 2, 2, 2]),
        // TCP without a cookie ends it until the next answer with one, on either transport.
        ("cnptp", vec![1, 2, 1, 2, 2]),
        ("cncp", vec![1, 2, 1, 2]),
        // The cookie of a UDP answer that is not the final one.
        ("Tp", vec![2, 2]),
        ("bp", vec![3, 2]),
    ] {
        assert_eq!(costs_of(questions).await.1, costs, "{questions}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_udp_answer_without_the_cookie_that_is_due_is_counted() {
    costs_of("cpp").await;
    assert_eq!(counted("no_cookie"), (2, 0), "TCP answered");
    let lab = lab(by_transport(plain, not_ours)).await;
    let engine = engine(&lab, 1, PATIENT);
    know_cookies(&engine, 1);
    assert_eq!(ask(&engine, 0).await.rcode, 0);
    assert_eq!(counted("no_cookie"), (3, 0), "TCP did not settle it");
}

/// A server that `says` and its engine, which learns from another exchange, while each query
/// waits, that the server sends cookies.
async fn learning_elsewhere(
    says: impl Fn(&Seen) -> Vec<Vec<u8>> + Send + Sync + 'static,
) -> (Lab, Arc<Engine<NetAuthority>>) {
    let asking: Arc<OnceLock<Arc<Engine<NetAuthority>>>> = Arc::default();
    let learns = Arc::clone(&asking);
    let lab = lab(move |seen| {
        know_cookies(learns.get().expect("the engine"), 1);
        says(seen)
    })
    .await;
    let engine = engine(&lab, 1, PATIENT);
    assert!(asking.set(Arc::clone(&engine)).is_ok());
    (lab, engine)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_answer_without_a_cookie_does_not_end_the_demand() {
    // Another exchange learns that the server sends cookies while this one waits.
    let (lab, engine) = learning_elsewhere(plain).await;
    assert_eq!(ask(&engine, 0).await.rcode, 0);
    assert_eq!(vias(&lab), [Via::Udp], "nothing was due when it was asked");
    let state = engine.infra().server(lab.ip(), Instant::now());
    assert_eq!(state.sends_cookies, Some(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_demand_does_not_come_back_within_a_resolution() {
    // The second UDP answer has another case than asked: the server is asked a third time.
    let count = AtomicUsize::new(0);
    let (lab, engine) = learning_elsewhere(move |seen| match seen.via {
        Via::Tcp => not_ours(seen),
        Via::Udp => vec![
            Reply {
                lower_case: count.fetch_add(1, Ordering::SeqCst) == 1,
                ..Reply::answer()
            }
            .to(&seen.query),
        ],
    })
    .await;
    know_cookies(&engine, 1);
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    let over_tcp = vias(&lab).iter().filter(|via| **via == Via::Tcp).count();
    assert_eq!(over_tcp, 1, "{:?}", vias(&lab));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_is_not_lost_to_a_badcookie_and_a_missing_cookie_without_tcp() {
    let lab = fleet(1, Duration::ZERO, false, refused_then_plain).await;
    let engine = engine(&lab, 1, PATIENT);
    // Two and the TCP that is refused, then the same two by the rules without cookies; the
    // next question by those rules at once.
    for (n, cost) in [4, 2].into_iter().enumerate() {
        let before = lab.seen().len();
        let resolved = ask(&engine, n).await;
        assert_eq!(resolved.rcode, 0, "question {n}: {:?}", resolved.outcome);
        assert_eq!(lab.seen().len() - before, cost, "question {n}");
        assert_eq!(failures(&engine, lab.ip()), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_is_not_lost_to_a_tcp_answer_that_settles_nothing() {
    for (what, tcp) in [
        ("another id", not_ours as Says),
        ("REFUSED", refusal),
        ("FORMERR", formerr),
    ] {
        let lab = lab(by_transport(plain, tcp)).await;
        let engine = engine(&lab, 1, PATIENT);
        know_cookies(&engine, 1);
        let resolved = ask(&engine, 0).await;
        assert_eq!(resolved.rcode, 0, "{what}: {:?}", resolved.outcome);
        assert_eq!(failures(&engine, lab.ip()), 0, "{what}");
        let now = Instant::now();
        let state = engine.infra().server(lab.ip(), now);
        assert!(!state.is_lame(&name("example.test"), now), "{what}");
        assert_eq!((state.cookie, state.sends_cookies), (None, Some(false)));
        let before = lab.seen().len();
        assert_eq!(ask(&engine, 1).await.rcode, 0, "{what}");
        assert_eq!(
            vias(&lab)[before..],
            [Via::Udp],
            "{what}: the next question"
        );
    }
    assert_eq!(counted("malformed"), (3, 0), "one for each, over UDP");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_clock_has_room_for_the_query_without_the_demand() {
    let lab = lab(by_transport(plain, silent)).await;
    // An attempt of ten seconds and a clock of four: two for TCP, two for the query after it.
    // test-lint: allow deadline the resolution's clock is what the test checks
    let engine = engine_within(&lab, 1, Duration::from_secs(20), Duration::from_secs(4));
    know_cookies(&engine, 1);
    let resolved = ask(&engine, 0).await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp, Via::Udp]);
    assert_eq!(failures(&engine, lab.ip()), 0);
    assert_eq!(ask(&engine, 1).await.rcode, 0);
    assert_eq!(vias(&lab)[3..], [Via::Udp], "the next question");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_cut_to_one_attempt_has_room_for_the_query_without_the_demand() {
    // The zone's first server is silent. The address of its second comes from the third, which
    // stopped sending cookies: asked within the time of one attempt at the first.
    let [dead, second, third] = [1, 2, 3].map(|last| IpAddr::from([127, 0, 0, last]));
    let lab = fleet(3, Duration::ZERO, true, move |seen| {
        if seen.server == second {
            plain(seen)
        } else if seen.server == third && seen.via == Via::Udp {
            plain_with(seen, [127, 0, 0, 2])
        } else {
            silent(seen)
        }
    })
    .await;
    let engine = engine(&lab, 1, Duration::from_secs(4));
    let (now, infra) = (Instant::now(), engine.infra());
    let servers = vec![name("ns1.example.test"), name("ns2.other.test")];
    infra.put_cut(&name("example.test"), servers, 3_600, now);
    let host = name("ns.other.test");
    infra.put_addresses(&host, &[(third, 3_600)], AddressOrigin::Glue, now);
    infra.put_cut(&name("other.test"), vec![host], 3_600, now);
    infra.update_server(third, now, &mut |state| sends_over_udp(state));
    // An attempt at it has the longest time, four seconds: all of the lookup's.
    let far = Duration::from_secs(1);
    engine.servers().answered(third, far, now);
    let resolved = ask_as_measured(&engine, 0).await;
    assert_eq!(resolved.rcode, 0, "{:?}", resolved.outcome);
    let asked: Vec<IpAddr> = lab.seen().iter().map(|seen| seen.server).collect();
    assert_eq!(asked, [dead, third, third, third, second]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_exchange_does_not_end_the_demand() {
    let wrong_case: Says = |seen| {
        vec![
            Reply {
                lower_case: true,
                ..Reply::answer()
            }
            .to(&seen.query),
        ]
    };
    for (what, script) in [
        ("silence", vec![silent as Says]),
        ("another case", vec![wrong_case]),
        ("BADCOOKIE to the end", vec![refused as Says; 3]),
    ] {
        // A cookie, the failure, and from then on an answer without a cookie over UDP.
        let count = AtomicUsize::new(0);
        let lab = lab(move |seen| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            match (n.checked_sub(1).map(|n| script.get(n)), seen.via) {
                (Some(Some(says)), _) => says(seen),
                (Some(None), Via::Udp) => forged(seen),
                _ => answer_with_a_cookie(seen),
            }
        })
        .await;
        let engine = engine(&lab, 1, Duration::from_secs(4));
        assert_eq!(ask(&engine, 0).await.rcode, 0, "{what}");
        let after = ask(&engine, 1).await;
        assert_ne!(
            address_in(&after.message),
            Some(FORGED.to_vec()),
            "{what}: the question that met it"
        );
        let next = ask(&engine, 2).await;
        assert_eq!(address_in(&next.message), Some(RIGHT.to_vec()), "{what}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_with_and_without_cookies_answers_every_question() {
    // Two servers behind one address, one of them without cookies: a fixed mix of both.
    const MIX: u64 = 0x9e37_79b9_7f4a_7c15;
    let count = AtomicUsize::new(0);
    let lab = lab(move |seen| {
        if MIX >> (count.fetch_add(1, Ordering::SeqCst) % 64) & 1 == 1 {
            answer_with_a_cookie(seen)
        } else {
            plain(seen)
        }
    })
    .await;
    let engine = engine(&lab, 1, PATIENT);
    for n in 0..20 {
        let before = lab.seen().len();
        let resolved = ask(&engine, n).await;
        assert_eq!(resolved.rcode, 0, "question {n}: {:?}", resolved.outcome);
        let cost = lab.seen().len() - before;
        assert!(cost <= 2, "question {n}: {cost} queries");
    }
    assert!(vias(&lab).contains(&Via::Tcp), "a cookie was missing");
}

/// The root's NS set, without a cookie: the one server `host`.
fn root_set(seen: &Seen, host: &str) -> Vec<Vec<u8>> {
    let mut answer = Reply::answer().to(&seen.query);
    // The type, class, TTL, length and data of the A record make way for an NS record's.
    answer.truncate(answer.len() - 14);
    let host = wire_name(host);
    answer.extend_from_slice(&message::types::NS.to_be_bytes());
    answer.extend_from_slice(&IN.to_be_bytes());
    answer.extend_from_slice(&3_600u32.to_be_bytes());
    answer.extend_from_slice(&u16::try_from(host.len()).expect("short").to_be_bytes());
    answer.extend_from_slice(&host);
    vec![answer]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn priming_follows_the_rules_of_a_missing_cookie() {
    let root = |engine: &Engine<NetAuthority>| {
        let cut = engine.infra().cut(&DnsName::root(), Instant::now());
        cut.expect("the root").servers
    };
    let lab = lab(by_transport(
        |seen| root_set(seen, "udp.root.test"),
        |seen| root_set(seen, "tcp.root.test"),
    ))
    .await;
    let settled = engine(&lab, 1, PATIENT);
    know_cookies(&settled, 1);
    settled.prime().await.expect("the root answers over TCP");
    assert_eq!(root(&settled), [name("tcp.root.test")]);
    assert_eq!(vias(&lab), [Via::Udp, Via::Tcp]);

    let answers: Says = |seen| root_set(seen, "udp.root.test");
    let refuses_first: Says = |seen| match query_cookie(&seen.query) {
        Some(sent) if sent.len() == 8 => refused(seen),
        _ => root_set(seen, "udp.root.test"),
    };
    for (udp, expected) in [
        (answers, vec![Via::Udp, Via::Tcp, Via::Udp]),
        (refuses_first, vec![Via::Udp, Via::Tcp, Via::Udp, Via::Udp]),
    ] {
        let lab = self::lab(by_transport(udp, not_ours)).await;
        let unsettled = engine(&lab, 1, PATIENT);
        know_cookies(&unsettled, 1);
        unsettled.prime().await.expect_err("the one root server");
        assert_eq!(failures(&unsettled, lab.ip()), 0, "no failure is noted");
        unsettled
            .prime()
            .await
            .expect("the next run asks as before");
        assert_eq!(root(&unsettled), [name("udp.root.test")]);
        assert_eq!(vias(&lab), expected);
    }

    // A root server that sent its cookie over TCP alone: none is due over UDP.
    let lab = self::lab(by_transport(answers, |seen| {
        root_set(seen, "tcp.root.test")
    }))
    .await;
    let over_tcp = engine(&lab, 1, PATIENT);
    over_tcp
        .infra()
        .update_server(lab.ip(), Instant::now(), &mut |state| {
            state.sends_cookies = Some(true);
        });
    over_tcp.prime().await.expect("the root answers over UDP");
    assert_eq!(root(&over_tcp), [name("udp.root.test")]);
    assert_eq!(vias(&lab), [Via::Udp]);

    // Nothing is known about the root server: its BADCOOKIE alone makes a cookie due.
    let lab = self::lab(by_transport(refuses_first, |seen| {
        root_set(seen, "tcp.root.test")
    }))
    .await;
    let unknown = engine(&lab, 1, PATIENT);
    unknown.prime().await.expect("the root answers over TCP");
    assert_eq!(root(&unknown), [name("tcp.root.test")]);
    assert_eq!(vias(&lab), [Via::Udp, Via::Udp, Via::Tcp]);
}

/// How a server answers the client cookie alone, a server cookie and a query without EDNS
/// over UDP, and any query over TCP.
type Manners = [(&'static str, Says); 4];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_resolves_without_the_demand_resolves_with_it() {
    let udp: [(&str, Says); 4] = [
        ("cookie", answer_with_a_cookie),
        ("plain", plain),
        ("BADCOOKIE", refused),
        ("FORMERR", formerr),
    ];
    let tcp: [(&str, Says); 3] = [
        ("plain", plain),
        ("not ours", not_ours),
        ("FORMERR", formerr),
    ];
    let manners: Arc<Mutex<Manners>> = Arc::new(Mutex::new(udp));
    let current = Arc::clone(&manners);
    let lab = lab(move |seen| {
        let manners = *current.lock().unwrap_or_else(PoisonError::into_inner);
        let which = match (seen.via, query_cookie(&seen.query)) {
            (Via::Tcp, _) => 3,
            (Via::Udp, Some(sent)) if sent.len() == 8 => 0,
            (Via::Udp, Some(_)) => 1,
            (Via::Udp, None) => 2,
        };
        manners[which].1(seen)
    })
    .await;
    let (net, _) = authority();
    let qname = wire_name("www.example.test");
    let kept = Some(server_cookie(&OLD_COOKIE));
    let (mut checked, mut lost) = (0, Vec::new());
    for index in 0..4 * 3 * 2 * 3 {
        let these = [
            udp[index % 4],
            udp[1 + index / 4 % 3],
            udp[1 + index / 12 % 2 * 2],
            tcp[index / 24],
        ];
        *manners.lock().unwrap_or_else(PoisonError::into_inner) = these;
        // The exchange that demands nothing, without a kept cookie and with one.
        let mut resolves = [false; 2];
        for (resolves, server_cookie) in resolves.iter_mut().zip([None, kept]) {
            let query = AuthorityQuery {
                sends_cookies: Some(false),
                server_cookie,
                ..query_to(lab.addr, &qname)
            };
            let mut answer = Vec::new();
            *resolves = net.exchange(&query, &mut answer).await.is_ok()
                && full_rcode(&answer) == Some(NOERROR);
        }
        for (known, over_udp, cookie) in [
            (None, false, None),
            (Some(false), false, None),
            (Some(true), false, kept),
            (Some(true), true, None),
            (Some(true), true, kept),
        ] {
            if !resolves[0] || (cookie.is_some() && !resolves[1]) {
                continue;
            }
            let engine = engine(&lab, 1, PATIENT);
            engine
                .infra()
                .update_server(lab.ip(), Instant::now(), &mut |state| {
                    state.sends_cookies = known;
                    state.cookie_over_udp = over_udp;
                    state.cookie = cookie;
                });
            checked += 1;
            if ask(&engine, 0).await.rcode != 0 {
                let these = these.map(|(what, _)| what);
                lost.push(format!(
                    "{these:?}, known {known:?}, over UDP {over_udp}, kept {cookie:?}"
                ));
            }
        }
    }
    assert!(lost.is_empty(), "{lost:#?}");
    println!("{checked} checked");
    assert!(checked > 100, "{checked} checked");
}
