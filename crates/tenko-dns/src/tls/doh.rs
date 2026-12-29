//! DNS over HTTPS (RFC 8484) on hyper: HTTP/2, and HTTP/1.1 for clients that ask for it.
//!
//! The endpoint is `/dns-query`. `GET` carries the query in the `dns` parameter as
//! base64url without padding (padding is accepted), `POST` as an `application/dns-message`
//! body of at most 65,535 octets. The answer is `200` with `application/dns-message` and
//! `Cache-Control: private, max-age=<the smallest TTL of the answer and authority
//! sections>` (0 for an answer without records or to anything but a QUERY), whatever its
//! RCODE (RFC 8484 section 4.2.1). Every other status Tenko sends is an empty answer with
//! `Cache-Control: no-store`: `404` for
//! another path, `405` for another method, `415` for another media type, `413` for a body
//! over the size, `400` for a missing or undecodable parameter or a message that is no
//! query (or that the resolver drops), `504` when the forwarder did not answer in time.
//! One DNS message in, one out: no other HTTP semantics.
//!
//! An answer can differ per client (views, access lists, policy by client address), and no
//! HTTP cache key holds the client: `private` keeps a shared cache from storing it (RFC
//! 9111 section 5.2.2.7), `no-store` keeps any cache from storing a status Tenko sends
//! (`404` and `405` are cacheable by default, RFC 9110 section 15.1). hyper itself answers
//! a malformed HTTP request (`400`, `414`, `431`) without the header; such an answer holds
//! no DNS data.
//!
//! A request has [`Options::request_timeout`] from its headers to its answer, the body
//! read included: a `POST` whose body does not arrive in time gets `408`, a forwarded
//! query whose answer does not come in time `504`. A connection is closed (HTTP/2
//! `GOAWAY`, or the end of the HTTP/1.1 keep-alive) after the idle time without a
//! request that makes progress (a request counts as activity when it starts, when it
//! ends, and for no longer than the request deadline in between), and when the server
//! stops. Each request allocates (hyper's request and answer, the body, the answer's
//! copy); the query itself runs on the runtime thread's buffers like TCP.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{
    Engine as _, alphabet,
    engine::{GeneralPurpose, general_purpose::NO_PAD},
};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

use super::proxy;
use crate::{
    resolver::Resolver,
    respond::{Clock, Conn, Reply, ReplyPath, Responder, Scratch},
    transport::tcp::SCRATCH,
    wire::{self, MAX_MESSAGE_LEN},
};

/// The path of the endpoint.
pub const PATH: &str = "/dns-query";

/// The media type of a DNS message (RFC 8484 section 6).
pub const MEDIA_TYPE: &str = "application/dns-message";

/// How long a request waits for the forwarder's answer.
const FORWARD_WAIT: Duration = Duration::from_secs(15);

/// How long a closing connection may take to finish its requests.
const DRAIN: Duration = Duration::from_secs(2);

/// The settings of one connection.
#[derive(Debug, Clone, Copy)]
pub(super) struct Options {
    /// Time without a request before the connection is closed.
    pub(super) idle: Duration,
    /// Time a request may take from its headers to its answer.
    pub(super) request_timeout: Duration,
    /// Concurrent HTTP/2 streams.
    pub(super) streams: u32,
    /// Take the client from `X-Forwarded-For` (behind a proxy without the PROXY protocol).
    pub(super) forwarded_for: bool,
}

/// When the connection last saw a request start or end, and how many are running.
#[derive(Debug)]
struct Activity {
    opened: Instant,
    last_millis: AtomicU64,
    running: AtomicUsize,
}

impl Activity {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            last_millis: AtomicU64::new(0),
            running: AtomicUsize::new(0),
        }
    }

    fn touch(&self) {
        let millis = u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_millis.store(millis, Ordering::Relaxed);
    }

    fn begin(self: &Arc<Self>) -> Busy {
        self.running.fetch_add(1, Ordering::Relaxed);
        self.touch();
        Busy(Arc::clone(self))
    }

    /// Time since a request last started or ended. A request in progress counts as
    /// activity for at most `request_timeout` after that, so a request that never
    /// completes does not keep the connection open.
    fn idle_for(&self, request_timeout: Duration) -> Duration {
        let last = Duration::from_millis(self.last_millis.load(Ordering::Relaxed));
        let since = self.opened.elapsed().saturating_sub(last);
        if self.running.load(Ordering::Relaxed) > 0 && since < request_timeout {
            return Duration::ZERO;
        }
        since
    }
}

/// A request in progress.
struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.touch();
        self.0.running.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves one connection until the client closes it, it stays idle, or the server stops.
pub(super) async fn connection<R, S>(
    stream: S,
    conn: Conn,
    options: Options,
    responder: Arc<Responder<R>>,
    stop: CancellationToken,
) where
    R: Resolver + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Arc::new(Activity::new());
    let requests = Arc::clone(&activity);
    let service = service_fn(move |request: Request<Incoming>| {
        let responder = Arc::clone(&responder);
        let busy = requests.begin();
        async move {
            let answer = handle(request, conn, &options, &responder).await;
            drop(busy);
            Ok::<_, Infallible>(answer)
        }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(options.idle)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(options.streams);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let tick = (options.idle / 4).clamp(Duration::from_millis(25), Duration::from_secs(1));
    let mut ticks = tokio::time::interval(tick);
    let mut closing: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = connection.as_mut() => return,
            () = stop.cancelled(), if closing.is_none() => {
                connection.as_mut().graceful_shutdown();
                closing = Some(Instant::now());
            }
            _ = ticks.tick() => match closing {
                // Requests that do not finish in time are cut with the connection.
                Some(since) if since.elapsed() >= DRAIN => return,
                None if activity.idle_for(options.request_timeout) >= options.idle => {
                    connection.as_mut().graceful_shutdown();
                    closing = Some(Instant::now());
                }
                Some(_) | None => {}
            },
        }
    }
}

fn status(code: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn dns_answer(message: Vec<u8>) -> Response<Full<Bytes>> {
    let max_age = max_age(&message);
    let mut response = Response::new(Full::new(Bytes::from(message)));
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
    if let Ok(value) = HeaderValue::from_str(&format!("private, max-age={max_age}")) {
        headers.insert(CACHE_CONTROL, value);
    }
    response
}

/// Whether a request's media type is `application/dns-message` (parameters ignored).
fn is_dns_message(value: Option<&HeaderValue>) -> bool {
    value
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(MEDIA_TYPE))
}

/// Answers one request within [`Options::request_timeout`] of its headers: the body read
/// and the wait for the forwarder's answer both end at that deadline.
async fn handle<R: Resolver>(
    request: Request<Incoming>,
    mut conn: Conn,
    options: &Options,
    responder: &Responder<R>,
) -> Response<Full<Bytes>> {
    let deadline = tokio::time::Instant::now() + options.request_timeout;
    if request.uri().path() != PATH {
        return status(StatusCode::NOT_FOUND);
    }
    if options.forwarded_for
        && let Some(client) = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok())
            .and_then(proxy::forwarded_for)
    {
        conn.client = SocketAddr::new(client, 0);
    }
    let message = match *request.method() {
        Method::GET => {
            let mut message = Vec::new();
            match request.uri().query().and_then(dns_param) {
                Some(param) if decode_base64url(param, &mut message) => message,
                _ => return status(StatusCode::BAD_REQUEST),
            }
        }
        Method::POST => {
            if !is_dns_message(request.headers().get(CONTENT_TYPE)) {
                return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            // A body that has not arrived at the deadline ends the request with 408, so
            // that a stream that never completes holds nothing.
            let body = tokio::time::timeout_at(
                deadline,
                Limited::new(request.into_body(), MAX_MESSAGE_LEN).collect(),
            )
            .await;
            match body {
                Ok(Ok(body)) => body.to_bytes().to_vec(),
                Ok(Err(error)) if error.downcast_ref::<LengthLimitError>().is_some() => {
                    return status(StatusCode::PAYLOAD_TOO_LARGE);
                }
                Ok(Err(_)) => return status(StatusCode::BAD_REQUEST),
                Err(_) => return status(StatusCode::REQUEST_TIMEOUT),
            }
        }
        _ => {
            let mut response = status(StatusCode::METHOD_NOT_ALLOWED);
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, POST"));
            return response;
        }
    };
    if message.len() > MAX_MESSAGE_LEN
        || wire::parse_header(&message).is_none_or(|header| header.qr)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let now = Instant::now();
    let clock = Clock::now();
    let (reply, answer) = SCRATCH.with(|cell| {
        let mut slot = cell.borrow_mut();
        let scratch = slot.get_or_insert_with(Scratch::new);
        let reply = responder.respond(&message, &conn, &clock, now, scratch);
        let answer = (reply == Reply::Send).then(|| scratch.out.clone());
        (reply, answer)
    });
    match (reply, answer) {
        (Reply::Send, Some(answer)) => dns_answer(answer),
        (Reply::Forward { .. }, _) => {
            let (sender, mut receiver) = mpsc::channel(1);
            responder.forward(&message, &conn, reply, ReplyPath::Tcp(sender));
            let wait = deadline.min(tokio::time::Instant::now() + FORWARD_WAIT);
            match tokio::time::timeout_at(wait, receiver.recv()).await {
                Ok(Some(answer)) => dns_answer(answer),
                _ => status(StatusCode::GATEWAY_TIMEOUT),
            }
        }
        _ => status(StatusCode::BAD_REQUEST),
    }
}

/// The value of the `dns` parameter of a query string, without trailing padding.
pub fn dns_param(query: &str) -> Option<&str> {
    let value = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("dns="))?;
    // Padding, written plain or percent-encoded in any mix. The comparison runs on bytes: the
    // query may hold UTF-8, and a cut of the `&str` inside a character would panic. The three
    // bytes are ASCII when they match, so the shorter value still ends on a character boundary.
    let mut value = value;
    loop {
        if let Some(rest) = value.strip_suffix('=') {
            value = rest;
        } else if let Some(rest) = value.len().checked_sub(3)
            && value.as_bytes()[rest..].eq_ignore_ascii_case(b"%3D")
        {
            value = &value[..rest];
        } else {
            return Some(value);
        }
    }
}

/// The `dns` parameter's base64url: unpadded, as RFC 8484 section 6 writes it ([`dns_param`]
/// strips the padding some clients add); non-zero trailing bits are ignored, as RFC 4648
/// section 3.5 lets a decoder do.
const DNS_PARAM: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    NO_PAD.with_decode_allow_trailing_bits(true),
);

/// Decodes the unpadded base64url of the `dns` parameter into `out`. Returns `false` for a
/// character outside the alphabet, padding, an impossible length or a text longer than a
/// DNS message can be.
pub fn decode_base64url(text: &str, out: &mut Vec<u8>) -> bool {
    out.clear();
    text.len() <= MAX_MESSAGE_LEN.div_ceil(3) * 4 && DNS_PARAM.decode_vec(text, out).is_ok()
}

/// The freshness of an answer for `Cache-Control` (RFC 8484 section 5.1): the smallest
/// TTL of the answer and authority sections, and for an answer without an Answer record
/// (NXDOMAIN, NODATA) at most the MINIMUM of an SOA in the authority section as well; 0
/// for an answer without records, to anything but a QUERY, or one that does not parse.
pub fn max_age(answer: &[u8]) -> u32 {
    let Some(header) = wire::parse_header(answer).filter(|header| header.opcode == 0) else {
        return 0;
    };
    let Some(mut pos) = wire::questions_end(answer, header.qdcount) else {
        return 0;
    };
    let mut smallest: Option<u32> = None;
    let mut minimum: Option<u32> = None;
    for _ in 0..u32::from(header.ancount) + u32::from(header.nscount) {
        let Some(record) = wire::read_record(answer, pos) else {
            return 0;
        };
        if record.rtype != wire::TYPE_OPT {
            // RFC 2181 section 8: a TTL with the top bit set counts as zero.
            let ttl = if record.ttl > 0x7fff_ffff {
                0
            } else {
                record.ttl
            };
            smallest = Some(smallest.map_or(ttl, |current| current.min(ttl)));
        }
        // Without an Answer record every record here is in the authority section.
        // Of several SOAs the smallest MINIMUM counts.
        if header.ancount == 0
            && record.rtype == wire::TYPE_SOA
            && let Some(soa) = wire::soa_minimum(record.data(answer))
        {
            minimum = Some(minimum.map_or(soa, |current| current.min(soa)));
        }
        pos = record.end();
    }
    smallest.map_or(0, |ttl| minimum.map_or(ttl, |minimum| ttl.min(minimum)))
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    #[test]
    fn base64url_round_trips_and_refuses_junk() {
        // The example of RFC 8484 section 4.1.1.
        let mut out = Vec::new();
        assert!(decode_base64url(
            "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB",
            &mut out
        ));
        assert_eq!(&out[12..17], b"\x03www\x07");
        for len in 0..40 {
            let bytes: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 37 % 256).expect("byte"))
                .collect();
            let text = URL_SAFE_NO_PAD.encode(&bytes);
            assert!(decode_base64url(&text, &mut out), "{text}");
            assert_eq!(out, bytes);
        }
        assert!(!decode_base64url("AAA+", &mut out));
        assert!(!decode_base64url("AAAAA", &mut out));
        assert!(!decode_base64url("AA=A", &mut out));
        assert!(!decode_base64url("AA==", &mut out));
        // Padding is the parameter reader's to strip; trailing bits ("xI" carries them) pass.
        assert!(decode_base64url(
            dns_param("dns=xI%3D%3D").expect("the parameter"),
            &mut out
        ));
        assert_eq!(out, [0xc4]);
    }

    #[test]
    fn the_dns_parameter_is_found() {
        assert_eq!(dns_param("ct=x&dns=AAAB"), Some("AAAB"));
        assert_eq!(dns_param("dns=AAAB%3D%3d"), Some("AAAB"));
        assert_eq!(dns_param("dns=AAAB=%3D="), Some("AAAB"));
        assert_eq!(dns_param("dnsx=AAAB"), None);
    }

    /// A multi-byte character in the last three bytes of the parameter is data, not a
    /// place to cut: the padding check runs on bytes.
    #[test]
    fn a_multi_byte_character_at_the_end_of_the_parameter_is_refused_without_a_panic() {
        // The input the fuzz target `dns_tls_wire` found against 0.0.10.
        let query = "ct=&dnsctdnct=&dnct=x&dns=%\0\0\0\x04\0d%ABdns=d\u{3fbe}\x0e\0===";
        let param = dns_param(query).expect("the parameter");
        assert_eq!(param, "%\0\0\0\x04\0d%ABdns=d\u{3fbe}\x0e\0");
        let mut out = Vec::new();
        assert!(!decode_base64url(param, &mut out));
        let _ = max_age(query.as_bytes());
        // A client can send these: the request target may hold UTF-8 in the query.
        for value in ["AA\u{e9}12", "AA\u{1f355}", "\u{e9}%3D", "A\u{e9}%3d%3D"] {
            let query = format!("dns={value}");
            let param = dns_param(&query).expect("the parameter");
            assert!(!decode_base64url(param, &mut out), "{value}");
        }
        assert_eq!(dns_param("dns=\u{e9}%3D"), Some("\u{e9}"));
    }

    #[test]
    fn max_age_is_the_smallest_ttl() {
        let mut query = Vec::new();
        wire::write_query(&mut query, 7, "www.example.test", 1, None);
        let mut answer = query.clone();
        answer[2] |= 0x80;
        answer[7] = 2;
        for ttl in [300u32, 60] {
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            answer.extend_from_slice(&ttl.to_be_bytes());
            answer.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
        }
        assert_eq!(max_age(&answer), 60);
        assert_eq!(max_age(&query), 0);
        // The records of an UPDATE are changes, not answers with a time to live.
        let mut update = answer.clone();
        update[2] |= 5 << 3;
        assert_eq!(max_age(&update), 0);
        answer.truncate(answer.len() - 3);
        assert_eq!(max_age(&answer), 0);
    }

    /// An answer to `www.example.test` with `rcode`, an A record per TTL in `answers`, and
    /// an SOA of `(TTL, MINIMUM)` in the authority section; `short` cuts the SOA's data to
    /// four octets.
    fn answer_with(rcode: u8, answers: &[u32], soa: (u32, u32), short: bool) -> Vec<u8> {
        let mut out = Vec::new();
        wire::write_query(&mut out, 7, "www.example.test", 1, None);
        out[2] |= 0x80;
        out[3] |= rcode;
        out[7] = u8::try_from(answers.len()).expect("a count");
        out[9] = 1;
        for ttl in answers {
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
        }
        out.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
        out.extend_from_slice(&soa.0.to_be_bytes());
        if short {
            out.extend_from_slice(&[0, 4]);
            out.extend_from_slice(&soa.1.to_be_bytes());
            return out;
        }
        out.extend_from_slice(&[0, 22, 0, 0]);
        for field in [1, 3_600, 900, 1_209_600, soa.1] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out
    }

    /// RFC 8484 section 5.1: the freshness of a negative answer is at most the SOA's
    /// MINIMUM as well as its TTL; an answer with records keeps its smallest TTL.
    #[test]
    fn max_age_of_a_negative_answer_is_at_most_the_soa_minimum() {
        const NXDOMAIN: u8 = 3;
        assert_eq!(max_age(&answer_with(NXDOMAIN, &[], (3_600, 60), false)), 60);
        assert_eq!(
            max_age(&answer_with(0, &[], (3_600, 60), false)),
            60,
            "NODATA"
        );
        assert_eq!(max_age(&answer_with(NXDOMAIN, &[], (30, 60), false)), 30);
        assert_eq!(max_age(&answer_with(0, &[300], (600, 60), false)), 300);
        // An SOA too short to hold a MINIMUM bounds by its TTL alone.
        assert_eq!(
            max_age(&answer_with(NXDOMAIN, &[], (3_600, 60), true)),
            3_600
        );
        // Two SOAs in the authority section: the smallest MINIMUM counts, in either order.
        for minimums in [[60, 600], [600, 60]] {
            let mut answer = answer_with(NXDOMAIN, &[], (3_600, minimums[0]), false);
            let first = answer_with(NXDOMAIN, &[], (3_600, minimums[1]), false);
            let soa_start = first.len() - 34;
            answer.extend_from_slice(&first[soa_start..]);
            answer[9] = 2;
            assert_eq!(max_age(&answer), 60, "{minimums:?}");
        }
    }
}
