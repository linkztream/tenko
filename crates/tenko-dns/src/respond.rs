//! The query path every transport shares: parse, EDNS, cookies, the resolver, the build,
//! the metrics and the query log (plan section 2.2, ADR 0009).
//!
//! A [`Responder`] turns the octets of one query into the octets of its answer in the
//! caller's [`Scratch`], which a UDP worker owns and a TCP runtime thread keeps in a
//! thread-local, so nothing is allocated per query once the scratch exists:
//!
//! 1. A message that is no query (a runt, a response) is dropped; one that does not parse
//!    gets the header-only FORMERR of [`wire::write_formerr`].
//! 2. EDNS: a version other than 0 gets BADVERS (RFC 6891); unknown options are ignored.
//! 3. Cookies (RFC 7873, RFC 9018): with [`CookieMode::Required`], a UDP query whose client
//!    sent a cookie without a valid server cookie gets BADCOOKIE; otherwise every query with
//!    a cookie is answered with the client cookie and a fresh server cookie.
//! 4. The [`Resolver`] answers into the [`AnswerBuf`], drops the query, or hands it to the
//!    forwarder. A query for the forwarder first passes the sink's [`ForwardSink::intake`]
//!    on the query path: the recursion access list refuses it, the cache answers it into
//!    the output buffer, or it goes on ([`Reply::Forward`]: the transport passes a copy to
//!    the [`ForwardSink`]; with no sink the answer is SERVFAIL).
//! 5. The codec writes the answer within the limit of the transport (the requester's EDNS
//!    size up to the server's, 1232 unless set, 512 without EDNS, 65,535 on TCP) with the
//!    truncation rules; an answer it cannot write becomes SERVFAIL.
//! 6. With metrics on, the query is counted by transport, view and RCODE and its time from
//!    arrival to answer goes into the latency histogram, both on the worker's shard; the
//!    query log sink gets one entry without blocking. A UDP worker counts its queries in
//!    its scratch and adds them to the shared families in batches (M22): every 128
//!    queries, a second after the first query of a batch, and when its socket is idle
//!    ([`Scratch::flush_counts`]).

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tenko_core::dns::{BlockListId, ForwardRuleId, QueryTransport, ViewId};

use crate::{
    authoritative::rcode,
    codec::{AnswerBuf, Codec, CodecError, DomainCodec, Request},
    cookie::{CookieMode, CookieSecret},
    log::{NullLog, QueryLogEntry, QueryLogSink},
    metrics,
    rate::{RateDecision, ResponseKey, ResponseKind},
    resolver::{QueryContext, Resolution, Resolver},
    wire::{self, MAX_MESSAGE_LEN, SERVER_UDP_PAYLOAD},
};

/// Records an answer may hold (a TCP answer of the largest RRset and its additional data).
pub const ANSWER_RECORDS: usize = 8192;

/// Octets of owner names and record data an answer may hold.
pub const ANSWER_ARENA: usize = 192 * 1024;

/// The buffers of one worker: the parsed request, the answer and the output.
#[derive(Debug)]
pub struct Scratch {
    request: Request,
    answer: AnswerBuf,
    /// The answer's octets after [`Responder::respond`] returned [`Reply::Send`].
    pub out: Vec<u8>,
    // M22: the UDP queries counted since the last flush.
    batch: Batch,
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Scratch {
    /// Buffers with their full capacity; nothing grows after this.
    pub fn new() -> Self {
        Self {
            request: Request::default(),
            answer: AnswerBuf::with_capacity(ANSWER_RECORDS, ANSWER_ARENA),
            out: Vec::with_capacity(MAX_MESSAGE_LEN),
            batch: Batch::default(),
        }
    }

    // M22: the counts of a UDP worker go to the families in batches.

    /// Adds the UDP queries counted since the last flush to the shared metric families.
    /// A UDP worker calls it when its socket is idle, so that the counts never wait for
    /// the next query; dropping the scratch flushes too. No allocation.
    pub fn flush_counts(&mut self) {
        self.batch.flush();
    }
}

// M22: the query path's counts of one UDP worker, added to the families in batches.

/// Series of the query counter a UDP query falls into: two views by the RCODEs of
/// [`metrics::RCODES`]; for UDP, [`metrics::query_index`] numbers them from 0.
const UDP_SERIES: usize = 20;

/// The latency buckets: the bounds of [`metrics::LATENCY_BUCKETS_US`] and `+Inf`.
const UDP_BUCKETS: usize = metrics::LATENCY_BUCKETS_US.len() + 1;

/// A batch goes to the families after this many queries...
const BATCH_QUERIES: u32 = 128;

/// ...or once its first query is this old, whichever comes first.
const BATCH_AGE: Duration = Duration::from_secs(1);

/// The UDP queries a worker answered since its last flush: plain integers in the worker's
/// own scratch, so that a query costs a few increments of lines the worker just wrote
/// rather than atomic adds on the lines of two shared families (M22). The families read as
/// if every query had been counted on its own, a batch late at most.
#[derive(Debug, Default)]
struct Batch {
    queries: [u32; UDP_SERIES],
    buckets: [u32; UDP_BUCKETS],
    sum: u64,
    pending: u32,
    since: Option<Instant>,
}

impl Batch {
    /// Counts one UDP query that arrived at `now`, flushing first when the batch is due.
    #[inline]
    fn count(&mut self, named: bool, rcode: u16, micros: u64, now: Instant) {
        if self.pending >= BATCH_QUERIES
            || self
                .since
                .is_some_and(|since| now.saturating_duration_since(since) >= BATCH_AGE)
        {
            self.flush();
        }
        let series = usize::from(metrics::query_index(QueryTransport::Udp, named, rcode));
        let bucket = metrics::QUERY_LATENCY.bucket_of(micros);
        if let (Some(queries), Some(count)) =
            (self.queries.get_mut(series), self.buckets.get_mut(bucket))
        {
            *queries += 1;
            *count += 1;
            self.sum = self.sum.wrapping_add(micros);
            self.pending += 1;
            self.since.get_or_insert(now);
        }
    }

    /// Adds the counts to the families and starts a new batch.
    fn flush(&mut self) {
        if self.pending == 0 {
            return;
        }
        for (series, queries) in (0_u16..).zip(self.queries.iter_mut()) {
            if *queries > 0 {
                metrics::QUERY_COUNTER.add(series, u64::from(*queries));
                *queries = 0;
            }
        }
        let mut counts = [0_u64; UDP_BUCKETS];
        for (total, count) in counts.iter_mut().zip(self.buckets.iter_mut()) {
            *total = u64::from(*count);
            *count = 0;
        }
        metrics::QUERY_LATENCY.merge(metrics::proto_index(QueryTransport::Udp), &counts, self.sum);
        self.sum = 0;
        self.pending = 0;
        self.since = None;
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Where a query came from.
#[derive(Debug, Clone, Copy)]
pub struct Conn {
    /// The client's address and port.
    pub client: SocketAddr,
    /// The local address the query arrived on.
    pub local: SocketAddr,
    /// The transport.
    pub transport: QueryTransport,
}

/// The wall clock as a worker reads it: once a second, not per query.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    at: Instant,
    unix_micros: u64,
    /// Seconds since 1970 (the cookie timestamps).
    pub unix_secs: u64,
    /// The minute of the day in UTC (the time test of the views).
    pub minute_of_day: u16,
}

impl Default for Clock {
    fn default() -> Self {
        Self::now()
    }
}

impl Clock {
    /// Reads the clocks.
    pub fn now() -> Self {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let unix_secs = since.as_secs();
        Self {
            at: Instant::now(),
            unix_micros: u64::try_from(since.as_micros()).unwrap_or(u64::MAX),
            unix_secs,
            minute_of_day: u16::try_from((unix_secs % 86_400) / 60).unwrap_or(0),
        }
    }

    /// Reads the clocks again when a second has passed since the last read.
    pub fn refresh(&mut self, now: Instant) {
        if now.duration_since(self.at).as_secs() >= 1 {
            *self = Self::now();
        }
    }

    /// Microseconds since 1970 at `instant` (for the query log).
    pub fn micros_at(&self, instant: Instant) -> u64 {
        let since = instant.saturating_duration_since(self.at).as_micros();
        self.unix_micros
            .saturating_add(u64::try_from(since).unwrap_or(u64::MAX))
    }
}

/// What to do with a query after [`Responder::respond`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Send [`Scratch::out`].
    Send,
    /// Send nothing.
    Drop,
    /// Hand the query to [`Responder::forward`] with the transport's reply path.
    Forward {
        /// The view that matched.
        view: Option<ViewId>,
        /// The forwarding rule; `None` for the default forwarder.
        rule: Option<ForwardRuleId>,
    },
}

/// How the answer to a forwarded query reaches its client.
#[derive(Debug, Clone)]
pub enum ReplyPath {
    /// From the worker's UDP socket to the client's address.
    Udp(Arc<std::net::UdpSocket>),
    /// Into the client's TCP connection (the octets of one message, without the length).
    Tcp(tokio::sync::mpsc::Sender<Vec<u8>>),
}

/// Answers [`ReplyPath::deliver`] did not hand over: a UDP send that failed, or a stream
/// connection whose channel was full or closed.
static REPLIES_DROPPED: AtomicU64 = AtomicU64::new(0);

/// How many answers [`ReplyPath::deliver`] dropped since the process started.
pub fn replies_dropped() -> u64 {
    REPLIES_DROPPED.load(Ordering::Relaxed)
}

impl ReplyPath {
    /// Hands an answer to the client without waiting: a UDP answer is sent from the
    /// worker's socket to `client`; a stream answer is put into the connection's channel
    /// when the channel has room and the connection is open. An answer not handed over is
    /// dropped and counted ([`replies_dropped`]). The caller never waits on a client's
    /// connection, so a client that stops reading holds nothing but its own connection.
    /// Returns whether the answer was handed over.
    pub fn deliver(&self, client: SocketAddr, message: Vec<u8>) -> bool {
        self.try_deliver(client, message).is_ok()
    }

    /// [`ReplyPath::deliver`] with the reason an answer was not handed over: the error of
    /// the UDP send, `WouldBlock` for a full stream channel, `BrokenPipe` for a closed one.
    ///
    /// # Errors
    ///
    /// The answer was dropped (and counted).
    pub fn try_deliver(&self, client: SocketAddr, message: Vec<u8>) -> io::Result<()> {
        let handed = match self {
            ReplyPath::Udp(socket) => socket.send_to(&message, client).map(drop),
            ReplyPath::Tcp(sender) => sender.try_send(message).map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    io::ErrorKind::BrokenPipe.into()
                }
            }),
        };
        if handed.is_err() {
            REPLIES_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        handed
    }
}

/// A query handed to the forwarder.
#[derive(Debug, Clone)]
pub struct ForwardQuery {
    /// The query's octets.
    pub message: Vec<u8>,
    /// The client.
    pub client: SocketAddr,
    /// The transport it came on.
    pub transport: QueryTransport,
    /// The view that matched.
    pub view: Option<ViewId>,
    /// The rule; `None` for the default forwarder.
    pub rule: Option<ForwardRuleId>,
    /// The cookie option of the answer (the client cookie and a fresh server cookie), when
    /// the client sent a cookie and cookies are on.
    pub cookie: Option<[u8; 24]>,
    /// Where the answer goes.
    pub reply: ReplyPath,
}

/// A query the resolver sends to the forwarder, as [`ForwardSink::intake`] sees it on the
/// query path.
#[derive(Debug, Clone, Copy)]
pub struct IntakeQuery<'a> {
    /// The query's octets.
    pub message: &'a [u8],
    /// The parsed query.
    pub request: &'a Request,
    /// The client.
    pub client: SocketAddr,
    /// The transport.
    pub transport: QueryTransport,
    /// The view that matched.
    pub view: Option<ViewId>,
    /// The forwarding rule; `None` for the default forwarder.
    pub rule: Option<ForwardRuleId>,
    /// The largest answer the client takes.
    pub max_len: usize,
    /// The server's EDNS UDP size, for the OPT record of an answer.
    pub udp_size: u16,
    /// The cookie option of the answer, when the client sent a cookie.
    pub cookie: Option<[u8; 24]>,
    /// When the query arrived.
    pub now: Instant,
}

/// What the forwarder decided on the query path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intake {
    /// Hand the query over ([`ForwardSink::submit`]).
    Forward,
    /// Answer REFUSED with this extended error (RFC 8914): recursion is not allowed for the
    /// client, or no upstream covers the name.
    Refuse {
        /// The extended error code.
        ede: u16,
    },
    /// The answer is in the output buffer (from the cache).
    Answered {
        /// Its RCODE.
        rcode: u16,
        /// WP10.2: the entry's security state, for the query log (none when unvalidated).
        validation: Option<tenko_core::dns::SecurityState>,
    },
    // WP10.3: an answer the denial cache synthesized (RFC 8198, RFC 8020).
    /// The answer is in the output buffer, synthesized from the denial cache.
    Synthesized {
        /// Its RCODE.
        rcode: u16,
        /// The security state of the records it came from.
        validation: Option<tenko_core::dns::SecurityState>,
    },
}

/// The forwarder's intake (WP4.3, WP5.1): it runs the upstream exchange off the query path
/// and answers the client through the reply path. `submit` must not block; `intake` runs
/// on the query path and must not allocate or block.
pub trait ForwardSink: Send + Sync {
    /// Takes one query.
    fn submit(&self, query: ForwardQuery);

    /// Decides on a query before it is copied: refuse it, answer it into `out` (cleared by
    /// the sink when it writes), or forward it. The default forwards every query.
    fn intake(&self, query: &IntakeQuery<'_>, out: &mut Vec<u8>) -> Intake {
        let _ = (query, out);
        Intake::Forward
    }
}

/// The query path of every transport.
pub struct Responder<R> {
    codec: DomainCodec,
    resolver: R,
    cookies: CookieSecret,
    cookie_mode: CookieMode,
    log: Arc<dyn QueryLogSink>,
    log_on: bool,
    forward: Option<Arc<dyn ForwardSink>>,
    metrics: bool,
    udp_size: u16,
    // WP6.1: zone transfers, NOTIFY and signed SOA queries.
    transfers: Option<Arc<dyn crate::xfr::TransferSink>>,
    // WP6.2: dynamic updates.
    updates: Option<Arc<dyn crate::update::UpdateSink>>,
}

impl<R> std::fmt::Debug for Responder<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("cookie_mode", &self.cookie_mode)
            .field("log", &self.log_on)
            .field("forward", &self.forward.is_some())
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

impl<R: Resolver> Responder<R> {
    /// A responder with cookies on, no query log, no forwarder and metrics on.
    pub fn new(resolver: R, cookies: CookieSecret) -> Self {
        Self {
            codec: DomainCodec::new(),
            resolver,
            cookies,
            cookie_mode: CookieMode::On,
            log: Arc::new(NullLog),
            log_on: false,
            forward: None,
            metrics: true,
            udp_size: SERVER_UDP_PAYLOAD,
            transfers: None,
            updates: None,
        }
    }

    /// The same responder with another EDNS UDP size (`edns.udp_size`), clamped to 512 to
    /// 4096: the largest UDP answer and the size the OPT record advertises.
    #[must_use]
    pub fn with_udp_size(mut self, size: u16) -> Self {
        self.udp_size = size.clamp(512, 4096);
        self
    }

    /// The same responder with another cookie mode.
    #[must_use]
    pub fn with_cookie_mode(mut self, mode: CookieMode) -> Self {
        self.cookie_mode = mode;
        self
    }

    /// The same responder with a query log.
    #[must_use]
    pub fn with_log(mut self, log: Arc<dyn QueryLogSink>) -> Self {
        self.log = log;
        self.log_on = true;
        self
    }

    /// The same responder with a forwarder.
    #[must_use]
    pub fn with_forwarder(mut self, forward: Arc<dyn ForwardSink>) -> Self {
        self.forward = Some(forward);
        self
    }

    /// The same responder with the metrics on or off (M22). The families are sealed when
    /// they are on.
    #[must_use]
    pub fn with_metrics(mut self, on: bool) -> Self {
        if on {
            metrics::seal();
        }
        self.metrics = on;
        self
    }

    // WP6.1: the transfer path.
    /// The same responder with the transfer path: AXFR, IXFR, NOTIFY and signed SOA
    /// queries go to it instead of the resolver (`crate::xfr::classify`).
    #[must_use]
    pub fn with_transfers(mut self, transfers: Arc<dyn crate::xfr::TransferSink>) -> Self {
        self.transfers = Some(transfers);
        self
    }

    // WP6.2: the update path.
    /// The same responder with the update path: an UPDATE (opcode 5) goes to it off the
    /// query path ([`Reply::Forward`], then [`Responder::forward`]) instead of the
    /// resolver, which answers NOTIMP without one.
    #[must_use]
    pub fn with_updates(mut self, updates: Arc<dyn crate::update::UpdateSink>) -> Self {
        self.updates = Some(updates);
        self
    }

    /// The transfer path, for the stream transports: the message's answer as a stream of
    /// messages when the path takes it.
    pub fn transfer_stream(
        &self,
        message: &[u8],
        conn: &Conn,
        tls: bool,
    ) -> Option<tokio::sync::mpsc::Receiver<Vec<u8>>> {
        let transfers = self.transfers.as_ref()?;
        crate::xfr::classify(message)?;
        Some(Arc::clone(transfers).stream(message.to_vec(), *conn, tls))
    }

    /// The resolver.
    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    /// The cookie secret.
    pub fn cookies(&self) -> &CookieSecret {
        &self.cookies
    }

    /// Answers one query; see the module documentation for the steps.
    #[allow(
        clippy::too_many_lines,
        reason = "one query from parse to answer reads better whole"
    )]
    pub fn respond(
        &self,
        message: &[u8],
        conn: &Conn,
        clock: &Clock,
        now: Instant,
        scratch: &mut Scratch,
    ) -> Reply {
        let Scratch {
            request,
            answer,
            out,
            batch,
        } = scratch;
        // WP6.2: an UPDATE leaves the query path; the path answers it through the reply
        // path of the transport. Over UDP it first passes the admission every query
        // passes (DNS-07, DNS-17): the parse, the cookie where the profile requires one,
        // and the rate limiter, in the sender's own update bucket.
        if self.updates.is_some() && crate::update::message::is_update(message) {
            let forward = Reply::Forward {
                view: None,
                rule: None,
            };
            if conn.transport != QueryTransport::Udp {
                return forward;
            }
            let query = match self.codec.parse(message, request) {
                Ok(query) => query,
                Err(CodecError::NotAQuery) => return Reply::Drop,
                Err(_) => {
                    if !wire::write_formerr(message, out) {
                        return Reply::Drop;
                    }
                    self.finish(
                        batch,
                        conn,
                        None,
                        None,
                        rcode::FORMERR,
                        None,
                        false,
                        None,
                        false,
                        clock,
                        now,
                    );
                    return Reply::Send;
                }
            };
            let max_len = request.udp_len(self.udp_size).min(message.len());
            return self.admit_off_path(
                conn, clock, now, request, &query, max_len, answer, out, batch,
            );
        }
        // WP6.1: NOTIFY, IXFR (the SOA only) and signed SOA queries over UDP.
        if conn.transport == QueryTransport::Udp
            && let Some(transfers) = &self.transfers
            && crate::xfr::classify(message).is_some()
        {
            return if transfers.datagram(message, conn, out) {
                Reply::Send
            } else {
                Reply::Drop
            };
        }
        let query = match self.codec.parse(message, request) {
            Ok(query) => query,
            Err(CodecError::NotAQuery) => return Reply::Drop,
            Err(_) => {
                if !wire::write_formerr(message, out) {
                    return Reply::Drop;
                }
                // dns-visibility: no list blocked it.
                self.finish(
                    batch,
                    conn,
                    None,
                    None,
                    rcode::FORMERR,
                    None,
                    false,
                    None,
                    false,
                    clock,
                    now,
                );
                return Reply::Send;
            }
        };
        // WP13.2: a TKEY query (GSS-TSIG, RFC 3645) leaves the query path for the update
        // path, which negotiates off the worker: one compare of the question type for
        // every other query. Over UDP it first passes the admission an UPDATE passes.
        if request.qtype == crate::tkey::wire::TYPE_TKEY
            && request.opcode == 0
            && self.updates.is_some()
        {
            if conn.transport != QueryTransport::Udp {
                return Reply::Forward {
                    view: None,
                    rule: None,
                };
            }
            let max_len = request.udp_len(self.udp_size);
            return self.admit_off_path(
                conn, clock, now, request, &query, max_len, answer, out, batch,
            );
        }
        // WP13.2: end.
        answer.clear();
        answer.udp_payload = self.udp_size;
        let max_len = match conn.transport {
            QueryTransport::Udp => request.udp_len(self.udp_size),
            _ => MAX_MESSAGE_LEN,
        };
        let client = conn.client.ip();
        let cookie = match self.cookie_mode {
            CookieMode::Off => None,
            _ => request.edns.and_then(|edns| edns.cookie),
        };
        let mut view = None;
        if request.edns.is_some_and(|edns| edns.version != 0) {
            answer.rcode = rcode::BADVERS;
        } else if let Some(cookie) = &cookie
            && self.cookie_mode == CookieMode::Required
            && conn.transport == QueryTransport::Udp
            && !self.cookies.verify(cookie, client, clock.unix_secs)
        {
            answer.rcode = rcode::BADCOOKIE;
        } else {
            let context = QueryContext {
                request,
                client: conn.client,
                local: conn.local,
                transport: conn.transport,
                minute_of_day: clock.minute_of_day,
                now,
            };
            match self.resolver.resolve(&context, answer) {
                Resolution::Answered { view: matched } => view = matched,
                Resolution::Drop => return Reply::Drop,
                Resolution::Forward {
                    view: matched,
                    rule,
                } => {
                    view = matched;
                    let Some(sink) = &self.forward else {
                        answer.clear();
                        answer.rcode = rcode::SERVFAIL;
                        return self.build(
                            batch,
                            conn,
                            request,
                            view,
                            &query,
                            max_len,
                            cookie.as_ref(),
                            clock,
                            now,
                            answer,
                            out,
                        );
                    };
                    let intake = IntakeQuery {
                        message,
                        request,
                        client: conn.client,
                        transport: conn.transport,
                        view,
                        rule,
                        max_len,
                        udp_size: self.udp_size,
                        cookie: cookie.as_ref().map(|cookie| {
                            self.cookies.answer_option(cookie, client, clock.unix_secs)
                        }),
                        now,
                    };
                    match sink.intake(&intake, out) {
                        Intake::Forward => return Reply::Forward { view, rule },
                        Intake::Answered { rcode, validation } => {
                            // dns-visibility: the cache answered; no list blocked it.
                            self.finish(
                                batch,
                                conn,
                                Some(request),
                                view,
                                rcode,
                                None,
                                true,
                                validation,
                                false,
                                clock,
                                now,
                            );
                            return Reply::Send;
                        }
                        // WP10.3: logged with the resolution `denial`.
                        Intake::Synthesized { rcode, validation } => {
                            self.finish(
                                batch,
                                conn,
                                Some(request),
                                view,
                                rcode,
                                None,
                                true,
                                validation,
                                true,
                                clock,
                                now,
                            );
                            return Reply::Send;
                        }
                        Intake::Refuse { ede } => {
                            let recursion = answer.recursion_available;
                            answer.clear();
                            answer.recursion_available = recursion;
                            answer.rcode = rcode::REFUSED;
                            let _ = answer.set_extended_error(ede, "");
                        }
                    }
                }
            }
        }
        self.build(
            batch,
            conn,
            request,
            view,
            &query,
            max_len,
            cookie.as_ref(),
            clock,
            now,
            answer,
            out,
        )
    }

    /// Writes the answer in `answer` (with the cookie) into `out`, counts and logs it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one query the build needs"
    )]
    fn build(
        &self,
        batch: &mut Batch,
        conn: &Conn,
        request: &Request,
        view: Option<ViewId>,
        query: &<DomainCodec as Codec>::Query<'_>,
        max_len: usize,
        cookie: Option<&crate::codec::Cookie>,
        clock: &Clock,
        now: Instant,
        answer: &mut AnswerBuf,
        out: &mut Vec<u8>,
    ) -> Reply {
        let client = conn.client.ip();
        if let Some(cookie) = cookie {
            let option = self.cookies.answer_option(cookie, client, clock.unix_secs);
            let _ = answer.set_cookie(&option);
        }
        if self
            .codec
            .build(query, request, answer, max_len, out)
            .is_err()
        {
            answer.clear();
            // An UPDATE over UDP gets the empty TC answer and retries over TCP. For a literal
            // zone name it fits the update's length: the header and zone are copied from the
            // update, and the bare OPT (11 octets) comes only where the update carried an OPT,
            // which is at least 11 octets. Otherwise the `max_len` check drops the packet.
            if request.opcode == crate::update::message::OPCODE_UPDATE {
                answer.truncated = true;
            } else {
                answer.rcode = rcode::SERVFAIL;
            }
            if self
                .codec
                .build(query, request, answer, max_len, out)
                .is_err()
            {
                return Reply::Drop;
            }
        }
        // dns-visibility: the list that blocked the query, for the query log.
        self.finish(
            batch,
            conn,
            Some(request),
            view,
            answer.rcode,
            answer.blocked,
            false,
            None,
            false,
            clock,
            now,
        );
        Reply::Send
    }

    // WP13.2: shared by an UPDATE and a TKEY query over UDP.
    /// The admission of a UDP message that leaves the query path (an UPDATE, a TKEY
    /// query): BADVERS, the cookie where the profile requires one, the rate limiter; it
    /// goes on ([`Reply::Forward`]) or is answered here like any query, in at most
    /// `max_len` octets. An UPDATE passes its own length: no answer from here is larger than
    /// the update (DNS-17, no amplification); one that would be (BADCOOKIE or BADVERS with
    /// their options, the slip with a cookie) becomes the empty TC answer of [`Self::build`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one query the admission reads and writes"
    )]
    fn admit_off_path(
        &self,
        conn: &Conn,
        clock: &Clock,
        now: Instant,
        request: &Request,
        query: &<DomainCodec as Codec>::Query<'_>,
        max_len: usize,
        answer: &mut AnswerBuf,
        out: &mut Vec<u8>,
        batch: &mut Batch,
    ) -> Reply {
        answer.clear();
        answer.udp_payload = self.udp_size;
        let client = conn.client.ip();
        let cookie = match self.cookie_mode {
            CookieMode::Off => None,
            _ => request.edns.and_then(|edns| edns.cookie),
        };
        if request.edns.is_some_and(|edns| edns.version != 0) {
            answer.rcode = rcode::BADVERS;
        } else if let Some(cookie) = &cookie
            && self.cookie_mode == CookieMode::Required
            && !self.cookies.verify(cookie, client, clock.unix_secs)
        {
            answer.rcode = rcode::BADCOOKIE;
        } else {
            // An UPDATE counts in its sender's own bucket, a TKEY query as an error.
            let key = ResponseKey {
                kind: if request.opcode == crate::update::message::OPCODE_UPDATE {
                    ResponseKind::Update
                } else {
                    ResponseKind::Error
                },
                name: &[0],
                qtype: 0,
                udp: conn.transport == QueryTransport::Udp,
                signed: request.tsig.is_some(),
            };
            match self.resolver.admit(conn.client, &key, now) {
                RateDecision::Send => {
                    return Reply::Forward {
                        view: None,
                        rule: None,
                    };
                }
                RateDecision::Drop => return Reply::Drop,
                RateDecision::Slip => answer.truncated = true,
            }
        }
        self.build(
            batch,
            conn,
            request,
            None,
            query,
            max_len,
            cookie.as_ref(),
            clock,
            now,
            answer,
            out,
        )
    }
    // WP13.2: end.

    /// Hands a query the resolver sent to the forwarder (after [`Reply::Forward`]).
    /// Allocates the copy of the query: the forwarder runs off the query path. The cookie
    /// option of the answer is computed here, from the query's client cookie.
    pub fn forward(&self, message: &[u8], conn: &Conn, reply: Reply, path: ReplyPath) {
        // WP6.2: an UPDATE goes to the update path, which copies it only once it has a
        // place for it.
        // WP13.2: so does a TKEY query.
        if let Some(updates) = &self.updates
            && (crate::update::message::is_update(message) || crate::tkey::wire::is_tkey(message))
        {
            updates.submit(message, conn, path);
            return;
        }
        if let (Some(sink), Reply::Forward { view, rule }) = (&self.forward, reply) {
            let cookie = if self.cookie_mode == CookieMode::Off {
                None
            } else {
                let mut request = Request::default();
                self.codec
                    .parse(message, &mut request)
                    .ok()
                    .and_then(|_| request.edns.and_then(|edns| edns.cookie))
                    .map(|cookie| {
                        let unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        self.cookies.answer_option(&cookie, conn.client.ip(), unix)
                    })
            };
            sink.submit(ForwardQuery {
                message: message.to_vec(),
                client: conn.client,
                transport: conn.transport,
                view,
                rule,
                cookie,
                reply: path,
            });
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one query the count needs"
    )]
    fn finish(
        &self,
        batch: &mut Batch,
        conn: &Conn,
        request: Option<&Request>,
        view: Option<ViewId>,
        rcode: u16,
        // dns-visibility: the list that blocked the query.
        blocked: Option<BlockListId>,
        cached: bool,
        // WP10.2: a cache hit's security state.
        validation: Option<tenko_core::dns::SecurityState>,
        // WP10.3: the denial cache synthesized the answer.
        denial: bool,
        clock: &Clock,
        now: Instant,
    ) {
        if !self.metrics && !self.log_on {
            return;
        }
        let micros = u64::try_from(now.elapsed().as_micros()).unwrap_or(u64::MAX);
        if self.metrics {
            // M22: a UDP worker counts in its scratch and flushes in batches; the other
            // transports (tokio threads, a scratch per thread) count on the families.
            if conn.transport == QueryTransport::Udp {
                batch.count(view.is_some(), rcode, micros, now);
            } else {
                metrics::QUERY_COUNTER.inc(metrics::query_index(
                    conn.transport,
                    view.is_some(),
                    rcode,
                ));
                metrics::QUERY_LATENCY.observe(metrics::proto_index(conn.transport), micros);
            }
        }
        if self.log_on {
            self.log.record(&QueryLogEntry {
                at_micros: clock.micros_at(now),
                client: conn.client.ip(),
                transport: conn.transport,
                qname: request.map_or(&[0][..], |request| request.qname.as_wire()),
                qtype: request.map_or(0, |request| request.qtype),
                rcode,
                view,
                // dns-visibility: the list that blocked the query.
                blocked,
                cached,
                duration_micros: u32::try_from(micros).unwrap_or(u32::MAX),
                // WP10.1: how the worker found the answer.
                resolution: Some(if blocked.is_some() {
                    crate::log::Resolution::Policy
                } else if denial {
                    crate::log::Resolution::Denial
                } else if cached {
                    crate::log::Resolution::Cache
                } else if rcode == crate::authoritative::rcode::REFUSED {
                    crate::log::Resolution::Refused
                } else {
                    crate::log::Resolution::Zone
                }),
                subqueries: 0,
                validation,
                ede: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::Revision;

    use super::*;
    use crate::{
        authoritative::Authoritative,
        catalog::{Catalog, CatalogHandle},
        feed::DnsData,
    };

    /// `example.test` A, no EDNS, no cookie.
    fn query() -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        message
    }

    /// The queries counted on the families for a transport, over its 20 series.
    fn counted(transport: QueryTransport) -> u64 {
        let first = metrics::query_index(transport, false, 0);
        (first..first + 20)
            .map(|series| metrics::QUERY_COUNTER.get(series))
            .sum()
    }

    fn timed(transport: QueryTransport) -> u64 {
        metrics::QUERY_LATENCY
            .get(metrics::proto_index(transport))
            .count()
    }

    #[test]
    fn udp_counts_reach_the_families_in_batches() {
        let catalog = CatalogHandle::new(Catalog::build(&DnsData::at(Revision(1))));
        let responder = Responder::new(
            Authoritative::new(catalog),
            CookieSecret::with_secret([5; 16]),
        )
        .with_metrics(true);
        let message = query();
        let clock = Clock::now();
        let conn = |transport| Conn {
            client: "192.0.2.77:40000".parse().expect("client"),
            local: "192.0.2.53:53".parse().expect("local"),
            transport,
        };
        let udp = conn(QueryTransport::Udp);
        let mut scratch = Scratch::new();
        let (before, timed_before) = (counted(QueryTransport::Udp), timed(QueryTransport::Udp));
        let now = Instant::now();
        let ask = |at: Instant, scratch: &mut Scratch| {
            assert_eq!(
                responder.respond(&message, &udp, &clock, at, scratch),
                Reply::Send
            );
        };
        for _ in 0..BATCH_QUERIES {
            ask(now, &mut scratch);
        }
        assert_eq!(counted(QueryTransport::Udp), before, "a batch waits");
        ask(now, &mut scratch);
        assert_eq!(
            counted(QueryTransport::Udp),
            before + 128,
            "a full batch goes"
        );
        assert_eq!(timed(QueryTransport::Udp), timed_before + 128);
        scratch.flush_counts();
        assert_eq!(counted(QueryTransport::Udp), before + 129, "an idle flush");
        ask(now, &mut scratch);
        ask(now + BATCH_AGE, &mut scratch);
        assert_eq!(
            counted(QueryTransport::Udp),
            before + 130,
            "an old batch goes"
        );
        drop(scratch);
        assert_eq!(
            counted(QueryTransport::Udp),
            before + 131,
            "a dropped scratch"
        );
        assert_eq!(timed(QueryTransport::Udp), timed_before + 131);

        // The other transports count on the families at once.
        let tcp_before = counted(QueryTransport::Tcp);
        let mut scratch = Scratch::new();
        let reply = responder.respond(
            &message,
            &conn(QueryTransport::Tcp),
            &clock,
            Instant::now(),
            &mut scratch,
        );
        assert_eq!(reply, Reply::Send);
        assert_eq!(counted(QueryTransport::Tcp), tcp_before + 1);
    }

    /// An UPDATE over UDP passes what a query passes before it leaves the query path
    /// (DNS-07, DNS-17): a cookie the profile requires, the rate limiter's decision in the
    /// sender's own update bucket, and the parse; over a stream it goes to the update path
    /// as it is.
    #[test]
    #[allow(clippy::too_many_lines, reason = "one admission, step by step")]
    fn a_udp_update_passes_the_cookie_check_and_the_rate_limiter() {
        struct Sink;
        impl crate::update::UpdateSink for Sink {
            fn submit(&self, _: &[u8], _: &Conn, _: ReplyPath) {}
        }
        /// A resolver whose rate limiter says what the test sets, and keeps the kind it
        /// was asked about.
        type Said = (RateDecision, Option<(ResponseKind, bool)>);
        struct Gate(Arc<std::sync::Mutex<Said>>);
        impl Resolver for Gate {
            fn resolve(&self, _: &QueryContext<'_>, answer: &mut AnswerBuf) -> Resolution {
                answer.rcode = rcode::NOTIMP;
                Resolution::Answered { view: None }
            }
            fn admit(&self, _: SocketAddr, key: &ResponseKey<'_>, _: Instant) -> RateDecision {
                let mut said = self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                said.1 = Some((key.kind, key.signed));
                said.0
            }
        }
        let decision = Arc::new(std::sync::Mutex::new((RateDecision::Send, None)));
        let decide = |next| {
            decision
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0 = next;
        };
        let kind = || {
            decision
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .1
        };
        let responder = Responder::new(
            Gate(Arc::clone(&decision)),
            CookieSecret::with_secret([5; 16]),
        )
        .with_cookie_mode(CookieMode::Required)
        .with_updates(Arc::new(Sink))
        .with_metrics(false);
        // An update that deletes one RRset, and an empty one.
        let mut delete = Vec::new();
        crate::update::message::push_record(
            &mut delete,
            b"\x03www\x07example\x04test\x00",
            1,
            crate::update::message::CLASS_ANY,
            0,
            &[],
        );
        let (mut update, mut empty) = (Vec::new(), Vec::new());
        crate::update::message::write_request(
            &mut update,
            0x2136,
            b"\x07example\x04test\x00",
            (0, &[]),
            (1, &delete),
        );
        crate::update::message::write_request(
            &mut empty,
            0x2136,
            b"\x07example\x04test\x00",
            (0, &[]),
            (0, &[]),
        );
        let conn = |transport| Conn {
            client: "192.0.2.77:40000".parse().expect("client"),
            local: "192.0.2.53:53".parse().expect("local"),
            transport,
        };
        let udp = conn(QueryTransport::Udp);
        let clock = Clock::now();
        let mut scratch = Scratch::new();
        let forward = Reply::Forward {
            view: None,
            rule: None,
        };
        let ask = |message: &[u8], conn: &Conn, scratch: &mut Scratch| {
            responder.respond(message, conn, &clock, Instant::now(), scratch)
        };

        // Without a cookie, admitted: it leaves the query path as before.
        assert_eq!(ask(&update, &udp, &mut scratch), forward);
        assert_eq!(
            kind(),
            Some((ResponseKind::Update, false)),
            "the sender's own bucket, unsigned"
        );

        // A client cookie without a valid server cookie: BADCOOKIE with a fresh cookie, as
        // for a query; the update path never sees the message.
        let cookie = |message: &[u8]| {
            let mut with_cookie = message.to_vec();
            with_cookie[11] = 1;
            with_cookie.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8]);
            with_cookie.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            with_cookie
        };
        let with_cookie = cookie(&update);
        assert_eq!(ask(&with_cookie, &udp, &mut scratch), Reply::Send);
        assert!(scratch.out.len() <= with_cookie.len());
        let header = wire::parse_header(&scratch.out).expect("header");
        assert_eq!(
            (
                header.id,
                header.qr,
                header.opcode,
                u16::from(header.rcode),
                header.arcount
            ),
            (0x2136, true, 5, rcode::BADCOOKIE & 0x0f, 1)
        );
        // No answer of the admission is larger than its update (DNS-17, no amplification):
        // to an empty update the BADCOOKIE with its server cookie would be, so it is the
        // empty TC answer of the header, the zone and a bare OPT record; the client sends
        // the update again over TCP.
        let empty_cookie = cookie(&empty);
        assert_eq!(ask(&empty_cookie, &udp, &mut scratch), Reply::Send);
        assert!(
            scratch.out.len() <= empty_cookie.len(),
            "{} > {}",
            scratch.out.len(),
            empty_cookie.len()
        );
        let header = wire::parse_header(&scratch.out).expect("header");
        assert_eq!(
            (header.tc, header.rcode, header.ancount, header.arcount),
            (true, 0, 0, 1),
            "the empty TC answer, not SERVFAIL"
        );
        // Over a stream the cookie is not required: forwarded as it is.
        assert_eq!(
            ask(&with_cookie, &conn(QueryTransport::Tcp), &mut scratch),
            forward
        );

        // The rate limiter's slip is an empty truncated answer, its drop is silence.
        decide(RateDecision::Slip);
        assert_eq!(ask(&update, &udp, &mut scratch), Reply::Send);
        let header = wire::parse_header(&scratch.out).expect("header");
        assert!(header.tc && header.rcode == 0 && header.ancount == 0);
        decide(RateDecision::Drop);
        assert_eq!(ask(&update, &udp, &mut scratch), Reply::Drop);
        assert_eq!(
            ask(&update, &conn(QueryTransport::Tcp), &mut scratch),
            forward,
            "the response rate limiter applies to UDP"
        );
        decide(RateDecision::Send);

        // A message that does not parse gets the header-only FORMERR of a query.
        let mut two_zones = update.clone();
        two_zones[5] = 2;
        assert_eq!(ask(&two_zones, &udp, &mut scratch), Reply::Send);
        assert_eq!(scratch.out.len(), wire::HEADER_LEN);
        assert_eq!(
            wire::parse_header(&scratch.out).expect("header").rcode,
            1,
            "FORMERR"
        );
    }

    /// DNS-28 (WP13.2): a TKEY query leaves the query path for the update path after the
    /// admission an UPDATE passes over UDP (the rate limiter's drop holds it back); over a
    /// stream it goes as it is; `forward` hands it to the update sink. Without an update
    /// path it stays with the resolver, as does every other query.
    #[test]
    fn dns_28_a_tkey_query_goes_to_the_update_path_after_the_admission() {
        #[derive(Default)]
        struct Sink(std::sync::Mutex<Vec<Vec<u8>>>);
        impl crate::update::UpdateSink for Sink {
            fn submit(&self, message: &[u8], _: &Conn, _: ReplyPath) {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(message.to_vec());
            }
        }
        struct Gate(Arc<std::sync::Mutex<RateDecision>>);
        impl Resolver for Gate {
            fn resolve(&self, _: &QueryContext<'_>, answer: &mut AnswerBuf) -> Resolution {
                answer.rcode = rcode::NOTIMP;
                Resolution::Answered { view: None }
            }
            fn admit(&self, _: SocketAddr, key: &ResponseKey<'_>, _: Instant) -> RateDecision {
                assert_eq!(key.kind, ResponseKind::Error, "a TKEY query is an error");
                *self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }
        }
        let decision = Arc::new(std::sync::Mutex::new(RateDecision::Send));
        let sink = Arc::new(Sink::default());
        let responder = Responder::new(
            Gate(Arc::clone(&decision)),
            CookieSecret::with_secret([5; 16]),
        )
        .with_updates(Arc::clone(&sink) as Arc<dyn crate::update::UpdateSink>)
        .with_metrics(false);
        let plain = Responder::new(
            Gate(Arc::clone(&decision)),
            CookieSecret::with_secret([5; 16]),
        )
        .with_metrics(false);
        let mut tkey = Vec::new();
        crate::tkey::wire::write_query(
            &mut tkey,
            7,
            b"\x04ctx1\x07example\x04test\x00",
            crate::tsig::GSS_TSIG,
            crate::tkey::wire::mode::GSSAPI,
            b"token",
            0,
        );
        let conn = |transport| Conn {
            client: "192.0.2.77:40000".parse().expect("client"),
            local: "192.0.2.53:53".parse().expect("local"),
            transport,
        };
        let udp = conn(QueryTransport::Udp);
        let tcp = conn(QueryTransport::Tcp);
        let clock = Clock::now();
        let mut scratch = Scratch::new();
        let forward = Reply::Forward {
            view: None,
            rule: None,
        };
        let ask = |responder: &Responder<Gate>, message: &[u8], conn: &Conn, s: &mut Scratch| {
            responder.respond(message, conn, &clock, Instant::now(), s)
        };
        assert_eq!(ask(&responder, &tkey, &udp, &mut scratch), forward);
        assert_eq!(ask(&responder, &tkey, &tcp, &mut scratch), forward);
        *decision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = RateDecision::Drop;
        assert_eq!(ask(&responder, &tkey, &udp, &mut scratch), Reply::Drop);
        *decision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = RateDecision::Send;
        // Other queries and a node without an update path stay with the resolver.
        assert_eq!(ask(&responder, &query(), &udp, &mut scratch), Reply::Send);
        assert_eq!(ask(&plain, &tkey, &udp, &mut scratch), Reply::Send);
        // The hand-off.
        let socket = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").expect("socket"));
        responder.forward(&tkey, &udp, forward, ReplyPath::Udp(socket));
        assert_eq!(
            *sink
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![tkey]
        );
    }

    #[test]
    fn every_udp_series_fits_the_batch() {
        for named in [false, true] {
            for rcode in [0, 1, 2, 3, 4, 5, 9, 16, 23, 7] {
                let series = metrics::query_index(QueryTransport::Udp, named, rcode);
                assert!(usize::from(series) < UDP_SERIES);
            }
        }
        assert_eq!(
            metrics::QUERY_LATENCY.bucket_of(u64::MAX),
            UDP_BUCKETS - 1,
            "+Inf is the last bucket"
        );
    }

    #[test]
    fn a_udp_answer_that_cannot_be_sent_is_counted_as_dropped() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let before = replies_dropped();
        // An IPv4 socket refuses an IPv6 destination on every platform, before any packet.
        let ipv6 = "[::1]:53".parse().expect("address");
        assert!(!ReplyPath::Udp(Arc::new(socket)).deliver(ipv6, vec![0; 12]));
        assert!(replies_dropped() > before);
    }
}
