//! Dynamic updates (RFC 2136, RFC 3007; WP6.2, DNS-11, TGL-09, plan sections 2.4 and 2.5).
//!
//! | Module | What |
//! |---|---|
//! | [`message`] | the UPDATE message: the parser with the format rules, the answer writer |
//! | [`policy`] | who may update: the access lists, TSIG, the profile defaults of TGL-09 |
//! | [`prereq`] | the prerequisites of section 3.2, against the index and under the commit |
//! | [`apply`] | the change set: section 3.4 with the origin rules, one write per group |
//!
//! The listeners hand an UPDATE to the path off the query path: the responder answers it
//! [`crate::respond::Reply::Forward`], and [`crate::respond::Responder::forward`] gives it
//! to the [`UpdateSink`] with the transport's reply path. An ordinary query costs one
//! octet compare and allocates nothing more; an UPDATE over UDP first passes the admission
//! of a query (the parse, the cookie where required, the rate limiter). The sink admits the
//! message before it copies it: at most [`UpdateSettings::in_flight`] updates are in
//! flight on the node and [`UpdateSettings::per_source`] from one client (an IPv4 address
//! or an IPv6 /64); one over a bound is answered a header-only SERVFAIL, counted, with
//! nothing copied and nothing started. Its answer is handed to the client's connection
//! without waiting ([`ReplyPath::deliver`]). The path then, on the runtime:
//!
//! 1. reads the TSIG record and verifies it (BADKEY, BADSIG, BADTIME are answered NOTAUTH
//!    with the TSIG error, a truncated MAC FORMERR, and a GSS-TSIG context that the node
//!    does not hold REFUSED with BADKEY), then parses the message (FORMERR,
//!    NOTZONE, NOTAUTH for a class other than IN); every later answer to a signed request
//!    is signed;
//! 2. finds the zone among the zones the node serves (NOTAUTH when it does not) and checks
//!    the policy (REFUSED with an extended error, audited as `dns.update.refuse` at most
//!    once a minute per client);
//! 3. tests the prerequisites against the index in the scope the client's view chooses;
//! 4. queues the update for its zone: one task per zone takes what waits, up to
//!    [`UpdateSettings::max_group`] updates, and plans them as one change set through the
//!    zone service ([`apply`]), so that updates are serialized per zone and a burst costs
//!    one commit, not one per update (risk R52);
//! 5. answers NOERROR only once the index the node answers from holds the commit (waiting
//!    at most [`UpdateSettings::index_wait`], then SERVFAIL with the extended error "Not
//!    Ready" and a log line), and SERVFAIL when the store refuses the write (no quorum, a
//!    refused batch), with nothing written.
//!
//! On the single node of Phase 2 the change set is a function call into the zone service;
//! in Phase 5 a `dns` node without a controller sends the same change set over the cluster
//! channel (`Dns.Update`) and waits for its delta (ADR 0017), and nothing else changes.
//!
//! GSS-TSIG (identity plan sections 3.3 to 3.6): a TKEY query arrives the same way as an
//! UPDATE and is answered by the node's [`crate::tkey::Tkey`]; an UPDATE signed with
//! GSS-TSIG is verified against the node's contexts, and its [`Signer`] is the principal
//! with its SID and groups from the PAC. The policy checks the principal ([`policy`]), the
//! planner applies the ownership rules of section 3.6 and writes `dns.name_owners` in the
//! same batch ([`apply`]), the RRsets it writes carry the principal, and the audit records
//! carry the principal, its SID and the ownership decision.
//!
//! Metrics: `tenko_dns_updates_total{outcome,auth}` (`auth`: `none`, `tsig`, `gss`) and
//! `tenko_dns_update_duration_seconds` (from the arrival of the message to its answer),
//! registered by the role.

pub mod apply;
pub mod message;
pub mod policy;
pub mod prereq;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tenko_core::{
    ObjectRef, RequestCtx, SystemComponent,
    audit::AuditDraft,
    dns::{KeyName, PrincipalName, QueryTransport, Rtype, ScopeName, Zone, ZoneId, audit},
    metrics::{CounterVec, Desc, Histogram, Registry},
};

pub use crate::tkey::GssIdentity;
use crate::tkey::{Tkey, UpdateKeys};

// WP13.2: who signed an update (identity plan section 3.5).
/// Who signed an update: nobody, a TSIG key, or a Kerberos principal through GSS-TSIG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    /// Unsigned.
    None,
    /// Signed with a TSIG key.
    Tsig(KeyName),
    /// Signed with GSS-TSIG.
    Gss(GssIdentity),
}

impl Signer {
    /// The TSIG key, when signed with one.
    pub fn key(&self) -> Option<&KeyName> {
        match self {
            Signer::Tsig(key) => Some(key),
            _ => None,
        }
    }

    /// The principal, when signed with GSS-TSIG.
    pub fn principal(&self) -> Option<&PrincipalName> {
        match self {
            Signer::Gss(identity) => Some(&identity.principal),
            _ => None,
        }
    }

    /// The identity, when signed with GSS-TSIG.
    pub fn gss(&self) -> Option<&GssIdentity> {
        match self {
            Signer::Gss(identity) => Some(identity),
            _ => None,
        }
    }

    /// The `auth` label of the update counter.
    pub const fn auth(&self) -> Auth {
        match self {
            Signer::None => Auth::None,
            Signer::Tsig(_) => Auth::Tsig,
            Signer::Gss(_) => Auth::Gss,
        }
    }

    /// Adds the signer to an audit record: `key`, or `principal` and `sid`.
    pub fn audit(&self, draft: AuditDraft) -> AuditDraft {
        match self {
            Signer::Gss(identity) => {
                let draft = draft.with_context("principal", identity.principal.to_string());
                match &identity.sid {
                    Some(sid) => draft.with_context("sid", sid.to_string()),
                    None => draft,
                }
            }
            other => draft.with_context("key", other.key().map_or("none", KeyName::as_str)),
        }
    }
}

/// The `auth` label of `tenko_dns_updates_total`, in the order of [`AUTHS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Auth {
    /// Unsigned.
    None = 0,
    /// TSIG.
    Tsig = 1,
    /// GSS-TSIG.
    Gss = 2,
}

/// The `auth` label values.
pub const AUTHS: [&str; 3] = ["none", "tsig", "gss"];
// WP13.2: end.
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use self::{
    apply::{Item, Outcome},
    message::{AnswerEdns, ParseError, UpdateMessage, ede, rcode},
    policy::ProfileCell,
    prereq::IndexRecords,
};
use crate::{
    catalog::{CatalogHandle, ViewQuery, ViewScopes},
    index::ScopeOf as _,
    rate::limiter::prefix_bits,
    respond::{Conn, ReplyPath},
    tsig::{self, MacKey, Signer as TsigSigner, Verified},
    wire::{self, CLASSIC_UDP_LEN, HEADER_LEN, MAX_MESSAGE_LEN, SERVER_UDP_PAYLOAD},
    xfr::{Directory, Refused, TransferAudit, out::unix_now},
    zone::ZoneService,
};

/// The update path the responder hands UPDATE messages to (`server::Hooks::updates`).
/// `submit` runs on a listener's thread (a UDP worker): it must not block.
pub trait UpdateSink: Send + Sync {
    /// Takes one UPDATE as the listener read it, from `conn`, answered through `reply`.
    /// The sink decides on the message before it copies it.
    fn submit(&self, message: &[u8], conn: &Conn, reply: ReplyPath);
}

/// The limits of the update path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateSettings {
    /// How long an applied update waits for the index to hold its commit before it is
    /// answered SERVFAIL ("Not Ready").
    pub index_wait: Duration,
    /// The most updates of one zone planned and committed together.
    pub max_group: usize,
    /// The most updates waiting for one zone; beyond it an update is answered SERVFAIL.
    pub queue: usize,
    /// How long the task of a zone without updates stays.
    pub idle: Duration,
    /// UPDATE messages in flight at once on the node, admitted before a message is copied;
    /// one over the bound is answered SERVFAIL (`update.in_flight`).
    pub in_flight: usize,
    /// UPDATE messages in flight at once from one client, an IPv4 address or an IPv6 /64
    /// (`update.per_source`).
    pub per_source: usize,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            index_wait: Duration::from_secs(2),
            max_group: 256,
            queue: 4096,
            idle: Duration::from_secs(300),
            in_flight: 256,
            per_source: 16,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Metrics

/// Duration buckets in microseconds: 1 ms to 5 s.
pub const UPDATE_BUCKETS_US: &[u64] = &[
    1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_000_000,
    5_000_000,
];

/// `tenko_dns_updates_total{outcome,auth}`: dynamic updates by outcome and by how they
/// were signed.
pub const UPDATES: Desc = Desc::counter("tenko_dns_updates", "DNS dynamic updates (RFC 2136)")
    .labels(&["outcome", "auth"]);

/// `tenko_dns_update_duration_seconds`: from the arrival of an update to its answer.
pub const UPDATE_DURATION: Desc = Desc::histogram(
    "tenko_dns_update_duration_seconds",
    "Duration of DNS dynamic updates from arrival to answer",
    UPDATE_BUCKETS_US,
    1_000_000,
);

/// The `outcome` label values, in the order of [`MetricOutcome`].
pub const OUTCOMES: [&str; 6] = [
    "ok",
    "prerequisite",
    "refused",
    "notauth",
    "formerr",
    "failed",
];

/// An outcome of the update counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MetricOutcome {
    /// Applied (NOERROR).
    Ok = 0,
    /// A prerequisite did not hold.
    Prerequisite = 1,
    /// Refused by the policy or the origin rules.
    Refused = 2,
    /// Not authoritative, or the TSIG did not verify.
    NotAuth = 3,
    /// Malformed, or a name outside the zone.
    FormErr = 4,
    /// SERVFAIL: the store refused, the index did not follow, a rule broke, the queue.
    Failed = 5,
}

/// The series of [`UPDATES`]: every outcome with every `auth` value, outcome first.
static UPDATE_SERIES: [[&str; 2]; 18] = {
    let mut rows = [["", ""]; 18];
    let mut outcome = 0;
    while outcome < 6 {
        let mut auth = 0;
        while auth < 3 {
            rows[outcome * 3 + auth] = [OUTCOMES[outcome], AUTHS[auth]];
            auth += 1;
        }
        outcome += 1;
    }
    rows
};

static UPDATE_ROWS: [&[&str]; 18] = {
    let mut rows: [&[&str]; 18] = [&[]; 18];
    let mut index = 0;
    while index < 18 {
        rows[index] = &UPDATE_SERIES[index];
        index += 1;
    }
    rows
};

/// [`UPDATES`].
pub static UPDATE_COUNTER: CounterVec = CounterVec::fixed(UPDATES, &UPDATE_ROWS);

/// Counts one update.
fn count(outcome: MetricOutcome, auth: Auth) {
    UPDATE_COUNTER.inc(outcome as u16 * 3 + auth as u16);
}

/// [`UPDATE_DURATION`].
pub static UPDATE_LATENCY: Histogram = Histogram::new(UPDATE_DURATION);

/// Registers the update families with `registry`.
pub fn register_metrics(registry: &Registry) {
    UPDATE_COUNTER.add(0, 0);
    registry.register(&UPDATE_COUNTER);
    registry.register(&UPDATE_LATENCY);
}

fn outcome_of(code: u16) -> MetricOutcome {
    match code {
        rcode::NOERROR => MetricOutcome::Ok,
        rcode::NXDOMAIN | rcode::YXDOMAIN | rcode::YXRRSET | rcode::NXRRSET => {
            MetricOutcome::Prerequisite
        }
        rcode::REFUSED => MetricOutcome::Refused,
        rcode::NOTAUTH => MetricOutcome::NotAuth,
        rcode::FORMERR | rcode::NOTZONE | rcode::NOTIMP => MetricOutcome::FormErr,
        _ => MetricOutcome::Failed,
    }
}

// ---------------------------------------------------------------------------------------
// The path

/// The answer of one update: the RCODE and the extended error.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Answer {
    rcode: u16,
    error: Option<(u16, String)>,
}

impl Answer {
    fn ok() -> Self {
        Self {
            rcode: rcode::NOERROR,
            error: None,
        }
    }

    fn with(rcode: u16, code: u16, text: impl Into<String>) -> Self {
        Self {
            rcode,
            error: Some((code, text.into())),
        }
    }
}

/// An update slower than this from admission to answer is logged with where its time went
/// (the store commit, the index wait): half the default index wait, so a slow update shows
/// before it nears a client's timeout, and rare enough not to flood the log.
const SLOW_UPDATE: Duration = Duration::from_secs(1);

/// The log message of an update slower than [`SLOW_UPDATE`]; tests wait for it.
pub const SLOW_UPDATE_LOG: &str = "a dynamic update was slow from admission to answer";

/// The log message of an update's answer that was not sent; tests wait for it.
pub const UNSENT_ANSWER_LOG: &str = "the answer to a dynamic update was not sent";

/// The log message, at most once a minute, of an update on a GSS-TSIG context that the node
/// does not hold; it names no client.
pub const LOST_CONTEXT_LOG: &str = "an update was signed on a security context that this node does not hold, which is normal after a restart or when a context has expired; the client is expected to negotiate again";

/// An update waiting for its zone.
struct Pending {
    message: UpdateMessage,
    admitted: Instant,
    scope: ScopeName,
    signer: Signer,
    conn: Conn,
    done: oneshot::Sender<Answer>,
}

/// The update path of a node: the zones and keys from the directory, the index and the
/// access lists from the catalog, the writes through the zone service.
pub struct UpdatePath {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for UpdatePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdatePath")
            .field("settings", &self.inner.settings)
            .finish_non_exhaustive()
    }
}

struct Inner {
    catalog: CatalogHandle,
    directory: Arc<Directory>,
    zones: Arc<ZoneService>,
    profile: Arc<ProfileCell>,
    audit: Arc<dyn TransferAudit>,
    runtime: tokio::runtime::Handle,
    settings: UpdateSettings,
    queues: Mutex<HashMap<ZoneId, mpsc::Sender<Pending>>>,
    stop: CancellationToken,
    /// The updates in flight on the node, and per client prefix.
    in_flight: AtomicUsize,
    sources: Mutex<HashMap<Source, usize>>,
    /// The updates refused by the admission bounds.
    refused: AtomicU64,
    /// The Unix minute of the last unsent answer logged.
    unsent_logged: AtomicU64,
    /// The Unix minute of the last update on a lost context logged.
    lost_logged: AtomicU64,
    // WP13.2: the node's TKEY handler and GSS-TSIG contexts.
    gss: OnceLock<Arc<Tkey>>,
}

/// A client of the admission: the address family and the bits of its prefix, a /32 for
/// IPv4 and a /64 for IPv6 (the grouping of the rate limiter and the connection caps).
type Source = (u8, u128);

/// An update admitted under the bounds; its place is given back when it is dropped.
struct Admitted {
    inner: Arc<Inner>,
    source: Source,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut sources = self
            .inner
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = sources.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sources.remove(&self.source);
            }
        }
        self.inner.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl UpdatePath {
    /// The update path over `catalog` (the index and the access lists), `directory` (the
    /// zones and the TSIG keys) and `zones` (the writes), under the profile in `profile`,
    /// auditing refusals through `audit`; its tasks run on the current runtime until
    /// `stop`.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime.
    pub fn new(
        catalog: CatalogHandle,
        directory: Arc<Directory>,
        zones: Arc<ZoneService>,
        profile: Arc<ProfileCell>,
        audit: Arc<dyn TransferAudit>,
        stop: CancellationToken,
    ) -> Self {
        Self::with_settings(
            catalog,
            directory,
            zones,
            profile,
            audit,
            stop,
            UpdateSettings::default(),
        )
    }

    /// The same with other limits.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime.
    pub fn with_settings(
        catalog: CatalogHandle,
        directory: Arc<Directory>,
        zones: Arc<ZoneService>,
        profile: Arc<ProfileCell>,
        audit: Arc<dyn TransferAudit>,
        stop: CancellationToken,
        settings: UpdateSettings,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                catalog,
                directory,
                zones,
                profile,
                audit,
                runtime: tokio::runtime::Handle::current(),
                settings,
                queues: Mutex::new(HashMap::new()),
                stop,
                in_flight: AtomicUsize::new(0),
                sources: Mutex::new(HashMap::new()),
                refused: AtomicU64::new(0),
                unsent_logged: AtomicU64::new(0),
                lost_logged: AtomicU64::new(0),
                gss: OnceLock::new(),
            }),
        }
    }

    // WP13.2: GSS-TSIG on the update path.
    /// The same path taking TKEY negotiations and GSS-TSIG updates through `gss`. A path
    /// without it answers TKEY REFUSED and verifies no GSS-TSIG signature (BADKEY).
    #[must_use]
    pub fn with_gss(self, gss: Arc<Tkey>) -> Self {
        let _ = self.inner.gss.set(gss);
        self
    }

    /// The node's TKEY handler, when the path has one.
    pub fn gss(&self) -> Option<&Arc<Tkey>> {
        self.inner.gss.get()
    }
    // WP13.2: end.

    /// Answers one UPDATE or TKEY query: the octets of the answer, or `None` for no
    /// answer. What [`UpdateSink::submit`] runs for each admitted message, for tests and
    /// tools.
    pub async fn answer(&self, message: &[u8], conn: &Conn) -> Option<Vec<u8>> {
        Arc::clone(&self.inner)
            .answer(message, conn, Instant::now())
            .await
    }

    /// The updates in flight on the node right now.
    pub fn in_flight(&self) -> usize {
        self.inner.in_flight.load(Ordering::Relaxed)
    }

    /// The updates the admission bounds refused since the path started.
    pub fn refused(&self) -> u64 {
        self.inner.refused.load(Ordering::Relaxed)
    }
}

impl UpdateSink for UpdatePath {
    fn submit(&self, message: &[u8], conn: &Conn, reply: ReplyPath) {
        let at = Instant::now();
        let Some(admitted) = self.inner.admit(conn.client.ip()) else {
            // Over a bound: a header-only SERVFAIL (no larger than the request) or, to a
            // signed request, nothing; nothing copied and nothing started.
            let mut out = Vec::with_capacity(HEADER_LEN);
            // WP13.2: a TKEY query is a QUERY; its answer keeps the opcode.
            if crate::tkey::wire::is_tkey(message) {
                if crate::tkey::wire::write_header_answer(message, rcode::SERVFAIL, &mut out) {
                    let _ = reply.deliver(conn.client, out);
                }
                return;
            }
            // RFC 8945 section 5.3: no unsigned answer to a signed request.
            if matches!(tsig::find(message), Ok(Some(_))) {
                count(MetricOutcome::Failed, Auth::None);
                return;
            }
            if message::write_answer(message, None, rcode::SERVFAIL, None, &mut out) {
                count(MetricOutcome::Failed, Auth::None);
                let _ = reply.deliver(conn.client, out);
            }
            return;
        };
        let inner = Arc::clone(&self.inner);
        let message = message.to_vec();
        let conn = *conn;
        self.inner.runtime.spawn(async move {
            let _admitted = admitted;
            if let Some(answer) = Arc::clone(&inner).answer(&message, &conn, at).await {
                // Handed over without waiting on the client's connection. A full stream
                // channel is a client that stops reading: counted only. Other failures are
                // logged at most once a minute, since a spoofed source the system refuses
                // to send to (port 0, a broadcast address) fails a send at the sender's will.
                if let Err(error) = reply.try_deliver(conn.client, answer) {
                    let full = matches!(reply, ReplyPath::Tcp(_))
                        && error.kind() == std::io::ErrorKind::WouldBlock;
                    let minute = unix_now() / 60;
                    if !full && inner.unsent_logged.swap(minute, Ordering::Relaxed) != minute {
                        tracing::warn!(
                            client = %conn.client,
                            transport = ?conn.transport,
                            kind = ?error.kind(),
                            "{UNSENT_ANSWER_LOG}"
                        );
                    }
                }
            }
            let micros = u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX);
            UPDATE_LATENCY.observe(micros);
        });
    }
}

/// The largest answer the transport takes.
fn max_len(conn: &Conn, edns: Option<u16>) -> usize {
    match conn.transport {
        QueryTransport::Udp => edns.map_or(CLASSIC_UDP_LEN, usize::from),
        _ => MAX_MESSAGE_LEN,
    }
}

// WP13.2: who signed a verified request.
/// The signer of a verified request. A TSIG key whose name is not a model name cannot be
/// named by an access list, and an update signed with it is refused rather than taken as
/// unsigned.
///
/// # Errors
///
/// The reason of the refusal (REFUSED).
fn signer_of(signed: Option<&Verified>) -> Result<Signer, policy::Refusal> {
    match signed.map(|verified| &verified.key) {
        None => Ok(Signer::None),
        Some(MacKey::Hmac(key)) => key
            .name()
            .map(Signer::Tsig)
            .ok_or("the TSIG key's name is not one an access list can name; the update is refused"),
        Some(MacKey::Gss(context)) => Ok(Signer::Gss(context.identity().clone())),
    }
}

/// The `auth` label of a verified request.
fn auth_of(signed: Option<&Verified>) -> Auth {
    match signed.map(|verified| &verified.key) {
        None => Auth::None,
        Some(MacKey::Hmac(_)) => Auth::Tsig,
        Some(MacKey::Gss(_)) => Auth::Gss,
    }
}

/// Writes and signs an answer.
fn finish(
    request: &[u8],
    zone_end: Option<usize>,
    edns: Option<u16>,
    answer: &Answer,
    signed: Option<&Verified>,
    conn: &Conn,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    let mut edns_out = edns.map(|_| AnswerEdns {
        udp_size: SERVER_UDP_PAYLOAD,
        error: answer
            .error
            .as_ref()
            .map(|(code, text)| (*code, text.as_str())),
    });
    if !message::write_answer(request, zone_end, answer.rcode, edns_out, &mut out) {
        return None;
    }
    // No amplification over UDP (DNS-17): an unsigned answer is never larger than its
    // request. Without the extended error it holds the request's header, zone and at most
    // a bare OPT record where the request had one, so it fits.
    if signed.is_none() && conn.transport == QueryTransport::Udp && out.len() > request.len() {
        if let Some(edns) = &mut edns_out {
            edns.error = None;
        }
        if !message::write_answer(request, zone_end, answer.rcode, edns_out, &mut out) {
            return None;
        }
    }
    if let Some(verified) = signed {
        let mut chain = TsigSigner::answer(verified.key.clone(), verified.mac);
        chain.sign(&mut out, unix_now(), 0, &[], max_len(conn, edns));
    }
    count(outcome_of(answer.rcode), auth_of(signed));
    Some(out)
}

impl Inner {
    /// A place under the admission bounds for an update from `client`, or `None` (counted)
    /// over the node's or the client's bound.
    fn admit(self: &Arc<Self>, client: IpAddr) -> Option<Admitted> {
        let source = prefix_bits(client, 32, 64);
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let count = sources.entry(source).or_insert(0);
        if self.in_flight.load(Ordering::Relaxed) >= self.settings.in_flight
            || *count >= self.settings.per_source
        {
            if *count == 0 {
                sources.remove(&source);
            }
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *count += 1;
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        Some(Admitted {
            inner: Arc::clone(self),
            source,
        })
    }

    // WP13.2: a TKEY query goes to the node's handler; a node without one, or without the
    // account's keys, answers REFUSED without touching the acceptor.
    fn tkey(&self, request: &[u8], conn: &Conn) -> Option<Vec<u8>> {
        if let Some(gss) = self.gss.get() {
            return gss.answer(request, conn, self.directory.keys(), self.audit.as_ref());
        }
        let mut out = Vec::with_capacity(512);
        crate::tkey::wire::write_header_answer(request, rcode::REFUSED, &mut out).then_some(out)
    }

    async fn answer(
        self: Arc<Self>,
        request: &[u8],
        conn: &Conn,
        admitted: Instant,
    ) -> Option<Vec<u8>> {
        if crate::tkey::wire::is_tkey(request) {
            return self.tkey(request, conn);
        }
        let header = wire::parse_header(request)?;
        if header.qr {
            return None;
        }
        let zone_end =
            wire::questions_end(request, header.qdcount.min(1)).filter(|_| header.qdcount == 1);
        // TSIG first: an answer to a signed request is signed.
        let now = unix_now();
        let signed = match tsig::find(request) {
            Err(_) => {
                let answer = Answer::with(rcode::FORMERR, ede::OTHER, "malformed TSIG record");
                return finish(request, zone_end, None, &answer, None, conn);
            }
            Ok(None) => None,
            Ok(Some(view)) => {
                let keys = UpdateKeys {
                    hmac: self.directory.keys(),
                    gss: self.gss.get().map(AsRef::as_ref),
                };
                match tsig::verify_request(&keys, request, &view, now) {
                    Ok(verified) => Some(verified),
                    Err(refused) => {
                        let auth = if view.algorithm.eq_ignore_ascii_case(tsig::GSS_TSIG) {
                            Auth::Gss
                        } else {
                            Auth::Tsig
                        };
                        tracing::debug!(client = %conn.client, error = %refused.error, "dynamic update with a TSIG that does not verify");
                        let limit = max_len(conn, None).min(usize::from(SERVER_UDP_PAYLOAD));
                        // A lost context. A node without the account's keys refuses the new
                        // negotiation too, so the answer of RFC 8945 stands there.
                        if refused.error == tsig::TsigError::BadKey
                            && auth == Auth::Gss
                            && self.gss.get().is_some_and(|gss| gss.service().is_some())
                            // Bounded, so that a long request is not walked once more.
                            && let Some(out) = tsig::lost_context_refusal(request, &view, limit)
                            && edns_of(request).is_none()
                        {
                            // Not from the response code: `refused` means refused by policy.
                            count(MetricOutcome::NotAuth, auth);
                            let minute = now / 60;
                            // Not `swap`: a thread still in the last minute puts it back.
                            if self.lost_logged.fetch_max(minute, Ordering::Relaxed) < minute {
                                tracing::info!("{LOST_CONTEXT_LOG}");
                            }
                            return Some(out);
                        }
                        let code = if refused.error == tsig::TsigError::Truncated {
                            rcode::FORMERR
                        } else {
                            rcode::NOTAUTH
                        };
                        let mut out = Vec::with_capacity(512);
                        if !message::write_answer(request, zone_end, code, None, &mut out) {
                            return None;
                        }
                        tsig::refusal_tsig(&mut out, &refused, &view, now, MAX_MESSAGE_LEN);
                        count(outcome_of(code), auth);
                        return Some(out);
                    }
                }
            }
        };
        let message = match message::parse(request) {
            Ok(message) => message,
            Err(ParseError::NotUpdate) => return None,
            Err(error) => {
                let answer = Answer::with(
                    error.rcode().unwrap_or(rcode::FORMERR),
                    ede::OTHER,
                    error.to_string(),
                );
                let edns = edns_of(request);
                return finish(
                    request,
                    error.zone_end(),
                    edns,
                    &answer,
                    signed.as_ref(),
                    conn,
                );
            }
        };
        let answer = match signer_of(signed.as_ref()) {
            Ok(author) => self.decide(message.clone(), author, conn, admitted).await,
            Err(reason) => Answer::with(rcode::REFUSED, ede::PROHIBITED, reason),
        };
        finish(
            request,
            Some(message.zone_end),
            message.edns,
            &answer,
            signed.as_ref(),
            conn,
        )
    }

    /// The zone, the policy, the prerequisites against the index, then the zone's queue.
    async fn decide(
        self: &Arc<Self>,
        message: UpdateMessage,
        signer: Signer,
        conn: &Conn,
        admitted: Instant,
    ) -> Answer {
        let client = conn.client.ip();
        let zones = self.directory.zones();
        let Some(zone) = zones
            .by_apex(&message.zone.to_wire())
            .filter(|zone| zone.served)
            .cloned()
        else {
            return Answer::with(
                rcode::NOTAUTH,
                ede::NOT_AUTHORITATIVE,
                format!("{} is not a zone of this server", message.zone),
            );
        };
        drop(zones);
        let profile = self.profile.get();
        let scope = {
            let catalog = self.catalog.load();
            if let Err(reason) =
                policy::check(&zone, |id| catalog.acl(id), profile, client, &signer)
            {
                self.refused(
                    &zone,
                    conn,
                    &signer,
                    tenko_core::dns::codes::UPDATE_REFUSED,
                    reason,
                );
                return Answer::with(rcode::REFUSED, ede::PROHIBITED, reason);
            }
            let apex = zone.name.to_wire();
            let view = catalog.views().select(&ViewQuery {
                client,
                local: conn.local.ip(),
                transport: conn.transport,
                qtype: Rtype::SOA,
                minute_of_day: u16::try_from((unix_now() % 86_400) / 60).unwrap_or(0),
                qname: &apex,
            });
            let scope = ViewScopes::new(view, client).scope_of(zone.id).clone();
            let records =
                IndexRecords::new(catalog.index(), zone.id, zone.kind, &zone.name, &scope);
            if let Err(unmet) = prereq::check(&message.prerequisites, &records) {
                return Answer::with(unmet.rcode, ede::OTHER, unmet.text());
            }
            scope
        };
        let (done, wait) = oneshot::channel();
        let pending = Pending {
            message,
            admitted,
            scope,
            signer,
            conn: *conn,
            done,
        };
        if let Err(answer) = self.enqueue(zone.id, pending) {
            return answer;
        }
        wait.await.unwrap_or_else(|_| {
            Answer::with(rcode::SERVFAIL, ede::OTHER, "the update path is stopping")
        })
    }

    /// Audits a refusal with its code when it is recorded on its own (the client's first in
    /// the hour, a bounded number a minute in all; the others go into the minute's
    /// summary); a refusal with a code of its own (a rule an operator watches for) is logged
    /// too, as often.
    fn refused(&self, zone: &Zone, conn: &Conn, signer: &Signer, code: &str, reason: &str) {
        let client = conn.client.ip();
        let draft = || {
            let draft = AuditDraft::denied(audit::UPDATE_REFUSE, vec![ObjectRef::from(zone.id)])
                .with_source_ip(Some(client))
                .with_context("zone", zone.name.as_str())
                .with_context("client", client.to_string());
            signer
                .audit(draft)
                .with_context("code", code)
                .with_context("reason", reason)
        };
        if self.audit.refused(Refused::Update, conn, &draft)
            && code != tenko_core::dns::codes::UPDATE_REFUSED
        {
            tracing::warn!(
                zone = %zone.name,
                %client,
                principal = signer.principal().map(tracing::field::display),
                key = signer.key().map(KeyName::as_str),
                code,
                "dynamic update refused: {reason}"
            );
        }
    }

    /// Hands an update to the task of its zone, starting the task when there is none.
    fn enqueue(self: &Arc<Self>, zone: ZoneId, pending: Pending) -> Result<(), Answer> {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        let sender = match queues.get(&zone) {
            Some(sender) if !sender.is_closed() => sender.clone(),
            _ => {
                let (sender, receiver) = mpsc::channel(self.settings.queue.max(1));
                queues.insert(zone, sender.clone());
                self.runtime
                    .spawn(Arc::clone(self).zone_task(zone, receiver));
                sender
            }
        };
        // Sent under the lock: the task leaves only while it holds the lock and nothing
        // waits, so no update is sent to a task that left.
        sender.try_send(pending).map_err(|_| {
            Answer::with(
                rcode::SERVFAIL,
                ede::OTHER,
                "the zone's update queue is full",
            )
        })
    }

    /// The task of one zone: takes what waits, up to the group size, and commits it as one
    /// change set; leaves after a while without updates.
    async fn zone_task(self: Arc<Self>, zone: ZoneId, mut receiver: mpsc::Receiver<Pending>) {
        loop {
            let first = tokio::select! {
                () = self.stop.cancelled() => return,
                next = receiver.recv() => match next {
                    Some(pending) => pending,
                    None => return,
                },
                () = tokio::time::sleep(self.settings.idle) => {
                    let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
                    if receiver.is_empty() {
                        queues.remove(&zone);
                        return;
                    }
                    continue;
                }
            };
            let mut group = vec![first];
            while group.len() < self.settings.max_group {
                match receiver.try_recv() {
                    Ok(pending) => group.push(pending),
                    Err(_) => break,
                }
            }
            self.run_group(zone, group).await;
        }
    }

    /// Plans and commits a group, waits for the index, answers every update.
    async fn run_group(&self, zone: ZoneId, group: Vec<Pending>) {
        let items: Vec<Item<'_>> = group
            .iter()
            .map(|pending| Item {
                message: &pending.message,
                scope: pending.scope.clone(),
                signer: pending.signer.clone(),
                client: pending.conn.client.ip(),
            })
            .collect();
        let profile = self.profile.get();
        let admit = |zone: &Zone, item: &Item<'_>| {
            let catalog = self.catalog.load();
            policy::check(
                zone,
                |id| catalog.acl(id),
                profile,
                item.client,
                &item.signer,
            )
        };
        let cx = RequestCtx::system(SystemComponent::Dns);
        let limits = self.zones.config().journal;
        let started = Instant::now();
        let result = self
            .zones
            .execute(&cx, |view| {
                apply::plan(view, zone, &items, &admit, &cx, limits, profile)
            })
            .await;
        let commit = started.elapsed();
        let mut index_wait = Duration::ZERO;
        let answers: Vec<Answer> = match result {
            Ok((outcomes, written)) => {
                let ready = match &written {
                    Some(written) => self.reach(written.revision.0).await,
                    None => true,
                };
                index_wait = started.elapsed().saturating_sub(commit);
                if !ready {
                    tracing::warn!(
                        zone = %zone,
                        revision = written.as_ref().map_or(0, |written| written.revision.0),
                        "a dynamic update was committed, but the index did not hold it within {} ms; answered SERVFAIL",
                        self.settings.index_wait.as_millis()
                    );
                }
                let directory = self.directory.zones();
                let row = directory.by_id(zone).cloned();
                drop(directory);
                outcomes
                    .into_iter()
                    .zip(items.iter().zip(&group))
                    .map(|(outcome, (item, pending))| {
                        self.answer_of(outcome, ready, row.as_deref(), item, &pending.conn)
                    })
                    .collect()
            }
            Err(error) => {
                tracing::warn!(zone = %zone, code = %error.coded().code, %error, "the store refused a dynamic update; answered SERVFAIL");
                let text = format!("the store refused the write ({})", error.coded().code);
                items
                    .iter()
                    .map(|_| Answer::with(rcode::SERVFAIL, ede::OTHER, text.clone()))
                    .collect()
            }
        };
        let oldest = group.iter().map(|pending| pending.admitted).min();
        if let Some(total) = oldest.map(|at| at.elapsed())
            && total > SLOW_UPDATE
        {
            tracing::warn!(
                zone = %zone,
                total_ms = total.as_millis(),
                commit_ms = commit.as_millis(),
                index_wait_ms = index_wait.as_millis(),
                slow_ms = SLOW_UPDATE.as_millis(),
                "{SLOW_UPDATE_LOG}"
            );
        }
        for (pending, answer) in group.into_iter().zip(answers) {
            let _ = pending.done.send(answer);
        }
    }

    fn answer_of(
        &self,
        outcome: Outcome,
        ready: bool,
        zone: Option<&Zone>,
        item: &Item<'_>,
        conn: &Conn,
    ) -> Answer {
        match outcome {
            Outcome::Applied { .. } if ready => Answer::ok(),
            Outcome::Applied { .. } => Answer::with(
                rcode::SERVFAIL,
                ede::NOT_READY,
                "the update is committed; the server does not answer from it yet",
            ),
            Outcome::Unmet(unmet) => Answer::with(unmet.rcode, ede::OTHER, unmet.text()),
            Outcome::Refused(code, reason) => {
                if let Some(zone) = zone {
                    self.refused(zone, conn, &item.signer, code, &reason);
                }
                Answer::with(rcode::REFUSED, ede::PROHIBITED, reason)
            }
            Outcome::Failed(reason) => Answer::with(rcode::SERVFAIL, ede::OTHER, reason),
            Outcome::NotAuth(reason) => {
                Answer::with(rcode::NOTAUTH, ede::NOT_AUTHORITATIVE, reason)
            }
        }
    }

    /// Waits until the index serves at least `revision`, at most the bound.
    async fn reach(&self, revision: u64) -> bool {
        let deadline = tokio::time::Instant::now() + self.settings.index_wait;
        loop {
            if self.catalog.revision().0 >= revision {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// The requester's EDNS UDP size of a message that did not parse as an UPDATE, when its
/// OPT record can be found.
fn edns_of(request: &[u8]) -> Option<u16> {
    let header = wire::parse_header(request)?;
    let mut pos = wire::questions_end(request, header.qdcount)?;
    let records =
        usize::from(header.ancount) + usize::from(header.nscount) + usize::from(header.arcount);
    for _ in 0..records {
        let record = wire::read_record(request, pos)?;
        if record.rtype == wire::TYPE_OPT {
            return Some(record.class.max(512));
        }
        pos = record.end();
    }
    None
}

/// The address a listener saw, for tests that call the path directly.
pub fn conn(client: SocketAddr, local: SocketAddr, transport: QueryTransport) -> Conn {
    Conn {
        client,
        local,
        transport,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tenko_core::dns::{EncryptionType, TsigAlgorithm};
    use tenko_store::{MemStore, Store};

    use super::*;
    use crate::{
        catalog, store_feed,
        tkey::{
            GssSettings,
            testing::{SPN, key, key_set, pair, realm},
        },
        tsig::{Mac, TsigKey},
        xfr::StoreAudit,
        zone::ZoneConfig,
    };

    /// DNS-11, DNS-28 (review): an update verified with a TSIG key whose name is not a model
    /// name is refused, never taken as unsigned; a key with a model name is its signer.
    #[test]
    fn dns_28_a_key_whose_name_does_not_convert_is_refused_not_unsigned() {
        let verified = |key: TsigKey| Verified {
            key: MacKey::Hmac(Arc::new(key)),
            mac: Mac::empty(),
            time_signed: 0,
        };
        let odd = TsigKey::with_wire_name(b"\x03a b\x04test\x00", TsigAlgorithm::HmacSha256, b"k");
        assert!(
            odd.name().is_none(),
            "a name with a space is not a model name"
        );
        assert!(signer_of(Some(&verified(odd))).is_err());
        let name = tenko_core::dns::DnsName::new("update.example.test").expect("name");
        let fine = TsigKey::new(&name, TsigAlgorithm::HmacSha256, b"k");
        assert_eq!(signer_of(Some(&verified(fine))), Ok(Signer::Tsig(name)));
        assert_eq!(signer_of(None), Ok(Signer::None));
    }

    /// An update on a lost context that read the clock before the last line was logged, in an
    /// older minute, neither logs nor puts its minute back, or the next one would log again.
    #[tokio::test]
    async fn an_older_minute_does_not_open_the_lost_context_log_again() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let mut feed = store_feed::register(Arc::clone(&store)).expect("feed");
        let tkey = Tkey::new(GssSettings::default());
        let keys = key_set(&key(EncryptionType::Aes256CtsHmacSha1, 0x77), 5);
        let installed = tkey.handle().install(realm(), &[SPN.to_owned()], keys);
        installed.expect("install");
        let path = UpdatePath::new(
            catalog::initial(&mut feed).await.expect("catalog"),
            Arc::default(),
            ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default()),
            Arc::new(ProfileCell::new(policy::UpdateProfile::Standard)),
            Arc::new(StoreAudit::new(store)),
            CancellationToken::new(),
        )
        .with_gss(tkey);
        let client: SocketAddr = "192.0.2.50:40000".parse().expect("address");
        let who = "pc05$@CORP.EXAMPLE.TEST";
        let (_, lost) = pair(b"\x04lost\0", who, None, vec![], client.ip(), unix_now());
        let mut request = Vec::new();
        message::write_request(&mut request, 1, b"\x04test\0", (0, &[]), (0, &[]));
        let mut signer = tsig::Signer::request(MacKey::Gss(lost));
        assert!(signer.sign(&mut request, unix_now(), 0, &[], MAX_MESSAGE_LEN));

        let later = unix_now() / 60 + 10;
        path.inner.lost_logged.store(later, Ordering::Relaxed);
        let conn = conn(client, client, QueryTransport::Udp);
        let answer = path.answer(&request, &conn).await.expect("an answer");
        assert_eq!(answer[3], 5, "REFUSED");
        assert_eq!(path.inner.lost_logged.load(Ordering::Relaxed), later);
    }
}
