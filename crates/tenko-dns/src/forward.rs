//! The resolver side's forwarder (WP5.1, plan section 2.8, DNS-02, DNS-23): queries outside
//! the authoritative zones go to upstream resolvers chosen by forwarding rule, through a
//! cache with serve-stale and prefetch, for the clients the recursion access list allows.
//! It replaced the plain forwarder of Slice 4 (P2-Q16) behind the same [`ForwardSink`].
//!
//! **On the query path** ([`ForwardSink::intake`], nothing allocated):
//!
//! 1. The recursion check (TGL-22): the access list of the client's view (`View.recursion`)
//!    decides; a view without one, and the implicit default view, follow the profile's
//!    default ([`RecursionDefault`]: the prefixes IPAM knows and loopback, no client, or
//!    every client). A view whose list is gone allows no client. A refused client gets
//!    REFUSED with the extended error "Prohibited" (18).
//! 2. A name no rule, no stub zone and no configured upstream covers is REFUSED with
//!    "Not Authoritative" (20).
//! 3. The cache answers a fresh entry ([`Cache::answer`]); else the query is copied and
//!    handed over ([`ForwardSink::submit`], a queue of [`QUEUE`]; a full queue drops it).
//!
//! **Off the query path** (a dispatcher on tokio running up to [`IN_FLIGHT`] queries):
//!
//! 1. The route: the stub zone with the longest apex at or above the name when it is at
//!    least as long as the rule's suffix, else the rule the resolver chose (the longest
//!    suffix of the query's view, then of all views; a root rule `.` in the store is the
//!    default forwarder), else the upstreams of `[dns] forwarders`. The store's root rule
//!    therefore wins over the configuration.
//! 2. The upstream set of the route ([`Pools`]) asks within the budget
//!    (`forward_timeout_ms`, `forward_retries`), and its answer goes into the cache.
//! 3. Serve-stale (RFC 8767): when the cache holds an expired entry within the stale window
//!    and the upstreams fail, are all in back-off, or take longer than the stale budget, the
//!    client gets the stale entry with a TTL of 30 seconds; the upstream query goes on in
//!    the background and refreshes the entry when it answers.
//! 4. The answer is relayed with the client's id, its question as sent, RA, AD clear, and
//!    this node's OPT record (the client's cookie); a UDP answer over the client's limit is
//!    cut to the header and question with TC. When nothing answers, SERVFAIL.
//!
//! **Stub zones** (zones of kind stub): the zone's `source` servers are asked for the NS
//! set of the apex; the name servers' addresses come from the glue, else from A and AAAA
//! queries through the forwarder's own routes; the queries for names in the zone go to
//! those addresses, which are learned again when the NS set's TTL (30 seconds to one day)
//! has passed. A stub zone whose servers cannot be learned answers SERVFAIL and is listed in
//! the status with the reason ([`Forwarder::stubs`]); learned servers that expired keep
//! serving while a new attempt fails. A name server is asked on port 53, or on the port of
//! the source server with its address.
//!
//! **Housekeeping** every 200 ms: the prefetch queue of the cache is asked again; every
//! minute the entries past their stale window are purged and the upstream sets of rules
//! and stub zones that are gone are dropped.
//!
//! **A route change** (a forwarding rule or a stub zone added, changed or removed) reaches
//! the forwarder from the catalog's writer ([`RouteWatch`]): the answers, denials and
//! failures cached at and below each suffix concerned (an answer whose alias chain passes
//! through one included) are flushed before the new catalog answers, a changed stub zone
//! learns its servers again, and a resolution that started before the flush puts nothing
//! into the caches after it (the flush generation, [`Shared::admit`]). The flush is audited
//! as `dns.cache.flush` with the cause `route_change`, one record per run of changes (a node
//! that catches up over many writes one).
//!
//! **An alias across routes** ([`alias`]): when the CNAME chain of an answer leads to a name
//! another route governs (a rule, a stub zone, or the view's default resolution for a name
//! outside every rule), the answer is cut at that link, the target is resolved through its
//! own route with that route's servers and validation, and the client gets both parts in
//! one answer, cached under the question. The resolver stops its own chain at the border
//! ([`Border`]), so no query for a governed name leaves on another route. The chain's links
//! and the engine's quota bound the whole chain across routes; a loop between routes ends in
//! SERVFAIL.
//!
//! **Recursion** (WP10.1, recursion plan section 2.7): with `recursion` in the settings the
//! forwarder starts the iterative engine ([`crate::recurse`]) and its infrastructure cache.
//! A rule of mode `recurse` is resolved by the engine, and so is a name no rule and no stub
//! zone covers when the view's `resolution` says `recurse`, or says nothing (the default of
//! every profile, REC-Q2); a view that says `forward` uses `[dns] forwarders`, one that
//! says `refuse` is refused with the extended error "Prohibited". The engine's answers go
//! into the same cache and through the same reply path; a failure is answered SERVFAIL with
//! its extended error. Whether an answer carries its delegation (an RPZ zone with NSDNAME or
//! NSIP triggers, E41) is read from the catalog of each resolution, and a synthesized denial
//! carries its zone's while it does; the housekeeping primes the root (RFC 8109) when it is
//! due, notes the triggers for the engine (flushing the answer cache once when the carry
//! turns on, of the answers kept without it), warns on a flood of unwanted
//! answers (and flushes the answer cache, audited as `dns.recursion.unwanted_flush`, where
//! `[dns.recursion] unwanted_flush` asks for it) and purges the infrastructure cache every
//! minute.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use tenko_core::{
    ObjectRef, Revision,
    dns::{
        DnsName, ForwardRule, ForwardRuleId, ForwardTransport, QueryTransport, ViewId, Zone, ZoneId,
    },
};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

// WP10.1: the recursive resolver.
use tenko_core::dns::ResolutionMode;
// WP10.2: the validator and the trust anchors.
use std::collections::BTreeSet;

use tenko_core::dns::{ExtendedError, SecurityState};

use crate::{
    anchors::CatalogAnchors,
    recursion::{
        ChainContext, InfraCache, KeyFetch, Validation, ValidationCaps, Validator as _,
        validator::Limit,
    },
    validate::{self, DnssecValidator, EngineFetch, NoFetch, UpstreamFetch},
};
// WP10.2: end.
// WP10.3: the denial and failure caches.
use crate::{
    cache::{Denials, Failures, Verdict, denial::DenialSettings},
    recursion::{
        BudgetBound, DenialCache, DenialRoute, DenialScope, FailureCache, FailureCause, Origin,
        WorkBudget, denial::DenialKind,
    },
};
// WP10.3: end.

use crate::{
    // WP10.1: end.
    authoritative::{EDE_NOT_AUTHORITATIVE, EDE_PROHIBITED, rcode},
    cache::{self, Cache, CacheKey, CacheSettings, Client, ClientEdns, Flushed, Hit},
    catalog::{Catalog, CatalogHandle, RouteChanges, RouteWatch},
    codec::{Codec, DomainCodec, Request},
    // WP10.1: the engine and its caches.
    infra::{Infra, ServerTable},
    log::{QueryLogEntry, QueryLogSink},
    metrics,
    name::{self, NameBuf},
    outbound::Question,
    pool::{Budget, MemberHealth, PoolKey, Pools, UpstreamSet, UpstreamSpec},
    recurse::{
        Border, Engine, EngineSettings, Quota, Resolved, hints::Hints, message::types,
        net::NetAuthority,
    },
    respond::{ForwardQuery, ForwardSink, Intake, IntakeQuery, ReplyPath},
    upstream::UpstreamError,
    wire::{self, HEADER_LEN, MAX_MESSAGE_LEN, SERVER_UDP_PAYLOAD},
    xfr::TransferAudit,
};

/// The default time an upstream has to answer one attempt.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(2_000);

/// The default number of attempts after the first.
pub const DEFAULT_RETRIES: u8 = 2;

/// The default time a client waits for an upstream before a stale answer (RFC 8767's
/// suggested client response timer).
pub const DEFAULT_STALE_BUDGET: Duration = Duration::from_millis(1_800);

/// Forwarded queries waiting for the dispatcher before new ones are dropped.
pub const QUEUE: usize = 4_096;

/// Forwarded queries in flight at once.
pub const IN_FLIGHT: usize = 1_024;

/// The shortest and longest time a stub zone's learned name servers are used.
pub const STUB_TTL: (u32, u32) = (30, 86_400);

/// The time before a stub zone whose servers could not be learned is tried again.
pub const STUB_RETRY: Duration = Duration::from_secs(30);

/// The housekeeping period (the prefetch queue).
const HOUSEKEEPING: Duration = Duration::from_millis(200);

/// The purge period.
const PURGE: Duration = Duration::from_secs(60);

/// The audit context `cause` of a flush that a change of the forwarding rules or stub zones
/// made, beside the manual flush (which has none).
pub const FLUSH_CAUSE_ROUTES: &str = "route_change";

/// The most suffixes the audit record of a route flush names; the rest are counted.
const AUDITED_SUFFIXES: usize = 32;

/// How long no route change must come before the flushes are audited: a node that takes a
/// run of changes into use, one after another, writes one record for the run.
const AUDIT_QUIET: Duration = Duration::from_secs(1);

/// The most suffixes a flush passes over the caches with; a longer list flushes everything,
/// so that a flush costs one pass over each cache however many routes changed.
const FLUSH_SUFFIXES: usize = 32;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// Who may recurse when a view names no recursion access list (TGL-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecursionDefault {
    /// The prefixes IPAM knows and loopback (the Home and Standard profiles).
    #[default]
    KnownPrefixes,
    /// No client: every view must name its list (the Hardened profile).
    Nobody,
    /// Every client: an open resolver (the Lab profile).
    Anyone,
}

/// Who may recurse: the profile's default and the prefixes IPAM knows, both kept current
/// by the role (the profile can change at setup, the prefixes at any time) and read on the
/// query path without a lock.
#[derive(Debug, Default)]
pub struct RecursionPolicy {
    default: std::sync::atomic::AtomicU8,
    prefixes: ArcSwap<Vec<IpNet>>,
}

impl RecursionPolicy {
    /// A policy with `default` and no known prefix.
    pub fn new(default: RecursionDefault) -> Self {
        let policy = Self::default();
        policy.set_default(default);
        policy
    }

    /// The default for views without a recursion access list.
    pub fn default_rule(&self) -> RecursionDefault {
        match self.default.load(Ordering::Relaxed) {
            1 => RecursionDefault::Nobody,
            2 => RecursionDefault::Anyone,
            _ => RecursionDefault::KnownPrefixes,
        }
    }

    /// Changes the default.
    pub fn set_default(&self, default: RecursionDefault) {
        let value = match default {
            RecursionDefault::KnownPrefixes => 0,
            RecursionDefault::Nobody => 1,
            RecursionDefault::Anyone => 2,
        };
        self.default.store(value, Ordering::Relaxed);
    }

    /// Replaces the prefixes IPAM knows.
    pub fn set_prefixes(&self, prefixes: Vec<IpNet>) {
        self.prefixes.store(Arc::new(prefixes));
    }

    /// Whether a known prefix holds `address`.
    pub fn known(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.prefixes
            .load()
            .iter()
            .any(|prefix| prefix.contains(&address))
    }

    /// Whether the default allows `client` (a view without an access list).
    pub fn allows_by_default(&self, client: IpAddr) -> bool {
        match self.default_rule() {
            RecursionDefault::Anyone => true,
            RecursionDefault::Nobody => false,
            RecursionDefault::KnownPrefixes => {
                let client = client.to_canonical();
                client.is_loopback() || self.known(client)
            }
        }
    }
}

/// The settings of the forwarder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSettings {
    /// The default upstreams (`[dns] forwarders`); empty: only rules and stub zones forward.
    pub upstreams: Vec<UpstreamSpec>,
    /// The time one attempt has.
    pub timeout: Duration,
    /// Attempts after the first.
    pub retries: u8,
    /// The server's EDNS UDP size (`edns.udp_size`), the upper bound of a UDP answer.
    pub udp_size: u16,
    /// Count forwarded answers in the engine's metrics.
    pub metrics: bool,
    /// The cache; `None` keeps none.
    pub cache: Option<CacheSettings>,
    /// The time a client waits for an upstream before it gets a stale answer.
    pub stale_budget: Duration,
    /// The CA (PEM) DoT and DoH certificates are checked against, instead of the system's
    /// roots.
    pub upstream_ca: Option<Vec<u8>>,
    /// The denial cache answers (`[dns.recursion] aggressive_nsec`). Forwarded answers feed
    /// the denial cache too, so it holds whether the resolver runs or not.
    pub aggressive_nsec: bool,
    /// The denial cache's bound (`[dns.recursion] denial_entries` under the profile),
    /// whether the resolver runs or not.
    pub denial_entries: usize,
    // WP10.1: the recursive resolver.
    /// The recursive resolver; `None` runs none (every name then needs a rule, a stub zone
    /// or `upstreams`).
    pub recursion: Option<EngineSettings>,
    // WP10.2: the validator.
    /// DNSSEC validation of the engine's and the upstreams' answers (TGL-12); `None`
    /// leaves every answer unvalidated (the Lab profile may).
    pub validation: Option<ValidationSettings>,
}

// WP10.2: the validator's settings.
/// How the forwarder validates (recursion plan section 2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationSettings {
    /// The cost caps.
    pub caps: ValidationCaps,
    /// The most zones whose key sets the validator keeps (the infrastructure cache's
    /// bound on cuts, per profile).
    pub key_sets: usize,
    /// How long a bogus answer stays in the cache, in seconds (RFC 9520).
    pub failure_ttl: u32,
}

impl Default for ValidationSettings {
    fn default() -> Self {
        Self {
            caps: ValidationCaps::DEFAULT,
            key_sets: 10_000,
            failure_ttl: 60,
        }
    }
}
// WP10.2: end.

impl Default for ForwardSettings {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
            retries: DEFAULT_RETRIES,
            udp_size: SERVER_UDP_PAYLOAD,
            metrics: true,
            cache: Some(CacheSettings::default()),
            stale_budget: DEFAULT_STALE_BUDGET,
            upstream_ca: None,
            aggressive_nsec: DenialSettings::default().aggressive,
            denial_entries: DenialSettings::default().entries,
            recursion: None,
            validation: None,
        }
    }
}

/// What the forwarder counted since it started.
#[derive(Debug, Default)]
struct ForwardCounters {
    submitted: AtomicU64,
    dropped: AtomicU64,
    answered: AtomicU64,
    failed: AtomicU64,
    timeouts: AtomicU64,
    refused: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    stale: AtomicU64,
    prefetched: AtomicU64,
    // WP10.3: the worker's answers from the failure and denial caches.
    failure_hits: AtomicU64,
    synthesized: [AtomicU64; 4],
}

// dns-visibility: the upstreams of one rule for the status.
/// The upstreams of one rule, the default forwarder or a stub zone, with their figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamGroup {
    /// The forwarding rule; `None` for the default forwarder of the configuration and for
    /// a stub zone.
    pub rule: Option<ForwardRuleId>,
    /// The stub zone, for the name servers of a stub zone.
    pub stub: Option<ZoneId>,
    /// The `rule` label of the metrics: the rule's suffix, `default`, or `stub:` and the
    /// zone.
    pub label: String,
    /// The upstreams in the rule's order.
    pub upstreams: Vec<MemberHealth>,
}
// dns-visibility: end.

/// A copy of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardStats {
    /// Queries handed over.
    pub submitted: u64,
    /// Queries dropped because the queue was full.
    pub dropped: u64,
    /// Answers relayed from an upstream.
    pub answered: u64,
    /// Queries answered with SERVFAIL because nothing answered.
    pub failed: u64,
    /// Queries whose upstream attempts all failed or timed out.
    pub timeouts: u64,
    /// Queries refused (recursion not allowed, no upstream).
    pub refused: u64,
    /// Answers from the cache on the query path.
    pub hits: u64,
    /// Queries the cache could not answer.
    pub misses: u64,
    /// Stale answers.
    pub stale: u64,
    /// Entries prefetched.
    pub prefetched: u64,
    // WP10.3: the worker's answers from the failure and denial caches.
    /// Queries the worker answered SERVFAIL from the failure cache (RFC 9520).
    pub failure_hits: u64,
    /// Answers synthesized from the denial cache, by kind in the order of `DenialKind::ALL`
    /// (`nxdomain`, `nodata`, `wildcard`, `nxdomain_cut`).
    pub synthesized: [u64; 4],
}

impl ForwardStats {
    /// The share of cache lookups that hit, when there were any.
    #[allow(clippy::cast_precision_loss, reason = "a ratio for people")]
    pub fn hit_ratio(&self) -> Option<f64> {
        let lookups = self.hits + self.misses;
        (lookups > 0).then(|| self.hits as f64 / lookups as f64)
    }
}

/// The state of one stub zone, for the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubReport {
    /// The zone's apex.
    pub zone: DnsName,
    /// The name servers' addresses learned, `address:port`.
    pub servers: Vec<String>,
    /// Why the last attempt to learn them failed.
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct StubState {
    /// Shared, so that a query takes them without copying what a peer named.
    specs: Arc<[UpstreamSpec]>,
    expires: Option<Instant>,
    retry_at: Option<Instant>,
    error: Option<String>,
}

/// One stub zone's learned servers and the gate of the one query that learns them again.
/// The state's lock is held only to read or swap it, never across the network: while one
/// query learns, the others serve the servers learned before, or fail when there are none
/// yet; no query waits for another's learning, and other stub zones never do.
#[derive(Debug, Default)]
struct StubSlot {
    state: Mutex<StubState>,
    learning: tokio::sync::Mutex<()>,
}

impl StubSlot {
    /// The servers known at `now`, and whether they are due to be learned again.
    fn snapshot(&self, now: Instant) -> (Arc<[UpstreamSpec]>, bool) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = state.expires.is_some_and(|expires| expires > now);
        let waiting = state.retry_at.is_some_and(|retry| retry > now);
        (Arc::clone(&state.specs), !fresh && !waiting)
    }
}

struct Submitted {
    query: ForwardQuery,
    at: Instant,
}

struct Shared {
    settings: ForwardSettings,
    catalog: CatalogHandle,
    log: Option<Arc<dyn QueryLogSink>>,
    counters: ForwardCounters,
    cache: Option<Cache>,
    pools: Pools,
    recursion: Arc<RecursionPolicy>,
    stubs: Mutex<HashMap<ZoneId, Arc<StubSlot>>>,
    stub_reports: Mutex<BTreeMap<ZoneId, StubReport>>,
    // WP10.1: the engine, its infrastructure cache and the audit of its flushes.
    engine: Option<Arc<Engine<NetAuthority>>>,
    infra: Option<Arc<Infra>>,
    audit: std::sync::OnceLock<Arc<dyn TransferAudit>>,
    // WP10.2: the validator, the anchors it reads, the key sets of forwarded zones when
    // no engine runs, the rules whose upstream strips the DNSSEC records, and the time of
    // the last RFC 8145 signaling query.
    validator: Option<Arc<DnssecValidator>>,
    anchors: Arc<CatalogAnchors>,
    forward_infra: Infra,
    strips: Mutex<BTreeSet<ForwardRuleId>>,
    signaled: Mutex<Option<Instant>>,
    // WP10.3: the denial cache beside the answer cache, and the failure cache the worker
    // reads and the engine fills.
    denials: Option<Arc<Denials>>,
    failures: Option<Arc<Failures>>,
    /// Held for writing by a flush, for reading while an answer goes into the caches
    /// ([`Shared::admit`]).
    gate: RwLock<()>,
    /// The flush generation, raised under the gate after each flush.
    generation: AtomicU64,
    /// The route flushes not audited yet: one record for a run of them.
    route_flushes: Mutex<Option<RouteFlush>>,
}

/// The route flushes since the last audit record.
#[derive(Debug)]
struct RouteFlush {
    suffixes: BTreeSet<DnsName>,
    rules: BTreeSet<ForwardRuleId>,
    stubs: BTreeSet<ZoneId>,
    revision: Revision,
    entries: usize,
    last: Instant,
}

/// One client question's way through the routes: the flush generation it started under,
/// and its alias chain across routes, which the per-query budgets bound as a whole.
#[derive(Debug, Clone)]
struct Chain {
    /// The flush generation when the question was taken up.
    ticket: u64,
    /// The names the chain reached, the question's first.
    seen: Vec<Vec<u8>>,
    /// The CNAME and DNAME links followed across routes.
    links: usize,
    /// The engine's quota of the client query, shared by every part it resolves.
    quota: Option<Arc<Quota>>,
    /// No part of the chain starts after this (the work budget's wall clock), and no
    /// sub-query of a forwarded part's validation runs past it.
    deadline: Instant,
    /// The validation's sub-queries and checks over every part: one pair of caps.
    spent: Arc<crate::recursion::validator::Spent>,
}

/// How the rest of a chain that left its route was resolved.
enum Followed {
    /// The answer to the client's question, and its verdict.
    Answer(Vec<u8>, Option<Validation>),
    /// No answer: SERVFAIL with this cause.
    Failed(FailureCause),
}

/// The engine of `settings` and its infrastructure cache, with the hints of the file or
/// the shipped ones (a file that cannot be read falls back to the shipped hints, loudly;
/// the role checks the file before it starts).
fn start_engine(
    settings: &EngineSettings,
    failures: Arc<Failures>,
) -> (Arc<Engine<NetAuthority>>, Arc<Infra>) {
    let bounds = settings.recursion.infra;
    let servers = Arc::new(ServerTable::new(bounds.servers, bounds.ttl));
    let infra = Arc::new(Infra::new(bounds));
    let hints = match &settings.hints {
        None => Hints::shipped(),
        Some(path) => Hints::from_file(path).unwrap_or_else(|error| {
            tracing::error!(%error, "the root hints file cannot be read: the shipped hints are used");
            Hints::shipped()
        }),
    };
    let engine = Engine::new(
        NetAuthority::new(Arc::clone(&servers)),
        Arc::clone(&infra) as Arc<dyn crate::recursion::InfraCache>,
        servers,
        failures,
        hints,
        settings,
    );
    (Arc::new(engine), infra)
}

/// The forwarder; see the module documentation.
pub struct Forwarder {
    queue: mpsc::Sender<Submitted>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder")
            .field("upstreams", &self.shared.settings.upstreams)
            .field("cache", &self.shared.cache)
            .finish_non_exhaustive()
    }
}

/// The route of a query.
#[derive(Debug, Clone)]
enum Route {
    Default,
    Rule(Box<ForwardRule>),
    Stub(Box<Zone>),
    // WP10.0: the route of a rule of mode `recurse` (recursion plan section 2.7); the
    // iterative engine of WP10.1 answers it, until then it fails as a route without
    // upstreams does.
    Recurse(Box<ForwardRule>),
}

/// Whether the lowercase wire name `qname` is at or below `suffix`, without allocating.
pub fn within(qname: &[u8], suffix: &DnsName) -> bool {
    if suffix.is_root() {
        return true;
    }
    let (have, want) = (name::label_count(qname), suffix.label_count());
    if want > have {
        return false;
    }
    let mut tail = name::suffix(qname, have - want);
    for label in suffix.labels() {
        let Some(&len) = tail.first() else {
            return false;
        };
        let len = usize::from(len);
        if tail.len() < 1 + len || !tail[1..=len].eq_ignore_ascii_case(label.as_bytes()) {
            return false;
        }
        tail = &tail[1 + len..];
    }
    true
}

/// The stub zone with the longest apex at or above `qname`.
fn stub_for<'a>(catalog: &'a Catalog, qname: &[u8]) -> Option<&'a Zone> {
    catalog
        .stub_zones()
        .filter(|zone| within(qname, &zone.name))
        .max_by_key(|zone| zone.name.label_count())
}

/// What routes a name: the stub zone, when it is at least as deep as the rule; else the
/// forwarding rule; else neither (the view's default resolution). Read without allocating.
enum Routed<'a> {
    Default,
    Rule(&'a ForwardRule),
    Stub(&'a Zone),
}

impl Routed<'_> {
    /// The path the denial cache scopes this route's denials by, in `view`.
    fn denial_scope(&self, view: Option<ViewId>) -> DenialScope {
        match self {
            Routed::Default => DenialScope::of_view(view),
            Routed::Rule(rule) => DenialScope {
                view,
                route: DenialRoute::Rule(rule.id),
                suffix_labels: rule.suffix.label_count(),
            },
            Routed::Stub(zone) => DenialScope {
                view,
                route: DenialRoute::Stub(zone.id),
                suffix_labels: zone.name.label_count(),
            },
        }
    }
}

fn routed<'a>(catalog: &'a Catalog, qname: &[u8], rule: Option<ForwardRuleId>) -> Routed<'a> {
    let rule = rule.and_then(|id| catalog.forward_rule(id));
    match (stub_for(catalog, qname), rule) {
        (Some(stub), Some(rule)) if stub.name.label_count() >= rule.suffix.label_count() => {
            Routed::Stub(stub)
        }
        (Some(stub), None) => Routed::Stub(stub),
        (_, Some(rule)) => Routed::Rule(rule),
        (None, None) => Routed::Default,
    }
}

fn route(catalog: &Catalog, qname: &[u8], rule: Option<ForwardRuleId>) -> Route {
    match routed(catalog, qname, rule) {
        Routed::Stub(stub) => Route::Stub(Box::new(stub.clone())),
        // WP10.0
        Routed::Rule(rule) if rule.mode == tenko_core::dns::RuleMode::Recurse => {
            Route::Recurse(Box::new(rule.clone()))
        }
        Routed::Rule(rule) => Route::Rule(Box::new(rule.clone())),
        Routed::Default => Route::Default,
    }
}

impl Route {
    /// What routes the name, as the query path reads it.
    fn routed(&self) -> Routed<'_> {
        match self {
            Route::Default => Routed::Default,
            Route::Rule(rule) | Route::Recurse(rule) => Routed::Rule(rule),
            Route::Stub(zone) => Routed::Stub(zone),
        }
    }

    /// The path the denial cache scopes this route's denials by, in `view`.
    fn denial_scope(&self, view: Option<ViewId>) -> DenialScope {
        self.routed().denial_scope(view)
    }
}

impl Forwarder {
    /// Starts the dispatcher and the housekeeping on the current tokio runtime; they end
    /// when `stop` is canceled. `log` gets one entry per forwarded query; `recursion` is
    /// the default and the prefixes IPAM knows, which the role keeps current.
    pub fn start(
        settings: ForwardSettings,
        catalog: CatalogHandle,
        log: Option<Arc<dyn QueryLogSink>>,
        recursion: Arc<RecursionPolicy>,
        stop: CancellationToken,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        if settings.metrics {
            metrics::seal();
        }
        let (sender, receiver) = mpsc::channel(QUEUE);
        // WP10.3: the failure cache, as large as the answer cache, and the denial cache
        // beside the answer cache.
        let failures = settings.recursion.as_ref().map(|recursion| {
            let bound = settings
                .cache
                .as_ref()
                .map_or(crate::recursion::failure::FAILURE_BOUND, |cache| {
                    cache.entries
                });
            Arc::new(Failures::new(recursion.recursion.failure_max, bound))
        });
        let denials = settings.cache.as_ref().map(|cache| {
            // Secure records come from the validator's verdicts: its caps decide which
            // NSEC3 chains are kept.
            let caps = settings
                .validation
                .as_ref()
                .map_or(ValidationCaps::DEFAULT, |validation| validation.caps);
            Arc::new(Denials::new(DenialSettings {
                aggressive: settings.aggressive_nsec,
                entries: settings.denial_entries,
                nsec3_iterations: caps.nsec3_insecure_above,
                negative_ttl: cache.negative_ttl,
            }))
        });
        // WP10.1: the engine when recursion is on.
        let (engine, infra) = match (&settings.recursion, &failures) {
            (Some(recursion), Some(failures)) => {
                let (engine, infra) = start_engine(recursion, Arc::clone(failures));
                (Some(engine), Some(infra))
            }
            _ => (None, None),
        };
        // WP10.2: the validator over the catalog's anchors.
        let validator = settings.validation.as_ref().map(|validation| {
            Arc::new(DnssecValidator::new(
                validation.caps,
                validation.key_sets,
                settings.metrics,
            ))
        });
        let anchors = Arc::new(CatalogAnchors::new());
        anchors.refresh(&catalog.load());
        // Without the engine nothing learns zone cuts, so the validator's DS slots stay
        // empty and its key table holds the zone states; the cache only stands in for the
        // engine's, and never grows.
        let forward_infra = Infra::default();
        // WP10.2: end.
        let shared = Arc::new(Shared {
            cache: settings.cache.map(Cache::new),
            pools: Pools::new(settings.upstream_ca.clone()),
            settings,
            catalog,
            log,
            counters: ForwardCounters::default(),
            recursion,
            stubs: Mutex::new(HashMap::new()),
            stub_reports: Mutex::new(BTreeMap::new()),
            engine,
            infra,
            audit: std::sync::OnceLock::new(),
            validator,
            anchors,
            forward_infra,
            strips: Mutex::new(BTreeSet::new()),
            signaled: Mutex::new(None),
            denials,
            failures,
            gate: RwLock::new(()),
            generation: AtomicU64::new(0),
            route_flushes: Mutex::new(None),
        });
        let watch: Weak<dyn RouteWatch> = Arc::downgrade(&shared) as Weak<Shared>;
        shared.catalog.watch_routes(watch);
        let forwarder = Arc::new(Self {
            queue: sender,
            shared: Arc::clone(&shared),
        });
        let task = tokio::spawn(async move {
            tokio::join!(
                dispatch(Arc::clone(&shared), receiver, stop.clone()),
                housekeeping(shared, stop)
            );
        });
        (forwarder, task)
    }

    /// The configured default upstreams.
    pub fn upstreams(&self) -> &[UpstreamSpec] {
        &self.shared.settings.upstreams
    }

    /// The settings.
    pub fn settings(&self) -> &ForwardSettings {
        &self.shared.settings
    }

    /// The cache, when there is one.
    pub fn cache(&self) -> Option<&Cache> {
        self.shared.cache.as_ref()
    }

    /// Empties the cache, or the entries at or below `suffix` (by name or alias chain), with
    /// the denials and the resolver's failures there; `None` without a cache.
    pub fn flush(&self, suffix: Option<&DnsName>) -> Option<Flushed> {
        self.shared
            .flush_gated(suffix.map(std::slice::from_ref), None)
    }

    // WP10.3: the denial and failure caches.
    /// The denial cache, when there is an answer cache.
    pub fn denials(&self) -> Option<&Arc<Denials>> {
        self.shared.denials.as_ref()
    }

    /// The failure cache, when recursion is on.
    pub fn failures(&self) -> Option<&Arc<Failures>> {
        self.shared.failures.as_ref()
    }
    // WP10.3: end.

    /// The counters.
    pub fn stats(&self) -> ForwardStats {
        let counters = &self.shared.counters;
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ForwardStats {
            submitted: read(&counters.submitted),
            dropped: read(&counters.dropped),
            answered: read(&counters.answered),
            failed: read(&counters.failed),
            timeouts: read(&counters.timeouts),
            refused: read(&counters.refused),
            hits: read(&counters.hits),
            misses: read(&counters.misses),
            stale: read(&counters.stale),
            prefetched: read(&counters.prefetched),
            failure_hits: read(&counters.failure_hits),
            synthesized: [0, 1, 2, 3].map(|kind| read(&counters.synthesized[kind])),
        }
    }

    /// The stub zones the forwarder has tried, with their servers or the reason they failed.
    pub fn stubs(&self) -> Vec<StubReport> {
        let catalog = self.shared.catalog.load();
        let reports = self
            .shared
            .stub_reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        catalog
            .stub_zones()
            .map(|zone| {
                reports
                    .get(&zone.id)
                    .cloned()
                    .unwrap_or_else(|| StubReport {
                        zone: zone.name.clone(),
                        servers: Vec::new(),
                        error: None,
                    })
            })
            .collect()
    }

    /// The views whose recursion access list does not exist: they allow no client.
    pub fn recursion_problems(&self) -> Vec<String> {
        let catalog = self.shared.catalog.load();
        let mut problems = Vec::new();
        for view in catalog.view_rows() {
            if let Some(acl) = view.recursion
                && catalog.acl(acl).is_none()
            {
                problems.push(format!(
                    "view `{}` names recursion access list {acl}, which does not exist: no \
                     client of the view may recurse",
                    view.name
                ));
            }
        }
        problems
    }

    /// Why the upstreams of `[dns] forwarders` get no query, when they get none: the engine
    /// resolves every name no rule and no stub zone covers, and no view says `forward`.
    pub fn unused_upstreams(&self) -> Option<String> {
        let unused = !self.shared.settings.upstreams.is_empty()
            && self.shared.engine.is_some()
            && !self
                .shared
                .catalog
                .load()
                .view_rows()
                .any(|view| view.resolution == Some(ResolutionMode::Forward));
        unused.then(|| {
            format!(
                "the {} upstream(s) of [dns] forwarders are not used: the built-in recursion \
                 resolves the names outside the zones, and no view's resolution is forward; to \
                 send every such name to them, set [dns.recursion] enabled = false and restart, \
                 or create a forwarding rule for . with them",
                self.shared.settings.upstreams.len()
            )
        })
    }

    // dns-visibility: the upstreams of every rule with their figures.
    /// The upstreams of the default forwarder, of every forwarding rule (by suffix) and of
    /// the stub zones whose name servers were learned, each with its state and times; an
    /// upstream not asked yet is `unknown`.
    pub fn upstream_health(&self) -> Vec<UpstreamGroup> {
        let catalog = self.shared.catalog.load();
        let pools = &self.shared.pools;
        let measured = |key: PoolKey, specs: &[UpstreamSpec]| match pools.held(key) {
            Some(set) => set.health(),
            None => specs.iter().map(MemberHealth::unmeasured).collect(),
        };
        let mut groups = Vec::new();
        if !self.shared.settings.upstreams.is_empty() {
            groups.push(UpstreamGroup {
                rule: None,
                stub: None,
                label: "default".to_owned(),
                upstreams: measured(PoolKey::Default, &self.shared.settings.upstreams),
            });
        }
        let mut rules: Vec<&ForwardRule> = catalog.forward_rules().collect();
        rules.sort_by(|left, right| left.suffix.as_str().cmp(right.suffix.as_str()));
        for rule in rules {
            groups.push(UpstreamGroup {
                rule: Some(rule.id),
                stub: None,
                label: rule.suffix.as_str().to_owned(),
                upstreams: measured(PoolKey::Rule(rule.id), &UpstreamSpec::of_rule(rule)),
            });
        }
        for zone in catalog.stub_zones() {
            if let Some(set) = pools.held(PoolKey::Stub(zone.id)) {
                groups.push(UpstreamGroup {
                    rule: None,
                    stub: Some(zone.id),
                    label: set.rule().to_owned(),
                    upstreams: set.health(),
                });
            }
        }
        groups
    }
    // dns-visibility: end.

    /// The recursion policy the check reads.
    pub fn recursion(&self) -> &RecursionPolicy {
        &self.shared.recursion
    }

    // WP10.1: the engine for the status, the node commands and the role.
    /// The recursive resolver, when recursion is on.
    pub fn engine(&self) -> Option<&Arc<Engine<NetAuthority>>> {
        self.shared.engine.as_ref()
    }

    /// Where the flush of the answer cache for unwanted answers is audited (the role's
    /// store); the first call wins.
    pub fn set_audit(&self, audit: Arc<dyn TransferAudit>) {
        let _ = self.shared.audit.set(audit);
    }
    // WP10.1: end.

    // WP10.2: the validator and the anchors for the status, the node commands and the role.
    /// The validator, when validation is on.
    pub fn validator(&self) -> Option<&Arc<DnssecValidator>> {
        self.shared.validator.as_ref()
    }

    /// The trust anchors as the validator reads them.
    pub fn anchors(&self) -> &Arc<CatalogAnchors> {
        &self.shared.anchors
    }

    /// The forwarding rules whose upstream answered without the DNSSEC records a secure
    /// zone has (`dns.forwarder.strips_dnssec`), since the last secure answer of each.
    pub fn stripping_rules(&self) -> Vec<ForwardRuleId> {
        self.shared
            .strips
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }
    // WP10.2: end.
}

impl Shared {
    /// Empties the answer, denial and failure caches, or what they hold at or below any of
    /// `suffixes` (the root, or more than [`FLUSH_SUFFIXES`] of them, count as everything);
    /// `None` without an answer cache. The caller holds the gate for writing.
    fn flush_caches(&self, suffixes: Option<&[DnsName]>) -> Option<Flushed> {
        let wires: Option<Vec<Vec<u8>>> =
            wide(suffixes).map(|suffixes| suffixes.iter().map(DnsName::to_wire).collect());
        let each = |flush: &dyn Fn(Option<&[u8]>)| match &wires {
            None => flush(None),
            Some(wires) => wires.iter().for_each(|wire| flush(Some(wire))),
        };
        // The failures of the recursive resolver go with the cache (RFC 9520), and the
        // denial records of the zones under the suffixes.
        if let Some(engine) = &self.engine {
            each(&|suffix| {
                engine.flush_failures(suffix);
            });
        }
        if let Some(denials) = &self.denials {
            each(&|suffix| {
                denials.flush(suffix);
            });
        }
        self.cache.as_ref().map(|cache| match &wires {
            None => cache.flush(None),
            Some(wires) => cache.flush_within(&wires.iter().map(Vec::as_slice).collect::<Vec<_>>()),
        })
    }

    /// Flushes the caches under the gate, with `swap` (a new catalog taken into use) between
    /// the flush and the raise of the generation: a resolution that started before puts
    /// nothing in after, and one that sees the new generation reads what `swap` stored.
    fn flush_gated(
        &self,
        suffixes: Option<&[DnsName]>,
        swap: Option<&mut dyn FnMut()>,
    ) -> Option<Flushed> {
        let _gate = self.gate.write().unwrap_or_else(PoisonError::into_inner);
        let flushed = self.flush_caches(suffixes);
        if let Some(swap) = swap {
            swap();
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        flushed
    }

    /// The gate for an answer of a resolution that started under the flush generation
    /// `ticket`, held while the answer goes into the caches; `None` when a flush came since.
    fn admit(&self, ticket: u64) -> Option<RwLockReadGuard<'_, ()>> {
        let gate = self.gate.read().unwrap_or_else(PoisonError::into_inner);
        (self.generation.load(Ordering::SeqCst) == ticket).then_some(gate)
    }

    /// The way of a client question for `qname` taken up now. Taken before the catalog is
    /// read: a question that sees the generation a route change raised reads the catalog
    /// that brought it.
    fn chain(&self, qname: &[u8]) -> Chain {
        let now = Instant::now();
        let budget = self
            .engine
            .as_ref()
            .map_or(WorkBudget::DEFAULT, |engine| engine.settings().budget);
        Chain {
            ticket: self.generation.load(Ordering::SeqCst),
            seen: vec![qname.to_vec()],
            links: 0,
            quota: self
                .engine
                .as_ref()
                .map(|_| Quota::for_client(&budget, now)),
            deadline: now + budget.wall,
            spent: Arc::default(),
        }
    }

    /// Where `scope`'s route ends for a resolution under the flush generation `ticket`:
    /// whether another route governs a name, in `scope`'s view.
    fn border(&self, scope: DenialScope, ticket: u64) -> Border {
        let catalog = self.catalog.load_full();
        Border {
            epoch: ticket,
            leaves: Arc::new(move |name: &[u8]| {
                routed(&catalog, name, catalog.forwarders().find(name, scope.view))
                    .denial_scope(scope.view)
                    .route
                    != scope.route
            }),
        }
    }

    /// Validates `message`, the answer to `question` through one route; when its chain
    /// leaves the route, only the links up to the border, as an answer of type CNAME: their
    /// signatures, and no proof for the target, which the other route answers.
    async fn validate_part(
        &self,
        validator: &DnssecValidator,
        message: &[u8],
        question: &OwnedQuestion,
        crossing: Option<&alias::Crossing>,
        fetch: &dyn KeyFetch,
    ) -> Validation {
        let Some(crossing) = crossing else {
            return self.validate(validator, message, question, fetch).await;
        };
        let links = alias::links(&question.qname, types::CNAME, question.qclass, crossing);
        let as_alias = OwnedQuestion {
            qtype: types::CNAME,
            ..question.clone()
        };
        self.validate(validator, &links, &as_alias, fetch).await
    }

    /// Resolves the rest of a chain that left its route at `crossing.target` through the
    /// route that governs the target, and combines the answer: the links before the border
    /// (`first` their verdict), then the target's answer, which is cached under its own
    /// question as well.
    fn follow<'a>(
        self: &'a Arc<Self>,
        crossing: alias::Crossing,
        first: Option<Validation>,
        question: &'a OwnedQuestion,
        view: Option<ViewId>,
        mut chain: Chain,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Followed> + Send + 'a>> {
        Box::pin(async move {
            chain.links += crossing.links;
            let budget = usize::from(
                self.engine
                    .as_ref()
                    .map_or(WorkBudget::DEFAULT.restarts, |engine| {
                        engine.settings().budget.restarts
                    }),
            );
            if chain.links > budget || chain.seen.contains(&crossing.target) {
                // A chain longer than the budget, or a loop between routes.
                return Followed::Failed(FailureCause::Budget(BudgetBound::Restarts));
            }
            if Instant::now() >= chain.deadline {
                return Followed::Failed(FailureCause::Budget(BudgetBound::Time));
            }
            chain.seen.push(crossing.target.clone());
            let links = chain.links;
            let catalog = self.catalog.load_full();
            let rule = catalog.forwarders().find(&crossing.target, view);
            let route = route(&catalog, &crossing.target, rule);
            let target = OwnedQuestion {
                qname: crossing.target.clone(),
                ..question.clone()
            };
            let key = self
                .cache
                .as_ref()
                .map(|_| CacheKey::new(view, &target.qname, target.qtype, target.qclass));
            let scope = route.denial_scope(view);
            let part = if let Some(engine) = self
                .engine
                .clone()
                .filter(|_| self.recurses(&catalog, &route, view))
            {
                let (resolved, validation) = self
                    .recurse(&engine, &target, key.as_ref(), scope, chain)
                    .await;
                match resolved.outcome {
                    crate::recurse::Outcome::Failed { cause, .. } => Err(cause),
                    crate::recurse::Outcome::Refused => Err(FailureCause::NoReachableAuthority),
                    _ => Ok((resolved.message.clone(), validation)),
                }
            } else if matches!(route, Route::Default)
                && self.default_resolution(&catalog, view) == ResolutionMode::Refuse
            {
                // The view resolves no name outside its rules: the chain up to the border,
                // which nothing proves complete.
                let links =
                    alias::links(&question.qname, question.qtype, question.qclass, &crossing);
                return Followed::Answer(links, alias::merge(first, None));
            } else {
                match self.set_for(&route).await {
                    Err(_) => Err(FailureCause::NoReachableAuthority),
                    Ok(set) => {
                        let rule = match &route {
                            Route::Rule(rule) => Some(rule.id),
                            _ => None,
                        };
                        Arc::clone(self)
                            .fetch(set, target, key, rule, scope, chain)
                            .await
                            .map_err(|_| FailureCause::NoReachableAuthority)
                    }
                }
            };
            // The links of the rest count against the budget of the whole chain.
            let part = part.and_then(|(last, validation)| {
                if links + alias::link_count(&last) > budget {
                    Err(FailureCause::Budget(BudgetBound::Restarts))
                } else {
                    Ok((last, validation))
                }
            });
            match part.map(|(last, validation)| {
                alias::combine(
                    &question.qname,
                    question.qtype,
                    question.qclass,
                    &crossing,
                    &last,
                )
                .map(|answer| (answer, validation))
            }) {
                Ok(Some((answer, validation))) => {
                    Followed::Answer(answer, alias::merge(first, validation))
                }
                Ok(None) => Followed::Failed(FailureCause::NoReachableAuthority),
                Err(cause) => Followed::Failed(cause),
            }
        })
    }

    // WP10.1: the view's resolution for a name no rule and no stub zone covers.
    /// How a name no rule and no stub zone covers is resolved for `view`: the view's
    /// `resolution`, else recursion when the engine runs (REC-Q2), else the default
    /// forwarder. Allocates nothing.
    fn default_resolution(&self, catalog: &Catalog, view: Option<ViewId>) -> ResolutionMode {
        let mode = view
            .and_then(|view| catalog.view(view))
            .and_then(|view| view.resolution)
            .unwrap_or(ResolutionMode::Recurse);
        match mode {
            ResolutionMode::Recurse if self.engine.is_none() => ResolutionMode::Forward,
            other => other,
        }
    }

    /// Whether the engine resolves what `routed` routes for `view`: only its failures
    /// answer a name, never for one a forwarding rule or a stub zone sends elsewhere.
    fn resolves(&self, catalog: &Catalog, routed: &Routed<'_>, view: Option<ViewId>) -> bool {
        self.engine.is_some()
            && match routed {
                Routed::Rule(rule) => rule.mode == tenko_core::dns::RuleMode::Recurse,
                Routed::Default => {
                    self.default_resolution(catalog, view) == ResolutionMode::Recurse
                }
                Routed::Stub(_) => false,
            }
    }

    /// Whether `route` is resolved by the engine for `view`.
    fn recurses(&self, catalog: &Catalog, route: &Route, view: Option<ViewId>) -> bool {
        self.resolves(catalog, &route.routed(), view)
    }

    /// Resolves `question` with the engine up to the border of `scope`'s route, the rest
    /// of a chain past it through its own route, validates the answer (WP10.2) and puts it
    /// into the cache under `key`.
    #[allow(
        clippy::too_many_lines,
        reason = "one resolution from the engine to the cache"
    )]
    async fn recurse(
        self: &Arc<Self>,
        engine: &Arc<Engine<NetAuthority>>,
        question: &OwnedQuestion,
        key: Option<&CacheKey>,
        scope: DenialScope,
        chain: Chain,
    ) -> (Arc<Resolved>, Option<Validation>) {
        let view = scope.view;
        // The catalog the policy reads decides whether the answer carries its delegation,
        // so that a new NSDNAME or NSIP trigger applies to the next resolution, not only
        // after the housekeeping noted it.
        let carry = self.catalog.load().policy().has_ns_triggers();
        // One quota for the client query: its resolution, every part of its chain and its
        // validation's sub-queries.
        let quota = chain.quota.clone().unwrap_or_else(|| {
            crate::recurse::Quota::for_client(&engine.settings().budget, Instant::now())
        });
        let border = self.border(scope, chain.ticket);
        let resolved = engine
            .resolve_carrying(
                crate::recurse::Question {
                    qname: &question.qname,
                    qtype: question.qtype,
                    qclass: question.qclass,
                    view,
                },
                carry,
                Some(Arc::clone(&quota)),
                Some(border.clone()),
            )
            .await;
        // The engine composed the message: it always reads.
        let crossing = match resolved.outcome {
            crate::recurse::Outcome::Answered => {
                alias::crossing(&resolved.message, question.qtype, &*border.leaves).ok()
            }
            _ => None,
        }
        .flatten();
        // WP10.2: the validator's verdict decides the entry's state; a query with CD never
        // waits for a sub-query, and its answer is cached only when the walk could judge
        // it from what it holds.
        let validation = match (&self.validator, resolved.outcome) {
            (Some(validator), crate::recurse::Outcome::Answered) => {
                let fetch = EngineFetch::new(Arc::clone(engine))
                    .with_quota(quota)
                    .with_spent(Arc::clone(&chain.spent));
                let no_fetch = NoFetch::new(Arc::clone(&chain.spent));
                let fetch: &dyn KeyFetch = if question.cd { &no_fetch } else { &fetch };
                Some(
                    self.validate_part(
                        validator,
                        &resolved.message,
                        question,
                        crossing.as_ref(),
                        fetch,
                    )
                    .await,
                )
            }
            _ => None,
        };
        let ticket = chain.ticket;
        // A chain that left the route: the rest through its own route, one answer of both.
        let (resolved, validation, combined) = match crossing {
            None => (resolved, validation, false),
            Some(crossing) => {
                let (message, rcode, outcome, validation) = match self
                    .follow(crossing, validation, question, view, chain)
                    .await
                {
                    Followed::Answer(message, validation) => {
                        let rcode = message.get(3).map_or(2, |flags| flags & 0x0f);
                        (
                            message,
                            rcode,
                            crate::recurse::Outcome::Answered,
                            validation,
                        )
                    }
                    Followed::Failed(cause) => (
                        alias::servfail(&question.qname, question.qtype, question.qclass),
                        2,
                        crate::recurse::Outcome::Failed {
                            cause,
                            cached: false,
                        },
                        None,
                    ),
                };
                let resolved = Arc::new(Resolved {
                    message,
                    rcode,
                    outcome,
                    stopped_by_quota: false,
                    ..(*resolved).clone()
                });
                (resolved, validation, true)
            }
        };
        // An answer composed without its delegation while the carry is on (joined with a
        // question asked before the trigger came) is answered but not kept: the cache would
        // serve it past the triggers NSDNAME and NSIP.
        let keep = resolved.carried || !(carry || engine.carries());
        // A validation a limit of this client query cut short is its failure alone: no
        // entry, no denial and no failure for any other client.
        let cut_short = validation.is_some_and(|validation| validation.is_limit());
        if resolved.cacheable()
            && !cut_short
            && let (Some(cache), Some(key)) = (&self.cache, key)
            && let Some(_admitted) = self.admit(ticket)
        {
            let verdict = match validation {
                Some(validation) if validation.state != SecurityState::Unvalidated => {
                    // WP10.3: a bogus answer is a failure of RFC 9520: held 5 s, doubling
                    // on each repeat. A combined answer's failure is its parts': the
                    // entry alone holds it, and goes with a flush of either route.
                    let mut verdict = validation.verdict(self.failure_ttl());
                    if validation.state == SecurityState::Bogus
                        && !combined
                        && let Some(failures) = &self.failures
                    {
                        let cause = FailureCause::Bogus(
                            validation.ede.unwrap_or(ExtendedError::DNSSEC_BOGUS),
                        );
                        let hold = failures.record(key, cause, Instant::now());
                        verdict.max_ttl =
                            Some(u32::try_from(hold.as_secs()).unwrap_or(u32::MAX).max(1));
                    }
                    Some(verdict)
                }
                _ if !question.cd => Some(Verdict::UNVALIDATED),
                _ => None,
            };
            if let Some(verdict) = verdict.filter(|_| keep) {
                cache.insert_with(key, &resolved.message, Instant::now(), None, &verdict);
                // A combined answer's denials are its target's, kept on its route.
                if !combined {
                    self.keep_denials(
                        scope,
                        &resolved.message,
                        &verdict,
                        Origin::Recursion,
                        resolved.carried,
                    );
                }
            }
            // The carry turned on, and the cache was flushed, between the composition and the
            // insert: the answer kept without its delegation goes again.
            if keep && !resolved.carried && engine.carries() {
                cache.flush(Some(&question.qname));
            }
        }
        (resolved, validation)
    }
    // WP10.1: end.

    // WP10.3: the denial cache's records come from what the answer cache keeps.
    /// Keeps the denial records (or, unsigned, the NXDOMAIN of RFC 8020) of `message`,
    /// which came from `origin` on the path `scope`; `carried` when the resolver composed
    /// it while answers carry their delegation.
    fn keep_denials(
        &self,
        scope: DenialScope,
        message: &[u8],
        verdict: &Verdict,
        origin: Origin,
        carried: bool,
    ) {
        if let Some(denials) = &self.denials {
            denials.insert_carried(scope, message, verdict, origin, Instant::now(), carried);
        }
    }
    // WP10.3: end.

    // WP10.2: validation.
    /// How long a bogus answer stays in the cache.
    fn failure_ttl(&self) -> u32 {
        self.settings
            .validation
            .as_ref()
            .map_or(60, |validation| validation.failure_ttl)
    }

    /// Validates `message`, the answer to `question`, with `fetch` for the chain's
    /// sub-queries.
    async fn validate(
        &self,
        validator: &DnssecValidator,
        message: &[u8],
        question: &OwnedQuestion,
        fetch: &dyn KeyFetch,
    ) -> Validation {
        let Ok((qname, _)) = DnsName::from_wire(&question.qname) else {
            return validator.cut_short(None, question.cd, Limit::Unparsed, 0);
        };
        let root = DnsName::root();
        let infra: &dyn InfraCache = match &self.infra {
            Some(infra) => infra.as_ref(),
            None => &self.forward_infra,
        };
        let context = ChainContext {
            qname: &qname,
            qtype: question.qtype,
            zone: &root,
            cd: question.cd,
            anchors: self.anchors.as_ref(),
            infra,
            fetch,
            now: validate::now(),
            caps: validator.caps(),
        };
        validator.validate(message, &context).await
    }

    /// Remembers whether `rule`'s upstream strips the DNSSEC records: an answer bogus
    /// for missing signatures marks it, a secure answer clears it.
    fn note_strips(&self, rule: Option<ForwardRuleId>, validation: Option<Validation>) {
        let (Some(rule), Some(validation)) = (rule, validation) else {
            return;
        };
        let mut strips = self.strips.lock().unwrap_or_else(PoisonError::into_inner);
        match validation.state {
            SecurityState::Bogus
                if validation.reason == Some(crate::recursion::BogusReason::MissingRrsig) =>
            {
                if strips.insert(rule) {
                    tracing::warn!(%rule, "the rule's upstream answers without the DNSSEC records of a secure zone (dns.forwarder.strips_dnssec)");
                }
            }
            SecurityState::Secure => {
                strips.remove(&rule);
            }
            _ => {}
        }
    }

    /// Whether the RFC 8509 sentinel says a secure A or AAAA answer for `request` is not
    /// to be given: the first label names a root key tag the node does not trust (`is-ta`)
    /// or does trust (`not-ta`). Only with validation on, the sentinel on, and no CD.
    fn sentinel_refuses(&self, qname: &[u8], qtype: u16, cd: bool, state: SecurityState) -> bool {
        if self.validator.is_none()
            || cd
            || state != SecurityState::Secure
            || !(qtype == TYPE_A || qtype == TYPE_AAAA)
            || !self
                .settings
                .recursion
                .as_ref()
                .is_some_and(|recursion| recursion.recursion.key_sentinel)
        {
            return false;
        }
        match validate::sentinel(qname) {
            Some(validate::Sentinel::IsTrustAnchor(tag)) => !self.anchors.has_root_tag(tag),
            Some(validate::Sentinel::NotTrustAnchor(tag)) => self.anchors.has_root_tag(tag),
            None => false,
        }
    }

    /// Sends the RFC 8145 signaling query (`_ta-<tags>.` NULL to the root) once a day
    /// when it is on and the root has trusted keys.
    fn signal_if_due(self: &Arc<Self>, engine: &Arc<Engine<NetAuthority>>) {
        if self.validator.is_none()
            || !self
                .settings
                .recursion
                .as_ref()
                .is_some_and(|recursion| recursion.recursion.signaling)
        {
            return;
        }
        let now = Instant::now();
        let Some(name) = validate::signaling_name(&self.anchors.root_tags()) else {
            // No trusted root key yet: tried again at the next tick.
            return;
        };
        {
            let mut signaled = self.signaled.lock().unwrap_or_else(PoisonError::into_inner);
            if signaled.is_some_and(|at| now.duration_since(at) < validate::SIGNALING_PERIOD) {
                return;
            }
            *signaled = Some(now);
        }
        let engine = Arc::clone(engine);
        tokio::spawn(async move {
            let qname = name.to_wire();
            let resolved = engine
                .resolve(crate::recurse::Question {
                    qname: &qname,
                    qtype: 10,
                    qclass: CLASS_IN,
                    view: None,
                })
                .await;
            tracing::debug!(name = %name, outcome = ?resolved.outcome, "the trust anchor signaling query was sent (RFC 8145)");
        });
    }
    // WP10.2: end.

    fn recursion_allowed(&self, catalog: &Catalog, view: Option<ViewId>, client: IpAddr) -> bool {
        let client = client.to_canonical();
        if let Some(list) = view
            .and_then(|view| catalog.view(view))
            .and_then(|view| view.recursion)
        {
            return catalog
                .acl(list)
                .is_some_and(|acl| acl.allows(client, None));
        }
        self.recursion.allows_by_default(client)
    }

    fn budget(&self) -> Budget {
        Budget {
            timeout: self.settings.timeout,
            retries: self.settings.retries,
        }
    }

    /// The upstream set of a route.
    async fn set_for(self: &Arc<Self>, route: &Route) -> Result<Arc<UpstreamSet>, String> {
        match route {
            Route::Stub(zone) => self.stub_set(zone).await,
            other => self.direct_set(other),
        }
    }

    /// The upstream set of the default forwarder or a rule (a stub zone has none).
    fn direct_set(&self, route: &Route) -> Result<Arc<UpstreamSet>, String> {
        match route {
            Route::Default => self
                .pools
                .get(PoolKey::Default, "default", &self.settings.upstreams),
            Route::Rule(rule) => self.pools.get(
                PoolKey::Rule(rule.id),
                rule.suffix.as_str(),
                &UpstreamSpec::of_rule(rule),
            ),
            Route::Stub(zone) => Err(format!("stub zone {} has no direct upstreams", zone.name)),
            // WP10.0: WP10.1's engine takes this route.
            Route::Recurse(rule) => Err(format!(
                "rule {} recurses and the recursive resolver is not built yet",
                rule.suffix
            )),
        }
    }

    /// The set of a stub zone's name servers, learned when needed by one query at a time
    /// (see [`StubSlot`]).
    async fn stub_set(self: &Arc<Self>, zone: &Zone) -> Result<Arc<UpstreamSet>, String> {
        let slot = Arc::clone(
            self.stubs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(zone.id)
                .or_default(),
        );
        let (mut specs, due) = slot.snapshot(Instant::now());
        if due {
            // Never a wait on another query's learning: it can take minutes against silent
            // sources, and a waiting query holds a permit of the dispatcher. A query that
            // finds none learned yet fails as an unlearned zone does.
            if let Ok(_gate) = slot.learning.try_lock() {
                // A learner that finished just before leaves nothing due.
                if slot.snapshot(Instant::now()).1 {
                    let learned = self.learn(zone).await;
                    self.store_stub(zone, &slot, learned);
                }
                specs = slot.snapshot(Instant::now()).0;
            }
        }
        if specs.is_empty() {
            return Err(slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .error
                .clone()
                .unwrap_or_else(|| "the stub zone's name servers are not known".to_owned()));
        }
        let label = format!("stub:{}", zone.name);
        self.pools.get(PoolKey::Stub(zone.id), &label, &specs)
    }

    /// Stores what learning `zone`'s name servers gave, and its report.
    fn store_stub(
        &self,
        zone: &Zone,
        slot: &StubSlot,
        learned: Result<(Vec<UpstreamSpec>, u32), String>,
    ) {
        let now = Instant::now();
        let report = {
            let mut state = slot.state.lock().unwrap_or_else(PoisonError::into_inner);
            match learned {
                Ok((specs, ttl)) => {
                    state.specs = specs.into();
                    state.expires = Some(now + Duration::from_secs(u64::from(ttl)));
                    state.retry_at = None;
                    state.error = None;
                }
                Err(error) => {
                    tracing::warn!(zone = %zone.name, %error, "the name servers of a stub zone could not be learned");
                    state.retry_at = Some(now + STUB_RETRY);
                    state.error = Some(error);
                }
            }
            StubReport {
                zone: zone.name.clone(),
                servers: state
                    .specs
                    .iter()
                    .map(|spec| spec.address.to_string())
                    .collect(),
                error: state.error.clone(),
            }
        };
        self.stub_reports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(zone.id, report);
    }

    /// Asks a stub zone's source servers for the NS set of its apex and finds the name
    /// servers' addresses. Returns them with the TTL to keep them.
    async fn learn(self: &Arc<Self>, zone: &Zone) -> Result<(Vec<UpstreamSpec>, u32), String> {
        let primaries: Vec<UpstreamSpec> = zone
            .source
            .as_ref()
            .map(|source| {
                source
                    .primaries
                    .iter()
                    .map(|primary| UpstreamSpec {
                        address: std::net::SocketAddr::new(primary.address, primary.port),
                        transport: ForwardTransport::Plain,
                        tcp_only: false,
                        tls_name: None,
                        path: None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if primaries.is_empty() {
            return Err("the stub zone names no server to ask".to_owned());
        }
        let source = self.pools.get(
            PoolKey::StubSource(zone.id),
            &format!("stub-source:{}", zone.name),
            &primaries,
        )?;
        let apex = zone.name.to_wire();
        let mut answer = Vec::new();
        source
            .query(
                &Question {
                    qname: &apex,
                    qtype: TYPE_NS,
                    qclass: CLASS_IN,
                    rd: false,
                    cd: false,
                    dnssec_ok: false,
                },
                self.budget(),
                &mut answer,
            )
            .await
            .map_err(|error| {
                format!("the zone's servers did not answer for its NS set: {error}")
            })?;
        let (servers, glue, ttl) = parse_ns(&answer, &apex).ok_or_else(|| {
            "the answer of the zone's servers has no NS set for the apex".to_owned()
        })?;
        let mut addresses: Vec<IpAddr> = Vec::new();
        // As many names as the resolver follows a referral with, and no lookups once the
        // set is full: an NS set of hundreds of names without glue costs no more.
        for server in servers
            .iter()
            .take(crate::recurse::message::MAX_REFERRAL_SERVERS)
        {
            if addresses.len() >= crate::pool::MAX_MEMBERS {
                break;
            }
            let known: Vec<IpAddr> = glue
                .iter()
                .filter(|(owner, _)| owner == server)
                .map(|(_, address)| *address)
                .collect();
            if known.is_empty() {
                addresses.extend(self.addresses_of(server).await);
            } else {
                addresses.extend(known);
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err("no address was found for the zone's name servers".to_owned());
        }
        let specs = addresses
            .into_iter()
            .take(crate::pool::MAX_MEMBERS)
            .map(|address| UpstreamSpec {
                // A name server that is one of the source servers keeps that server's port.
                address: primaries
                    .iter()
                    .find(|primary| primary.address.ip() == address)
                    .map_or(std::net::SocketAddr::new(address, 53), |primary| {
                        primary.address
                    }),
                transport: ForwardTransport::Plain,
                tcp_only: false,
                tls_name: None,
                path: None,
            })
            .collect();
        Ok((specs, ttl.clamp(STUB_TTL.0, STUB_TTL.1)))
    }

    /// The A and AAAA addresses of a name, asked through the forwarder's rule for it or
    /// the default upstreams (never through a stub zone).
    async fn addresses_of(self: &Arc<Self>, name: &[u8]) -> Vec<IpAddr> {
        let catalog = self.catalog.load_full();
        let route = match catalog
            .forwarders()
            .find(name, None)
            .and_then(|id| catalog.forward_rule(id))
        {
            Some(rule) => Route::Rule(Box::new(rule.clone())),
            None => Route::Default,
        };
        let Ok(set) = self.direct_set(&route) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        let mut answer = Vec::new();
        for qtype in [TYPE_A, TYPE_AAAA] {
            let question = Question {
                qname: name,
                qtype,
                qclass: CLASS_IN,
                rd: true,
                cd: false,
                dnssec_ok: false,
            };
            if set
                .query(&question, self.budget(), &mut answer)
                .await
                .is_ok()
            {
                found.extend(addresses_in(&answer));
            }
        }
        found
    }

    /// Asks `set` for `question`, resolves the rest of a chain that leaves the route of
    /// `scope` through its own route, puts the answer into the cache under `key` and
    /// returns it.
    async fn fetch(
        self: Arc<Self>,
        set: Arc<UpstreamSet>,
        question: OwnedQuestion,
        key: Option<CacheKey>,
        rule: Option<ForwardRuleId>,
        scope: DenialScope,
        chain: Chain,
    ) -> Result<(Vec<u8>, Option<Validation>), UpstreamError> {
        let mut answer = Vec::new();
        set.query(&question.as_question(), self.budget(), &mut answer)
            .await?;
        // The upstream followed the chain through its own servers: what lies past the
        // route's border is asked again through the route that governs it. An answer whose
        // chain cannot be read is not relayed: what it says past the border is unknown.
        let crossing = alias::crossing(
            &answer,
            question.qtype,
            &*self.border(scope, chain.ticket).leaves,
        )
        .map_err(|()| UpstreamError::Malformed("the answer's alias chain does not read"))?;
        // WP10.2: the answer is validated as a validating forwarder does, the chain's
        // sub-queries asked of the same upstream, unless the rule says `validate = false`.
        let validates = rule
            .and_then(|id| {
                self.catalog
                    .load()
                    .forward_rule(id)
                    .map(|rule| rule.validate)
            })
            .unwrap_or(true);
        let validation = match &self.validator {
            Some(validator) if validates => {
                let upstream = UpstreamFetch::new(Arc::clone(&set), self.budget())
                    .until(chain.deadline)
                    .with_spent(Arc::clone(&chain.spent));
                let no_fetch = NoFetch::new(Arc::clone(&chain.spent));
                let fetch: &dyn KeyFetch = if question.cd { &no_fetch } else { &upstream };
                Some(
                    self.validate_part(validator, &answer, &question, crossing.as_ref(), fetch)
                        .await,
                )
            }
            _ => None,
        };
        self.note_strips(rule, validation);
        let ticket = chain.ticket;
        let (answer, validation, combined) = match crossing {
            None => (answer, validation, false),
            Some(crossing) => match self
                .follow(crossing, validation, &question, scope.view, chain)
                .await
            {
                Followed::Answer(answer, validation) => (answer, validation, true),
                Followed::Failed(_) => {
                    return Err(UpstreamError::Malformed(
                        "the alias chain could not be followed through its routes",
                    ));
                }
            },
        };
        // WP10.0: an answer asked with CD may be data the upstream would not vouch for; it
        // goes to its client and not into the entry other clients share, unless the
        // validator could judge it (WP10.2). A combined answer's denials are its target's,
        // kept on its route.
        let verdict = match validation {
            // A limit of this client query: kept for no other.
            Some(validation) if validation.is_limit() => None,
            Some(validation) if validation.state != SecurityState::Unvalidated => {
                Some(validation.verdict(self.failure_ttl()))
            }
            _ if !question.cd => Some(Verdict::UNVALIDATED),
            _ => None,
        };
        if let (Some(cache), Some(key), Some(verdict)) = (&self.cache, &key, verdict)
            && let Some(_admitted) = self.admit(ticket)
        {
            cache.insert_with(key, &answer, Instant::now(), rule, &verdict);
            // WP10.3: forwarded answers feed the denial cache too.
            if !combined {
                self.keep_denials(scope, &answer, &verdict, Origin::Forwarder, false);
            }
        }
        Ok((answer, validation))
    }

    fn count(&self, counter: fn(&ForwardCounters) -> &AtomicU64) {
        counter(&self.counters).fetch_add(1, Ordering::Relaxed);
    }
}

impl RouteWatch for Shared {
    fn swap(&self, changes: &RouteChanges, revision: Revision, swap: &mut dyn FnMut()) {
        // The zone states and keys learned through the old routes judge no answer of the
        // new ones.
        let suffixes = wide(Some(&changes.suffixes));
        if let Some(validator) = &self.validator {
            match suffixes {
                None => drop(validator.flush(None)),
                Some(suffixes) => suffixes.iter().for_each(|suffix| {
                    validator.flush(Some(&suffix.to_wire()));
                }),
            }
        }
        for infra in self
            .infra
            .as_deref()
            .into_iter()
            .chain(std::iter::once(&self.forward_infra))
        {
            match suffixes {
                None => drop(infra.flush(None)),
                Some(suffixes) => suffixes.iter().for_each(|suffix| {
                    infra.flush(Some(suffix));
                }),
            }
        }
        // The old catalog answers until the swap, from caches without what it taught, and
        // nothing goes in while the gate is held; a changed stub zone learns its servers
        // again, before any resolution of the new generation reads them.
        let flushed = self
            .flush_gated(
                Some(&changes.suffixes),
                Some(&mut || {
                    swap();
                    let mut stubs = self.stubs.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut reports = self
                        .stub_reports
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for id in &changes.stubs {
                        stubs.remove(id);
                        reports.remove(id);
                    }
                }),
            )
            .map_or(0, |flushed| flushed.entries);
        tracing::info!(
            suffixes = %audited_suffixes(&changes.suffixes),
            entries = flushed,
            %revision,
            "forwarding rules or stub zones changed: what the old routes taught is flushed"
        );
        let mut pending = self
            .route_flushes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pending = pending.get_or_insert_with(|| RouteFlush {
            suffixes: BTreeSet::new(),
            rules: BTreeSet::new(),
            stubs: BTreeSet::new(),
            revision,
            entries: 0,
            last: Instant::now(),
        });
        pending.suffixes.extend(changes.suffixes.iter().cloned());
        pending.rules.extend(&changes.rules);
        pending.stubs.extend(&changes.stubs);
        pending.revision = revision;
        pending.entries += flushed;
        pending.last = Instant::now();
    }
}

/// `suffixes` as a flush passes over them: `None` (everything) for the root or more than
/// [`FLUSH_SUFFIXES`] of them.
fn wide(suffixes: Option<&[DnsName]>) -> Option<&[DnsName]> {
    suffixes.filter(|suffixes| {
        suffixes.len() <= FLUSH_SUFFIXES && !suffixes.iter().any(DnsName::is_root)
    })
}

/// The suffixes of a route flush as the audit record and the log name them: at most
/// [`AUDITED_SUFFIXES`], then how many more.
fn audited_suffixes(suffixes: &[DnsName]) -> String {
    use std::fmt::Write as _;
    let mut text = suffixes
        .iter()
        .take(AUDITED_SUFFIXES)
        .map(DnsName::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    if suffixes.len() > AUDITED_SUFFIXES {
        let _ = write!(text, " and {} more", suffixes.len() - AUDITED_SUFFIXES);
    }
    text
}

/// Writes the audit record of the route flushes once no change came for [`AUDIT_QUIET`]: a
/// node that takes a run of changes into use (catching up after being offline)
/// writes one record, with the union of the suffixes and the revision it reached.
fn audit_route_flushes(shared: &Shared, now: Instant) {
    let flush = {
        let mut pending = shared
            .route_flushes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if pending
            .as_ref()
            .is_none_or(|flush| now.saturating_duration_since(flush.last) < AUDIT_QUIET)
        {
            return;
        }
        pending.take()
    };
    let (Some(flush), Some(audit)) = (flush, shared.audit.get()) else {
        return;
    };
    let objects = flush
        .rules
        .iter()
        .map(|id| ObjectRef::from(*id))
        .chain(flush.stubs.iter().map(|id| ObjectRef::from(*id)))
        .collect();
    let suffixes = crate::catalog::outermost(flush.suffixes.into_iter().collect());
    audit.record(
        tenko_core::audit::AuditDraft::success(tenko_core::dns::audit::CACHE_FLUSH, objects)
            .with_context("cause", FLUSH_CAUSE_ROUTES)
            .with_context("suffixes", audited_suffixes(&suffixes))
            .with_context("entries", flush.entries.to_string())
            .with_context("revision", flush.revision.to_string()),
    );
}

/// A question the forwarder owns, for the tasks that outlive a client's query.
#[derive(Debug, Clone)]
struct OwnedQuestion {
    qname: Vec<u8>,
    qtype: u16,
    qclass: u16,
    rd: bool,
    cd: bool,
    dnssec_ok: bool,
}

impl OwnedQuestion {
    fn as_question(&self) -> Question<'_> {
        Question {
            qname: &self.qname,
            qtype: self.qtype,
            qclass: self.qclass,
            rd: self.rd,
            cd: self.cd,
            dnssec_ok: self.dnssec_ok,
        }
    }
}

/// The NS targets of `apex` in the answer section, the A and AAAA glue of the additional
/// section and the NS set's TTL.
#[allow(clippy::type_complexity, reason = "three parts of one answer")]
fn parse_ns(message: &[u8], apex: &[u8]) -> Option<(Vec<Vec<u8>>, Vec<(Vec<u8>, IpAddr)>, u32)> {
    let header = wire::parse_header(message)?;
    let mut pos = wire::questions_end(message, header.qdcount)?;
    let mut servers = Vec::new();
    let mut glue = Vec::new();
    let mut ttl = u32::MAX;
    let mut owner = NameBuf::root();
    let mut target = NameBuf::root();
    let total =
        usize::from(header.ancount) + usize::from(header.nscount) + usize::from(header.arcount);
    for index in 0..total {
        let record = wire::read_record(message, pos)?;
        wire::read_name(message, record.start, &mut owner)?;
        let section_answer_or_authority =
            index < usize::from(header.ancount) + usize::from(header.nscount);
        if section_answer_or_authority
            && record.rtype == TYPE_NS
            && owner.as_wire().eq_ignore_ascii_case(apex)
        {
            wire::read_name(message, record.rdata, &mut target)?;
            servers.push(target.as_wire().to_vec());
            ttl = ttl.min(record.ttl);
        } else if !section_answer_or_authority
            && let Some(address) = address_of(record.rtype, record.data(message))
        {
            glue.push((owner.as_wire().to_vec(), address));
        }
        pos = record.end();
    }
    (!servers.is_empty()).then_some((servers, glue, ttl))
}

fn address_of(rtype: u16, data: &[u8]) -> Option<IpAddr> {
    match (rtype, data.len()) {
        (TYPE_A, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
        (TYPE_AAAA, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
        _ => None,
    }
}

/// The A and AAAA addresses in the answer section of a message.
fn addresses_in(message: &[u8]) -> Vec<IpAddr> {
    let Some(header) = wire::parse_header(message) else {
        return Vec::new();
    };
    let Some(mut pos) = wire::questions_end(message, header.qdcount) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for _ in 0..header.ancount {
        let Some(record) = wire::read_record(message, pos) else {
            break;
        };
        if let Some(address) = address_of(record.rtype, record.data(message)) {
            found.push(address);
        }
        pos = record.end();
    }
    found
}

impl ForwardSink for Forwarder {
    fn submit(&self, query: ForwardQuery) {
        self.shared.count(|counters| &counters.submitted);
        if self
            .queue
            .try_send(Submitted {
                query,
                at: Instant::now(),
            })
            .is_err()
        {
            self.shared.count(|counters| &counters.dropped);
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the query path in order: the access list, the route, the caches"
    )]
    fn intake(&self, query: &IntakeQuery<'_>, out: &mut Vec<u8>) -> Intake {
        let shared = &self.shared;
        let catalog = shared.catalog.load();
        if !shared.recursion_allowed(&catalog, query.view, query.client.ip()) {
            shared.count(|counters| &counters.refused);
            return Intake::Refuse {
                ede: EDE_PROHIBITED,
            };
        }
        let request = query.request;
        let qname = request.qname.as_wire();
        let routed = routed(&catalog, qname, query.rule);
        // WP10.1: a name no rule and no stub zone covers follows the view's resolution.
        if matches!(routed, Routed::Default) {
            match shared.default_resolution(&catalog, query.view) {
                ResolutionMode::Refuse => {
                    shared.count(|counters| &counters.refused);
                    return Intake::Refuse {
                        ede: EDE_PROHIBITED,
                    };
                }
                ResolutionMode::Forward if shared.settings.upstreams.is_empty() => {
                    shared.count(|counters| &counters.refused);
                    return Intake::Refuse {
                        ede: EDE_NOT_AUTHORITATIVE,
                    };
                }
                ResolutionMode::Recurse | ResolutionMode::Forward => {}
            }
        }
        let Some(cache) = &shared.cache else {
            return Intake::Forward;
        };
        let Some(question_end) = wire::questions_end(query.message, 1) else {
            return Intake::Forward;
        };
        let key = CacheKey::new(query.view, qname, request.qtype, request.qclass);
        let client = Client {
            message: query.message,
            question_end,
            id: request.id,
            rd: request.rd,
            cd: request.cd,
            ad: request.ad,
            edns: request.edns.map(|edns| ClientEdns {
                udp_size: query.udp_size,
                dnssec_ok: edns.dnssec_ok,
                cookie: query.cookie,
            }),
            max_len: query.max_len,
        };
        let view = metrics::view_index(query.view.is_some());
        match cache.answer(&key, query.now, &client, out) {
            Hit::Fresh { rcode, state } => {
                // WP10.2: the RFC 8509 sentinel on a hit: SERVFAIL in place, nothing
                // allocated.
                let rcode = if rcode == 0
                    && shared.sentinel_refuses(qname, request.qtype, request.cd, state)
                {
                    servfail_in_place(out, question_end);
                    2
                } else {
                    rcode
                };
                shared.count(|counters| &counters.hits);
                if shared.settings.metrics {
                    metrics::CACHE_HIT_COUNTER.inc(view);
                }
                Intake::Answered {
                    rcode: u16::from(rcode),
                    validation: (state != SecurityState::Unvalidated).then_some(state),
                }
            }
            hit @ (Hit::Expired | Hit::Miss) => {
                shared.count(|counters| &counters.misses);
                if shared.settings.metrics {
                    metrics::CACHE_MISS_COUNTER.inc(view);
                }
                // WP10.3: a failure still held (RFC 9520), then what the denial cache
                // proves (RFC 8198, RFC 8020), answered here without allocating.
                if hit == Hit::Miss
                    && shared.resolves(&catalog, &routed, query.view)
                    && let Some(failures) = &shared.failures
                    && let Some(cause) = failures.lookup(&key, query.now)
                    && !(request.cd && matches!(cause, FailureCause::Bogus(_)))
                    && let Some(rcode) = crate::cache::failure::render(&client, cause.ede(), out)
                {
                    shared.count(|counters| &counters.failure_hits);
                    if shared.settings.metrics {
                        metrics::FAILURE_CACHE_HIT_COUNTER.inc();
                    }
                    return Intake::Answered {
                        rcode: u16::from(rcode),
                        validation: None,
                    };
                }
                // While the resolver's answers carry their delegation (an RPZ zone has NSDNAME
                // or NSIP triggers), a zone answers only with its delegation in the answer.
                let carry = catalog.policy().has_ns_triggers()
                    || shared
                        .engine
                        .as_ref()
                        .is_some_and(|engine| engine.carries());
                // Only what the path this name takes taught (its view, and its rule or stub
                // zone or neither) denies it.
                let scope = routed.denial_scope(query.view);
                if let Some(denials) = &shared.denials
                    && let Some(hit) = denials.answer_carrying(
                        scope,
                        qname,
                        request.qtype,
                        &client,
                        query.now,
                        out,
                        carry,
                    )
                {
                    let kind = DenialKind::ALL
                        .iter()
                        .position(|kind| *kind == hit.kind)
                        .unwrap_or(0);
                    shared.counters.synthesized[kind].fetch_add(1, Ordering::Relaxed);
                    if shared.settings.metrics {
                        metrics::DENIAL_COUNTER.inc(u16::try_from(kind).unwrap_or(0));
                    }
                    // The RFC 8509 sentinel on a synthesized wildcard answer, as on a hit.
                    let rcode = if hit.kind == DenialKind::Wildcard
                        && shared.sentinel_refuses(
                            qname,
                            request.qtype,
                            request.cd,
                            SecurityState::Secure,
                        ) {
                        servfail_in_place(out, question_end);
                        2
                    } else {
                        hit.rcode
                    };
                    return Intake::Synthesized {
                        rcode: u16::from(rcode),
                        validation: Some(if hit.kind == DenialKind::NxdomainCut {
                            SecurityState::Insecure
                        } else {
                            SecurityState::Secure
                        }),
                    };
                }
                // WP10.3: end.
                Intake::Forward
            }
        }
    }
}

async fn dispatch(
    shared: Arc<Shared>,
    mut receiver: mpsc::Receiver<Submitted>,
    stop: CancellationToken,
) {
    let permits = Arc::new(Semaphore::new(IN_FLIGHT));
    loop {
        let submitted = tokio::select! {
            () = stop.cancelled() => return,
            submitted = receiver.recv() => match submitted {
                Some(submitted) => submitted,
                None => return,
            },
        };
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            handle(&shared, submitted).await;
            drop(permit);
        });
    }
}

async fn housekeeping(shared: Arc<Shared>, stop: CancellationToken) {
    let mut tick = tokio::time::interval(HOUSEKEEPING);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut purge_at = Instant::now() + PURGE;
    // WP10.1: the priming in flight.
    let mut priming: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        tokio::select! {
            () = stop.cancelled() => {
                if let Some(priming) = priming.take() {
                    priming.abort();
                }
                // A run of route flushes is audited when the node stops before it ended.
                audit_route_flushes(&shared, Instant::now() + AUDIT_QUIET);
                return;
            }
            _ = tick.tick() => {}
        }
        // WP10.1: the engine's housekeeping.
        if let Some(engine) = &shared.engine {
            recursion_housekeeping(&shared, engine, &mut priming);
        }
        // WP10.2: the anchors follow the rows, the key table's gauge is set, and the
        // signaling query goes once a day.
        if let Some(zones) = shared.anchors.refresh(&shared.catalog.load()) {
            // The zone states made under the old anchors (the key table and the DS slots
            // of the infrastructure cache) are forgotten, and so are the answers below a
            // zone whose anchor or negative trust anchor changed, those on their way too:
            // no bogus answer would replace them before their stale window ends.
            if let Some(validator) = &shared.validator {
                validator.flush(None);
            }
            if let Some(infra) = &shared.infra {
                infra.flush(None);
            }
            shared.forward_infra.flush(None);
            if !zones.is_empty() {
                shared.flush_gated(Some(&zones), None);
            }
        }
        if let Some(engine) = &shared.engine {
            shared.signal_if_due(engine);
        }
        if shared.settings.metrics
            && let Some(validator) = &shared.validator
        {
            #[allow(clippy::cast_precision_loss, reason = "a gauge of entries")]
            metrics::VALIDATION_KEY_SET_GAUGE.set(validator.report().key_sets as f64);
        }
        if let Some(cache) = &shared.cache {
            for (key, _) in cache.take_prefetch() {
                tokio::spawn(prefetch(Arc::clone(&shared), key));
            }
        }
        let now = Instant::now();
        audit_route_flushes(&shared, now);
        if now >= purge_at {
            purge_at = now + PURGE;
            if let Some(cache) = &shared.cache {
                cache.purge(now);
            }
            // WP10.2: the validator's key sets past their time.
            if let Some(validator) = &shared.validator {
                validator.purge(now);
            }
            // WP10.1: the infrastructure cache's expired entries and the failure cache's
            // bound.
            if let Some(infra) = &shared.infra {
                infra.purge(now);
            }
            // WP10.3: the denial and failure caches' expired entries.
            if let Some(denials) = &shared.denials {
                denials.purge(now);
            }
            if let Some(failures) = &shared.failures {
                failures.purge(now);
            }
            let catalog = shared.catalog.load_full();
            shared.pools.retain(|key| match key {
                // WP10.0: the delegations' sets belong to the engine (WP10.1).
                PoolKey::Default | PoolKey::Delegation(_) => true,
                PoolKey::Rule(id) => catalog.forward_rule(*id).is_some(),
                PoolKey::Stub(id) | PoolKey::StubSource(id) => catalog.stub_zone(*id).is_some(),
            });
        }
    }
}

// WP10.1: the engine's part of the housekeeping.
/// Primes when due, sets whether answers carry their delegation, flushes the answer cache
/// after a flood of unwanted answers, and sets the infrastructure cache's gauge.
fn recursion_housekeeping(
    shared: &Arc<Shared>,
    engine: &Arc<Engine<NetAuthority>>,
    priming: &mut Option<tokio::task::JoinHandle<()>>,
) {
    let now = Instant::now();
    if priming
        .as_ref()
        .is_none_or(tokio::task::JoinHandle::is_finished)
        && engine.priming_due(now)
    {
        let engine = Arc::clone(engine);
        *priming = Some(tokio::spawn(async move {
            let _ = engine.prime().await;
        }));
    }
    let catalog = shared.catalog.load();
    // The answers kept before the first NSDNAME or NSIP trigger came carry no delegation
    // for it to match: flushed once when the carry turns on (held an hour after the last
    // trigger, so a trigger set that comes and goes flushes at most once an hour).
    if engine.note_ns_triggers(catalog.policy().has_ns_triggers(), now) {
        let flushed = shared
            .cache
            .as_ref()
            .map_or(0, |cache| cache.flush(None).entries);
        tracing::info!(
            entries = flushed,
            "an RPZ zone has NSDNAME or NSIP triggers: answers now carry their delegation, and \
             the answer cache is flushed of the answers kept without it"
        );
    }
    // Once an hour at most (the node's count starts again only after its hour).
    if engine.servers().take_threshold() {
        unwanted_threshold(shared, engine);
    }
    if shared.settings.metrics {
        let sizes = engine.infra().sizes();
        #[allow(clippy::cast_precision_loss, reason = "a gauge of entries")]
        {
            metrics::INFRA_ENTRY_GAUGE.set(0, sizes.cuts as f64);
            metrics::INFRA_ENTRY_GAUGE.set(1, sizes.servers as f64);
        }
    }
}

/// The node drew over 100,000 unwanted answers in an hour: a warning, the status's problem
/// `unwanted_answers` for the hour, and under `[dns.recursion] unwanted_flush` a flush of
/// the answer cache, audited. Called once an hour at most.
fn unwanted_threshold(shared: &Arc<Shared>, engine: &Arc<Engine<NetAuthority>>) {
    if !engine.unwanted_flush() {
        tracing::warn!(
            "over 100,000 unwanted answers in an hour across the node: the answer cache is \
             kept ([dns.recursion] unwanted_flush is off); a server that drew over 1,000 of \
             them is asked over TCP for the rest of the hour"
        );
        return;
    }
    let flushed = shared
        .cache
        .as_ref()
        .map_or(0, |cache| cache.flush(None).entries);
    engine.count_unwanted_flush();
    tracing::warn!(
        entries = flushed,
        "over 100,000 unwanted answers in an hour across the node: the answer cache is \
         flushed ([dns.recursion] unwanted_flush)"
    );
    if let Some(audit) = shared.audit.get() {
        audit.record(
            tenko_core::audit::AuditDraft::success(
                tenko_core::dns::audit::RECURSION_UNWANTED_FLUSH,
                Vec::new(),
            )
            .with_context("entries", flushed.to_string()),
        );
    }
}
// WP10.1: end.

/// Asks the upstream again for an entry the cache queued before it expires.
async fn prefetch(shared: Arc<Shared>, key: CacheKey) {
    let Some(cache) = &shared.cache else {
        return;
    };
    let qname = key.qname().to_vec();
    let chain = shared.chain(&qname);
    let catalog = shared.catalog.load_full();
    // The rule of the catalog read now: the one the entry came through may be gone or
    // changed.
    let route = route(
        &catalog,
        &qname,
        catalog.forwarders().find(&qname, key.view()),
    );
    // WP10.1: an entry the engine made is fetched again by the engine.
    if let Some(engine) = shared.engine.clone()
        && shared.recurses(&catalog, &route, key.view())
    {
        let question = OwnedQuestion {
            qname,
            qtype: key.qtype(),
            qclass: key.qclass(),
            rd: true,
            cd: false,
            dnssec_ok: true,
        };
        let scope = route.denial_scope(key.view());
        let (resolved, _) = shared
            .recurse(&engine, &question, Some(&key), scope, chain)
            .await;
        if resolved.cacheable() {
            shared.count(|counters| &counters.prefetched);
        } else {
            cache.prefetch_failed(&key);
        }
        return;
    }
    let Ok(set) = shared.set_for(&route).await else {
        cache.prefetch_failed(&key);
        return;
    };
    let question = OwnedQuestion {
        qname,
        qtype: key.qtype(),
        qclass: key.qclass(),
        rd: true,
        cd: false,
        // WP10.0: every upstream query asks for the signatures (recursion plan 2.2).
        dnssec_ok: true,
    };
    let rule_id = match &route {
        Route::Rule(rule) => Some(rule.id),
        _ => None,
    };
    match Arc::clone(&shared)
        .fetch(
            set,
            question,
            Some(key.clone()),
            rule_id,
            route.denial_scope(key.view()),
            chain,
        )
        .await
    {
        Ok(_) => shared.count(|counters| &counters.prefetched),
        Err(_) => cache.prefetch_failed(&key),
    }
}

/// How a forwarded query was answered.
enum Outcome {
    // WP10.2: the answers carry the validator's verdict.
    Upstream(Vec<u8>, Option<Validation>),
    // WP10.1: the engine's answer, a failure with its extended error included.
    Recursed(Arc<Resolved>, Option<Validation>),
    /// The entry kept in the cache, with the extended error of the failed validation that it
    /// answers for.
    Stale(Option<ExtendedError>),
    Failed,
}

#[allow(clippy::too_many_lines, reason = "one query from hand-over to answer")]
async fn handle(shared: &Arc<Shared>, submitted: Submitted) {
    let Submitted { query, at } = submitted;
    let codec = DomainCodec::new();
    let mut request = Request::default();
    if codec.parse(&query.message, &mut request).is_err() {
        return;
    }
    let Some(question_end) = wire::questions_end(&query.message, 1) else {
        return;
    };
    let qname = request.qname.as_wire().to_vec();
    let chain = shared.chain(&qname);
    // The rule of the catalog read now: one the query path chose may be gone or changed.
    let catalog = shared.catalog.load_full();
    let route = route(
        &catalog,
        &qname,
        catalog.forwarders().find(&qname, query.view),
    );
    let key = shared
        .cache
        .as_ref()
        .map(|_| CacheKey::new(query.view, &qname, request.qtype, request.qclass));
    let question = OwnedQuestion {
        qname,
        qtype: request.qtype,
        qclass: request.qclass,
        rd: true,
        cd: request.cd,
        // WP10.0: every upstream query asks for the signatures, so that one entry serves
        // clients with and without DO (recursion plan section 2.2).
        dnssec_ok: true,
    };
    let rule_id = match &route {
        Route::Rule(rule) => Some(rule.id),
        _ => None,
    };
    let has_stale = |now: Instant| match (&shared.cache, &key) {
        (Some(cache), Some(key)) => cache.has_stale(key, now),
        _ => false,
    };
    // A failed validation the entry outlives: until its hold ends nothing is asked.
    let held = match (&shared.cache, &key) {
        (Some(cache), Some(key)) => cache.held(key, Instant::now()),
        _ => None,
    };
    // WP10.1: the engine resolves a recursing route; a failure answers a stale entry when
    // there is one.
    let engine = shared
        .engine
        .clone()
        .filter(|_| shared.recurses(&catalog, &route, query.view));
    let mut outcome = if let Some(ede) = held {
        Outcome::Stale(Some(ede))
    } else if let Some(engine) = engine {
        let scope = route.denial_scope(query.view);
        let (resolved, validation) = shared
            .recurse(&engine, &question, key.as_ref(), scope, chain)
            .await;
        if u16::from(resolved.rcode) == rcode::SERVFAIL
            && resolved.bogus().is_none()
            && has_stale(Instant::now())
        {
            Outcome::Stale(None)
        } else {
            Outcome::Recursed(resolved, validation)
        }
    } else {
        match shared.set_for(&route).await {
            Err(error) => {
                tracing::debug!(%error, "a forwarded query has no usable upstream");
                if has_stale(Instant::now()) {
                    Outcome::Stale(None)
                } else {
                    Outcome::Failed
                }
            }
            Ok(set) => {
                let now = Instant::now();
                let stale = has_stale(now);
                if stale && set.all_down(now) {
                    Outcome::Stale(None)
                } else if stale {
                    let mut task = tokio::spawn(Arc::clone(shared).fetch(
                        set,
                        question,
                        key.clone(),
                        rule_id,
                        route.denial_scope(query.view),
                        chain,
                    ));
                    tokio::select! {
                        joined = &mut task => match joined {
                            Ok(Ok((answer, validation))) => Outcome::Upstream(answer, validation),
                            _ => Outcome::Stale(None),
                        },
                        // The upstream query goes on and refreshes the entry when it answers.
                        () = tokio::time::sleep(shared.settings.stale_budget) => Outcome::Stale(None),
                    }
                } else if let Ok((answer, validation)) = Arc::clone(shared)
                    .fetch(
                        set,
                        question,
                        key.clone(),
                        rule_id,
                        route.denial_scope(query.view),
                        chain,
                    )
                    .await
                {
                    Outcome::Upstream(answer, validation)
                } else {
                    shared.count(|counters| &counters.timeouts);
                    // An entry may have come in from another query meanwhile.
                    if has_stale(Instant::now()) {
                        Outcome::Stale(None)
                    } else {
                        Outcome::Failed
                    }
                }
            }
        }
    };
    // The client whose query met a failed validation gets the entry that outlives it, one
    // with CD only when there is no new data. A limit of the client query is no such fault.
    let bogus = match &outcome {
        Outcome::Upstream(_, Some(validation)) | Outcome::Recursed(_, Some(validation))
            if validation.state == SecurityState::Bogus
                && !validation.is_limit()
                && !request.cd =>
        {
            Some(validation.ede.unwrap_or(ExtendedError::DNSSEC_BOGUS))
        }
        Outcome::Recursed(resolved, _) => resolved.bogus(),
        _ => None,
    };
    if bogus.is_some()
        && let (Some(cache), Some(key)) = (&shared.cache, &key)
        && cache.stands(key, Instant::now())
    {
        outcome = Outcome::Stale(bogus);
    }
    let max_len = if query.transport == QueryTransport::Udp {
        request.udp_len(shared.settings.udp_size)
    } else {
        MAX_MESSAGE_LEN
    };
    let client = Client {
        message: &query.message,
        question_end,
        id: request.id,
        rd: request.rd,
        cd: request.cd,
        ad: request.ad,
        edns: request.edns.map(|edns| ClientEdns {
            udp_size: shared.settings.udp_size,
            dnssec_ok: edns.dnssec_ok,
            cookie: query.cookie,
        }),
        max_len,
    };
    let mut out = Vec::with_capacity(512);
    let mut cached = false;
    // WP10.1: how the answer was found, and the engine's queries for it.
    let (mut resolution, subqueries) = match &outcome {
        Outcome::Recursed(resolved, _) => (
            if resolved.outcome == crate::recurse::Outcome::Local {
                crate::log::Resolution::Local
            } else {
                crate::log::Resolution::Recurse
            },
            resolved.subqueries,
        ),
        _ => (crate::log::Resolution::Forward, 0),
    };
    // WP10.2: the validator's state and extended error render the answer; the RFC 8509
    // sentinel may refuse a secure A or AAAA answer; the log gets both.
    let validation = match &outcome {
        Outcome::Upstream(_, validation) | Outcome::Recursed(_, validation) => *validation,
        Outcome::Stale(_) | Outcome::Failed => None,
    };
    let (state, validation_ede) = validation
        .map_or((SecurityState::Unvalidated, None), |validation| {
            (validation.state, validation.ede)
        });
    let log_ede: Option<u16> = match &outcome {
        Outcome::Recursed(resolved, _) => validation_ede
            .or_else(|| resolved.ede())
            .map(ExtendedError::code),
        Outcome::Upstream(..) => validation_ede.map(ExtendedError::code),
        Outcome::Stale(ede) => ede.map(ExtendedError::code),
        Outcome::Failed => None,
    };
    let sentinel_refused =
        shared.sentinel_refuses(request.qname.as_wire(), request.qtype, request.cd, state);
    // WP10.2: end.
    let written = match outcome {
        Outcome::Upstream(answer, _) => {
            if sentinel_refused {
                None
            } else {
                cache::relay_with(&answer, &client, &mut out, state, validation_ede)
            }
        }
        // WP10.1: the engine's answer, with the extended error of a failure.
        Outcome::Recursed(resolved, _) => {
            let written = if sentinel_refused {
                None
            } else {
                cache::relay_with(&resolved.message, &client, &mut out, state, validation_ede)
            };
            if written.is_some()
                && validation_ede.is_none()
                && let Some(ede) = resolved.ede()
            {
                crate::recurse::add_ede(&mut out, ede);
            }
            written
        }
        Outcome::Stale(_) => match (&shared.cache, &key) {
            (Some(cache), Some(key)) => {
                let written = cache.answer_stale(key, Instant::now(), &client, &mut out);
                if written.is_some() {
                    cached = true;
                    resolution = crate::log::Resolution::Stale;
                    shared.count(|counters| &counters.stale);
                    if shared.settings.metrics {
                        metrics::CACHE_STALE_COUNTER.inc();
                    }
                }
                written
            }
            _ => None,
        },
        Outcome::Failed => None,
    };
    let code = if let Some(code) = written {
        if !cached {
            shared.count(|counters| &counters.answered);
        }
        u16::from(code)
    } else {
        shared.count(|counters| &counters.failed);
        match short_answer(&query.message, rcode::SERVFAIL) {
            Some(failed) => out = failed,
            None => return,
        }
        rcode::SERVFAIL
    };
    // The answer is handed over without waiting: a client's connection that does not take
    // it loses this answer, never an in-flight permit of the dispatcher.
    let _ = ReplyPath::deliver(&query.reply, query.client, out);
    let micros = u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX);
    if shared.settings.metrics {
        metrics::QUERY_COUNTER.inc(metrics::query_index(
            query.transport,
            query.view.is_some(),
            code,
        ));
        metrics::QUERY_LATENCY.observe(metrics::proto_index(query.transport), micros);
    }
    if let Some(log) = &shared.log {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros()
            .saturating_sub(u128::from(micros));
        log.record(&QueryLogEntry {
            at_micros: u64::try_from(since).unwrap_or(u64::MAX),
            client: query.client.ip(),
            transport: query.transport,
            qname: request.qname.as_wire(),
            qtype: request.qtype,
            rcode: code,
            view: query.view,
            blocked: None,
            cached,
            duration_micros: u32::try_from(micros).unwrap_or(u32::MAX),
            // WP10.1: the resolution and the engine's queries.
            resolution: Some(resolution),
            subqueries,
            // WP10.2: the validation state and the extended error.
            validation: validation.map(|validation| validation.state),
            ede: log_ede,
        });
    }
}

// WP10.2: the sentinel's refusal of a rendered hit.
/// Turns the rendered answer `out` (the client's header and question first) into SERVFAIL
/// with no records, in place.
fn servfail_in_place(out: &mut Vec<u8>, question_end: usize) {
    if out.len() < question_end.max(HEADER_LEN) {
        return;
    }
    out[3] = (out[3] & 0xf0) | 2;
    out[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.truncate(question_end);
}
// WP10.2: end.

/// A header-and-question answer to the client's message with `code` (SERVFAIL).
fn short_answer(message: &[u8], code: u16) -> Option<Vec<u8>> {
    let header = wire::parse_header(message)?;
    let end = wire::questions_end(message, 1)?;
    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&message[..2]);
    out.push(0x80 | (header.opcode << 3) | u8::from(header.rd));
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the low four bits of the RCODE"
    )]
    out.push(0x80 | (code & 0x0f) as u8);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&message[HEADER_LEN..end]);
    Some(out)
}

mod alias;

#[cfg(test)]
mod tests;
