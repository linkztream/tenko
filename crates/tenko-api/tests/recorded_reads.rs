//! What a read and an act on a node leave in the store: a read of personal data leaves one
//! audit record and no job, a read of the infrastructure cache leaves nothing, and an act
//! always leaves its job, its command row and its audit record, whatever its
//! `Idempotency-Key` was used for before.
//!
//! The services write through the real job engine, and the state, the services, the engine
//! and the roles share one store. The router is the API without its middleware, so a used key
//! reaches the handler at once; the tests of the replay run behind the middleware.

mod dhcp_support;

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dhcp_support::{API, DUID_EN, DUID_LL, Reply, lease4, lease6};
use futures::StreamExt as _;
use serde_json::{Value, json};
use tenko_api::{
    middleware::{HttpConfig, IdempotencyConfig, RateLimitConfig},
    routes::{dhcp::DhcpNodeSlot, dns::DnsNodeSlot},
    state::AppState,
    ui::UiSource,
};
use tenko_cluster::node_sync::commands::{self, CommandRecord};
use tenko_core::{
    Action, Authorizer, Denied, DenyReason, IdempotencyKey, NodeId, ObjectKind, ObjectRef,
    PrefixId, Principal, RequestCtx, RequestId, Revision, ScopeFilter, SystemComponent, TableName,
    TakeoverId, Timestamp, UserId, VrfId,
    audit::{AuditAction, AuditDraft, AuditOutcome, AuditRecord},
    dhcp::{HistoryRow, Lease6Event, LeaseEvent, LeaseEventKind, server_object, tables},
    dns::{DnsName, QueryTransport, ViewId},
    migrate::{Takeover, TakeoverCounts, TakeoverState, tables::TAKEOVERS, takeover_object},
    testing::TempDir,
};
use tenko_dhcp::{
    config::{ConfigLimits, ConfigService},
    lease::CommitSettings,
    role::{self as dhcp_role, DhcpNode, DhcpStatus, Role, RoleSettings},
    server::ServerConfig as DhcpServerConfig,
    v6::server::Server6Config,
};
use tenko_dns::{
    cache::{Cache, CacheKey, CacheSettings, KEY_MAX},
    catalog::{Catalog, CatalogHandle},
    log::{QueryLogEntry, QueryLogSink as _},
    querylog::{ClientField, LogSettings, LogWriter},
    recurse::{CounterValues, InfraCutView, RecursionReport},
    recursion::{WorkBudget, infra::InfraSizes},
    server::{Hooks, Server, ServerConfig},
    status::{self, CommandResult, DnsNode, DnsStatus, InfraPage, LocalNode, Outcome, Output},
    store_feed::FeedProgress,
    transport::udp::UdpSettings,
    zone::{ImportStaging, ZoneConfig, ZoneService},
};
use tenko_ipam::IpamService;
use tenko_jobs::{EngineConfig, JobEngine};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, Mutation,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter,
    WriteBatch,
};
use tokio::sync::Notify;
use tower::ServiceExt as _;

const NODE: NodeId = NodeId(1);
/// The client of every request.
const CLIENT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
/// The octets a text in the record of a read may have: the longest cursor of the DNS cache.
/// The number stands as text in `routes/dhcp/model.rs` and `routes/dns/nodes.rs` (the OpenAPI
/// document) and in `docs/dhcp.md` and `docs/dns-resolver.md`: change it there too.
const BOUND: usize = 552;
const _: () = assert!(BOUND == 2 * KEY_MAX);

// ---------------------------------------------------------------------------------------
// The store and the two roles

/// What the store does with a batch instead of taking it.
#[derive(Clone, Copy)]
enum Fault {
    /// Refuses it.
    Refuse(fn() -> StoreError),
    /// Takes it and answers a timeout.
    Late,
    /// Says that the batch has come, and holds it until the store lets go.
    Hold,
    /// Refuses a batch that writes this table.
    Table(&'static str),
}

/// The one store of a world.
#[derive(Default)]
struct Faults {
    inner: MemStore,
    fault: Mutex<Option<Fault>>,
    reached: Notify,
    released: Notify,
}

impl Faults {
    fn set(&self, fault: Option<Fault>) {
        *self.fault.lock().expect("fault") = fault;
    }
}

#[async_trait::async_trait]
impl Store for Faults {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let fault = *self.fault.lock().expect("fault");
        match fault {
            Some(Fault::Refuse(error)) => return Err(error()),
            Some(Fault::Late) => {
                self.inner.propose(batch).await?;
                return Err(StoreError::Timeout);
            }
            Some(Fault::Hold) => {
                self.reached.notify_one();
                self.released.notified().await;
            }
            Some(Fault::Table(name))
                if batch.mutations.iter().any(
                    |write| matches!(write, Mutation::Put { table, .. } if table.as_str() == name),
                ) =>
            {
                return Err(StoreError::NoQuorum);
            }
            _ => {}
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

/// The `dns` role: the real one for the query log and the blocking view, its own listing over
/// a cache that the test filled, and fixed answers for the resolver it runs without.
struct Dns {
    local: LocalNode,
    cache: Cache,
    asked: AtomicUsize,
    /// How every command ends instead of being run.
    refuse: Mutex<Option<Outcome>>,
}

impl DnsNode for Dns {
    fn node(&self) -> NodeId {
        NODE
    }

    fn status(&self) -> DnsStatus {
        DnsStatus {
            recursion: Some(RecursionReport {
                hints_source: "shipped".to_owned(),
                hints_date: "2026-01-31".to_owned(),
                priming: None,
                root_expires_in: None,
                root: Vec::new(),
                infra: InfraSizes::default(),
                infra_bounds: (10_000, 50_000),
                counters: CounterValues::default(),
                budget: WorkBudget::DEFAULT,
                problems: Vec::new(),
            }),
            ..self.local.status()
        }
    }

    fn execute(&self, kind: &str, args: &[u8]) -> CommandResult {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = |outcome, detail: &str, output| CommandResult {
            outcome,
            detail: detail.to_owned(),
            output,
        };
        if let Some(outcome) = *self.refuse.lock().expect("refuse") {
            return answer(outcome, "the test refuses", Output::None);
        }
        match kind {
            status::CACHE_LIST => status::list_cache(Some(&self.cache), args),
            status::RECURSION_PRIME => answer(Outcome::Done, "the priming starts", Output::None),
            status::INFRA_FLUSH => answer(Outcome::Done, "7 removed", Output::Flushed(7)),
            status::INFRA_LIST => {
                let cut = InfraCutView {
                    zone: DnsName::new("example.test").expect("name"),
                    servers: Vec::new(),
                    ds: "unknown",
                    ttl: 7_200,
                };
                let page = InfraPage {
                    cuts: vec![cut],
                    next: None,
                };
                answer(Outcome::Done, "1 zone cut", Output::Infra(Box::new(page)))
            }
            _ => self.local.execute(kind, args),
        }
    }
}

/// The real `dhcp` role, counted, which the test can make refuse.
struct Dhcp {
    role: Arc<dyn DhcpNode>,
    asked: AtomicUsize,
    refuse: Mutex<Option<dhcp_role::Outcome>>,
}

#[async_trait::async_trait]
impl DhcpNode for Dhcp {
    fn node(&self) -> NodeId {
        NODE
    }

    fn status(&self) -> DhcpStatus {
        self.role.status()
    }

    fn unready(&self) -> Option<&'static str> {
        self.role.unready()
    }

    async fn execute(&self, kind: &str, args: &[u8]) -> dhcp_role::CommandResult {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let refuse = *self.refuse.lock().expect("refuse");
        match refuse {
            Some(outcome) => dhcp_role::CommandResult {
                outcome,
                code: None,
                detail: "the test refuses".to_owned(),
                output: dhcp_role::Output::None,
            },
            None => self.role.execute(kind, args).await,
        }
    }
}

/// The name of 253 letters in the cache, in a view: its key is the longest there is.
fn longest_name() -> String {
    [63, 63, 63, 61].map(|n| "a".repeat(n)).join(".")
}

fn cache() -> Cache {
    let cache = Cache::new(CacheSettings::default());
    for (view, name) in [
        (None, "www.example.test".to_owned()),
        (None, "api.example.test".to_owned()),
        (Some(ViewId::generate()), longest_name()),
    ] {
        let qname = DnsName::new(&name).expect("name").to_wire();
        let mut answer = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        answer.extend_from_slice(&qname);
        answer.extend_from_slice(&[0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
        answer.extend_from_slice(&[192, 0, 2, 1]);
        let key = CacheKey::new(view, &qname, 1, 1);
        assert!(cache.insert(&key, &answer, Instant::now(), None));
    }
    cache
}

async fn dns(dir: &TempDir) -> Dns {
    let writer = LogWriter::start(LogSettings {
        client: ClientField::Address,
        ..LogSettings::new(dir.path())
    })
    .expect("log");
    let sink = writer.sink();
    let now = u64::try_from(Timestamp::now().unix_nanos() / 1_000).expect("now");
    for (n, name) in ["www.example.test", "mail.example.test", "other.test"]
        .into_iter()
        .enumerate()
    {
        sink.record(&QueryLogEntry {
            at_micros: now - 3_600_000_000 + n as u64 * 1_000_000,
            client: IpAddr::from([192, 0, 2, 10]),
            transport: QueryTransport::Udp,
            qname: &DnsName::new(name).expect("name").to_wire(),
            qtype: 1,
            rcode: 0,
            view: None,
            blocked: None,
            cached: false,
            duration_micros: 30,
            resolution: None,
            subqueries: 0,
            validation: None,
            ede: None,
        });
    }
    writer.stop();
    let server = Server::start_authoritative(
        ServerConfig {
            listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
            udp: UdpSettings {
                workers: 1,
                ..UdpSettings::default()
            },
            ..ServerConfig::default()
        },
        CatalogHandle::new(Catalog::default()),
        Hooks::default(),
    )
    .await
    .expect("server");
    let log = Some((sink, dir.path().to_path_buf()));
    Dns {
        local: LocalNode::new(NODE, server, FeedProgress::default(), None, log),
        cache: cache(),
        asked: AtomicUsize::new(0),
        refuse: Mutex::default(),
    }
}

// ---------------------------------------------------------------------------------------
// The world

/// Passes every check and notes it for the replay, as the product's authorizer does.
struct Everything;

impl Authorizer for Everything {
    fn check(&self, who: &Principal, action: Action, object: &ObjectRef) -> Result<(), Denied> {
        tenko_auth::journal::note_check(who, action, object);
        Ok(())
    }

    fn scope(&self, _: &Principal, _: Action, _: ObjectKind) -> ScopeFilter {
        ScopeFilter::All
    }
}

/// The principal of a request while the state has no authenticator.
fn api() -> Principal {
    Principal::system(SystemComponent::Api)
}

struct World {
    store: Arc<Faults>,
    config: Arc<ConfigService>,
    ipam: Arc<IpamService>,
    zones: Arc<ZoneService>,
    dhcp: Arc<Dhcp>,
    dns: Arc<Dns>,
    /// The API without its middleware.
    router: Router,
    role: Option<Role>,
    takeover: TakeoverId,
    /// Removed after the roles above it are dropped.
    _dir: TempDir,
}

/// The DHCPv4 leases of the scope: two of its own, and one address in two VRFs.
const LEASES_V4: [&str; 2] = ["192.0.2.100", "192.0.2.101"];
const TWICE: &str = "192.0.2.150";
const LEASES_V6: [&str; 2] = ["2001:db8:1::100", "2001:db8:1::101"];

impl World {
    /// Two scopes with leases and history, a reverted takeover with a lease, the query log of
    /// three queries and a cache of three names, over one store and the job engine.
    async fn new() -> Self {
        let store = Arc::new(Faults::default());
        let shared: Arc<dyn Store> = store.clone();
        let mut engine = JobEngine::new(Arc::clone(&shared), EngineConfig::default());
        tenko_dhcp::config::register_steps(&mut engine);
        let staging = Arc::new(ImportStaging::default());
        tenko_dns::zone::register_steps(&mut engine, &staging);
        let engine = Arc::new(engine);
        let config =
            ConfigService::new(Arc::clone(&shared), engine.clone(), ConfigLimits::default());
        let zones = ZoneService::new(
            Arc::clone(&shared),
            engine,
            None,
            staging,
            ZoneConfig::default(),
        );
        let ipam = IpamService::with_direct_jobs(Arc::clone(&shared)).expect("IPAM");
        let setup = tenko_api::api(AppState::new(Arc::clone(&shared)))
            .0
            .layer(Extension(Arc::clone(&ipam)))
            .layer(Extension(Arc::clone(&config)));
        let v4 = scope(&setup, "192.0.2.0/24").await;
        let v6 = scope(&setup, "2001:db8:1::/64").await;
        let reverted = scope(&setup, "198.51.100.0/24").await;
        ask(
            &setup,
            "PATCH",
            &format!("/dhcp/scopes/{reverted}"),
            Some(json!({ "enabled": false })),
            None,
        )
        .await
        .assert_status(200);
        let row = ask(&setup, "GET", &format!("/dhcp/scopes/{v4}"), None, None).await;
        let vrf: VrfId = serde_json::from_value(row.body["vrf"].clone()).expect("vrf");
        let takeover = rows(&config, &store, vrf, [&v4, &v6, &reverted]).await;

        let role = Role::start(
            Arc::clone(&shared),
            NODE,
            RoleSettings {
                server: DhcpServerConfig::default(),
                commit: CommitSettings::default(),
                probe: false,
                probe_expected: false,
                server6: Server6Config::default(),
            },
        )
        .await
        .expect("role");
        let dir = TempDir::new("api-recorded-reads");
        let mut world = Self {
            store,
            config,
            ipam,
            zones,
            dhcp: Arc::new(Dhcp {
                role: role.node() as Arc<dyn DhcpNode>,
                asked: AtomicUsize::new(0),
                refuse: Mutex::default(),
            }),
            dns: Arc::new(dns(&dir).await),
            router: Router::new(),
            role: Some(role),
            takeover,
            _dir: dir,
        };
        world.router = world.serve(tenko_api::api(world.state()).0);
        world
    }

    /// The same, with the `dhcp` role stopped: it reads on from its table, and nothing but
    /// the requests of the test writes to the store.
    async fn quiet() -> Self {
        let mut world = Self::new().await;
        world.stop().await;
        world
    }

    async fn stop(&mut self) {
        if let Some(role) = self.role.take() {
            role.stop().await;
        }
    }

    fn state(&self) -> AppState {
        AppState::new(Arc::clone(&self.store) as Arc<dyn Store>)
    }

    fn roles(&self, router: Router) -> Router {
        let dhcp = DhcpNodeSlot::default();
        dhcp.set(Arc::clone(&self.dhcp) as Arc<dyn DhcpNode>);
        let dns = DnsNodeSlot::default();
        dns.set(Arc::clone(&self.dns) as Arc<dyn DnsNode>);
        router.layer(Extension(dhcp)).layer(Extension(dns))
    }

    /// `router` with the services and the roles.
    fn serve(&self, router: Router) -> Router {
        self.roles(router)
            .layer(Extension(Arc::clone(&self.ipam)))
            .layer(Extension(Arc::clone(&self.config)))
            .layer(Extension(Arc::clone(&self.zones)))
    }

    /// The API behind its middleware, which keeps an answer for `ttl`.
    fn behind_the_middleware(&self, ttl: Duration) -> Router {
        let mut state = self.state();
        state.authorizer = Some(Arc::new(Everything));
        let http = HttpConfig {
            rate_limit: RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            },
            idempotency: IdempotencyConfig {
                ttl,
                ..IdempotencyConfig::default()
            },
            ..HttpConfig::default()
        };
        self.serve(tenko_api::server::app(state, &http, &UiSource::Embedded).expect("app"))
    }

    async fn get(&self, path: &str) -> Reply {
        ask(&self.router, "GET", path, None, None).await
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn audit(&self) -> Vec<AuditRecord> {
        self.view()
            .await
            .scan_typed(
                &tenko_store::tables::AUDIT,
                KeyRange::all(),
                usize::MAX,
                false,
            )
            .expect("audit")
            .into_iter()
            .map(|(_, record, _)| record)
            .collect()
    }

    /// The context of the last record of `action`.
    async fn last_context(&self, action: &str) -> BTreeMap<String, String> {
        (self.audit().await.into_iter().rev())
            .find(|record| record.draft.action.as_str() == action)
            .expect("a record")
            .draft
            .details
            .context
    }

    async fn commands(&self) -> Vec<CommandRecord> {
        commands::of_node(self.view().await.as_ref(), NODE)
            .expect("commands")
            .into_iter()
            .map(|(record, _)| record)
            .collect()
    }

    /// The revision of the store, and the rows of each table that a read, a job or a used key
    /// may write.
    async fn stands(&self) -> BTreeMap<&'static str, u64> {
        let view = self.view().await;
        let rows = |table: &'static str| {
            view.scan(
                &TableName::from_static(table),
                KeyRange::all(),
                usize::MAX,
                false,
            )
            .expect("scan")
            .len() as u64
        };
        let mut stands: BTreeMap<_, _> = [
            "sys.audit",
            "sys.idempotency",
            "cluster.node_commands",
            "jobs.jobs",
            "jobs.transitions",
            "jobs.by_state",
            "jobs.by_target",
            "jobs.previews",
            "jobs.idempotency",
        ]
        .into_iter()
        .map(|table| (table, rows(table)))
        .collect();
        stands.insert("revision", self.store.status().revision.0);
        stands
    }

    /// What grew since `before`, by how much; empty when nothing was written.
    async fn grew(&self, before: &BTreeMap<&'static str, u64>) -> BTreeMap<&'static str, u64> {
        self.stands()
            .await
            .into_iter()
            .map(|(what, now)| (what, now - before[what]))
            .filter(|(_, grown)| *grown > 0)
            .collect()
    }

    /// How often the two roles were asked.
    fn asked(&self) -> usize {
        self.dns.asked.load(Ordering::SeqCst) + self.dhcp.asked.load(Ordering::SeqCst)
    }

    /// Makes both roles end every command with `failed`, or `rejected`, or run them again.
    fn refuse(&self, outcome: Option<Outcome>) {
        *self.dns.refuse.lock().expect("refuse") = outcome;
        *self.dhcp.refuse.lock().expect("refuse") = outcome.map(|outcome| match outcome {
            Outcome::Rejected => dhcp_role::Outcome::Rejected,
            _ => dhcp_role::Outcome::Failed,
        });
    }
}

/// What one recorded read writes: one revision with one audit record.
fn one_record() -> BTreeMap<&'static str, u64> {
    BTreeMap::from([("revision", 1), ("sys.audit", 1)])
}

fn request(method: &str, path: &str, body: Option<Value>, key: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{API}{path}"))
        .extension(ConnectInfo(SocketAddr::from((CLIENT, 40_000))));
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    }
    .expect("request")
}

async fn answer(router: &Router, request: Request<Body>) -> Reply {
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON")
    };
    Reply {
        status,
        headers,
        body,
    }
}

async fn ask(
    router: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    key: Option<&str>,
) -> Reply {
    answer(router, request(method, path, body, key)).await
}

/// A new prefix, without a scope.
async fn prefix(router: &Router, cidr: &str) -> String {
    let made = ask(
        router,
        "POST",
        "/prefixes",
        Some(json!({ "cidr": cidr })),
        None,
    )
    .await;
    made.assert_status(201);
    made.body["item"]["id"].as_str().expect("id").to_owned()
}

/// A scope of a new prefix; the prefix.
async fn scope(router: &Router, cidr: &str) -> String {
    let prefix = prefix(router, cidr).await;
    let body = json!({ "prefix": prefix });
    ask(router, "POST", "/dhcp/scopes", Some(body), None)
        .await
        .assert_status(201);
    prefix
}

/// The lease and history rows, and the reverted takeover of the third scope with one lease.
async fn rows(
    config: &ConfigService,
    store: &Faults,
    vrf: VrfId,
    [v4, v6, reverted]: [&str; 3],
) -> TakeoverId {
    let id = |text: &str| text.parse::<PrefixId>().expect("prefix");
    let cx = RequestCtx::new(api());
    let mut batch = WriteBatch::for_request(&cx);
    let mut leases: Vec<_> = LEASES_V4
        .iter()
        .map(|addr| lease4(vrf, id(v4), addr))
        .collect();
    leases.push(lease4(vrf, id(v4), TWICE));
    leases.push(lease4(VrfId::generate(), id(v4), TWICE));
    leases.push(lease4(vrf, id(reverted), "198.51.100.10"));
    // Each lease has its history row, so the role has none to write at its start.
    for lease in &leases {
        batch
            .put_typed(&tables::LEASES, &(lease.vrf, lease.addr), lease)
            .expect("lease");
        let granted = LeaseEvent::of(lease, LeaseEventKind::Granted, lease.cltt);
        batch
            .put_typed(
                &tables::HISTORY,
                &(lease.cltt, lease.vrf, lease.addr),
                &HistoryRow::of(&granted),
            )
            .expect("history");
    }
    let leases6 = [DUID_LL, DUID_EN]
        .iter()
        .zip(LEASES_V6)
        .map(|(duid, addr)| lease6(vrf, id(v6), addr, duid, false));
    for lease in leases6 {
        batch
            .put_typed(&tables::LEASES6, &(vrf, lease.addr6()), &lease)
            .expect("lease");
        batch
            .put_typed(
                &tables::HISTORY6,
                &(lease.cltt, vrf, lease.addr6()),
                &Lease6Event::of(&lease, LeaseEventKind::Granted, lease.cltt),
            )
            .expect("history");
    }
    // The takeover finds its scope through the target of its job.
    let job = config
        .commit_record(
            &cx,
            "the rows of the test".to_owned(),
            vec![ObjectRef::from(id(reverted))],
            batch,
        )
        .await
        .expect("rows")
        .job;
    let takeover = Takeover {
        id: TakeoverId::for_job(job),
        mirror: tenko_core::MirrorId::generate(),
        scope: "198.51.100.0/24".parse().expect("network"),
        sequence: 1,
        state: TakeoverState::Reverted,
        counts: TakeoverCounts::default(),
        partner: None,
        job,
        at: cx.now,
        by: UserId::generate(),
        run: None,
        silencing_at: None,
        restore: BTreeMap::new(),
        committed_at: None,
        final_seq: BTreeMap::new(),
    };
    let mut batch = WriteBatch::for_request(&cx);
    batch
        .put_typed(&TAKEOVERS, &takeover.id, &takeover)
        .expect("takeover");
    store.propose(batch).await.expect("takeover");
    takeover.id
}

/// Fails with every line of `wrong`.
#[track_caller]
fn nothing_wrong(wrong: &[String]) {
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

// ---------------------------------------------------------------------------------------
// The reads

/// A recorded read: its path, and the action, the object and the context of its record.
struct Read {
    path: String,
    action: &'static str,
    object: ObjectRef,
    context: BTreeMap<String, String>,
}

/// The ten recorded reads, the context of each as `key=value` between spaces.
fn reads(world: &World) -> Vec<Read> {
    let node = ObjectRef::node(NODE);
    let id = world.takeover;
    let takeover = format!("/migrate/takeovers/{id}/leases?limit=5");
    let of_takeover = format!("read=takeover takeover={id} rows=1 filter.limit=5 filter.after=");
    [
        (
            "/dhcp/leases?addr=192.0.2.10&name=LAP&state=active",
            "dhcp.lease.read",
            node,
            "read=leases rows=2 filter.addr=192.0.2.10 filter.name=LAP filter.state=active",
        ),
        (
            "/dhcp/leases/192.0.2.100",
            "dhcp.lease.read",
            node,
            "read=leases rows=1 filter.exact=192.0.2.100",
        ),
        (
            "/nodes/1/dhcp/leases?family=v4&limit=3",
            "dhcp.lease.read",
            node,
            "read=leases rows=3 filter.family=v4",
        ),
        (
            "/dhcp/history?family=v4",
            "dhcp.lease.read",
            node,
            "read=history rows=5 filter.family=v4",
        ),
        (
            "/nodes/1/dhcp/history?addr=192.0.2.100",
            "dhcp.lease.read",
            node,
            "read=history rows=1 filter.addr=192.0.2.100",
        ),
        (
            "/dhcp/export?format=kea&leases=false",
            "dhcp.export",
            server_object(),
            "format=kea leases=false scopes=3 lease_rows=0",
        ),
        (
            "/nodes/1/dns/log?qname=example.test",
            "dns.log.read",
            node,
            "from_cursor=newest to_cursor=end lines=2 filter.qname=example.test",
        ),
        (
            "/nodes/1/dns/cache?suffix=example.test&view=default",
            "dns.cache.read",
            node,
            "from_cursor=first to_cursor=end entries=2 filter.suffix=example.test \
             filter.view=default",
        ),
        (
            "/dns/blocking/stats",
            "dns.blocking.stats",
            node,
            "window=24h queries=3",
        ),
        (
            takeover.as_str(),
            "dhcp.lease.read",
            takeover_object(id),
            of_takeover.as_str(),
        ),
    ]
    .into_iter()
    .map(|(path, action, object, context)| Read {
        path: path.to_owned(),
        action,
        object,
        context: (context.split_whitespace())
            .filter_map(|pair| pair.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    })
    .collect()
}

/// The one read that leaves nothing.
const INFRA: &str = "/nodes/1/dns/infra";

/// Whether an answer holds anything of a page.
fn holds_a_page(reply: &Reply) -> bool {
    ["items", "addr", "dhcp4", "queries"]
        .iter()
        .any(|member| reply.body.get(member).is_some())
}

/// Row 1: a read of the infrastructure cache changes nothing in the store, with a key or
/// without, and the role is asked each time.
#[tokio::test]
async fn a_read_of_the_infrastructure_cache_writes_nothing() {
    let world = World::quiet().await;
    let before = world.stands().await;
    for (query, key) in [
        ("", None),
        ("?suffix=example.test", Some("infra")),
        ("", Some("infra")),
    ] {
        let page = ask(&world.router, "GET", &format!("{INFRA}{query}"), None, key).await;
        page.assert_status(200);
        assert_eq!(page.items().len(), 1, "{}", page.body);
    }
    assert_eq!(world.asked(), 3);
    assert_eq!(world.grew(&before).await, BTreeMap::new());
}

/// Row 2: each recorded read is one revision with one audit record: its action, its objects,
/// its filters and counts, who read, in which request and from which address. No job, no
/// command row, and the key of the request is not used up.
#[tokio::test]
async fn a_recorded_read_leaves_one_audit_record_and_nothing_else() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    for (n, read) in reads(&world).into_iter().enumerate() {
        let before = world.stands().await;
        let seen = world.audit().await.len();
        let id = RequestId::generate();
        let mut request = request("GET", &read.path, None, Some(&format!("read-{n}")));
        request.extensions_mut().insert(id);
        let page = answer(&world.router, request).await;
        page.assert_status(200);

        let grew = world.grew(&before).await;
        if grew != one_record() {
            wrong.push(format!("{}: wrote {grew:?}", read.path));
        }
        let records = world.audit().await.split_off(seen);
        let Some(record) =
            (records.iter()).find(|record| record.draft.action.as_str() == read.action)
        else {
            wrong.push(format!("{}: no record {}", read.path, read.action));
            continue;
        };
        let mut context = read.context;
        if read.action == "dhcp.export" {
            let losses = page.body["losses"].as_array().expect("losses").len();
            context.insert("losses".to_owned(), losses.to_string());
        }
        let draft = &record.draft;
        assert_eq!(draft.details.context, context, "{}", read.path);
        assert_eq!(draft.objects, [read.object], "{}", read.path);
        assert_eq!(draft.outcome, AuditOutcome::Success, "{}", read.path);
        assert_eq!(record.principal, api(), "{}", read.path);
        assert_eq!(record.request, Some(id), "{}", read.path);
        if draft.source_ip != Some(IpAddr::V4(CLIENT)) {
            wrong.push(format!(
                "{}: the address is {:?}",
                read.path, draft.source_ip
            ));
        }
    }
    nothing_wrong(&wrong);
}

/// Row 3: when the store does not take the record, the answer is the store's own code and
/// holds nothing of the page; the read that is not recorded answers.
#[tokio::test]
async fn a_read_that_the_store_does_not_record_answers_no_page() {
    let world = World::quiet().await;
    for (fault, status, code) in [
        (
            Fault::Refuse(|| StoreError::NoQuorum),
            503,
            "sys.store.no_quorum",
        ),
        (
            Fault::Refuse(|| StoreError::DiskReserve { free: 1, needed: 2 }),
            507,
            "sys.store.disk_reserve",
        ),
        (Fault::Late, 503, "sys.store.timeout"),
    ] {
        world.store.set(Some(fault));
        for read in reads(&world) {
            let refused = world.get(&read.path).await;
            refused.assert_problem(status, code);
            assert!(!holds_a_page(&refused), "{}: {}", read.path, refused.body);
        }
    }
    world.store.set(None);
    for read in reads(&world) {
        world.get(&read.path).await.assert_status(200);
    }
}

/// Row 3, the read without a record: it has nothing to store, so it answers whatever the
/// store does.
#[tokio::test]
async fn the_infrastructure_cache_is_read_while_the_store_takes_nothing() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    for fault in [
        Fault::Refuse(|| StoreError::NoQuorum),
        Fault::Refuse(|| StoreError::DiskReserve { free: 1, needed: 2 }),
        Fault::Late,
    ] {
        world.store.set(Some(fault));
        let page = world.get(INFRA).await;
        if page.status != 200 {
            wrong.push(format!("{}", page.body));
        }
    }
    nothing_wrong(&wrong);
}

/// The key as version 0.0.19 left it behind a read: a job of the engine under the key,
/// and a batch of the store under it.
async fn used_by_a_read_before_the_update(world: &World, key: &str) {
    let cx = RequestCtx::new(api()).with_idempotency(IdempotencyKey::new(key).expect("key"));
    let mut batch = WriteBatch::for_request(&cx);
    batch.audit(AuditDraft::success(
        AuditAction::from_static("dhcp.lease.read"),
        vec![ObjectRef::node(NODE)],
    ));
    let mut job = batch.clone();
    job.idempotency = None;
    world
        .config
        .commit_record(&cx, "dhcp.leases.list".to_owned(), Vec::new(), job)
        .await
        .expect("the job of an earlier read");
    world
        .store
        .propose(batch)
        .await
        .expect("the record of an earlier read");
}

/// Uses a key by a change of a scope, by the deletion of one, and as an earlier version's
/// read did: the keys.
async fn used_keys(world: &World) -> [&'static str; 3] {
    let spare = scope(&world.router, "203.0.113.0/24").await;
    let change = Some(json!({ "description": "the key is used" }));
    let path = format!("/dhcp/scopes/{spare}");
    ask(&world.router, "PATCH", &path, change, Some("by-a-patch"))
        .await
        .assert_status(200);
    ask(&world.router, "DELETE", &path, None, Some("by-a-delete"))
        .await
        .assert_status(204);
    used_by_a_read_before_the_update(world, "by-an-old-read").await;
    ["by-a-patch", "by-a-delete", "by-an-old-read"]
}

/// Row 4: a read whose key was used before leaves its own record: after a change, a
/// deletion, a read before the update, every other recorded read, and itself.
#[tokio::test]
async fn a_read_with_a_used_key_leaves_its_own_record() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    for key in used_keys(&world).await.into_iter().chain(["by-a-read"]) {
        for read in reads(&world) {
            for time in ["first", "second"] {
                let before = world.stands().await;
                let page = ask(&world.router, "GET", &read.path, None, Some(key)).await;
                let grew = world.grew(&before).await;
                if page.status != 200 || grew != one_record() {
                    wrong.push(format!(
                        "{key}, {time} time, {}: {} and wrote {grew:?}",
                        read.path, page.status
                    ));
                }
            }
        }
    }
    nothing_wrong(&wrong);
}

/// Row 4, the other half: a read does not use its key up, so the write that comes after it
/// with the same key is made.
#[tokio::test]
async fn a_read_does_not_use_up_the_key_of_the_next_write() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    for (n, read) in reads(&world).into_iter().enumerate() {
        let key = format!("read-then-write-{n}");
        let prefix = prefix(&world.router, &format!("10.0.{n}.0/24")).await;
        ask(&world.router, "GET", &read.path, None, Some(&key))
            .await
            .assert_status(200);
        let body = json!({ "prefix": prefix });
        let made = ask(
            &world.router,
            "POST",
            "/dhcp/scopes",
            Some(body),
            Some(&key),
        )
        .await;
        let scope = world.get(&format!("/dhcp/scopes/{prefix}")).await;
        if made.status != 201 || scope.status != 200 {
            wrong.push(format!(
                "{}: the scope was answered {} and reads {}",
                read.path, made.status, scope.status
            ));
        }
    }
    nothing_wrong(&wrong);
}

/// The reads that a role answers with a command, and what they answer when the role ends the
/// command as failed and as rejected.
fn commanded(world: &World) -> Vec<(String, [(u16, &'static str); 2])> {
    let failed = (500, "node.command.failed");
    let mut all: Vec<_> = reads(world)
        .into_iter()
        .filter(|read| read.action != "dhcp.export" && !read.path.starts_with("/migrate"))
        .map(|read| {
            let dhcp = read.action.starts_with("dhcp.");
            let rejected = if dhcp {
                failed
            } else {
                (409, "dns.node.not_dns")
            };
            (read.path, [failed, rejected])
        })
        .collect();
    all.push((INFRA.to_owned(), [failed, (409, "dns.recursion.disabled")]));
    all
}

/// Row 5: a command that the role does not carry out keeps its code and leaves nothing.
#[tokio::test]
async fn a_read_that_the_role_refuses_writes_nothing() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    for (n, outcome) in [Outcome::Failed, Outcome::Rejected].into_iter().enumerate() {
        world.refuse(Some(outcome));
        for (path, answers) in commanded(&world) {
            let before = world.stands().await;
            let (status, code) = answers[n];
            world.get(&path).await.assert_problem(status, code);
            let grew = world.grew(&before).await;
            if !grew.is_empty() {
                wrong.push(format!("{path}: wrote {grew:?}"));
            }
        }
    }
    nothing_wrong(&wrong);
}

/// Row 5: without the module's service a read answers that the module is off, also when the
/// role refuses, and leaves nothing.
#[tokio::test]
async fn a_read_without_its_service_answers_that_the_module_is_off() {
    let world = World::quiet().await;
    let router = world.roles(tenko_api::api(world.state()).0);
    let before = world.stands().await;
    for outcome in [None, Some(Outcome::Rejected)] {
        world.refuse(outcome);
        for read in reads(&world) {
            if read.path.starts_with("/migrate") {
                continue;
            }
            let code = if read.action.starts_with("dhcp.") {
                "dhcp.module.disabled"
            } else {
                "dns.module.disabled"
            };
            ask(&router, "GET", &read.path, None, None)
                .await
                .assert_problem(409, code);
        }
        ask(&router, "GET", INFRA, None, None)
            .await
            .assert_problem(409, "dns.module.disabled");
    }
    assert_eq!(world.grew(&before).await, BTreeMap::new());
}

/// Row 5: a lookup that finds no lease, or leases in several VRFs, is a page that the role
/// answered: it leaves its record.
#[tokio::test]
async fn a_lookup_without_one_lease_leaves_its_record() {
    let world = World::quiet().await;
    for (addr, status, code, rows) in [
        ("192.0.2.199", 404, "dhcp.lease.not_found", "0"),
        (TWICE, 400, "sys.invalid_value", "2"),
    ] {
        let before = world.stands().await;
        let reply = world.get(&format!("/dhcp/leases/{addr}")).await;
        reply.assert_problem(status, code);
        assert_eq!(world.grew(&before).await, one_record(), "{addr}");
        let context = world.last_context("dhcp.lease.read").await;
        assert_eq!(context["filter.exact"], addr);
        assert_eq!(context["rows"], rows);
    }
}

/// Percent-encodes every octet but letters and digits.
fn encoded(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
        out
    })
}

/// `text` with spaces after it, `octets` in all.
fn padded(text: &str, octets: usize) -> String {
    format!("{text:<octets$}")
}

/// A cursor that the query log gave out, with zeros before its offset, `octets` in all.
async fn log_cursor(world: &World, octets: usize) -> String {
    let page = world.get("/nodes/1/dns/log?limit=1").await;
    let cursor = page.text("next_cursor");
    let (segment, offset) = cursor.rsplit_once(':').expect("segment:offset");
    let zeros = octets - segment.len() - 1;
    format!("{segment}:{offset:0>zeros$}")
}

/// Row 6: a text that the record of a read would hold has at most 552 octets. At the bound
/// the read works and the record holds the text whole; one octet more is refused with the
/// field and the limit, and nothing is written.
#[tokio::test]
async fn a_text_in_the_record_of_a_read_has_a_bound() {
    let world = World::quiet().await;
    let mut texts: Vec<(&str, &str, &str, [String; 2])> = [
        ("/nodes/1/dhcp/leases", "addr", "1"),
        ("/dhcp/leases", "name", "a"),
        ("/nodes/1/dns/log", "qname", "a"),
    ]
    .map(|(path, field, letter)| {
        let text = [BOUND, BOUND + 1].map(|octets| letter.repeat(octets));
        (path, field, field, text)
    })
    .into();
    texts.extend(
        [
            ("/nodes/1/dns/log", "qname", "example.test"),
            ("/nodes/1/dns/log", "client", "192.0.2.10"),
            ("/nodes/1/dns/cache", "suffix", "example.test"),
            ("/nodes/1/dns/cache", "view", "default"),
        ]
        .map(|(path, field, text)| {
            let text = [BOUND, BOUND + 1].map(|octets| padded(text, octets));
            (path, field, field, text)
        }),
    );
    let cursors = [
        log_cursor(&world, BOUND).await,
        log_cursor(&world, BOUND + 1).await,
    ];
    texts.push(("/nodes/1/dns/log", "cursor", "from_cursor", cursors));
    // Octets, not letters: the last has 277 letters and 554 octets.
    let wide = [BOUND / 2, BOUND / 2 + 1].map(|letters| "\u{e5}".repeat(letters));
    texts.push(("/dhcp/leases", "name", "name", wide));

    let mut wrong = Vec::new();
    for (path, field, key, [longest, longer]) in texts {
        let before = world.stands().await;
        let page = world
            .get(&format!("{path}?{field}={}", encoded(&longest)))
            .await;
        page.assert_status(200);
        let record = world.audit().await.pop().expect("a record");
        let context = &record.draft.details.context;
        let held = context
            .get(key)
            .or_else(|| context.get(&format!("filter.{key}")));
        if held != Some(&longest) {
            wrong.push(format!("{path} {field}: the record holds {held:?}"));
        }
        if world.grew(&before).await != one_record() {
            wrong.push(format!("{path} {field}: not one record at the bound"));
        }

        let before = world.stands().await;
        let refused = world
            .get(&format!("{path}?{field}={}", encoded(&longer)))
            .await;
        let grew = world.grew(&before).await;
        if refused.status != 400
            || refused.body["code"] != "sys.invalid_value"
            || refused.body["params"]["field"] != field
            || holds_a_page(&refused)
            || !grew.is_empty()
        {
            wrong.push(format!(
                "{path} {field}: {} with field {} and wrote {grew:?} over the bound",
                refused.status, refused.body["params"]["field"]
            ));
            continue;
        }
        let said = refused.body.to_string();
        let start: String = longer.chars().take(32).collect();
        assert!(said.contains(&BOUND.to_string()), "the limit: {said}");
        assert!(!said.contains(&start), "the text is repeated: {said}");
    }
    nothing_wrong(&wrong);
}

/// Row 6: the spaces around a lease filter are not part of it, so they do not count.
#[tokio::test]
async fn spaces_around_a_lease_filter_do_not_count() {
    let world = World::quiet().await;
    for (field, letter) in [("addr", "1"), ("name", "a")] {
        let text = letter.repeat(BOUND);
        let spaced = encoded(&format!("  {text}{}", " ".repeat(100)));
        let page = world.get(&format!("/dhcp/leases?{field}={spaced}")).await;
        page.assert_status(200);
        let context = world.last_context("dhcp.lease.read").await;
        assert_eq!(context[&format!("filter.{field}")], text);
    }
}

/// Row 6: the longest cursor that the cache gives out has the bound's length, and the next
/// page is read with it, beside filters at the bound. One octet more is no cursor of the
/// cache, as before.
#[tokio::test]
async fn the_longest_cursor_of_the_cache_reads_on() {
    let world = World::quiet().await;
    let mut cursor = None;
    for _ in 0..3 {
        let from = (cursor.as_ref()).map_or_else(String::new, |cursor| format!("&cursor={cursor}"));
        let page = world
            .get(&format!("/nodes/1/dns/cache?limit=1{from}"))
            .await;
        page.assert_status(200);
        cursor = page.body["next_cursor"].as_str().map(str::to_owned);
        if page.items()[0]["name"] == longest_name() {
            break;
        }
    }
    let cursor = cursor.expect("the longest name is not the last of the cache");
    assert_eq!(cursor.len(), BOUND);
    let page = world
        .get(&format!(
            "/nodes/1/dns/cache?cursor={cursor}&suffix={}&view={}",
            encoded(&padded("example.test", BOUND)),
            encoded(&padded("default", BOUND)),
        ))
        .await;
    page.assert_status(200);
    assert_eq!(page.items().len(), 2, "{}", page.body);
    let context = world.last_context("dns.cache.read").await;
    assert_eq!(context["from_cursor"], cursor);

    let longer = world
        .get(&format!("/nodes/1/dns/cache?cursor={cursor}0"))
        .await;
    longer.assert_problem(400, "sys.invalid_value");
    assert_eq!(longer.body["params"]["field"], "cursor");
}

/// Row 6: what is no cursor of the query log keeps its answer, whatever its length, and no
/// record is left.
#[tokio::test]
async fn what_is_no_cursor_of_the_query_log_keeps_its_answer() {
    let world = World::quiet().await;
    let seen = world.audit().await;
    for cursor in ["zz".to_owned(), "z".repeat(BOUND + 1)] {
        world
            .get(&format!("/nodes/1/dns/log?cursor={cursor}"))
            .await
            .assert_problem(409, "dns.node.not_dns");
    }
    let read = |record: &&AuditRecord| record.draft.action.as_str() == "dns.log.read";
    assert_eq!(world.audit().await[seen.len()..].iter().find(read), None);
}

/// Row 6: a text that no record holds has no bound: the cursors that are read into an
/// address, and both texts of the infrastructure cache.
#[tokio::test]
async fn a_text_that_no_record_holds_has_no_bound() {
    let world = World::quiet().await;
    // A cursor is JSON in base64, and JSON takes spaces after it.
    let longer = |cursor: &str| {
        let mut json = URL_SAFE_NO_PAD.decode(cursor).expect("base64");
        json.extend_from_slice(&[b' '; 2 * BOUND]);
        URL_SAFE_NO_PAD.encode(json)
    };
    let mut batch = WriteBatch::for_request(&RequestCtx::new(api()));
    let row = world.get("/dhcp/leases?addr=198.51.100.10").await;
    let of = |member: &str| row.items()[0][member].as_str().expect("id").to_owned();
    let (vrf, prefix) = (of("vrf"), of("scope"));
    let second = lease4(
        vrf.parse().expect("vrf"),
        prefix.parse().expect("prefix"),
        "198.51.100.11",
    );
    batch
        .put_typed(&tables::LEASES, &(second.vrf, second.addr), &second)
        .expect("lease");
    world.store.propose(batch).await.expect("lease");
    for path in [
        "/dhcp/leases".to_owned(),
        "/dhcp/history".to_owned(),
        format!("/migrate/takeovers/{}/leases", world.takeover),
    ] {
        let first = world.get(&format!("{path}?limit=1")).await;
        first.assert_status(200);
        let cursor = longer(&first.text("next_cursor"));
        assert!(cursor.len() > BOUND);
        let next = world.get(&format!("{path}?limit=1&cursor={cursor}")).await;
        next.assert_status(200);
        assert_eq!(next.items().len(), 1, "{path}: {}", next.body);
    }
    for field in ["suffix", "cursor"] {
        let text = encoded(&padded("example.test", 2 * BOUND));
        world
            .get(&format!("{INFRA}?{field}={text}"))
            .await
            .assert_status(200);
    }
}

/// Row 7: a recorded read is one `audit` event on the stream, and no job and no command; the
/// read of the infrastructure cache is no event.
#[tokio::test]
async fn a_read_is_one_audit_event_and_no_job() {
    let world = World::quiet().await;
    let mut wrong = Vec::new();
    let recorded = reads(&world)
        .into_iter()
        .map(|read| (read.path, vec!["audit"]));
    for (path, expected) in recorded.chain([(INFRA.to_owned(), Vec::new())]) {
        // A hub of its own, which the shutdown below ends.
        let state = world.state();
        let router = world.serve(tenko_api::api(state.clone()).0);
        let from = world.store.status().revision;
        let watching = request("GET", "/events?topics=audit,jobs,cluster", None, None);
        let stream = router.clone().oneshot(watching).await.expect("stream");
        assert_eq!(stream.status(), 200);
        ask(&router, "GET", &path, None, None)
            .await
            .assert_status(200);
        // What the server's feeder does with the journal.
        let until = world.store.status().revision;
        let mut journal = (world.store)
            .watch(Some(from), WatchFilter::all())
            .expect("journal");
        while state.events().newest() < until {
            let changes = journal.next().await.expect("a change set").expect("read");
            state.events().publish_change_set(&changes);
        }
        state.events().shutdown();
        let bytes = to_bytes(stream.into_body(), usize::MAX)
            .await
            .expect("events");
        let text = String::from_utf8(bytes.to_vec()).expect("text");
        let events: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("event: "))
            .filter(|event| *event != "shutdown")
            .collect();
        if events != expected {
            wrong.push(format!("{path}: {events:?}"));
        }
    }
    nothing_wrong(&wrong);
}

/// Row 10: a read answers only after the store took its record: while the batch is in the
/// store's hands there is no answer, and a request that ends there leaves no record.
#[tokio::test]
async fn a_read_waits_for_its_record() {
    let world = World::quiet().await;
    world.store.set(Some(Fault::Hold));
    let before = world.stands().await;
    for read in reads(&world) {
        let mut page = pin!(world.get(&read.path));
        tokio::select! {
            page = &mut page => panic!("{}: answered {} without its record", read.path, page.status),
            () = world.store.reached.notified() => {}
        }
    }
    // Nobody holds a batch of theirs: the next read is the only one on record.
    world.store.set(None);
    world.store.released.notify_waiters();
    world.get("/dhcp/leases").await.assert_status(200);
    assert_eq!(world.grew(&before).await, one_record());
}

/// Row 11: `rows` counts what the role answered in both families, before the leases that the
/// reader may not see are left out.
#[tokio::test]
async fn the_record_counts_the_rows_of_both_families() {
    let world = World::quiet().await;
    let mut limited = world.state();
    limited.authorizer = Some(Arc::new(NoScope));
    let limited = world.serve(tenko_api::api(limited).0);
    let mut wrong = Vec::new();
    for (path, rows) in [
        ("/dhcp/leases", 7),
        ("/dhcp/leases?family=v6", 2),
        ("/dhcp/leases/2001:db8:1::100", 1),
        ("/nodes/1/dhcp/leases?limit=6", 6),
        ("/dhcp/history", 7),
        ("/nodes/1/dhcp/history?family=v6", 2),
    ] {
        for (router, reader) in [(&world.router, "all"), (&limited, "no scope")] {
            let page = ask(router, "GET", path, None, None).await;
            if let Some(items) = page.body["items"].as_array() {
                let seen = if reader == "all" { rows } else { 0 };
                assert_eq!(items.len(), seen, "{path}, {reader}: {}", page.body);
            }
            let counted = &world.last_context("dhcp.lease.read").await["rows"];
            if *counted != rows.to_string() {
                wrong.push(format!("{path}, {reader}: {counted} and not {rows}"));
            }
        }
    }
    nothing_wrong(&wrong);
}

/// Reads on the node, and no scope of DHCP.
struct NoScope;

impl Authorizer for NoScope {
    fn check(&self, _: &Principal, action: Action, object: &ObjectRef) -> Result<(), Denied> {
        if object.kind != ObjectKind::DhcpScope || object.id == tenko_auth::authz::ANYWHERE {
            return Ok(());
        }
        Err(Denied {
            action,
            object: *object,
            reason: DenyReason::OutOfScope,
        })
    }

    fn scope(&self, _: &Principal, _: Action, _: ObjectKind) -> ScopeFilter {
        ScopeFilter::Only(Vec::new())
    }
}

// ---------------------------------------------------------------------------------------
// The acts

/// An act on a node: its request, the kind of its command, the action of its record, and
/// whether its answer names the command.
struct Act {
    method: &'static str,
    path: String,
    body: Option<Value>,
    kind: &'static str,
    action: &'static str,
    named: bool,
}

const RELEASE: &str = "dhcp.lease.release";

/// Every act, each once; a release names a lease of its own.
fn acts() -> Vec<Act> {
    let mut acts: Vec<Act> = [
        ("POST", "/nodes/1/dns/cache/flush", "dns.cache.flush"),
        ("POST", "/nodes/1/dns/infra/flush", "dns.infra.flush"),
        (
            "POST",
            "/nodes/1/dns/recursion/prime",
            "dns.recursion.prime",
        ),
        ("POST", "/nodes/1/dns/log/stop", "dns.log.stop"),
        ("POST", "/nodes/1/dns/log/start", "dns.log.start"),
        ("POST", "/dns/blocking/pause", "dns.blocking.pause"),
        ("DELETE", "/dns/blocking/pause", "dns.blocking.resume"),
    ]
    .map(|(method, path, kind)| Act {
        method,
        path: path.to_owned(),
        body: (kind == "dns.blocking.pause").then(|| json!({ "minutes": 15 })),
        kind,
        action: kind,
        named: kind != "dns.infra.flush",
    })
    .into();
    for (leases, kind) in [(LEASES_V4, RELEASE), (LEASES_V6, "dhcp.lease6.release")] {
        for (addr, node) in leases.into_iter().zip(["", "/nodes/1"]) {
            acts.push(Act {
                method: "POST",
                path: format!("{node}/dhcp/leases/{addr}/release"),
                body: Some(json!({ "reason": "retired" })),
                kind,
                action: RELEASE,
                named: !node.is_empty(),
            });
        }
    }
    acts
}

impl World {
    /// Carries `act` out under `key` and says what its record lacks: one new job, one new
    /// command row that the answer names, and one new audit record of the act, a success or,
    /// when not `done`, a failure with the code of the answer.
    async fn recorded(&self, router: &Router, act: &Act, key: &str, done: bool) -> Option<String> {
        let (jobs, asked) = (self.stands().await["jobs.jobs"], self.asked());
        let (rows, seen) = (self.commands().await.len(), self.audit().await.len());
        let reply = ask(router, act.method, &act.path, act.body.clone(), Some(key)).await;
        assert_eq!(reply.status.is_success(), done, "{}", reply.body);
        assert!(reply.headers.get("idempotency-replayed").is_none());
        assert_eq!(self.asked(), asked + 1, "the role acts: {}", reply.body);
        let jobs = self.stands().await["jobs.jobs"] - jobs;
        let rows = self.commands().await.split_off(rows);
        let records: Vec<AuditOutcome> = (self.audit().await.split_off(seen).into_iter())
            .filter(|record| record.draft.action.as_str() == act.action)
            .map(|record| record.draft.outcome)
            .collect();
        let state = |row: &CommandRecord| (row.kind.clone(), row.state.as_str() == "done");
        let row_stands =
            matches!(rows.as_slice(), [row] if state(row) == (act.kind.to_owned(), done));
        let ended = match reply.body["code"].as_str() {
            Some(code) => AuditOutcome::Failed {
                code: code.to_owned().into(),
            },
            None => AuditOutcome::Success,
        };
        let record_stands = records == [ended];
        let name = reply.body["command_id"].as_str();
        let named =
            !act.named || !done || rows.first().map(|row| row.id.to_string()).as_deref() == name;
        (jobs != 1 || !row_stands || !record_stands || !named).then(|| {
            format!(
                "{} {} under {key}: {jobs} job(s), {} command(s), records {records:?}, named {name:?}",
                act.method,
                act.path,
                rows.len()
            )
        })
    }
}

/// Row 8: every act leaves its job, its command and its record, when its key was used by a
/// change, by a deletion, by the same resume, by a read of an earlier version and by every
/// other act; a release that the role refuses leaves its failed record each time.
#[tokio::test]
async fn an_act_with_a_used_key_leaves_its_record() {
    let mut wrong = Vec::new();
    for n in 0..4 {
        let mut world = World::new().await;
        let used = used_keys(&world).await;
        let key = used.get(n).copied().unwrap_or("by-the-same-resume");
        if n == used.len() {
            ask(
                &world.router,
                "DELETE",
                "/dns/blocking/pause",
                None,
                Some(key),
            )
            .await
            .assert_status(200);
        }
        for act in acts() {
            wrong.extend(world.recorded(&world.router, &act, key, true).await);
        }
        // Released already.
        for act in acts().iter().filter(|act| act.action == RELEASE) {
            for _ in 0..2 {
                wrong.extend(world.recorded(&world.router, act, key, false).await);
            }
        }
        world.stop().await;
    }
    nothing_wrong(&wrong);
}

/// Row 8: an act that the role failed is recorded as failed with the code of the answer: a log
/// can be stopped although its marker file was not written. So is a flush, a priming or a
/// release that the role refused; a switch of the log that it refused leaves no record
/// (`dns_log.rs`), and a pause is done or refused.
#[tokio::test]
async fn an_act_that_failed_is_recorded_as_failed() {
    let mut world = World::new().await;
    let mut wrong = Vec::new();
    for outcome in [Outcome::Failed, Outcome::Rejected] {
        world.refuse(Some(outcome));
        let recorded = |act: &&Act| match act.kind {
            "dns.blocking.pause" | "dns.blocking.resume" => false,
            "dns.log.stop" | "dns.log.start" => outcome == Outcome::Failed,
            _ => true,
        };
        for (n, act) in acts().iter().filter(recorded).enumerate() {
            let key = format!("{outcome:?}-{n}");
            wrong.extend(world.recorded(&world.router, act, &key, false).await);
        }
    }
    world.stop().await;
    nothing_wrong(&wrong);
}

/// Row 8: a first try that the role failed does not hide the second try of the same request.
#[tokio::test]
async fn an_act_after_a_failed_try_leaves_its_record() {
    let mut world = World::new().await;
    let mut wrong = Vec::new();
    for (n, act) in acts().into_iter().enumerate() {
        let key = format!("failed-{n}");
        world.refuse(Some(Outcome::Failed));
        ask(
            &world.router,
            act.method,
            &act.path,
            act.body.clone(),
            Some(&key),
        )
        .await
        .assert_problem(500, "node.command.failed");
        world.refuse(None);
        wrong.extend(world.recorded(&world.router, &act, &key, true).await);
    }
    world.stop().await;
    nothing_wrong(&wrong);
}

/// The acts that the middleware replays.
fn posts() -> impl Iterator<Item = Act> {
    acts().into_iter().filter(|act| act.method == "POST")
}

/// Row 9: a `POST` repeated with its key after a success is answered again from the first
/// answer: the role is not asked and nothing more is recorded.
#[tokio::test]
async fn a_repeated_act_is_replayed_and_recorded_once() {
    let mut world = World::new().await;
    let router = world.behind_the_middleware(IdempotencyConfig::default().ttl);
    for (n, act) in posts().enumerate() {
        let key = format!("replayed-{n}");
        assert_eq!(world.recorded(&router, &act, &key, true).await, None);
        let first = world.commands().await;
        let (mut before, asked) = (world.stands().await, world.asked());
        let again = ask(&router, act.method, &act.path, act.body.clone(), Some(&key)).await;
        assert!(again.status.is_success(), "{}", again.body);
        assert_eq!(again.headers["idempotency-replayed"], "true");
        if act.named {
            let id = first.last().expect("a command").id.to_string();
            assert_eq!(again.body["command_id"], id);
        }
        assert_eq!(world.asked(), asked, "{}", act.path);
        // The role's own history of a release may come between.
        before.insert("revision", world.store.status().revision.0);
        assert_eq!(world.grew(&before).await, BTreeMap::new(), "{}", act.path);
    }
    world.stop().await;
}

/// Rows 8 and 9: where the middleware has no answer for a repeated `POST`, because it is
/// older than the middleware keeps one or because it was never stored, the act is carried out
/// again and recorded again. A lease released already is refused then, and that is recorded.
#[tokio::test]
async fn an_act_without_a_kept_answer_is_recorded_again() {
    let mut wrong = Vec::new();
    for lost in [false, true] {
        let mut world = World::new().await;
        let router = if lost {
            world.store.set(Some(Fault::Table("sys.api_idempotency")));
            world.behind_the_middleware(IdempotencyConfig::default().ttl)
        } else {
            world.behind_the_middleware(Duration::ZERO)
        };
        for (n, act) in posts().enumerate() {
            let key = format!("without-an-answer-{n}");
            assert_eq!(world.recorded(&router, &act, &key, true).await, None);
            let again = act.action != RELEASE;
            let lacks = world.recorded(&router, &act, &key, again).await;
            wrong.extend(lacks.map(|lacks| format!("never stored {lost}: {lacks}")));
        }
        world.stop().await;
    }
    nothing_wrong(&wrong);
}
