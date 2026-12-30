//! The `dhcp` role in the process (plan sections 2.2, 2.10 and 2.12, WP7.5): the serving
//! tables fed from the store, the listeners over them, the status report and the node
//! commands.
//!
//! [`Role::start`] runs in this order, and the role answers only at its end:
//!
//! 1. The in-process feed registers with the store ([`crate::store_feed`]) and gives the
//!    first image of the rows: the configuration, the leases and the IPAM rows.
//! 2. The configuration image ([`crate::config::image::build`]) and the lease table
//!    ([`LeaseIndex`] in a [`SharedLeases`]) are built from that image.
//! 3. The lease store on the replicated store ([`StoreLeases`]) and its committer start;
//!    a commit is applied to the shared table before its ticket completes.
//! 4. The listeners bind and the workers start over the image and the table
//!    ([`DhcpServer::start_with`]). Only now does the node answer, from complete tables.
//! 5. The follower takes the feed's events: a delta's lease rows go into the table at the
//!    delta's revision (the role's own commits are there already; the copy changes
//!    nothing), its configuration rows into the image, which is rebuilt and swapped whole;
//!    a reset (a snapshot install) builds both aside and swaps them together under the
//!    table's write guard ([`DhcpServer::swap`]), carrying over the rows the role
//!    committed after the image's revision.
//!
//! [`Role::stop`] closes the listeners and waits for the workers, then stops the follower
//! and the committer (changes still queued are failed, so no ACK leaves for them).
//!
//! E32: the fixed tables follow the image ([`crate::sizing`]): the committers' hand-off
//! queues start at the room of the first image, with [`CommitSettings::queue`] as the cap,
//! and the follower grows them before it installs an image that can lease more; the
//! server grows its own tables in [`DhcpServer::set_image`] and [`DhcpServer::swap`].
//!
//! The node's commands ([`commands`]) and its report ([`DhcpStatus`]) go through
//! [`DhcpNode`], the node-command interface: local on the one node of Phase 3, the same
//! kinds over the command stream to a remote `dhcp` node in Phase 5. [`metrics`] registers
//! the engine's per-worker counters and the lazy gauges under the contracts' names.

pub mod commands;
// WP9.4: the lease commands over both families.
mod leases6;
pub mod metrics;
// WP8.1: the role as a move job reaches it.
pub mod moves;

use std::{
    io,
    net::Ipv4Addr,
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle as Thread,
    time::Duration,
};

use tenko_core::{
    NodeId, Revision, Timestamp, VrfId,
    dhcp::{BindingState, Lease, tables},
};
use tenko_store::{ReadConsistency, ReadViewExt as _, Store, StoreError, WriteBatch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

pub use self::commands::{CommandResult, Outcome, Output};
use crate::{
    config::image::build,
    feed::{Change, DhcpData, DhcpFeed, FeedError, FeedEvent},
    image::ConfigImage,
    lease::{
        CommitSettings, LeaseTable as _, SharedLeases, StoreLeases, follow::index_from_data,
        refusal::Finding,
    },
    server::{DhcpServer, ListenerInfo, ServerConfig},
    sizing,
    store_feed::{self, FeedProgress, StoreFeed},
    v4::engine::ListenMode,
    // WP9.1: the DHCPv6 server and its lease path beside the DHCPv4 ones.
    v6::{
        lease::{SharedLeases6, commit::StoreLeases6, index_from_data6},
        server::{Dhcp6Server, Listener6Info, Server6Config},
    },
};

/// How long the role waits before it reads a new image after its feed failed.
const FEED_RETRY: Duration = Duration::from_secs(1);

// WP14.2 T4d-a: the two triggers of `dhcp.role.lagging`.
/// The oldest change the role has not applied waited longer than this: the warning (a).
/// The interval of the fence's warning, and near a client's longest retransmission (RFC
/// 2131 section 4.1).
const LAGGING_AFTER: Duration = Duration::from_secs(60);

/// The lease fence warned about a scope at most this long ago: the warning (b). The fence
/// warns again only on a client's retry, so a shorter time would flap.
const FENCE_WARNED_WITHIN: Duration = Duration::from_secs(600);

/// What the role starts with.
#[derive(Debug, Clone)]
pub struct RoleSettings {
    /// The listeners, workers and engine settings.
    pub server: ServerConfig,
    /// The committer's limits.
    pub commit: CommitSettings,
    /// Whether a `probe` role runs in the process (conflict detection can run, WP8.5).
    pub probe: bool,
    /// Whether the profile expects conflict detection and warns without a probe
    /// (TGL-16: Hardened).
    pub probe_expected: bool,
    // WP9.1: the DHCPv6 listeners (`[dhcp] listen` entries with an IPv6 address).
    /// The DHCPv6 listeners, workers and engine settings; without listeners the DHCPv6
    /// lease table is kept and nothing answers on port 547.
    pub server6: Server6Config,
}

/// Why the role did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The store could not be read.
    #[error("the DHCP feed: {0}")]
    Feed(String),
    /// A listener could not be bound.
    #[error("a DHCP listener: {0}")]
    Bind(#[source] io::Error),
}

/// The report `dhcp.status` of a node's role.
#[derive(Debug, Clone, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of a report, each a field of the status route"
)]
pub struct DhcpStatus {
    /// The node.
    pub node: NodeId,
    /// Whether the role answers: it runs and has at least one listener.
    pub serving: bool,
    /// Whether the store takes lease writes (P3-Q14).
    pub accepting: bool,
    /// The finding while the store refuses.
    pub refusal: Option<Finding>,
    // WP9.6: the asynchronous writer of the history and the facts (ADR 0030).
    /// The finding while the writer of the derived rows drops them (either family).
    pub derived: Option<crate::lease::derived::DroppedFinding>,
    /// Whether a `probe` role runs in the process.
    pub probe: bool,
    /// Whether the profile expects one (TGL-16).
    pub probe_expected: bool,
    /// The listeners.
    pub listeners: Vec<ListenerInfo>,
    /// The scopes in the image.
    pub scopes: usize,
    /// The leases by binding state.
    pub leases: [(BindingState, usize); 7],
    /// The last commit's time from hand-off to completion.
    pub last_commit: Option<Duration>,
    /// The revision of the configuration image served.
    pub revision: Revision,
    /// Revisions the role's tables are behind the store's newest change of their rows.
    pub lag: u64,
    /// When the role started.
    pub started: Timestamp,
    /// Images installed whole since the start: snapshot installs and the feed's recoveries.
    pub installs: u64,
    // Slice 8 follow-ups: the proxy DHCP listeners of WP8.4 in the report.
    /// The proxy DHCP listeners bound (`[dhcp] proxy`), one worker each.
    pub proxies: Vec<std::net::SocketAddrV4>,
    // WP9.1: the DHCPv6 side of the report.
    /// The DHCPv6 listeners (port 547).
    pub listeners6: Vec<Listener6Info>,
    /// The DHCPv6 scopes in the image.
    pub scopes6: usize,
    /// The DHCPv6 leases by binding state.
    pub leases6: [(BindingState, usize); 7],
    // WP9.2: the router advertisement check of DHCP-10.
    /// The router advertisements of the node's links against its DHCPv6 scopes.
    pub ra: crate::ra::RaReport,
    /// The DHCPv6 server's DUID (option 2), while a DHCPv6 server runs; the Kea export
    /// writes it as `server-id`.
    pub server_duid: Option<Vec<u8>>,
    /// The trusted relays: the senders refused and the networks the lease rows say were
    /// served through a relay ([`crate::relay`]).
    pub relays: crate::relay::RelayReport,
    /// The limits in force and their refusals ([`crate::limits`]).
    pub limits: crate::limits::LimitReport,
    // WP14.2 T4d-a: the warning `dhcp.role.lagging`.
    /// While the role decides on an image the store has left: its oldest change set not
    /// applied (a pending reset included) waited more than 60 s, or the lease fence warned
    /// within 600 s. Not `lag`: the role's own lease commits raise both sides of it.
    pub lagging: Option<Lagging>,
    /// When a request of each scope's network last reached the node, scopes that are off
    /// included, by network ([`crate::heard`]).
    pub heard: Vec<crate::heard::HeardScope>,
}

impl DhcpStatus {
    /// Whether the role gives DHCPv4 addresses: `listeners` holds its relay and direct
    /// DHCPv4 listeners, none once it stopped. Not `serving`, which DHCPv6 listeners alone
    /// make true; a proxy DHCP listener (`proxies`) gives boot information and no address.
    pub fn leases_v4(&self) -> bool {
        !self.listeners.is_empty()
    }
}

/// Why the role decides on an image the store has left ([`DhcpStatus::lagging`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lagging {
    /// Seconds the oldest change set of the role's tables that the role has not applied
    /// has waited, while that is more than 60 s; 0 otherwise.
    pub behind_secs: u64,
    /// The scopes whose lease changes the fence warned about within 600 s.
    pub scopes: Vec<tenko_core::PrefixId>,
    /// Each of `scopes` by its network, or by its id when the role's image no longer holds
    /// it.
    pub networks: Vec<String>,
}

/// The reason of [`DhcpNode::unready`] when a worker of the role has ended by a fault.
pub const WORKER_ENDED: &str = "dhcp_worker_ended";

/// The reason of [`DhcpNode::unready`] when no request of a new client reaches a scope the
/// role serves.
pub const SCOPE_UNREACHABLE: &str = "dhcp_scope_unreachable";

/// A node's DHCP role as the API reaches it: locally in Phase 3.
#[async_trait::async_trait]
pub trait DhcpNode: Send + Sync {
    /// The node.
    fn node(&self) -> NodeId;

    /// The report `dhcp.status`.
    fn status(&self) -> DhcpStatus;

    /// Why a role that serves scopes gives no new lease, for the readiness probe. Not
    /// `serving`: a takeover's revert reads a role that is not serving as one that is silent.
    fn unready(&self) -> Option<&'static str>;

    /// Runs one command of the kinds of [`commands`]; `args` is the CBOR of the kind's
    /// arguments.
    async fn execute(&self, kind: &str, args: &[u8]) -> CommandResult;

    // ADR 0027: what the role saw of a client a move job moves.
    /// What the role saw of the client `mac` of the move job `job`; none when its image
    /// holds no such client (or the node is not local).
    fn moving_activity(
        &self,
        job: tenko_core::JobId,
        mac: [u8; 6],
    ) -> Option<crate::moving::Activity> {
        let _ = (job, mac);
        None
    }
}

/// The `dhcp` role of this process, as the API and the metrics read it.
pub struct LocalNode {
    node: NodeId,
    server: RwLock<Option<Arc<DhcpServer<SharedLeases>>>>,
    leases: SharedLeases,
    lease_store: StoreLeases,
    store: Arc<dyn Store>,
    progress: FeedProgress,
    started: Timestamp,
    installs: Arc<AtomicU64>,
    probe: AtomicBool,
    probe_expected: AtomicBool,
    // WP9.1: the DHCPv6 server, its table and its lease store.
    server6: RwLock<Option<Arc<Dhcp6Server>>>,
    leases6: SharedLeases6,
    lease_store6: StoreLeases6,
    /// The follower and the lease committers, which run until the stop.
    tasks: [AbortHandle; 3],
    // WP9.2: what the router advertisement check heard.
    ra: Arc<crate::ra::RaWatch>,
    // WP14.2 T4d-a: a test stops the follower (`hold_follower`).
    #[cfg(feature = "test-hooks")]
    hold: tokio::sync::watch::Sender<bool>,
}

impl std::fmt::Debug for LocalNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalNode")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl LocalNode {
    fn server(&self) -> Option<Arc<DhcpServer<SharedLeases>>> {
        self.server
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The lease table.
    pub fn leases(&self) -> &SharedLeases {
        &self.leases
    }

    // WP14.2 T4d-a: a follower that stopped, for the tests of `dhcp.role.lagging`.
    /// While `held`, the follower applies nothing from its feed, as one that stopped; a
    /// release lets it catch up. Feature `test-hooks` only, never in a release build.
    #[cfg(feature = "test-hooks")]
    pub fn hold_follower(&self, held: bool) {
        self.hold.send_replace(held);
    }

    // WP14.2 T4d-a: `dhcp.role.lagging`.
    /// Whether the role decides on an image the store has left: (a) the oldest
    /// change it has not applied waited more than [`LAGGING_AFTER`], or (b) the lease fence
    /// warned about a scope within [`FENCE_WARNED_WITHIN`].
    fn lagging(&self, image: Option<&crate::image::ConfigImage>) -> Option<Lagging> {
        let behind = self.progress.behind();
        let scopes = self.lease_store.fence_warned(FENCE_WARNED_WITHIN);
        let waited = behind > LAGGING_AFTER;
        (waited || !scopes.is_empty()).then(|| Lagging {
            behind_secs: if waited { behind.as_secs() } else { 0 },
            networks: scopes
                .iter()
                .map(|&scope| {
                    image
                        .and_then(|image| image.scope(scope))
                        .map_or_else(|| scope.to_string(), |found| found.network.to_string())
                })
                .collect(),
            scopes,
        })
    }

    // WP9.1: the DHCPv6 side.
    fn server6(&self) -> Option<Arc<Dhcp6Server>> {
        self.server6
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The DHCPv6 lease table.
    pub fn leases6(&self) -> &SharedLeases6 {
        &self.leases6
    }

    /// The rows a DHCPv6 scope holds at most (`bindings_per_scope`) under the image and the
    /// profile in force; 0 (off) while the role does not serve.
    pub fn bindings_per_scope(&self) -> u32 {
        self.server().map_or(0, |server| {
            server.guard().limits(&server.image()).bindings_per_scope
        })
    }

    /// The DHCPv6 lease store.
    pub fn lease_store6(&self) -> &StoreLeases6 {
        &self.lease_store6
    }

    /// What the router advertisement check heard (WP9.2); the tests record into it.
    pub fn ra(&self) -> &Arc<crate::ra::RaWatch> {
        &self.ra
    }

    /// The DHCPv6 offers held, for the expiry service to prune; none without a DHCPv6
    /// listener.
    pub fn offers6(&self) -> Option<Arc<crate::v6::engine::Offers6>> {
        self.server6().map(|server| Arc::clone(server.offers()))
    }

    /// The DHCPv6 engine's counters summed over its workers.
    pub fn metrics6(&self) -> crate::v6::engine::Metrics6Snapshot {
        self.server6()
            .map(|server| server.metrics())
            .unwrap_or_default()
    }

    /// The lease store (its refusal gate and counters).
    pub fn lease_store(&self) -> &StoreLeases {
        &self.lease_store
    }

    // E32: the room of the fixed tables, for the tests and the measurements.
    /// The room of the DHCPv4 server's fixed tables while it runs ([`crate::sizing`]).
    pub fn room(&self) -> Option<sizing::Room> {
        self.server().map(|server| server.room())
    }

    /// Follows a change of the profile's expectation of a probe (TGL-16).
    pub fn set_probe_expected(&self, expected: bool) {
        self.probe_expected.store(expected, Ordering::Relaxed);
    }

    /// Follows a change of the security profile: what the unset settings mean for the
    /// engines of both families.
    pub fn set_profile(&self, profile: crate::guard::DhcpProfile) {
        if let Some(server) = self.server() {
            server.guard().set_profile(profile);
        }
    }

    /// The counters of the role (`dhcp.stats`).
    pub fn stats(&self) -> commands::DhcpStats {
        let server = self.server();
        commands::DhcpStats {
            engine: server
                .as_ref()
                .map(|server| server.metrics())
                .unwrap_or_default(),
            commits: self.lease_store.stats(),
            queued: self.lease_store.queued(),
            in_flight: server.as_ref().map_or(0, |server| server.in_flight()),
            offers: server.as_ref().map_or(0, |server| server.offers_held()),
            leases: self.leases.read().len(),
        }
    }

    /// Writes `addr` as released by an operator (`dhcp.lease.release`): the row becomes
    /// `released` now, with a history row of kind `reclaimed`, under a version
    /// precondition so that a commit of the role in between makes the release fail rather
    /// than overwrite it.
    async fn release(&self, args: &[u8]) -> CommandResult {
        let args: commands::ReleaseArgs = match tenko_core::codec::from_cbor(args) {
            Ok(args) => args,
            Err(error) => return CommandResult::rejected(format!("the arguments: {error}")),
        };
        match self.release_row(&args).await {
            Ok(row) => CommandResult::done(
                format!("the lease of {} is released", row.lease.addr),
                Output::Lease(Box::new(row)),
            ),
            Err(result) => result,
        }
    }

    async fn release_row(
        &self,
        args: &commands::ReleaseArgs,
    ) -> Result<commands::LeaseRow, CommandResult> {
        let now = Timestamp::now();

        let vrf = self.vrf_of(args.vrf, args.addr)?;
        let key = (vrf, args.addr);
        let view = self
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| CommandResult::failed(error.to_string()))?;
        let (lease, revision) = view
            .get_typed(&tables::LEASES, &key)
            .map_err(|error| CommandResult::failed(error.to_string()))?
            .ok_or_else(|| not_found(args.addr))?;
        drop(view);
        if !lease.is_bound(now) {
            return Err(CommandResult::coded(
                Outcome::Rejected,
                tenko_core::dhcp::codes::LEASE_STATE,
                format!(
                    "the lease of {} is {} and holds no binding to release",
                    args.addr,
                    state_name(lease.state)
                ),
            ));
        }
        let (row, event) = crate::lease::batch::reclaim(&lease, self.node, now);
        let mut batch = WriteBatch::new(
            tenko_core::Principal::system(tenko_core::SystemComponent::Dhcp),
            now,
        );
        let encode = |error: StoreError| CommandResult::failed(error.to_string());
        // ADR 0031: no fact to expire; the released row is what IPAM reads.
        batch.expect_typed(&tables::LEASES, &key, Some(revision));
        batch
            .put_typed(&tables::LEASES, &key, &row)
            .map_err(encode)?;
        crate::lease::batch::put_history(&mut batch, &event, None).map_err(encode)?;
        match self.store.propose(batch).await {
            Ok(committed) => {
                self.leases.apply_at(row.clone(), committed.revision);
                crate::lease::metrics::HISTORY_WRITTEN
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(self.row_of(row, committed.revision))
            }
            Err(StoreError::PreconditionFailed(_)) => Err(CommandResult::coded(
                Outcome::Rejected,
                tenko_core::dhcp::codes::LEASE_STATE,
                format!(
                    "the lease of {} changed meanwhile; read it again",
                    args.addr
                ),
            )),
            Err(error @ (StoreError::NoQuorum | StoreError::Timeout | StoreError::Storage(_))) => {
                Err(CommandResult::coded(
                    Outcome::Failed,
                    tenko_core::dhcp::codes::STORE_REFUSED,
                    format!("the store refused the release: {error}"),
                ))
            }
            Err(error) => Err(CommandResult::failed(error.to_string())),
        }
    }

    /// The VRF of an address: the one given, else the only VRF in which the table holds
    /// a lease of it.
    fn vrf_of(&self, vrf: Option<VrfId>, addr: Ipv4Addr) -> Result<VrfId, CommandResult> {
        if let Some(vrf) = vrf {
            return Ok(vrf);
        }
        let table = self.leases.read();
        let mut vrfs: Vec<VrfId> = table
            .iter()
            .filter(|lease| lease.addr == addr)
            .map(|lease| lease.vrf)
            .collect();
        vrfs.sort_unstable();
        vrfs.dedup();
        match vrfs.as_slice() {
            [] => Err(not_found(addr)),
            [vrf] => Ok(*vrf),
            _ => Err(CommandResult::rejected(format!(
                "{addr} has leases in {} VRFs; name the VRF",
                vrfs.len()
            ))),
        }
    }

    /// The API's view of a row: its revision, and whether it is the client's reservation.
    fn row_of(&self, lease: Lease, revision: Revision) -> commands::LeaseRow {
        let image = self.server().map(|server| server.image());
        let identity = lease.client.identity();
        // WP8.4: a MAC-keyed reservation holds for a client that sends option 61 too.
        let hardware = tenko_core::dhcp::ClientKey {
            client_id: None,
            ..lease.client.clone()
        }
        .identity();
        let reservation = image
            .as_ref()
            .and_then(|image| image.reservation_of(lease.scope, &identity, &hardware));
        commands::LeaseRow {
            reserved: reservation.is_some_and(|held| held.addr == lease.addr),
            host: reservation.map(|held| held.host),
            // WP9.4: set by the list from the DHCPv6 table.
            peer: None,
            revision,
            lease,
        }
    }

    fn list(&self, args: &[u8]) -> CommandResult {
        let args: commands::LeaseListArgs = if args.is_empty() {
            commands::LeaseListArgs::default()
        } else {
            match tenko_core::codec::from_cbor(args) {
                Ok(args) => args,
                Err(error) => return CommandResult::rejected(format!("the arguments: {error}")),
            }
        };
        let limit = commands::page_limit(args.limit);
        let (rows, next, complete) = {
            let table = self.leases.read();
            let mut matching: Vec<_> = table
                .iter()
                .filter(|lease| {
                    args.after
                        .is_none_or(|after| (lease.vrf, lease.addr) > after)
                })
                .filter(|lease| args.matches_view(lease, || table.lease(lease.vrf, lease.addr)))
                .collect();
            matching.sort_unstable_by_key(|lease| (lease.vrf, lease.addr));
            let next = (matching.len() > limit)
                .then(|| matching.get(limit - 1).map(|lease| (lease.vrf, lease.addr)))
                .flatten();
            let rows: Vec<(Lease, Revision)> = matching
                .into_iter()
                .take(limit)
                .filter_map(|lease| {
                    Some((
                        table.lease(lease.vrf, lease.addr)?,
                        table
                            .row_revision(lease.vrf, lease.addr)
                            .unwrap_or(Revision::ZERO),
                    ))
                })
                .collect();
            // Read under the same guard as the rows: the page holds every change up to it.
            (rows, next, table.complete())
        };
        let items: Vec<commands::LeaseRow> = rows
            .into_iter()
            .map(|(lease, revision)| self.row_of(lease, revision))
            .collect();
        CommandResult::done(
            format!("{} lease(s) read", items.len()),
            Output::Leases(Box::new(commands::LeasePage {
                items,
                next,
                items6: Vec::new(),
                next6: None,
                revision: Some(complete),
            })),
        )
    }

    async fn history(&self, args: &[u8]) -> CommandResult {
        let args: commands::HistoryArgs = if args.is_empty() {
            commands::HistoryArgs::default()
        } else {
            match tenko_core::codec::from_cbor(args) {
                Ok(args) => args,
                Err(error) => return CommandResult::rejected(format!("the arguments: {error}")),
            }
        };
        let view = match self.store.read(ReadConsistency::Local).await {
            Ok(view) => view,
            Err(error) => return CommandResult::failed(error.to_string()),
        };
        // WP9.4: both history tables, merged newest first.
        match commands::read_history_both(view.as_ref(), &args) {
            Ok(mut page) => {
                // The page states the view it was read from, never a later revision.
                page.revision = Some(view.revision());
                CommandResult::done(
                    format!(
                        "{} lease event(s) read",
                        page.items.len() + page.items6.len()
                    ),
                    Output::History(Box::new(page)),
                )
            }
            Err(error) => CommandResult::failed(error.to_string()),
        }
    }
}

fn not_found(addr: Ipv4Addr) -> CommandResult {
    CommandResult::coded(
        Outcome::Rejected,
        tenko_core::dhcp::codes::LEASE_NOT_FOUND,
        format!("no lease holds {addr}"),
    )
}

/// The stable name of a binding state.
pub fn state_name(state: BindingState) -> &'static str {
    match state {
        BindingState::Free => "free",
        BindingState::Active => "active",
        BindingState::Expired => "expired",
        BindingState::Released => "released",
        BindingState::Abandoned => "abandoned",
        BindingState::Reset => "reset",
        BindingState::Backup => "backup",
    }
}

#[async_trait::async_trait]
impl DhcpNode for LocalNode {
    fn node(&self) -> NodeId {
        self.node
    }

    fn moving_activity(
        &self,
        job: tenko_core::JobId,
        mac: [u8; 6],
    ) -> Option<crate::moving::Activity> {
        self.server()?.image().moving().activity(job, &mac)
    }

    fn status(&self) -> DhcpStatus {
        let server = self.server();
        let image = server.as_ref().map(|server| server.image());
        let listeners = server
            .as_ref()
            .map(|server| server.listeners().to_vec())
            .unwrap_or_default();
        let gate = self.lease_store.gate();
        let revision = image
            .as_ref()
            .map_or(Revision::ZERO, |image| image.revision());
        let held = self.leases.revision().max(revision);
        // WP9.1: the DHCPv6 listeners serve too.
        let server6 = self.server6();
        let listeners6 = server6
            .as_ref()
            .map(|server| server.listeners().to_vec())
            .unwrap_or_default();
        DhcpStatus {
            node: self.node,
            serving: server.is_some() && (!listeners.is_empty() || !listeners6.is_empty()),
            accepting: !gate.refusing(),
            refusal: gate.finding(),
            derived: self
                .lease_store
                .derived()
                .finding()
                .or_else(|| self.lease_store6.derived().finding()),
            probe: self.probe.load(Ordering::Relaxed),
            probe_expected: self.probe_expected.load(Ordering::Relaxed),
            scopes: image.as_ref().map_or(0, |image| image.scopes().len()),
            leases: self.leases.read().counts_by_state(),
            // WP9.1: the longer of the two families' last commits.
            last_commit: server
                .as_ref()
                .and_then(|server| server.last_commit())
                .max(server6.as_ref().and_then(|server| server.last_commit())),
            revision,
            lag: self.progress.lag(held),
            started: self.started,
            installs: self.installs.load(Ordering::Relaxed),
            // Slice 8 follow-ups: the proxy DHCP listeners.
            proxies: server
                .as_ref()
                .map(|server| server.proxies().to_vec())
                .unwrap_or_default(),
            listeners,
            scopes6: image.as_ref().map_or(0, |image| image.v6().scopes().len()),
            leases6: self.leases6.read().counts_by_state(),
            listeners6,
            ra: self
                .ra
                .report(image.as_ref().map(|image| image.v6()), Timestamp::now()),
            server_duid: server6.as_ref().map(|server| server.server_duid().to_vec()),
            relays: server.as_ref().map_or_else(Default::default, |server| {
                server.guard().relay_report(image.as_deref())
            }),
            limits: server.as_ref().map_or_else(Default::default, |server| {
                server.guard().limit_report(image.as_deref())
            }),
            lagging: self.lagging(image.as_deref()),
            heard: image.as_ref().map_or_else(Vec::new, |image| {
                image
                    .heard()
                    .report(|scope| image.disabled(scope).is_none())
            }),
        }
    }

    fn unready(&self) -> Option<&'static str> {
        let (server, server6) = (self.server()?, self.server6());
        let server6 = server6.as_deref();
        // Before the stop only a panic ends one.
        let ended = |threads: &[Thread<()>]| threads.iter().any(Thread::is_finished);
        if ended(&server.threads)
            || server6.is_some_and(|server| ended(&server.threads))
            || self.tasks.iter().any(AbortHandle::is_finished)
        {
            return Some(WORKER_ENDED);
        }
        let any_relay = server.guard().profile().trusts_any_relay();
        let v6 = server6.map_or(&[][..], Dhcp6Server::listeners);
        (!reached(&server.image(), any_relay, server.listeners(), v6)).then_some(SCOPE_UNREACHABLE)
    }

    async fn execute(&self, kind: &str, args: &[u8]) -> CommandResult {
        match kind {
            // WP9.4: the list over both families, the DHCPv6 release.
            commands::LEASES_LIST => self.list_both(args),
            commands::LEASE_RELEASE => self.release(args).await,
            commands::LEASE6_RELEASE => self.release6(args).await,
            commands::HISTORY_READ => self.history(args).await,
            commands::STATS => {
                let stats = self.stats();
                CommandResult::done(stats.detail(), Output::Stats(Box::new(stats)))
            }
            other => {
                CommandResult::rejected(format!("`{other}` is not a command of the dhcp role"))
            }
        }
    }
}

/// Whether a new client's request can reach a served scope: through a trusted relay, or from
/// the link of a listener that hears broadcasts, as a DHCPv4 relay listener does on Windows
/// (`docs/dhcp.md` section 10.3).
fn reached(image: &ConfigImage, any: bool, v4: &[ListenerInfo], v6: &[Listener6Info]) -> bool {
    let relayed = |network| image.relay_trust().reaches(network, any);
    v4.iter().any(|on| {
        let hears = on.mode == ListenMode::Direct || cfg!(windows);
        let mut scopes = image.scopes().iter().map(|scope| scope.network);
        scopes.any(|network| hears && network.contains(on.address.ip()) || relayed(network.into()))
    }) || v6.iter().any(|on| {
        let hears = on.mode == ListenMode::Direct;
        let mut scopes = image.v6().scopes().iter().map(|scope| scope.network);
        scopes.any(|network| hears && network.contains(on.address.ip()) || relayed(network.into()))
    })
}

/// The running role.
pub struct Role {
    node: Arc<LocalNode>,
    stop: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Role")
            .field("node", &self.node.node)
            .finish_non_exhaustive()
    }
}

/// Keeps the image and the table equal to the feed's rows.
struct Follower {
    server: Arc<DhcpServer<SharedLeases>>,
    // WP9.1: the DHCPv6 server and table.
    server6: Option<Arc<Dhcp6Server>>,
    leases6: SharedLeases6,
    leases: SharedLeases,
    /// The configuration rows (the leases are in the table, not here).
    data: DhcpData,
    held: Revision,
    installs: Arc<AtomicU64>,
    // E32: the committers' queues grow with the image.
    lease_store: StoreLeases,
    lease_store6: StoreLeases6,
    /// The configured queue size, the cap of both.
    queue_cap: usize,
    // WP14.2 T4d-a: `LocalNode::hold_follower`.
    #[cfg(feature = "test-hooks")]
    hold: tokio::sync::watch::Receiver<bool>,
}

impl Follower {
    // E32: the hand-off queues sized from the image.
    /// Grows the committers' queues to the room `image` needs, before the workers serve it,
    /// and drops what the lease fence holds of a scope `image` no longer has (WP14.2 T4d-a).
    fn fit_queues(&self, image: &crate::image::ConfigImage) {
        self.lease_store
            .grow(sizing::room(sizing::leasable(image), self.queue_cap));
        self.lease_store6
            .grow(sizing::room(sizing::leasable6(image.v6()), self.queue_cap));
        self.lease_store
            .fence_retain(|scope| image.scope(scope).is_some());
    }

    /// Applies a delta: the lease rows into the table at the delta's revision, the
    /// configuration rows into the image, rebuilt and swapped when one changed.
    fn apply(&mut self, delta: &crate::feed::Delta) -> Result<(), FeedError> {
        if delta.from != self.held || delta.to <= delta.from {
            return Err(FeedError::Gap {
                held: self.held,
                from: delta.from,
            });
        }
        let mut configured = false;
        {
            let mut table = self.leases.write();
            for change in &delta.changes {
                match change {
                    Change::Lease((vrf, addr), Some(lease)) => {
                        debug_assert_eq!((lease.vrf, lease.addr), (*vrf, *addr));
                        table.apply_at(lease.clone(), delta.to);
                    }
                    Change::Lease((vrf, addr), None) => {
                        table.take(*vrf, *addr);
                    }
                    // WP9.1: the DHCPv6 leases go to their own table.
                    Change::Lease6((vrf, addr), Some(lease)) => {
                        debug_assert_eq!((lease.vrf, lease.addr6()), (*vrf, *addr));
                        self.leases6.write().apply_at(lease.clone(), delta.to);
                    }
                    Change::Lease6((vrf, addr), None) => {
                        self.leases6.write().take(*vrf, *addr);
                    }
                    other => {
                        self.data.apply_change(other);
                        configured = true;
                    }
                }
            }
            table.advance(delta.to);
        }
        self.leases6.write().advance(delta.to);
        self.leases6.changed();
        self.leases.changed();
        self.data.revision = delta.to;
        self.held = delta.to;
        if configured {
            let image = build(&self.data).image;
            self.fit_queues(&image);
            self.server.set_image(image);
            // WP9.1: the DHCPv6 workers answer from the same image.
            if let Some(server6) = &self.server6 {
                server6.set_image(self.server.image());
            }
            // WP8.5: the stored conflict detection setting (TGL-16).
            follow_conflict_setting(&self.server, &self.data);
        }
        Ok(())
    }

    /// Replaces the image and the table with ones built from `data`, swapped together.
    fn reset(&mut self, mut data: DhcpData) {
        let built = build(&data);
        self.server.guard().relays().set_relayed(relayed_networks(
            &built.image,
            data.leases.values(),
            data.leases6.values(),
        ));
        let mut table = index_from_data(&data);
        // WP9.1: the DHCPv6 table from the same image.
        let mut table6 = index_from_data6(&data);
        data.leases.clear();
        data.leases6.clear();
        let revision = data.revision;
        self.fit_queues(&built.image);
        self.server.swap(built.image, |held| {
            // The role's own commits after the image's revision stay in the table.
            for (lease, at) in held.rows_after(revision) {
                table.apply_at(lease, at);
            }
            *held = table;
        });
        self.leases.changed();
        // WP9.1: the DHCPv6 table, swapped with the DHCPv6 workers' image.
        let carry = |held: &mut crate::v6::lease::Lease6Index,
                     table6: &mut crate::v6::lease::Lease6Index| {
            for (lease, at) in held.rows_after(revision) {
                table6.apply_at(lease, at);
            }
            std::mem::swap(held, table6);
        };
        if let Some(server6) = &self.server6 {
            server6.swap(self.server.image(), |held| carry(held, &mut table6));
        } else {
            carry(&mut self.leases6.write(), &mut table6);
        }
        self.leases6.changed();
        // WP8.5: the stored conflict detection setting (TGL-16).
        follow_conflict_setting(&self.server, &data);
        self.data = data;
        self.held = revision;
        self.installs.fetch_add(1, Ordering::Relaxed);
        tracing::info!(%revision, "the dhcp role installed a new image of its rows");
    }

    /// Waits while a test holds the follower; whether the role stopped meanwhile.
    #[cfg(feature = "test-hooks")]
    async fn held(&mut self, stop: &CancellationToken) -> bool {
        loop {
            if !*self.hold.borrow_and_update() {
                return false;
            }
            tokio::select! {
                () = stop.cancelled() => return true,
                changed = self.hold.changed() => if changed.is_err() { return false },
            }
        }
    }

    async fn run(mut self, mut feed: StoreFeed, stop: CancellationToken) {
        loop {
            let event = tokio::select! {
                () = stop.cancelled() => return,
                event = feed.next() => event,
            };
            // WP14.2 T4d-a: a test holds the follower here, the event taken, not applied.
            #[cfg(feature = "test-hooks")]
            if self.held(&stop).await {
                return;
            }
            let outcome = match event {
                Ok(FeedEvent::Delta(delta)) => self.apply(&delta),
                Ok(FeedEvent::Reset(data)) => {
                    self.reset(*data);
                    Ok(())
                }
                Err(error) => Err(error),
            };
            let Err(error) = outcome else {
                feed.applied();
                continue;
            };
            if !matches!(error, FeedError::Gap { .. }) {
                tracing::warn!(%error, "the dhcp role's feed failed; it keeps serving the rows it holds and reads them again");
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(FEED_RETRY) => {}
                }
            }
            // Until a whole image is read, also in a quiet store; the age of what the role
            // took keeps growing meanwhile: `dhcp.role.lagging` (a).
            let mut failed = false;
            let data = loop {
                let read = tokio::select! {
                    () = stop.cancelled() => return,
                    read = feed.snapshot() => read,
                };
                match read {
                    Ok(data) => break data,
                    Err(error) if !failed => {
                        failed = true;
                        tracing::warn!(%error, "the dhcp role could not read its rows; it keeps serving the rows it holds and tries again every second");
                    }
                    Err(_) => {}
                }
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(FEED_RETRY) => {}
                }
            };
            if failed {
                tracing::info!("the dhcp role read its rows again");
            }
            self.reset(data);
            feed.applied();
        }
    }
}

/// The networks whose lease rows say that they were served through a relay, with the relay
/// addresses the rows name (`giaddr`, the DHCPv6 link address of the relay closest to the
/// client).
fn relayed_networks<'a>(
    image: &crate::image::ConfigImage,
    rows4: impl Iterator<Item = &'a tenko_core::dhcp::Lease>,
    rows6: impl Iterator<Item = &'a tenko_core::dhcp::Lease6>,
) -> Vec<crate::relay::RelayedNetwork> {
    use std::net::IpAddr;
    let mut collect = crate::relay::RelayedCollector::default();
    for lease in rows4 {
        if let (Some(relay), Some(scope)) = (&lease.relay, image.scope(lease.scope)) {
            collect.note(
                lease.scope,
                ipnet::IpNet::V4(scope.network),
                IpAddr::V4(relay.giaddr),
            );
        }
    }
    for lease in rows6 {
        if let (Some(relay), Some(scope)) = (&lease.relay, image.v6().scope(lease.scope)) {
            collect.note(
                lease.scope,
                ipnet::IpNet::V6(scope.network),
                IpAddr::V6(relay.link_address),
            );
        }
    }
    collect.finish()
}

// WP8.5: the stored conflict detection setting (TGL-16).
/// Follows `dhcp.settings.conflict_detection` of `data` into the server's conflict
/// detection.
fn follow_conflict_setting(server: &DhcpServer<SharedLeases>, data: &DhcpData) {
    server.conflicts().set_setting(
        data.settings
            .as_ref()
            .and_then(|settings| settings.conflict_detection),
    );
}

impl Role {
    /// Starts the role over `store` as `node`; see the module documentation for the order.
    ///
    /// # Errors
    ///
    /// [`StartError::Feed`] when the store cannot be read, [`StartError::Bind`] when a
    /// listener cannot be bound.
    pub async fn start(
        store: Arc<dyn Store>,
        node: NodeId,
        settings: RoleSettings,
    ) -> Result<Self, StartError> {
        Self::start_both(store, node, settings).await
    }

    // WP9.1: the start steps of both families; ADR 0031: no observation hooks any more, IPAM
    // reads the lease tables.
    #[allow(
        clippy::too_many_lines,
        reason = "the start steps of both families in their order"
    )]
    async fn start_both(
        store: Arc<dyn Store>,
        node: NodeId,
        settings: RoleSettings,
    ) -> Result<Self, StartError> {
        let feed_store = Arc::clone(&store);
        let now = settings.commit.now;
        let mut feed =
            tokio::task::spawn_blocking(move || store_feed::register_with_clock(feed_store, now))
                .await
                .map_err(|join| StartError::Feed(join.to_string()))?
                .map_err(|error| StartError::Feed(error.to_string()))?;
        let progress = feed.progress();
        let mut data = feed
            .snapshot()
            .await
            .map_err(|error| StartError::Feed(error.to_string()))?;
        let built = build(&data);
        for warning in &built.warnings {
            tracing::info!(
                ?warning,
                "a reservation of the dhcp role's image has a finding"
            );
        }
        let leases = SharedLeases::new(index_from_data(&data));
        // WP9.1: the DHCPv6 table.
        let leases6 = SharedLeases6::new(index_from_data6(&data));
        // WP9.6: the rows stay until the catch-up of the derived rows read them.
        let rows4 = std::mem::take(&mut data.leases);
        let rows6 = std::mem::take(&mut data.leases6);
        // The networks the rows say were served through a relay, for the operator while no
        // relay list is set.
        settings.server.guard.relays().set_relayed(relayed_networks(
            &built.image,
            rows4.values(),
            rows6.values(),
        ));
        let held = data.revision;
        // E32: the hand-off queues as large as the first image needs, the setting their cap.
        let queue_cap = settings.commit.queue;
        let commit = CommitSettings {
            queue: sizing::room(sizing::leasable(&built.image), queue_cap),
            ..settings.commit
        };
        let commit6 = CommitSettings {
            queue: sizing::room(sizing::leasable6(built.image.v6()), queue_cap),
            ..settings.commit
        };
        let (lease_store, committer) =
            StoreLeases::new(Arc::clone(&store), leases.clone(), node, commit);
        // WP9.1: the DHCPv6 lease store shares the refusal gate.
        let (lease_store6, committer6) = StoreLeases6::new(
            Arc::clone(&store),
            leases6.clone(),
            node,
            commit6,
            lease_store.gate_handle(),
        );
        let stop = CancellationToken::new();
        let committer = tokio::spawn(committer.run(stop.child_token()));
        let committer6 = tokio::spawn(committer6.run(stop.child_token()));
        // WP9.6 (ADR 0030): the history rows a crash may have lost, rebuilt from the lease
        // rows through the writers, before the role answers.
        if let Err(error) = crate::lease::derived::catch_up(
            store.as_ref(),
            rows4.into_values(),
            lease_store.derived(),
        )
        .await
        {
            tracing::warn!(%error, "the lease history could not be rebuilt at start");
        }
        if let Err(error) = crate::lease::derived::catch_up6(
            store.as_ref(),
            rows6.into_values(),
            lease_store6.derived(),
        )
        .await
        {
            tracing::warn!(%error, "the DHCPv6 lease history could not be rebuilt at start");
        }
        let mut config = settings.server.clone();
        config.node = node;
        let start_leases = leases.clone();
        let start_store: Arc<dyn crate::store::LeaseStore> = Arc::new(lease_store.clone());
        let image = built.image;
        let started = tokio::task::spawn_blocking(move || {
            DhcpServer::start_with(&config, image, start_leases, start_store, None)
        })
        .await
        .map_err(|join| StartError::Feed(join.to_string()))?;
        let server = match started {
            Ok(server) => Arc::new(server),
            Err(error) => {
                stop.cancel();
                let _ = committer.await;
                let _ = committer6.await;
                return Err(StartError::Bind(error));
            }
        };
        // The insecure choice of Lab, said once per start (rule 6 of CONTRIBUTING).
        let relays = server.guard().relay_report(Some(&server.image()));
        if relays.trust_any {
            tracing::warn!(
                "the dhcp role trusts every sender as a relay agent: no trusted relays are \
                 set and the security profile is Lab (dhcp.settings.trusted_relays)"
            );
        } else if !relays.listed && !relays.relayed.is_empty() {
            tracing::warn!(
                networks = relays.relayed.len(),
                "lease rows show networks served through relay agents, and no relay is \
                 trusted: list them in dhcp.settings.trusted_relays, or their clients get no \
                 new address"
            );
        }
        // A trusted relay that may name every link (an entry stored before relays had
        // links), said once per start beside its health row.
        if !relays.any_link.is_empty() {
            let named = relays
                .any_link
                .iter()
                .map(|entry| entry.relay.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            tracing::warn!(
                relays = %named,
                "trusted relays may name every link: give each relay the links it serves in \
                 dhcp.settings.trusted_relays"
            );
        }
        // WP9.1: the DHCPv6 listeners, over the same image.
        let server6 = if settings.server6.listen.is_empty() {
            None
        } else {
            let mut config6 = settings.server6.clone();
            config6.node = node;
            // One guard for both families.
            config6.guard = Arc::clone(server.guard());
            let image = server.image();
            let table = leases6.clone();
            let store6: Arc<dyn crate::v6::lease::store::Lease6Store> =
                Arc::new(lease_store6.clone());
            let started = tokio::task::spawn_blocking(move || {
                Dhcp6Server::start(&config6, image, table, store6, true, None)
            })
            .await
            .map_err(|join| StartError::Feed(join.to_string()))?;
            match started {
                Ok(server6) => Some(Arc::new(server6)),
                Err(error) => {
                    stop.cancel();
                    let _ = tokio::task::spawn_blocking(move || drop(server)).await;
                    let _ = committer.await;
                    let _ = committer6.await;
                    return Err(StartError::Bind(error));
                }
            }
        };
        let wake6 = server6.as_ref().map(|server6| {
            let lease_store6 = lease_store6.clone();
            let wake = server6.waker();
            let stop = stop.child_token();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = lease_store6.completed() => wake(),
                    }
                }
            })
        });
        let wake = {
            let lease_store = lease_store.clone();
            let wake = server.waker();
            let stop = stop.child_token();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = lease_store.completed() => wake(),
                    }
                }
            })
        };
        // WP8.5: the stored conflict detection setting, and the reports of DECLINEs and
        // conflicts (the audit records and the log lines).
        follow_conflict_setting(&server, &data);
        let reporter = tokio::spawn(crate::conflict::report::run(
            Arc::clone(&store),
            Arc::clone(server.conflicts()),
            settings.server.engine.decline_hold_secs,
            stop.child_token(),
        ));
        let installs = Arc::new(AtomicU64::new(0));
        #[cfg(feature = "test-hooks")]
        let (hold_sender, hold_receiver) = tokio::sync::watch::channel(false);
        let follower = Follower {
            server: Arc::clone(&server),
            server6: server6.clone(),
            leases6: leases6.clone(),
            leases: leases.clone(),
            data,
            held,
            installs: Arc::clone(&installs),
            lease_store: lease_store.clone(),
            lease_store6: lease_store6.clone(),
            queue_cap,
            #[cfg(feature = "test-hooks")]
            hold: hold_receiver,
        };
        let follow = tokio::spawn(follower.run(feed, stop.child_token()));
        // WP9.2: the router advertisement check runs with the probe role, whose drop-in
        // grants the raw socket it needs.
        let ra = crate::ra::RaWatch::new();
        let ra_task = settings
            .probe
            .then(|| tokio::spawn(crate::ra::run(Arc::clone(&ra), stop.child_token())));
        let node = Arc::new(LocalNode {
            node,
            server: RwLock::new(Some(server)),
            leases,
            lease_store,
            store,
            progress,
            started: Timestamp::now(),
            installs,
            probe: AtomicBool::new(settings.probe),
            probe_expected: AtomicBool::new(settings.probe_expected),
            server6: RwLock::new(server6),
            leases6,
            lease_store6,
            tasks: [&follow, &committer, &committer6].map(JoinHandle::abort_handle),
            ra,
            #[cfg(feature = "test-hooks")]
            hold: hold_sender,
        });
        let mut tasks = vec![follow, wake, reporter, committer, committer6];
        tasks.extend(wake6);
        tasks.extend(ra_task);
        Ok(Self { node, stop, tasks })
    }

    /// The role as the API and the metrics reach it.
    pub fn node(&self) -> Arc<LocalNode> {
        Arc::clone(&self.node)
    }

    /// Stops answering, then the follower and the committer.
    pub async fn stop(self) {
        let Self { node, stop, tasks } = self;
        let server = node
            .server
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // WP9.1: the DHCPv6 listeners stop with the DHCPv4 ones.
        let server6 = node
            .server6
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            // The follower holds a handle too; once it ends, the last one stops the
            // workers (`Drop` joins them).
            stop.cancel();
            let _ = tokio::task::spawn_blocking(move || drop(server)).await;
        }
        if let Some(server6) = server6 {
            stop.cancel();
            let _ = tokio::task::spawn_blocking(move || drop(server6)).await;
        }
        stop.cancel();
        for mut task in tasks {
            if tokio::time::timeout(Duration::from_secs(10), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::{
        PrefixId,
        dhcp::{DdnsPolicy, LeaseTimes, Scope6Settings, TrustedRelay},
        testing::wait_until_async,
    };
    use tenko_store::MemStore;

    use super::*;
    use crate::{
        image::{ImageBuilder, ScopeImage},
        relay::RelayTrust,
        server::Listen,
        v6::image::Scope6Image,
    };

    /// An image with the scopes `192.0.2.0/24` and `2001:db8:1::/64`, and `relays` listed
    /// (relay, link); none leaves the list unset.
    fn image(relays: Option<&[(&str, &str)]>) -> ConfigImage {
        let list: Option<Vec<TrustedRelay>> = relays.map(|relays| {
            let entry = |&(relay, link): &(&str, &str)| TrustedRelay {
                relay: relay.parse().expect("a relay"),
                links: vec![link.parse().expect("a link")],
            };
            relays.iter().map(entry).collect()
        });
        let mut builder = ImageBuilder::new(Revision(1));
        builder.relays(RelayTrust::new(list.as_deref()));
        builder.scope(ScopeImage {
            prefix: PrefixId::generate(),
            revision: Revision::ZERO,
            vrf: VrfId::generate(),
            network: "192.0.2.0/24".parse().expect("a network"),
            authoritative: true,
            restricted: false,
            server_id: None,
            lease: LeaseTimes::default(),
            shared_network: None,
            pools: Vec::new(),
            excluded: Vec::new(),
            options: Vec::new(),
            classes: Vec::new(),
            ddns: DdnsPolicy::default(),
        });
        builder.v6().add_scope(Scope6Image {
            prefix: PrefixId::generate(),
            vrf: VrfId::generate(),
            network: "2001:db8:1::/64".parse().expect("a network"),
            authoritative: true,
            restricted: false,
            lease: LeaseTimes::default(),
            v6: Scope6Settings::default(),
            interface_id: None,
            shared_network: None,
            pools: Vec::new(),
            pd_pools: Vec::new(),
            excluded: Vec::new(),
            options: Vec::new(),
            ddns: DdnsPolicy::default(),
        });
        builder.build()
    }

    #[test]
    fn a_request_reaches_a_scope_through_its_relay_or_from_a_link_the_listener_hears() {
        use ListenMode::{Direct, Relay};
        let at = |mode, address: &str| {
            let (mut v4, mut v6) = (Vec::new(), Vec::new());
            match address.parse().expect("an address") {
                std::net::IpAddr::V4(address) => v4.push(ListenerInfo {
                    address: std::net::SocketAddrV4::new(address, 67),
                    mode,
                    interface: None,
                    workers: 1,
                    link_layer: false,
                }),
                std::net::IpAddr::V6(address) => v6.push(Listener6Info {
                    address: std::net::SocketAddrV6::new(address, 547, 0, 0),
                    mode,
                    interface: None,
                    workers: 1,
                }),
            }
            (v4, v6)
        };
        let v4_relay = ("198.51.100.1/32", "192.0.2.0/24");
        let v6_relay = ("2001:db8:9::1/128", "2001:db8:1::/64");
        for (what, relays, any, (v4, v6), expected) in [
            // A client on the listener's own link needs no relay.
            ("direct", None, false, at(Direct, "192.0.2.10"), true),
            ("direct", None, false, at(Direct, "2001:db8:1::a"), true),
            (
                "no scope here",
                None,
                false,
                at(Direct, "198.51.100.10"),
                false,
            ),
            (
                "no scope here",
                None,
                false,
                at(Direct, "2001:db8:2::a"),
                false,
            ),
            // A relay listener hears no broadcast, but on Windows it does (DHCPv4 only).
            ("relay", None, false, at(Relay, "192.0.2.10"), cfg!(windows)),
            ("relay", None, false, at(Relay, "2001:db8:1::a"), false),
            // No relay is trusted: the list is unset or empty; under Lab unset means every one.
            ("unset", None, false, at(Relay, "198.51.100.10"), false),
            ("unset, Lab", None, true, at(Relay, "198.51.100.10"), true),
            ("unset, Lab", None, true, at(Relay, "2001:db8:2::a"), true),
            (
                "empty, Lab",
                Some(&[][..]),
                true,
                at(Relay, "198.51.100.10"),
                false,
            ),
            // A listed relay counts for its own family and its own links.
            (
                "v4",
                Some(&[v4_relay][..]),
                false,
                at(Relay, "198.51.100.10"),
                true,
            ),
            (
                "v4 only",
                Some(&[v4_relay][..]),
                false,
                at(Relay, "2001:db8:2::a"),
                false,
            ),
            (
                "v6",
                Some(&[v6_relay][..]),
                false,
                at(Relay, "2001:db8:2::a"),
                true,
            ),
            (
                "v6 only",
                Some(&[v6_relay][..]),
                false,
                at(Relay, "198.51.100.10"),
                false,
            ),
            (
                "another link",
                Some(&[("198.51.100.1/32", "203.0.113.0/24")][..]),
                false,
                at(Relay, "198.51.100.10"),
                false,
            ),
        ] {
            let got = reached(&image(relays), any, &v4, &v6);
            assert_eq!(got, expected, "{what}: {relays:?} {v4:?} {v6:?}");
        }
    }

    /// A panic ends one thread or task of the role, and the listeners stay bound: the report
    /// still says `serving`, which a takeover's revert reads, and the probe's fact says no.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_worker_that_ended_is_told_whichever_it_is_and_serving_stays() {
        let panics = || panic!("the test ends this thread");
        let listening = ServerConfig {
            listen: vec![Listen {
                address: std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                mode: ListenMode::Relay,
                interface: None,
            }],
            workers: 1,
            ..ServerConfig::default()
        };
        for ends in 0..5 {
            let role = Role::start(
                Arc::new(MemStore::default()),
                NodeId(1),
                RoleSettings {
                    server: listening.clone(),
                    commit: CommitSettings::default(),
                    probe: false,
                    probe_expected: false,
                    server6: Server6Config::default(),
                },
            )
            .await
            .expect("the role starts");
            let node = role.node();
            assert_eq!(node.unready(), Some("dhcp_scope_unreachable"), "no scope");
            match ends {
                0 => {
                    let server = DhcpServer::start_with(
                        &listening,
                        image(None),
                        node.leases.clone(),
                        Arc::new(node.lease_store.clone()),
                        Some(Box::new(panics)),
                    );
                    *node.server.write().expect("the server") =
                        Some(Arc::new(server.expect("a DHCPv4 server")));
                }
                1 => {
                    let server = Dhcp6Server::start(
                        &Server6Config::default(),
                        Arc::new(image(None)),
                        node.leases6.clone(),
                        Arc::new(node.lease_store6.clone()),
                        true,
                        Some(Box::new(panics)),
                    );
                    *node.server6.write().expect("the server") =
                        Some(Arc::new(server.expect("a DHCPv6 server")));
                }
                task => node.tasks[task - 2].abort(),
            }
            wait_until_async("the probe's fact names the ended worker", async || {
                (node.unready() == Some("dhcp_worker_ended"))
                    .then_some(())
                    .ok_or((ends, node.unready()))
            })
            .await;
            assert!(node.status().serving, "case {ends}");
            role.stop().await;
        }
    }
}
