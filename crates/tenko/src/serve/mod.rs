//! `tenko serve`: runs the roles of this node.
//!
//! A controller node runs the `controller` role, and the `probe` and `dns` roles in the same
//! process when they are listed. It starts in this order, each step logged with
//! its duration, and refuses to start with a coded error when a step fails:
//!
//! | # | Step | What comes up |
//! |---|---|---|
//! | 1 | `kek` | the key-encryption keys (created on the first start, required afterwards) |
//! | 2 | `store` | the replicated store: openraft over redb, with the fsync probe (OPS-19) |
//! | 3 | `cluster` | the controller cluster (WP3.1a): peer transport and Raft service, join or rejoin, missing key generations, the catch-up gate; nothing to do on a single controller |
//! | 4 | `vault` | the vault; it refuses to open when the store holds secrets no loaded KEK opens |
//! | 5 | `tls` | the TLS mode (OPS-22): the internal CA's certificate, imported files or the reverse proxy |
//! | 6 | `auth` | users, sessions, passkeys, TOTP, settings; the setup token while setup is open |
//! | 7 | `languages` | language packs: the files in `<data_dir>/i18n/` imported as uploads by the system (S3-Q8); a file the validation refuses is logged and audited, an oversized or unreadable one logged; never a start error |
//! | 8 | `ipam` | the IPAM domain over the job engine, its prefix tree and alarms |
//! | 9 | `jobs` | the job engine; the runner of the jobs pinned to this controller (the job runner of the installation is a leader service) |
//! | 10 | `connectors` | connector plugins and their supervisor (ADR 0012) |
//! | 11 | `nodes` | the node transport: internal CA node certificate, node registry, the mutual TLS listener for enrolled nodes (OPS-04), configuration sync and commands to nodes |
//! | 12 | `scans` | the scan control (probe configuration, scans on demand, the kill switch) and the probe role in process |
//! | 13 | `api` | the HTTP API, the web UI and server-sent events; the metrics timer and the optional loopback metrics listener (`[metrics]`, [`metrics`]) |
//! | 14 | `dns` | the `dns` role when the node runs it and the DNS module is on ([`dns`]): the index from the store, then the UDP and TCP listeners, the plain forwarder and the query log |
//! | 15 | `dhcp` | the `dhcp` role when the node runs it and the DHCP module is on ([`dhcp`]): the configuration image and the lease table from the store, the lease committer, then the listeners of `[dhcp] listen`; the leader services `dhcp.expiry` and `dhcp.history.purge` |
//!
//! Neither role starts under a kept fence that stops them (`fence_stops_roles`), and such a
//! fence set while the server runs stops both in place; the API and the store stay up.
//!
//! After the last step the leader supervisor ([`leader`]) starts the leader-only services
//! (`tenko_core::cluster::LeaderService`) once this controller has taken office; on a single
//! controller that is at once. The steps register their services in the
//! [`leader::LeaderRegistry`] that the start sequence hands around: the online KEK rotation
//! (`vault.kek_rotation`, step `vault`), the reconciler with its purge (`ipam.reconcile`,
//! step `ipam`, which also seeds its settings in the store), the clock of moves
//! (`ipam.moves`, step `ipam`), the job runner (`jobs.runner`,
//! step `jobs`), the fetches of the URL block lists (`dns.lists`, with the zone service
//! of the DNS module), the poll schedule of the connectors (`connect.poll`, step
//! `connectors`), the prune of the node registry (`cluster.prune`, step `nodes`), the
//! purge of expired idempotency records (`api.idempotency_purge`, step `api`) and the
//! scheduled backups
//! (`backup.schedule`, step `api`, which also records a restore at the first start after it).
//!
//! The cluster step comes before the vault because a controller that was offline during an
//! online KEK rotation fetches the new key generation from its peers before the vault opens
//! its envelopes. The vault needs the store to check its envelopes, so it opens right after
//! the store and the cluster.
//!
//! Shutdown (Ctrl-C, `SIGTERM`, the service manager, or the end of standard input with
//! `--stop-on-eof`) runs in reverse: the API ends its event streams and lets open requests
//! finish, the `dns` role answers the queries in hand and closes its listeners, the leader
//! services and the job runners stop, the background tasks end, and the
//! store makes its state durable and closes its files.
//!
//! The start-up future runs on its own thread, `tenko-serve`, with an 8 MiB stack
//! (`START_STACK`), not on the thread that calls [`run_on`]: `block_on` polls the future
//! on the calling thread, which is the process main thread or the thread the Windows service
//! manager gives the service, and on Windows that thread has the 1 MiB the executable
//! states. The start-up future is deep (every start step, the router with every route
//! module), and a debug build overflowed 1 MiB once one route module registered its
//! operations in one chain. The thread keeps the start independent of the stack of the
//! caller, for the command line and the Windows service alike; the exit statuses, the
//! signals (process-wide) and the logging (a global subscriber) do not change. The node
//! process without the controller role (`crate::node::agent`) runs the same way.
//!
//! The data directory holds `kek/` (key generations), `store/` (`log.redb`, `sm.redb`,
//! `snapshots/`), `tls/ca-root.pem` (the public root of the internal CA) and `logs/`
//! (the service log). While first-run setup is open it also holds `setup-token`, the
//! one-time setup token that `tenko setup token` prints (see [`setup_token`]).

pub(crate) mod clock;
pub mod cluster_key;
// WP7.5: the dhcp role.
mod dhcp;
mod dns;
mod imports;
pub(crate) mod leader;
mod lists;
mod maintenance;
mod metrics;
pub mod queue;
pub mod setup_token;
mod tls;

use std::{
    fmt,
    future::Future,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD_PAD_INDIFFERENT};
use clap::Args;
use tenko_api::{
    ServerConfig,
    dto::system::NodeStatus,
    middleware::HttpConfig,
    routes::system::CaRootSource,
    sse::EventRoutes,
    state::{AppState, StateOptions},
    ui::UiSource,
};
use tenko_auth::{AuthConfig, AuthService, hibp::HibpFilter};
use tenko_cluster::kek::PeerKekFetch;
use tenko_core::{Coded, Role, RoleSet};
use tenko_ipam::{IpamConfig, IpamService};
use tenko_jobs::{EngineConfig, JobEngine, RunnerHandle};
use tenko_store::{
    FenceReason, QuorumState, Store,
    raft::{RaftStore, RaftStoreConfig, SmDurability, SnapshotPolicy},
};
use tenko_vault::{
    KekInit, KekRing, StoreVault, VaultStart,
    distribution::{KekAdmin, KekPeers, NoPeers},
};
use tokio::{sync::watch, task::JoinHandle};

use self::imports::Imports;
use crate::{
    config::{self, ConfigError, DurabilityName, Resolved, TlsSpec},
    exit, logging, version,
};

/// fsync p50 above which the store's disk is too slow (OPS-19), in microseconds.
pub const FSYNC_WARN_MICROS: u64 = 10_000;

/// How long the job runner may take to stop.
const RUNNER_STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// The start steps of the controller role, in order.
pub const START_ORDER: [(&str, &str); 15] = [
    ("kek", "key-encryption keys"),
    ("store", "replicated store (openraft over redb)"),
    (
        "cluster",
        "controller cluster: peers, join, key generations, catch-up",
    ),
    ("vault", "envelope encryption of secrets"),
    ("tls", "TLS mode and certificate"),
    ("auth", "users, sessions, passkeys and TOTP"),
    ("languages", "language packs of the data directory"),
    ("ipam", "IPAM domain and job engine"),
    ("jobs", "job runner"),
    ("connectors", "connector plugins and their supervisor"),
    (
        "nodes",
        "node transport: enrollment, mutual TLS listener, node registry",
    ),
    (
        "scans",
        "scan control: probe configuration, scans on demand, probe role in process",
    ),
    ("api", "HTTP API, web UI and server-sent events"),
    (
        "dns",
        "dns role: the index from the store, then the UDP and TCP listeners",
    ),
    // WP7.5: the dhcp role.
    (
        "dhcp",
        "dhcp role: the image and the lease table from the store, then the listeners",
    ),
];

/// Arguments of `tenko serve`.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// The configuration file (`tenko.toml`). Without it, the defaults and the `TENKO_*`
    /// environment variables apply.
    #[arg(long, value_name = "FILE", env = "TENKO_CONFIG")]
    pub config: Option<PathBuf>,

    /// Directory that holds the state of this node; overrides `data_dir` of the file.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Roles to run: a comma-separated list of controller, dns, dhcp and probe, or `all`;
    /// overrides `roles` of the file. A controller node runs dns, dhcp and probe in its
    /// process.
    #[arg(long, value_name = "ROLES")]
    pub roles: Option<String>,

    /// Stop gracefully when standard input reaches its end, for supervisors that cannot
    /// send signals.
    #[arg(long, hide = true)]
    pub stop_on_eof: bool,
}

impl ServeArgs {
    /// The configuration sources these flags name.
    pub fn sources(&self) -> config::Sources {
        config::Sources {
            file: self.config.clone(),
            data_dir: self.data_dir.clone(),
            roles: self.roles.clone(),
        }
    }
}

/// A start step that failed. The server does not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError {
    /// The step: `kek`, `store`, `vault`, `tls`, `auth`, `ipam`, `jobs`, `api`, or `data_dir`.
    pub step: &'static str,
    /// The stable code of the cause, for example `vault.kek_unavailable`.
    pub code: String,
    /// What went wrong, in English, without secrets.
    pub message: String,
}

impl StartError {
    /// An error with a code of this binary.
    pub fn new(step: &'static str, code: &str, message: impl Into<String>) -> Self {
        Self {
            step,
            code: code.to_owned(),
            message: message.into(),
        }
    }

    /// An error of a component, with the component's own code.
    pub fn coded(step: &'static str, error: &(impl Coded + ?Sized)) -> Self {
        Self {
            step,
            code: error.code().to_owned(),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "start step `{}` failed [{}]: {}",
            self.step, self.code, self.message
        )
    }
}

impl std::error::Error for StartError {}

/// Why `tenko serve` ended with an error.
#[derive(Debug)]
pub enum ServeError {
    /// A start step failed; nothing is serving.
    Start(StartError),
    /// The server stopped with an error after it had started.
    Runtime(String),
    /// The server stopped so that its service manager starts it again (an installed
    /// update, a changed module set, a switch back to the previous version).
    Restart(String),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(error) => fmt::Display::fmt(error, f),
            Self::Runtime(reason) => write!(f, "the server stopped with an error: {reason}"),
            Self::Restart(reason) => write!(f, "the server stopped to restart: {reason}"),
        }
    }
}

impl std::error::Error for ServeError {}

impl ServeError {
    /// The exit status for this error: 3 for a data directory with a newer format than
    /// this binary (`upgrade.format_newer`, a deployment error), 4 for other failed steps.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Start(error) if error.code == "upgrade.format_newer" => exit::CONFIG,
            Self::Start(_) => exit::START,
            Self::Runtime(_) => exit::FAILURE,
            Self::Restart(_) => exit::RESTART,
        }
    }
}

/// A start error from the data-directory format check.
fn upgrade_error(step: &'static str, error: &crate::upgrade::datadir::UpgradeError) -> StartError {
    StartError::new(step, error.code(), error.to_string())
}

/// The server is up.
#[derive(Debug, Clone)]
pub struct Ready {
    /// The bound addresses.
    pub addrs: Vec<SocketAddr>,
    /// Time from the first step to readiness.
    pub elapsed: Duration,
}

/// Called once when the API listens.
pub type ReadyHook = Box<dyn FnOnce(&Ready) + Send>;

/// Called once when the shutdown begins.
pub type StoppingHook = Box<dyn FnOnce() + Send>;

/// Callbacks for the service manager (systemd, the Windows SCM).
#[derive(Default)]
pub struct Hooks {
    /// Called once when the API listens.
    pub ready: Option<ReadyHook>,
    /// Called once when the shutdown begins.
    pub stopping: Option<StoppingHook>,
}

impl fmt::Debug for Hooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hooks")
            .field("ready", &self.ready.is_some())
            .field("stopping", &self.stopping.is_some())
            .finish()
    }
}

/// A shutdown request, from any source.
pub type Shutdown = Pin<Box<dyn Future<Output = ()> + Send>>;

/// `tenko serve` from the command line: loads and checks the configuration, sets up
/// logging, runs the server in the foreground until a signal, and returns the exit status.
pub fn command(args: &ServeArgs, err: &mut impl Write) -> u8 {
    let resolved = match load(args) {
        Ok(resolved) => resolved,
        Err(error) => {
            let _ = writeln!(err, "tenko serve: {error}");
            return stopped_before_probation(&args.sources(), None, exit::CONFIG, err);
        }
    };
    let data_dir = Some(resolved.data_dir.as_path());
    if let Some(status) = check_roles(resolved.roles, err) {
        return stopped_before_probation(&args.sources(), data_dir, status, err);
    }
    if !resolved.roles.contains(Role::Controller) {
        return crate::node::agent::command(resolved, args.stop_on_eof, err);
    }
    let runtime = match runtime(&resolved) {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(err, "tenko serve: {error}");
            return stopped_before_probation(&args.sources(), data_dir, exit::FAILURE, err);
        }
    };
    // The trace exporter's channel runs on the server's runtime: the layer is built and the
    // subscriber installed inside it.
    let telemetry = {
        let _guard = runtime.enter();
        let (extra, telemetry) = match crate::telemetry::layer(
            &resolved.config.telemetry,
            resolved.node_id,
            tenko_api::version(),
        ) {
            Ok(Some((layer, telemetry))) => (Some(layer), Some(telemetry)),
            Ok(None) => (None, None),
            Err(error) => {
                let _ = writeln!(err, "tenko serve: {error}");
                return stopped_before_probation(&args.sources(), data_dir, exit::FAILURE, err);
            }
        };
        let layers = logging::Layers {
            event_log: None,
            extra,
        };
        if let Err(error) = logging::init_server_with(
            &resolved.config.log,
            resolved.config.log.file.as_deref(),
            logging::Sink::Console,
            layers,
        ) {
            let _ = writeln!(err, "tenko serve: {error}");
            return stopped_before_probation(&args.sources(), data_dir, exit::FAILURE, err);
        }
        telemetry
    };
    crate::backup::service::remember_config_file(args.config.clone());
    crate::prepared::remember_config_file(args.config.clone());
    let stop_on_eof = args.stop_on_eof;
    let shutdown = move || -> Shutdown {
        Box::pin(async move {
            if stop_on_eof {
                tokio::select! {
                    () = shutdown_signal() => {}
                    () = stdin_closed() => tracing::info!("standard input closed"),
                }
            } else {
                shutdown_signal().await;
            }
        })
    };
    match run_on(
        runtime,
        resolved,
        shutdown,
        crate::platform::notify_hooks(),
        telemetry,
    ) {
        Ok(()) => exit::OK,
        Err(ServeError::Restart(reason)) => {
            tracing::info!(%reason, "tenko serve stopped for a restart (exit status 12)");
            let _ = writeln!(
                err,
                "tenko serve: stopped for a restart ({reason}); exit status 12 asks the \
                 service manager to start it again"
            );
            exit::RESTART
        }
        Err(error) => {
            tracing::error!(%error, "tenko serve ended with an error");
            let _ = writeln!(err, "tenko serve: {error}");
            error.exit_code()
        }
    }
}

/// The exit status of a start that ends with `status` before it reads the update attempt
/// record: 12 when this version was just installed and the previous one takes over
/// ([`crate::upgrade::probation::switch_back_before_start`]), else `status`. `data_dir` is
/// the resolved one; without it (the configuration did not load) it is read leniently from
/// `sources`.
pub fn stopped_before_probation(
    sources: &config::Sources,
    data_dir: Option<&std::path::Path>,
    status: u8,
    err: &mut impl Write,
) -> u8 {
    use crate::upgrade::probation;
    let own = crate::upgrade::running_version();
    let reason = if status == exit::CONFIG {
        "upgrade.config_refused"
    } else {
        "upgrade.start_failed"
    };
    let found = data_dir.map_or_else(
        || probation::data_dir_of(sources),
        |dir| Some(dir.to_path_buf()),
    );
    match found.and_then(|dir| probation::switch_back_before_start(&dir, &own, reason)) {
        Some(previous) => {
            let what = if status == exit::CONFIG {
                "does not accept the configuration"
            } else {
                "cannot start"
            };
            let _ = writeln!(
                err,
                "tenko serve: version {own} was just installed and {what}; switched back to \
                 {previous}, which exit status 12 starts"
            );
            exit::RESTART
        }
        None => status,
    }
}

/// Loads and validates the configuration of `tenko serve`.
///
/// # Errors
///
/// The [`ConfigError`] of the first problem.
pub fn load(args: &ServeArgs) -> Result<Resolved, ConfigError> {
    let mut resolved = config::load(&args.sources(), std::env::vars())?
        .config
        .resolve()?;
    // node-roles: `--roles` pins the roles; the stored role set of the node is then not used.
    resolved.roles_pinned = args.roles.is_some();
    resolved.config_file.clone_from(&args.config);
    Ok(resolved)
}

/// Reports roles this build does not run. Returns the exit status when the node has nothing
/// to run: a node without the controller runs the probe role through `crate::node::agent`;
/// a controller node runs the probe, dns and dhcp roles in process when they are listed.
/// `dns` and `dhcp` need the controller in the same process until Phase 5.
pub fn check_roles(roles: RoleSet, err: &mut impl Write) -> Option<u8> {
    // WP7.5: the dhcp role runs in a controller's process.
    if roles.contains(Role::Controller) {
        return None;
    }
    let missing: Vec<&str> = roles
        .roles()
        .filter(|role| !matches!(role, Role::Controller | Role::Probe))
        .map(Role::as_str)
        .collect();
    if !missing.is_empty() {
        let _ = writeln!(
            err,
            "tenko serve: role(s) {}: not implemented without the controller role in Phase 3 \
             (the dns and dhcp roles run in a controller's process; a node of their own comes \
             with Phase 5)",
            missing.join(", ")
        );
    }
    (!roles.contains(Role::Probe)).then_some(exit::USAGE)
}

/// The roles `GET /system/status` lists for this controller: the controller role, the `dns`
/// and `dhcp` roles when they start in process (`dns_on`, `dhcp_on`: listed and with their
/// module on), and the `probe` role when `roles`, the effective set of this start, lists it,
/// because the scan control then runs the probe in process (`crate::node::scan::control`).
fn status_roles(roles: RoleSet, dns_on: bool, dhcp_on: bool) -> Vec<String> {
    [
        (Role::Controller, true),
        (Role::Dns, dns_on),
        (Role::Dhcp, dhcp_on),
        (Role::Probe, roles.contains(Role::Probe)),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(role, _)| role.as_str().to_owned())
    .collect()
}

/// Whether a fence of this controller stops its `dns` and `dhcp` roles: a store started from
/// an older copy, or a history a newer generation superseded, must not answer clients. Every
/// other fence keeps them serving from the local copy. No wildcard: a new reason is decided
/// here before it builds.
pub(crate) const fn fence_stops_roles(reason: FenceReason) -> bool {
    match reason {
        FenceReason::Reverted | FenceReason::Superseded => true,
        FenceReason::Conflict
        | FenceReason::MajorityAlive
        | FenceReason::Diverged
        | FenceReason::Unknown => false,
    }
}

/// Resolves with the reason once the quorum state is a fence that stops the roles,
/// including one set before the call; never while the watch is closed.
async fn roles_fenced(mut quorum: watch::Receiver<QuorumState>) -> FenceReason {
    loop {
        if let QuorumState::Fenced { reason, .. } = *quorum.borrow_and_update()
            && fence_stops_roles(reason)
        {
            return reason;
        }
        if quorum.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// Runs `run` to its end. When `roles` (a role runs) and the quorum state becomes a fence
/// that stops them, `stop_roles` runs beside `run`, so a stop request is still served.
async fn run_fenceable<T, S: Future<Output = ()>>(
    run: impl Future<Output = T>,
    quorum: Option<watch::Receiver<QuorumState>>,
    roles: bool,
    stop_roles: impl FnOnce(FenceReason) -> S,
) -> T {
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => result,
        reason = async {
            match quorum {
                Some(quorum) => roles_fenced(quorum).await,
                None => std::future::pending().await,
            }
        }, if roles => tokio::join!(stop_roles(reason), run).1,
    }
}

/// The runtime the server runs on, with `[runtime] workers` worker threads.
///
/// # Errors
///
/// [`ServeError::Runtime`] when the runtime cannot be built.
pub fn runtime(resolved: &Resolved) -> Result<tokio::runtime::Runtime, ServeError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(resolved.config.runtime.workers)
        .thread_name("tenko-core")
        .enable_all()
        .build()
        .map_err(|error| ServeError::Runtime(format!("core runtime: {error}")))
}

/// Runs the server on `runtime` (from [`runtime`]) until `shutdown` resolves, flushes the
/// traces of `telemetry` inside the runtime, and shuts the runtime down.
///
/// `shutdown` is called once, inside the runtime, to build the shutdown future (signals
/// need a runtime to register).
///
/// # Errors
///
/// [`ServeError::Start`] when a step fails, [`ServeError::Runtime`] when the API stops with
/// an error.
pub fn run_on(
    runtime: tokio::runtime::Runtime,
    resolved: Resolved,
    shutdown: impl FnOnce() -> Shutdown + Send + 'static,
    hooks: Hooks,
    telemetry: Option<crate::telemetry::Telemetry>,
) -> Result<(), ServeError> {
    if let Some(telemetry) = &telemetry {
        telemetry.log_start();
    }
    on_start_thread("tenko-serve", move || {
        let result = runtime.block_on(async move {
            let result = serve(resolved, shutdown(), hooks).await;
            if let Some(telemetry) = telemetry {
                telemetry.shutdown().await;
            }
            result
        });
        runtime.shutdown_timeout(Duration::from_secs(5));
        result
    })
    .unwrap_or_else(|error| {
        Err(ServeError::Runtime(format!(
            "the start thread cannot be spawned: {error}"
        )))
    })
}

/// The stack of the thread that polls the start-up future, see [`on_start_thread`].
pub(crate) const START_STACK: usize = 8 * 1024 * 1024;

/// Runs `body` on a thread named `name` with a [`START_STACK`] stack, waits for it and
/// returns its result. A panic in `body` continues on the calling thread.
///
/// `block_on` polls its future on the calling thread, and the start-up future of the server
/// (all the start steps, the router with every route module) is deep. The calling thread is
/// the process main thread, or on Windows the thread the service manager gives the service;
/// both have the stack the executable states, 1 MiB on Windows, and a debug build overflows
/// it once the router grows. The tasks spawned on the runtime run on its worker threads
/// and do not depend on this.
///
/// # Errors
///
/// The error of the operating system when the thread cannot be spawned.
pub(crate) fn on_start_thread<T: Send>(
    name: &str,
    body: impl FnOnce() -> T + Send,
) -> std::io::Result<T> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(START_STACK)
            .spawn_scoped(scope, body)?;
        Ok(thread
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload)))
    })
}

/// Resolves on Ctrl-C and `SIGTERM`, and on Windows also on Ctrl-Break and when the console
/// closes or the system shuts down.
pub async fn shutdown_signal() {
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let wait = |signal: std::io::Result<_>| async move {
            match signal {
                Ok(mut signal) => {
                    signal_recv(&mut signal).await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = tenko_api::shutdown_signal() => {}
            () = wait(windows::ctrl_break().map(WinSignal::Break)) => {}
            () = wait(windows::ctrl_close().map(WinSignal::Close)) => {}
            () = wait(windows::ctrl_shutdown().map(WinSignal::Shutdown)) => {}
        }
    }
    #[cfg(not(windows))]
    tenko_api::shutdown_signal().await;
}

/// The console events of Windows that end the server.
#[cfg(windows)]
enum WinSignal {
    Break(tokio::signal::windows::CtrlBreak),
    Close(tokio::signal::windows::CtrlClose),
    Shutdown(tokio::signal::windows::CtrlShutdown),
}

#[cfg(windows)]
async fn signal_recv(signal: &mut WinSignal) {
    match signal {
        WinSignal::Break(signal) => signal.recv().await,
        WinSignal::Close(signal) => signal.recv().await,
        WinSignal::Shutdown(signal) => signal.recv().await,
    };
}

/// Resolves when standard input reaches its end (`--stop-on-eof`).
async fn stdin_closed() {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let spawned = std::thread::Builder::new()
        .name("tenko-stdin".to_owned())
        .spawn(move || {
            let mut sink = Vec::new();
            let mut stdin = std::io::stdin().lock();
            let mut buffer = [0u8; 256];
            loop {
                match std::io::Read::read(&mut stdin, &mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        sink.clear();
                        sink.extend_from_slice(&buffer[..read]);
                    }
                }
            }
            let _ = tx.send(());
        });
    if spawned.is_err() {
        std::future::pending::<()>().await;
    }
    let _ = rx.await;
}

/// Times one start step and logs its outcome.
struct Steps {
    started: Instant,
    timings: Vec<(&'static str, Duration)>,
}

impl Steps {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            timings: Vec::new(),
        }
    }

    async fn run<T>(
        &mut self,
        name: &'static str,
        step: impl Future<Output = Result<(T, String), StartError>>,
    ) -> Result<T, StartError> {
        let number = START_ORDER
            .iter()
            .position(|(step, _)| *step == name)
            .map_or(0, |index| index + 1);
        let total = START_ORDER.len();
        let began = Instant::now();
        match step.await {
            Ok((value, summary)) => {
                let elapsed = began.elapsed();
                self.timings.push((name, elapsed));
                tracing::info!(
                    step = name,
                    elapsed_ms = millis(elapsed),
                    "step {number}/{total} {name} ready in {} ms: {summary}",
                    millis(elapsed)
                );
                Ok(value)
            }
            Err(error) => {
                tracing::error!(
                    step = name,
                    code = %error.code,
                    "step {number}/{total} {name} failed: {}",
                    error.message
                );
                Err(error)
            }
        }
    }

    fn summary(&self) -> String {
        self.timings
            .iter()
            .map(|(name, elapsed)| format!("{name} {} ms", millis(*elapsed)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Everything that must be stopped, in reverse start order.
struct Running {
    store: Option<RaftStore>,
    /// The `dns` role; stopped first.
    dns: Option<dns::DnsRole>,
    // WP7.5: the dhcp role, stopped with the dns role.
    /// The `dhcp` role.
    dhcp: Option<dhcp::DhcpRole>,
    /// The leader supervisor and its services, the leader's job runner among them.
    leader: Option<leader::SupervisorHandle>,
    /// The runner of the jobs pinned to this controller.
    runner: Option<RunnerHandle>,
    stop: watch::Sender<bool>,
    /// Tasks that end when `stop` is set.
    tasks: Vec<JoinHandle<()>>,
    /// Tasks that are aborted.
    watchers: Vec<JoinHandle<()>>,
}

/// How long a background task may take to end after the stop signal.
const TASK_STOP_TIMEOUT: Duration = Duration::from_secs(10);

impl Running {
    fn new() -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            store: None,
            dns: None,
            dhcp: None,
            leader: None,
            runner: None,
            stop,
            tasks: Vec::new(),
            watchers: Vec::new(),
        }
    }

    /// Stops the `dns` role, then the `dhcp` role: their listeners close.
    async fn stop_roles(&mut self) {
        if let Some(role) = self.dns.take() {
            let began = Instant::now();
            role.stop().await;
            tracing::info!(elapsed_ms = millis(began.elapsed()), "dns role stopped");
        }
        if let Some(role) = self.dhcp.take() {
            let began = Instant::now();
            role.stop().await;
            tracing::info!(elapsed_ms = millis(began.elapsed()), "dhcp role stopped");
        }
    }

    /// Stops the leader services, the runner and the background tasks, then closes the
    /// store.
    async fn stop(mut self) {
        self.stop_roles().await;
        if let Some(leader) = self.leader.take() {
            let began = Instant::now();
            leader.stop(RUNNER_STOP_TIMEOUT).await;
            tracing::info!(
                elapsed_ms = millis(began.elapsed()),
                "leader services stopped"
            );
        }
        if let Some(runner) = self.runner.take() {
            let began = Instant::now();
            if tokio::time::timeout(RUNNER_STOP_TIMEOUT, runner.stop())
                .await
                .is_err()
            {
                tracing::warn!("the job runner did not stop in time");
            }
            tracing::info!(elapsed_ms = millis(began.elapsed()), "job runner stopped");
        }
        let _ = self.stop.send(true);
        for watcher in self.watchers.drain(..) {
            watcher.abort();
            let _ = watcher.await;
        }
        for mut task in self.tasks.drain(..) {
            if tokio::time::timeout(TASK_STOP_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        if let Some(store) = self.store.take() {
            let began = Instant::now();
            match store.shutdown().await {
                Ok(()) => tracing::info!(
                    elapsed_ms = millis(began.elapsed()),
                    "store closed: state durable"
                ),
                Err(error) => tracing::error!(%error, "store shutdown failed"),
            }
        }
    }
}

/// The controller role: start, serve, stop.
#[allow(
    clippy::too_many_lines,
    reason = "the stop order reads best as one sequence"
)]
async fn serve(resolved: Resolved, shutdown: Shutdown, hooks: Hooks) -> Result<(), ServeError> {
    let Hooks { ready, stopping } = hooks;
    tracing::info!(
        roles = %resolved.roles,
        data_dir = %resolved.data_dir.display(),
        "tenko {} starting",
        crate::upgrade::running_version()
    );
    let mut running = Running::new();
    let restart = crate::upgrade::restart::Restart::new();
    // A newly installed version is on probation (OPS-24): read before anything else, so a
    // switched-back previous version restores its store before the format check.
    let probation = probation_at_start(&resolved, &restart)?;
    let started = Box::pin(start(&resolved, &mut running, &restart, probation.as_ref())).await;
    let services = match started {
        Ok(services) => services,
        Err(error) => {
            running.stop().await;
            if let Some(probation) = &probation {
                // Switched back now, or already by the watchdog: the previous version
                // starts next, so the status is a restart, never one that stops the unit.
                probation.switch_back(&error.code);
                return Err(ServeError::Restart(format!(
                    "the new version failed to start ({}); switched back",
                    error.code
                )));
            }
            return Err(ServeError::Start(error));
        }
    };
    let ready_info = Ready {
        addrs: services.server.local_addrs().to_vec(),
        elapsed: services.elapsed,
    };
    announce(&resolved, &services, &ready_info);
    if let Some(probation) = &probation
        && !probation.confirm()
    {
        tracing::warn!("ready after the probation deadline; the previous version takes over");
    }
    if let Some(updates) = &services.updates {
        let updates = updates.clone();
        let stop = running.stop.subscribe();
        running.tasks.push(tokio::spawn(async move {
            updates.at_start(stop).await;
        }));
    }
    if let Some(ready) = ready {
        ready(&ready_info);
    }
    let Services {
        server,
        auth,
        ipam,
        engine,
        vault,
        updates,
        ..
    } = services;
    let requested = Arc::new(std::sync::OnceLock::<Instant>::new());
    let mark = Arc::clone(&requested);
    let restart_requested = restart.clone();
    let store_stopped = Arc::new(std::sync::OnceLock::<String>::new());
    let stopped = Arc::clone(&store_stopped);
    let store = running.store.clone();
    let notify_stopping = async move {
        tokio::select! {
            () = shutdown => tracing::info!("shutdown requested"),
            reason = restart_requested.requested() => {
                tracing::info!(%reason, "stopping for a restart");
            }
            cause = maintenance::until_restart_due(store) => drop(stopped.set(cause)),
        }
        let _ = mark.set(Instant::now());
        if let Some(stopping) = stopping {
            stopping();
        }
    };
    // A fence that stops the roles stops them in place; the API and the store stay up.
    let quorum = running.store.as_ref().map(RaftStore::quorum);
    let roles = running.dns.is_some() || running.dhcp.is_some();
    let held = &mut running;
    let result = run_fenceable(server.run_until(notify_stopping), quorum, roles, |reason| {
        tracing::error!(
            code = reason.code(),
            "this controller stopped writing: its dns and dhcp roles stop until a start without the fence"
        );
        held.stop_roles()
    })
    .await;
    let since = |requested: &std::sync::OnceLock<Instant>| {
        requested.get().map_or(0, |at| millis(at.elapsed()))
    };
    tracing::info!(
        elapsed_ms = since(&requested),
        "API stopped: requests finished, event streams ended"
    );
    drop((auth, ipam, engine, vault, updates));
    running.stop().await;
    if let Some(cause) = store_stopped.get() {
        return Err(ServeError::Runtime(format!("the store stopped: {cause}")));
    }
    match (result, restart.reason()) {
        (Ok(()), Some(reason)) => {
            tracing::info!(
                elapsed_ms = since(&requested),
                "tenko stopped for a restart"
            );
            Err(ServeError::Restart(reason))
        }
        (Ok(()), None) => {
            tracing::info!(elapsed_ms = since(&requested), "tenko stopped");
            Ok(())
        }
        (Err(error), _) => Err(ServeError::Runtime(error.to_string())),
    }
}

/// Reads the update attempt at start: the probation of a newly installed version, or an
/// immediate switch back when a previous start of it did not become ready.
fn probation_at_start(
    resolved: &Resolved,
    restart: &crate::upgrade::restart::Restart,
) -> Result<Option<crate::upgrade::probation::Probation>, ServeError> {
    use crate::upgrade::probation::{StartAction, on_start};

    let own = crate::upgrade::running_version();
    match on_start(&resolved.data_dir, &own) {
        Ok(StartAction::Normal) => Ok(None),
        Ok(StartAction::Probation(probation)) => {
            tracing::warn!(
                version = %own,
                deadline_secs = probation.snapshot().deadline_secs,
                "this version was just installed and runs on probation"
            );
            probation.watch(restart.clone());
            Ok(Some(probation))
        }
        Ok(StartAction::SwitchBack(probation)) => {
            probation.switch_back("upgrade.not_confirmed");
            Err(ServeError::Restart(
                "the new version did not become ready at its first start".to_owned(),
            ))
        }
        Err(error) => Err(ServeError::Start(StartError::new(
            "data_dir",
            "upgrade.attempt_unreadable",
            format!("the update attempt record cannot be used: {error}"),
        ))),
    }
}

/// What a successful start leaves running.
struct Services {
    server: tenko_api::RunningServer,
    auth: Arc<AuthService>,
    /// The IPAM domain; `None` while the module is off (OPS-25).
    ipam: Option<Arc<IpamService>>,
    /// In-app updates (OPS-24); `None` when the service cannot run.
    updates: Option<crate::upgrade::updates::Updates>,
    engine: JobEngine,
    vault: Arc<StoreVault>,
    setup_token: Option<tenko_auth::secret::SetupToken>,
    /// The SHA-256 fingerprint of the internal CA root (mode a).
    ca_root_sha256: Option<String>,
    https: bool,
    elapsed: Duration,
    lab_plain_http: bool,
    /// The line of the `dns` role, when it runs.
    dns: Option<String>,
    /// The line of the `dhcp` role, when it runs.
    dhcp: Option<String>,
}

/// Runs the start steps. Whatever started is recorded in `running` for the cleanup.
#[allow(
    clippy::too_many_lines,
    reason = "the start order reads best as one sequence"
)]
async fn start(
    resolved: &Resolved,
    running: &mut Running,
    restart: &crate::upgrade::restart::Restart,
    probation: Option<&crate::upgrade::probation::Probation>,
) -> Result<Services, StartError> {
    let config = &resolved.config;
    let layout = resolved.layout();
    let mut steps = Steps::new();
    create_data_dir(&resolved.data_dir)?;
    // The clock guard as the previous run left it, before any round can destroy by the clock.
    let clock_logged = clock::restore(&resolved.data_dir, true);
    // A forced step of the cluster recovery that did not finish: the store may be renamed
    // aside, and a start now would make a new installation out of nothing.
    crate::cluster::recover::check_start(&resolved.data_dir, &resolved.layout().store())?;
    // The data-directory format (OPS-23): a newer format is refused before anything, the
    // keys included, is touched; an older one is copied aside before the store opens and
    // migrated after.
    let registry = crate::upgrade::migrations::Registry::builtin();
    let plan = crate::upgrade::datadir::preflight(&layout.store(), registry)
        .map_err(|error| upgrade_error("store", &error))?;

    let fresh = layout.is_fresh();
    // The leader-only services of every step; the supervisor runs them after the last one.
    let leaders = leader::LeaderRegistry::new();
    let leader_view = leader::LeaderView::default();
    let ring: KekRing = steps
        .run("kek", async {
            let kek = resolved.kek.clone();
            let options = resolved.kek_options.clone();
            let init = if fresh {
                KekInit::CreateIfMissing
            } else {
                KekInit::Require
            };
            let ring = tokio::task::spawn_blocking(move || kek.load_with(init, &options))
                .await
                .map_err(|error| StartError::new("kek", "start.kek.panic", error.to_string()))?
                .map_err(|error| StartError::coded("kek", &error))?;
            // The vault logs its own loud warning for a key without OS protection.
            let active = ring.active();
            let protection = active.protection();
            let retired = ring.retired_ids().count();
            let summary = format!(
                "{} key {} ({}){}",
                if fresh { "created" } else { "loaded" },
                active.id(),
                protection.describe(),
                if retired > 0 {
                    format!(", {retired} retired")
                } else {
                    String::new()
                }
            );
            Ok((ring, summary))
        })
        .await?;

    let store: RaftStore = steps
        .run("store", async {
            // A migration (and the copy before it) may take longer than the service
            // manager's start timeout; the extension ends with this step.
            let _extension = plan
                .needs_backup()
                .then(|| crate::platform::extend_start("copying and migrating the data directory"));
            // The copy, the open and the migration do not count against the probation
            // deadline of a new version. A start the watchdog has already switched back
            // leaves the store as the previous version reads it.
            let switched_back = || {
                probation.is_some_and(crate::upgrade::probation::Probation::settled).then(|| {
                    StartError::new(
                        "store",
                        "upgrade.switched_back",
                        "the watchdog switched back to the previous version; the store is left unchanged",
                    )
                })
            };
            if let Some(probation) = probation {
                probation.pause();
            }
            if let Some(error) = switched_back() {
                return Err(error);
            }
            let backup = if let crate::upgrade::datadir::Plan::Migrate { from, to, .. } = plan {
                let (data_dir, store_dir) = (resolved.data_dir.clone(), layout.store());
                let copy = tokio::task::spawn_blocking(move || {
                    crate::upgrade::datadir::backup(&data_dir, &store_dir, from, to)
                })
                .await
                .map_err(|error| StartError::new("store", "start.store.panic", error.to_string()))?
                .map_err(|error| upgrade_error("store", &error))?;
                // Recorded before the store opens, so a start that fails while opening it
                // still restores the copy when it switches back.
                if let Some(probation) = probation {
                    probation.set_backup(&copy, false);
                }
                Some(copy)
            } else {
                None
            };
            let store = RaftStore::open(store_config(resolved))
                .await
                .map_err(|error| StartError::coded("store", &error))?;
            // Again with the store open: a forced step that began after the first check may
            // have renamed the store aside, and the one opened here would be a new, empty
            // installation that looks healthy.
            if let Err(error) =
                crate::cluster::recover::check_start(&resolved.data_dir, &layout.store())
            {
                let _ = store.shutdown().await;
                return Err(error);
            }
            // A member of a controller cluster leaves the migration to the leader, which
            // runs it once every member's binary knows the format (OPS-08).
            let membership = store.membership();
            let member = membership.voters.len() + membership.learners.len() > 1;
            if let (Some(probation), Some(copy), true) = (probation, &backup, member) {
                probation.set_backup(copy, member);
            }
            if let Some(error) = switched_back() {
                let _ = store.shutdown().await;
                return Err(error);
            }
            let finished = crate::upgrade::datadir::finish_with(
                &store,
                &layout.store(),
                plan,
                registry,
                version(),
                member,
            )
            .await;
            if let Some(probation) = probation {
                probation.resume();
            }
            let format = match finished {
                Ok(outcome) => outcome,
                Err(error) => {
                    let _ = store.shutdown().await;
                    if let Some(copy) = &backup {
                        tracing::error!(
                            backup = %copy.display(),
                            "the migration failed; the store copy taken before it is kept"
                        );
                    }
                    return Err(upgrade_error("store", &error));
                }
            };
            let status = store.status();
            let fsync = match status.fsync_p50_micros {
                Some(p50) if p50 > FSYNC_WARN_MICROS => {
                    tracing::warn!(
                        fsync_p50_micros = p50,
                        data_dir = %layout.store().display(),
                        "the data directory is slow: a durable commit takes {:.1} ms at the \
                         median, above the 10 ms limit; use SSD or NVMe storage (OPS-19)",
                        micros_as_ms(p50)
                    );
                    format!(", fsync p50 {:.1} ms (SLOW)", micros_as_ms(p50))
                }
                Some(p50) => format!(", fsync p50 {:.1} ms", micros_as_ms(p50)),
                None => String::new(),
            };
            let disk = maintenance::at_start(&store, maintenance::Policy::new(&config.store)).await;
            let summary = format!(
                "{} at revision {}, audit head {}, {}{fsync}; {disk}",
                if fresh { "created" } else { "opened" },
                status.revision,
                status.audit_head,
                format.summary(),
            );
            Ok((store, summary))
        })
        .await?;
    running.store = Some(store.clone());
    running.tasks.push(tokio::spawn(maintenance::run(
        store.clone(),
        maintenance::Policy::new(&config.store),
        running.stop.subscribe(),
    )));
    let store_dyn: Arc<dyn Store> = Arc::new(store.clone());
    // Rolling upgrades (OPS-08): the leader migrates the data format once every member's
    // binary knows it, learners included (a learner's writes reach the data as well); every
    // member keeps its marker and the format status.
    let format_follower = {
        let members = store.clone();
        let voters: crate::upgrade::rolling::Voters =
            Arc::new(move || crate::upgrade::rolling::gating_members(&members.membership()));
        leaders.register(Arc::new(crate::upgrade::rolling::Migrator::new(
            Arc::clone(&store_dyn),
            Arc::clone(&voters),
            registry,
            version(),
        )));
        let follower = crate::upgrade::rolling::Follower::new(
            Arc::clone(&store_dyn),
            layout.store(),
            voters,
            registry,
            version(),
        );
        running
            .tasks
            .push(follower.clone().spawn(running.stop.subscribe()));
        follower
    };
    // The module switch (OPS-25): tenko.toml, else the installation's choice, else all.
    let stored_modules = crate::modules::stored(store_dyn.as_ref())
        .await
        .map_err(|error| StartError::coded("store", &error))?;
    let modules = crate::modules::effective(config.modules, stored_modules);
    if let (Some(pinned), Some(chosen)) = (config.modules, stored_modules)
        && pinned != chosen
    {
        tracing::info!(
            pinned = %pinned,
            chosen = %chosen,
            "modules in tenko.toml decide; the installation's choice is not used"
        );
    }
    let ipam_on = modules.contains(crate::modules::Module::Ipam);
    // node-roles: the node's stored role set decides over the file's, unless `--roles` pins
    // the roles; the controller role stays the file's (crate::node_roles).
    let file_roles = resolved.roles;
    let stored_roles = if resolved.roles_pinned {
        None
    } else {
        crate::node_roles::stored(store_dyn.as_ref(), resolved.node_id)
            .await
            .map_err(|error| StartError::coded("store", &error))?
    };
    let with_roles = Resolved {
        roles: crate::node_roles::effective(file_roles, resolved.roles_pinned, stored_roles),
        ..resolved.clone()
    };
    tracing::info!(
        "{}",
        crate::node_roles::describe(with_roles.roles, resolved.roles_pinned, stored_roles)
    );
    let resolved = &with_roles;
    let mut role_task = None;
    let roles_stop = running.stop.subscribe();
    // node-roles: end.

    let (mut cluster_peers, ring) = steps
        .run(
            "cluster",
            crate::cluster::start_peers(crate::cluster::Start {
                resolved,
                store: &store,
                ring,
                stop: running.stop.subscribe(),
            }),
        )
        .await?;
    running.tasks.extend(cluster_peers.tasks());

    let (vault, kek_admin, cluster_key) = steps
        .run("vault", async {
            let start = VaultStart {
                node: resolved.node_id,
                provider: resolved.kek.provider_name().to_owned(),
            };
            let vault = StoreVault::start(Arc::clone(&store_dyn), ring, &start)
                .await
                .map_err(|error| StartError::coded("vault", &error))?;
            let vault = Arc::new(vault);
            // Missing generations are fetched from the members of a cluster; a single
            // controller has nobody to ask.
            let peers: Arc<dyn KekPeers> = match cluster_peers.port() {
                Some(_) => Arc::new(PeerKekFetch::new(cluster_peers.peers().clone())),
                None => Arc::new(NoPeers),
            };
            let admin = KekAdmin::new(
                Arc::clone(&vault),
                resolved.kek.clone(),
                resolved.kek_options.clone(),
                resolved.node_id,
                peers,
            );
            // The cluster key (WP3.1b): every controller derives the same idempotency
            // fingerprints and ceremony seals from it. Without it this process keys them
            // itself, as a single controller did before.
            let (cluster_key, key_summary) =
                match cluster_key::ClusterKey::load_or_create(store_dyn.as_ref(), vault.as_ref())
                    .await
                {
                    Ok((key, true)) => (Some(key), "cluster key created"),
                    Ok((key, false)) => (Some(key), "cluster key loaded"),
                    Err(error) => {
                        tracing::warn!(
                            code = %error.code,
                            "the cluster key could not be read or created ({}); retried requests \
                             and sign-in ceremonies are keyed by this process only",
                            error.detail
                        );
                        (None, "no cluster key")
                    }
                };
            let summary = format!(
                "{} key(s) loaded, {}, {key_summary}",
                vault.ring().ids().count(),
                vault.ring().active().protection().describe()
            );
            Ok(((vault, admin, cluster_key), summary))
        })
        .await?;
    // Every controller follows the KEK state (new generations, rotations); the leader runs
    // the rotation itself.
    running.tasks.push(tokio::spawn(
        Arc::clone(&kek_admin).run(leader::stop_token(running.stop.subscribe())),
    ));
    leaders.register(kek_admin.rotation_service());
    leaders.register(crate::node::scan::control::housekeeping(
        resolved,
        Arc::clone(&store_dyn),
    ));

    let tls = steps
        .run("tls", async {
            let tls = tls::start(resolved, &store_dyn, &vault, &running.stop.subscribe()).await?;
            let summary = format!("{} (profile {})", tls.summary, tls.profile.as_str());
            Ok((tls, summary))
        })
        .await?;
    let integration_resolver = Arc::clone(&tls.integration);
    running.tasks.extend(tls.tasks);
    running.watchers.extend(tls.watchers);

    let (auth, setup_token) = steps
        .run("auth", async {
            let auth = AuthService::new(
                Arc::clone(&store_dyn),
                Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
                auth_config(resolved).await?,
            )
            .await
            .map_err(|error| StartError::coded("auth", &error))?;
            if let Some(cluster_key) = &cluster_key {
                auth.set_ceremony_key(cluster_key.ceremony_key());
            }
            let token = auth
                .prepare_setup()
                .await
                .map_err(|error| StartError::coded("auth", &error))?;
            // The token goes to a file, not to the log (API-10); a closed setup leaves none.
            publish_setup_token(&layout.setup_token(), token.as_ref())?;
            let summary = match (&token, auth.installation().await) {
                (Some(_), _) => "first-run setup is open".to_owned(),
                (None, Ok(Some(installation))) => format!(
                    "installation {} (profile {})",
                    installation.host_name,
                    auth.settings().profile.as_str()
                ),
                (None, _) => "setup complete".to_owned(),
            };
            Ok(((auth, token), summary))
        })
        .await?;
    if setup_token.is_some() {
        running.tasks.extend(setup_token::follow(
            Arc::clone(&store_dyn),
            layout.setup_token(),
            running.stop.subscribe(),
        ));
    }

    // Language packs (WP3.7): the key set of the UI this server serves, and the packs an
    // operator dropped into `<data_dir>/i18n/`, imported as uploads by the system. A file the
    // validation refuses is logged and audited as a failed upload; a file over the size limit
    // or one that cannot be read is logged. Neither stops the start. The embedded documents
    // are only parsed here when there is a directory to import: otherwise the routes parse
    // them on first use (`Languages::embedded`), which keeps their code and pages out of an
    // idle server.
    let dir = resolved.data_dir.join("i18n");
    let languages = steps
        .run("languages", async {
            let languages = match &config.server.ui_dir {
                Some(dir) => tenko_api::i18n::service::Languages::from_ui_dir(dir),
                None => match std::fs::metadata(&dir) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let summary = format!("keys read on first use; no {}", dir.display());
                        return Ok((None, summary));
                    }
                    _ => tenko_api::i18n::service::Languages::embedded(),
                },
            };
            let summary = match languages.import_dir(store_dyn.as_ref(), &dir).await {
                Ok(done) => format!(
                    "{} keys; {} imported, {} skipped, {} refused from {}",
                    languages.keys().len(),
                    done.imported,
                    done.skipped,
                    done.refused,
                    dir.display()
                ),
                Err(error) => {
                    tracing::warn!(dir = %dir.display(), %error, "the language pack directory cannot be read");
                    format!("{} keys; {} not readable", languages.keys().len(), dir.display())
                }
            };
            Ok((Some(languages), summary))
        })
        .await?;

    // The network controllers of the VLAN provision job and the topology (WP2.7): filled
    // once the connector service runs; the job steps read it when they run.
    let vlan_controllers = tenko_ipam::vlan::Controllers::new();
    // WP8.1: the dhcp role as the move job's DHCP step and cleanup reach it; filled once
    // the role runs (step `dhcp`).
    let dhcp_moves = tenko_ipam::moves::dhcp::DhcpMoves::new();
    // The anchors of IPAM objects for scoped authorization (IAM-01, WP3.2): registered on
    // the store and given to the authorizer while the IPAM module runs. Without the module
    // it stays empty, so the event filter below passes nothing of IPAM to a scoped
    // principal.
    let scope = Arc::new(tenko_ipam::scope::ScopeIndex::new());
    let (ipam, mut engine, imports) = steps
        .run("ipam", async {
            let mut engine = JobEngine::new(
                Arc::clone(&store_dyn),
                EngineConfig {
                    node: resolved.node_id,
                    workers: config.jobs.workers,
                    default_group_limit: config.jobs.default_group_limit,
                    lease_ttl: Duration::from_secs(config.jobs.lease_ttl_secs),
                    scan_interval: Duration::from_secs(config.jobs.scan_interval_secs),
                    ..EngineConfig::default()
                },
            );
            if !ipam_on {
                // A disabled module registers no step, builds no tree and starts no task.
                return Ok((
                    (None, engine, None),
                    format!(
                        "the IPAM module is off ({})",
                        crate::modules::describe(modules, config.modules)
                    ),
                ));
            }
            // The writes that run after their request (the steps of moves, VLAN
            // provisioning and imports, the reconciler's adoptions) are checked with the
            // rights their requester holds when they run (IAM-01).
            let scope_guard =
                tenko_ipam::scope::ScopeGuard::new(auth.authorizer(), Arc::clone(&scope));
            register_ipam_steps(&mut engine, &scope_guard, &vlan_controllers, &dhcp_moves);
            let ipam = IpamService::new(
                Arc::clone(&store_dyn),
                Arc::new(engine.clone()),
                IpamConfig {
                    // ADR 0027: `[dhcp.moves]`.
                    moves: config.dhcp.moves,
                    ..IpamConfig::default()
                },
            )
            .map_err(|error| StartError::coded("ipam", &error))?;
            store_dyn
                .register_index(scope.clone())
                .map_err(|error| StartError::coded("ipam", &error))?;
            auth.set_anchor_resolver(scope.clone());
            ipam.set_scope_guard(scope_guard);
            let tree = Arc::clone(ipam.tree());
            engine.set_prefix_resolver(Arc::new(move |prefix| {
                tree.prefix(prefix).map(|(_, network)| network)
            }));
            // An installation whose setup is closed has the default tenant and VRF from now on.
            if setup_token.is_none()
                && let Err(error) = ipam
                    .ensure_defaults(&tenko_core::RequestCtx::system(
                        tenko_core::SystemComponent::Ipam,
                    ))
                    .await
            {
                tracing::warn!(%error, "the default tenant and VRF could not be created");
            }
            let (imports, import_summary) = Imports::start(&ipam, &engine, &vault, &layout)?;
            Ok((
                (Some(ipam), engine, Some(imports)),
                format!("prefix tree built, step handlers registered, {import_summary}"),
            ))
        })
        .await?;
    if let Some(imports) = &imports {
        running
            .tasks
            .extend(imports.spawn_purge(running.stop.subscribe()));
        leaders.extend(imports.leader_services());
    }
    // The zone service of the DNS module (WP4.2): its import steps join the engine before it
    // starts; without the module the DNS routes are not registered and nothing is built.
    // The block lists (WP5.2) add the step of their compile job, with the HTTP fetcher and
    // the staging of uploaded files.
    let list_staging = Arc::new(tenko_dns::lists::ListStaging::default());
    // The egress policy of server-side fetches (the URL of a block list, the primaries of a
    // secondary zone): the refused classes, with `[dns] egress_allow` let through.
    let egress = Arc::new(tenko_core::egress::EgressPolicy::with_allowed(
        resolved
            .config
            .dns
            .egress_allow_prefixes()
            .map_err(|error| StartError::new("jobs", "config.invalid", error.to_string()))?,
    ));
    let zones = modules.contains(crate::modules::Module::Dns).then(|| {
        let staging = Arc::new(tenko_dns::zone::ImportStaging::default());
        tenko_dns::zone::register_steps(&mut engine, &staging);
        let fetcher = match lists::HttpFetcher::new(&resolved.config.dns.lists, Arc::clone(&egress))
        {
            Ok(fetcher) => Some(Arc::new(fetcher) as Arc<dyn tenko_dns::lists::ListFetcher>),
            Err(error) => {
                tracing::warn!(%error, "block lists cannot be fetched");
                None
            }
        };
        engine.register(Arc::new(tenko_dns::lists::CompileStep::new(
            fetcher,
            Arc::clone(&list_staging),
        )));
        tenko_dns::zone::ZoneService::new(
            Arc::clone(&store_dyn),
            Arc::new(engine.clone()),
            Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
            staging,
            tenko_dns::zone::ZoneConfig::default(),
        )
    });
    // WP13.3: the Kerberos account of secure updates (identity plan section 3.1): the
    // service over the network, its rotation step, and the leader service `dns.krb`
    // (recovery of a pending change, the daily self-test, the rotation when due), whose
    // writes carry the leader epoch. The watcher that hands the keys to the dns role's
    // acceptor starts with the dns role (below, WP13.2).
    let kerberos = zones.as_ref().map(|zones| {
        let profile = resolved.config.profile.name;
        let service = tenko_dns::zone::kerberos::KerberosService::networked(
            Arc::clone(&store_dyn),
            Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
            tenko_dns::zone::kerberos::KerberosConfig {
                rotation_off_allowed: matches!(profile, tenko_auth::settings::Profile::Lab),
                rotation_failures_before_finding: if matches!(
                    profile,
                    tenko_auth::settings::Profile::Hardened
                ) {
                    1
                } else {
                    2
                },
                ..tenko_dns::zone::kerberos::KerberosConfig::default()
            },
        );
        engine.register(service.rotate_step());
        leaders.register(tenko_dns::zone::kerberos::LeaderLoop::new(
            Arc::clone(&service),
            Arc::clone(zones.jobs()),
        ));
        service
    });
    // WP13.3: end.
    // WP7.4: the configuration service of the DHCP module; its write step joins the engine
    // before it starts. Without the module nothing is built and no DHCP route exists.
    let dhcp_config = modules.contains(crate::modules::Module::Dhcp).then(|| {
        tenko_dhcp::config::register_steps(&mut engine);
        let service = tenko_dhcp::config::ConfigService::new(
            Arc::clone(&store_dyn),
            Arc::new(engine.clone()),
            tenko_dhcp::config::ConfigLimits::default(),
        );
        // Slice 8 follow-ups: `replace` is refused at the write under Hardened.
        service.set_profile(dhcp::ddns_profile(resolved.config.profile.name));
        service
    });
    // The fetches of the URL block lists on their intervals (`dns.lists`, P2-Q6).
    if let Some(zones) = &zones {
        leaders.register(Arc::new(lists::ListService::new(
            Arc::clone(zones),
            Arc::clone(&list_staging),
            lists::PERIOD,
        )));
        // WP6.3: the DNSSEC signer (`dns.signer`, ADR 0018) with its re-sign timer, and the
        // steps of the rollover job.
        dns::start_signer(zones, &vault, &mut engine, &leaders);
    }
    // WP6.1: transfers in for secondary and catalog zones (`dns.transfer`) and NOTIFY out
    // (`dns.notify`) on the leader.
    let secondaries = zones
        .as_ref()
        .map(|zones| dns::transfer_services(zones, &resolved.config.dns, &leaders));
    // The DNS actuator of IPAM (WP4.4): the automatic move step joins the engine, and the
    // reconciler writes the records of the intent through the zone service.
    let dns_actuator = match (&zones, &ipam) {
        (Some(zones), Some(_)) => {
            let actuator = Arc::new(tenko_ipam::dns::DnsActuator::new(Arc::clone(zones)));
            tenko_ipam::dns::register_steps(&mut engine, &actuator);
            Some(actuator)
        }
        _ => None,
    };
    if let Some(ipam) = &ipam {
        let mut stop = running.stop.subscribe();
        running
            .tasks
            .push(tokio::spawn(Arc::clone(ipam).run_alarms(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
            })));
        // ADR 0031: the lease tables are the observation source `dhcp:<node>`: the lease
        // view classifies the fingerprints by the project's table and follows the store.
        tenko_dhcp::fingerprint::classify_leases(ipam.leases());
        running
            .tasks
            .push(ipam.follow_leases(leader::stop_token(running.stop.subscribe())));
    }
    // The reconciler compares intent with observation (ADR 0005) while the IPAM module runs.
    let reconciler = match &ipam {
        Some(ipam) => Some(
            tenko_ipam::reconcile::Reconciler::new(
                Arc::clone(ipam),
                tenko_ipam::reconcile::ReconcilerConfig::default(),
            )
            .map_err(|error| StartError::coded("ipam", &error))?,
        ),
        None => None,
    };
    if let (Some(reconciler), Some(actuator)) = (&reconciler, &dns_actuator) {
        reconciler.set_dns(Arc::clone(actuator));
    }
    if let Some(reconciler) = &reconciler {
        // The settings live in the store (plan 2.6): seeded from the code defaults once, then
        // read by every run. The loop and the purge run on the leader.
        let defaults = tenko_ipam::reconcile::settings::ReconcilerSettings::of(reconciler.config());
        match tenko_ipam::reconcile::settings::seed(store_dyn.as_ref(), defaults).await {
            Ok(true) => tracing::info!("reconciler settings seeded with the defaults"),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(error = %error.code_str(), "the reconciler settings could not be seeded; the defaults apply");
            }
        }
        leaders.register(reconciler.leader_service());
    }
    // The clock of moves (`ipam.moves`, ADR 0027): the short lease's wait, the migration
    // deadline, its verification window and its extension, on the leader with the runner.
    if let Some(ipam) = &ipam {
        let clock = tenko_ipam::moves::clock::MoveClock::new(
            Arc::clone(ipam.store()),
            Arc::clone(ipam.jobs()),
            dhcp_moves.clone(),
        );
        leaders.register(clock.leader_service());
    }
    let sink: Arc<dyn tenko_connect::host::normalize::ObservationSink> = match &reconciler {
        Some(reconciler) => {
            let reconciler = Arc::clone(reconciler);
            tenko_connect::host::normalize::sink_fn(
                move |batch: tenko_connect::host::normalize::ObservationBatch| {
                    let reconciler = Arc::clone(&reconciler);
                    async move {
                        reconciler
                            .ingest(tenko_ipam::observe::IngestBatch {
                                source: batch.source,
                                observations: batch.observations,
                                complete: batch.complete,
                                received_at: batch.received_at,
                            })
                            .await
                            .map(drop)
                            .map_err(tenko_ipam::IpamError::into_coded)
                    }
                },
            )
        }
        None => Arc::new(tenko_connect::host::normalize::DiscardSink),
    };
    // Operator secrets (IAM-16): the metadata layer over the vault, and the one-time adoption
    // of credentials imported before the metadata existed.
    let operator_secrets = Arc::new(tenko_vault::operator::OperatorSecrets::new(
        Arc::clone(&store_dyn),
        Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
    ));
    match operator_secrets
        .adopt_unmanaged(&tenko_core::RequestCtx::system(
            tenko_core::SystemComponent::Vault,
        ))
        .await
    {
        Ok(adopted) if adopted > 0 => {
            tracing::info!(adopted, "imported credentials adopted as operator secrets");
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(%error, "imported credentials could not be adopted as operator secrets");
        }
    }

    // In-app updates (OPS-24): the service and the steps of its install job, registered
    // before the runner starts.
    let updates = {
        let raft = store.clone();
        let mut env = crate::upgrade::updates::Environment::detect(
            resolved.data_dir.clone(),
            resolved.node_id,
            &config.updates,
        );
        env.config_file.clone_from(&resolved.config_file);
        let parts = crate::upgrade::updates::Parts {
            section: config.updates.clone(),
            store: Arc::clone(&store_dyn),
            raft: Some(store.clone()),
            policy: Arc::clone(&auth) as Arc<dyn crate::upgrade::updates::Policy>,
            engine: engine.clone(),
            restart: restart.clone(),
            cluster: Box::new(move || {
                raft.raft()
                    .metrics()
                    .borrow()
                    .membership_config
                    .membership()
                    .voter_ids()
                    .count()
                    > 1
            }),
        };
        match crate::upgrade::updates::Updates::new(env, parts) {
            Ok(updates) => {
                updates.register_steps(&mut engine);
                Some(updates)
            }
            Err(error) => {
                tracing::warn!(code = %error.code, detail = %error.detail, "in-app updates are off");
                None
            }
        }
    };

    // A fence kept from an earlier run (step `cluster`) that stops the roles keeps them off.
    // Read before the runner starts: the takeover's steps judge by the dhcp role.
    let fenced = store.fenced().filter(|reason| fence_stops_roles(*reason));
    let fenced_off = |role: &str, runs: bool| {
        fenced.filter(|_| runs).map(|reason| {
            format!(
                "this controller stopped writing ({}), so the {role} role does not run",
                reason.code()
            )
        })
    };
    // The local stop root wrote on this machine keeps a role off after every source of roles.
    let local_off = crate::local_role::at_start().map_or(RoleSet::EMPTY, |stop| stop.roles);
    // The dns role starts after the API (step `dns`); the API reaches it through the slot.
    let dns_on = dns::runs(resolved, modules) && fenced.is_none() && !local_off.contains(Role::Dns);
    let dns_slot = tenko_api::routes::dns::DnsNodeSlot::default();
    // WP7.5: the dhcp role starts after the dns role (step `dhcp`), reached the same way.
    let dhcp_on =
        dhcp::runs(resolved, modules) && fenced.is_none() && !local_off.contains(Role::Dhcp);
    let dhcp_slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();
    // WP14.1: the mirrored sources, part of the DHCP module like their routes. WP14.2: the
    // takeover findings judge whether this node's role serves a scope; the slot is filled
    // once the role runs. One service for the routes and the takeover job's steps, built
    // before the runner starts.
    let mirrors = dhcp_config.is_some().then(|| {
        let service =
            tenko_migrate::mirror::MirrorService::new(Arc::clone(&store_dyn), Arc::clone(&auth))
                .with_start_gate(takeover_start_gate(
                    resolved,
                    probation,
                    role_status(&dhcp_slot, dhcp_on),
                    dns_on,
                ));
        Arc::new(match role_status(&dhcp_slot, dhcp_on) {
            Some(role) => service.with_role(role),
            None => service,
        })
    });
    // WP14.2: the takeover job's steps. A takeover job is pinned to no node, so the leader's
    // runner runs it, which starts with the leader services (`leader::spawn` below): the
    // handlers must be registered before those start, so that waiting jobs resume after a
    // restart. Without them the window's calls answer 501.
    let takeover = takeover_steps(
        &mut engine,
        &store_dyn,
        (mirrors.as_ref(), zones.as_ref()),
        (&dhcp_slot, dhcp_on),
        (resolved.config.dhcp.decline.hold_secs, resolved.node_id),
    );
    if takeover.is_none() {
        log_open_takeovers(store_dyn.as_ref()).await;
    }

    let runner = steps
        .run("jobs", async {
            // The job runner of the installation runs on the leader; every controller runs
            // the jobs pinned to it.
            let runner = engine
                .start_pinned()
                .map_err(|error| StartError::coded("jobs", &error))?;
            leaders.register(engine.leader_service());
            let summary = format!(
                "{} workers; the runner of jobs pinned to node {} runs, the job runner of the installation runs on the leader",
                config.jobs.workers, resolved.node_id
            );
            Ok((runner, summary))
        })
        .await?;
    running.runner = Some(runner);
    let mut connectors = steps
        .run(
            "connectors",
            crate::plugin::start(
                &store_dyn,
                &vault,
                &engine,
                &resolved.data_dir,
                running.stop.subscribe(),
                sink,
                resolved.config.profile.name,
            ),
        )
        .await?;
    running.tasks.push(connectors.task());
    leaders.register(connectors.leader_service());
    // The guardrails of network-controller writes are settings in the store (plan 2.6):
    // seeded from the defaults once, then followed on every controller.
    let defaults = tenko_connect::Guardrails::default();
    match tenko_connect::host::guardrails::seed(store_dyn.as_ref(), &defaults).await {
        Ok(true) => tracing::info!("guardrails seeded with the defaults"),
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(%error, "the guardrails could not be seeded; the defaults apply");
        }
    }
    let guardrails = match tenko_connect::host::guardrails::follow(
        Arc::clone(&store_dyn),
        running.stop.subscribe(),
    )
    .await
    {
        Ok((guardrails, task)) => {
            running.tasks.push(task);
            guardrails
        }
        Err(error) => {
            tracing::warn!(%error, "the guardrails could not be read; the defaults apply");
            tokio::sync::watch::channel(defaults).1
        }
    };
    vlan_controllers.set(tenko_api::routes::vlans::host::HostControllers::following(
        Arc::clone(connectors.host()),
        guardrails,
    ));
    let mut cluster = steps
        .run(
            "nodes",
            crate::node::controller::start_with(
                crate::node::controller::Parts {
                    resolved,
                    store: Arc::clone(&store_dyn),
                    vault: Arc::clone(&vault),
                    engine: engine.clone(),
                    reconciler: reconciler.clone(),
                    stop: running.stop.subscribe(),
                },
                Some(cluster_peers.clone()),
            ),
        )
        .await?;
    running.tasks.extend(cluster.tasks());
    // Integration client certificates (ADR 0035): the service and the task that keeps the
    // index of its certificate records current.
    let integration_issuer = Arc::new(tenko_api::routes::integrations::CaIssuer::new(
        Arc::clone(&store_dyn),
        Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
        Arc::clone(cluster.registry().ca()),
    ));
    let client_certs = Arc::new(tenko_auth::client_cert::ClientCerts::new(
        Arc::clone(&store_dyn),
        Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
        Arc::clone(&integration_issuer) as Arc<dyn tenko_auth::client_cert::Issuer>,
    ));
    running
        .tasks
        .push(client_certs.follow(running.stop.subscribe()));
    leaders.extend(cluster.leader_services());
    let mut scans = steps
        .run(
            "scans",
            crate::node::scan::control::start(crate::node::scan::control::Parts {
                resolved,
                store: Arc::clone(&store_dyn),
                vault: Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
                engine: engine.clone(),
                registry: Arc::clone(cluster.registry()),
                probe_sink: cluster.probe_sink(),
                stop: running.stop.subscribe(),
            }),
        )
        .await?;
    running.tasks.extend(scans.tasks());

    // The queue of changes made while this controller is cut off from its cluster
    // (OPS-26): local to the controller and drained by it after the heal.
    let change_queue = match &ipam {
        Some(ipam) => {
            let started = queue::start(queue::Parts {
                data_dir: resolved.data_dir.clone(),
                node: resolved.node_id,
                ipam: Arc::clone(ipam),
                authorizer: Some(auth.authorizer()),
                scope: Some(Arc::clone(&scope)),
                quorum: Some(store.quorum()),
                stop: running.stop.subscribe(),
            })
            .map_err(|error| StartError::new("ipam", "start.queue.io", error.to_string()))?;
            running.tasks.push(started.task);
            Some(started.queue)
        }
        None => None,
    };

    let lab_plain_http = tls.lab_plain_http;
    let https = tls.https;
    let metrics_stop = running.stop.subscribe();
    // U1: the findings index follows the store from the start of the API.
    let findings_stop = running.stop.subscribe();
    let (server, events, warnings_state, metrics_tasks) = steps
        .run("api", async {
            let mut state = AppState::with_options(
                Arc::clone(&store_dyn),
                StateOptions {
                    sse: config.sse.to_config(config.server.max_connections),
                    event_routes: event_routes(),
                    node: NodeStatus {
                        id: Some(resolved.node_id),
                        // U3: the machine's name for the start page's subtitle.
                        name: crate::node::enroll::host_name(),
                        roles: status_roles(resolved.roles, dns_on, dhcp_on),
                        // What the installer prepared the machine for (prepared-roles).
                        prepared: crate::prepared::Machine::of(resolved).prepared(),
                    },
                    modules,
                },
            );
            state.auth = Some(Arc::clone(&auth) as Arc<dyn tenko_core::Authenticator>);
            state.authorizer = Some(auth.authorizer());
            // The file system whose free space the start page, the status and the metrics show.
            state.host().set_data_dir(resolved.data_dir.clone());
            // Its warning, from the store's headroom and the file system's level.
            let disk_task = tenko_api::host::disk_watch::spawn(state.clone(), metrics_stop.clone());
            // A Linux node that an older installer set up names the one root command.
            if let Some(notice) = crate::upgrade::installer_notice(&resolved.data_dir) {
                state.set_notice(notice);
            }
            // Scoped principals receive only the events and references they may read.
            state
                .events()
                .set_filter(Box::new(tenko_api::sse::filter::ScopedEvents::new(
                    auth.authorizer(),
                    Arc::clone(&scope),
                    Arc::clone(&store_dyn),
                )));
            let mut server =
                ServerConfig::new(resolved.listen.clone(), tls.service.clone(), tls.policy);
            server.workers = config.server.workers;
            server.lab_plain_http = tls.lab_plain_http;
            server.http = HttpConfig {
                allowed_origins: config.server.allowed_origins.clone(),
                rate_limit: config.rate_limit.to_config(),
                hsts: config.tls.hsts,
                ..HttpConfig::default()
            };
            server.ui = match &config.server.ui_dir {
                Some(dir) => UiSource::Dir(dir.clone()),
                None => UiSource::Embedded,
            };
            server.shutdown_grace = config.server.shutdown_grace();
            server.handshake_timeout = Duration::from_secs(config.server.handshake_timeout_secs);
            server.header_read_timeout =
                Duration::from_secs(config.server.header_read_timeout_secs);
            server.max_connections = config.server.max_connections;
            server.integration = integration_listener(
                config,
                &resolved.listen,
                &client_certs,
                &integration_issuer,
                &integration_resolver,
            );
            server
                .extensions
                .insert(tenko_api::routes::integrations::ListenAddresses(
                    server
                        .integration
                        .as_ref()
                        .map(|listener| listener.listen.clone())
                        .unwrap_or_default(),
                ));
            server.extensions.insert(Arc::clone(&auth));
            // Without one the i18n routes use `Languages::embedded`.
            if let Some(languages) = &languages {
                server.extensions.insert(Arc::clone(languages));
            }
            if let Some(change_queue) = &change_queue {
                server.extensions.insert(Arc::clone(change_queue));
            }
            // U7: the topology's root reads this node's default route as the service account
            // can (no privilege), and its findings join the findings index below.
            let topology_service = ipam.as_ref().map(|ipam| {
                let topology = tenko_ipam::topology::TopologyService::new(
                    Arc::clone(ipam),
                    Arc::clone(&vlan_controllers),
                    tenko_ipam::topology::TopologyConfig::default(),
                );
                topology.set_default_route(Arc::new(
                    tenko_api::host::route::OsDefaultRoute::new(),
                ));
                topology
            });
            if let Some(ipam) = &ipam {
                server.extensions.insert(Arc::clone(ipam));
                server.extensions.insert(Arc::clone(&scope));
                server.extensions.insert(Arc::clone(&vlan_controllers));
            }
            if let Some(topology) = &topology_service {
                server.extensions.insert(Arc::clone(topology));
            }
            server.extensions.insert(engine.clone());
            // WP13.3: the Kerberos account routes.
            if let Some(kerberos) = &kerberos {
                server.extensions.insert(Arc::clone(kerberos));
            }
            // WP13.3: end.
            if let Some(zones) = &zones {
                server.extensions.insert(Arc::clone(zones));
                // WP6.1: the transfer state and the transfer-now route.
                if let Some(transfers) = &secondaries {
                    server.extensions.insert(transfers.secondaries().clone());
                }
                server.extensions.insert(Arc::clone(&list_staging));
                server.extensions.insert(Arc::clone(&egress));
                server
                    .extensions
                    .insert(tenko_api::routes::dns::ListUploadLimit(
                        usize::try_from(resolved.config.dns.lists.max_upload)
                            .unwrap_or(usize::MAX)
                            .saturating_mul(1024 * 1024),
                    ));
            }
            server.extensions.insert(dns_slot.clone());
            server.extensions.insert(dhcp_slot.clone());
            // WP7.4: the DHCP configuration routes read and write through the service.
            if let Some(config) = &dhcp_config {
                server.extensions.insert(Arc::clone(config));
            }
            if let Some(mirrors) = &mirrors {
                server.extensions.insert(Arc::clone(mirrors));
                // WP14.2: the calls of a run's window, over the engine whose steps they wait on.
                if let Some(writer) = &takeover {
                    let calls = tenko_migrate::takeover::silence::Silence::new(
                        engine.clone(),
                        Arc::clone(mirrors),
                        writer.clone(),
                    );
                    server.extensions.insert(Arc::new(calls));
                }
            }
            // WP14.2: every 10 s, the sweep deletes the before-images of succeeded takeover
            // jobs; it stops with the server.
            // shortcut: every node that builds the mirror service sweeps, so two controllers
            // both sweep (harmless: a batch whose image the other moved fails its
            // precondition and is dropped); make it a leader service when the cluster data
            // plane lands.
            let sweep_task = mirrors.is_some().then(|| {
                let sweeper = tenko_migrate::takeover::sweep::Sweeper::new(Arc::clone(&store_dyn));
                let mut stop = metrics_stop.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_secs(10)) => {
                                sweeper.tick(tenko_core::Timestamp::now()).await;
                            }
                            _ = stop.changed() => return,
                        }
                    }
                })
            });
            let module_switch: Arc<dyn tenko_api::routes::system::modules::ModuleService> =
                Arc::new(crate::modules::ModuleSwitch::new(
                    Arc::clone(&store_dyn),
                    state.clone(),
                    modules,
                    config.modules,
                    restart.clone(),
                ));
            server.extensions.insert(module_switch);
            // node-roles: the role switch of this node: the routes of /nodes/{id}/roles, the
            // seed of the stored set and the follower that restarts on a change.
            let (role_service, task) = crate::node_roles::start(crate::node_roles::Parts {
                store: Arc::clone(&store_dyn),
                state: state.clone(),
                own: tenko_api::routes::node_roles::OwnNode {
                    id: resolved.node_id,
                    running: resolved.roles,
                    pinned: resolved.roles_pinned,
                    stopped: local_off,
                },
                file: file_roles,
                host: crate::node_roles::ServeHost::of(resolved),
                restart: restart.clone(),
                stop: roles_stop,
            });
            server.extensions.insert(role_service);
            role_task = Some(task);
            // node-roles: end.
            if let Some(updates) = &updates {
                let service: Arc<dyn tenko_api::routes::system::updates::UpdateService> =
                    Arc::new(updates.clone());
                server.extensions.insert(service);
            }
            server
                .extensions
                .insert(tenko_api::routes::system::RunningVersion::new(
                    crate::upgrade::running_version().to_string(),
                ));
            // The last warnings and errors of this process, for the bug-report diagnostics
            // (`GET /system/diagnostics`); kept by the subscriber that `logging` installed.
            if let Some(tail) = logging::log_tail() {
                server.extensions.insert(tail);
            }
            if let Some((pem, fingerprint)) = &tls.ca_root {
                server.extensions.insert(Arc::new(CaRootSource::new(
                    tls.service.clone(),
                    pem.as_str(),
                    fingerprint.as_str(),
                )));
            }
            if let Some(imports) = &imports {
                imports.register(&mut server);
            }
            connectors.register(&mut server);
            connectors.publish_health(&state);
            cluster.register(&mut server, &state);
            server.extensions.insert(Arc::clone(&client_certs));
            scans.register(&mut server);
            if let Some(reconciler) = &reconciler {
                server.extensions.insert(Arc::clone(reconciler));
            }
            // U1: one derived index over proposals, alarms, the reconciliation view, waiting
            // jobs and health, for `/findings` and the topic `findings`.
            let findings = tenko_api::findings::FindingsService::new(
                Arc::clone(&store_dyn),
                config.ipam.findings,
                ipam.is_some(),
                state.events().clone(),
            );
            if let Some(topology) = &topology_service {
                findings.set_topology(Arc::clone(topology));
            }
            // ADR 0031: the findings of the reconciliation view read the lease view.
            if let Some(ipam) = &ipam {
                findings.set_leases(Arc::clone(ipam.leases()));
            }
            let findings_task = findings.spawn(findings_stop);
            server.extensions.insert(findings);
            server.extensions.insert(Arc::clone(&operator_secrets));
            // The audit export (WP3.3): the settings service for the API on every
            // controller, the exporter as a leader service.
            let (export_admin, exporter) = audit_export(resolved, &store_dyn, &vault);
            server.extensions.insert(export_admin);
            leaders.register(exporter);
            server.extensions.insert(Arc::clone(&kek_admin));
            state.set_kek(Arc::clone(&kek_admin));
            let backups = crate::backup::service::BackupService::new(
                store.clone(),
                Arc::clone(&vault),
                &engine,
                crate::backup::service::Config::of(resolved),
            );
            if let Err(error) = backups.record_restore().await {
                tracing::warn!(%error, "the restore could not be recorded; it is recorded at the next start");
            }
            leaders.register(backups.schedule());
            // The backup before an update (ADR 0023) is written by this service.
            if let Some(updates) = &updates {
                updates.set_backups(
                    Arc::clone(&backups) as Arc<dyn crate::upgrade::updates::Backups>
                );
            }
            let backup_status: Arc<dyn tenko_api::routes::backup::BackupService> = backups;
            server.extensions.insert(Arc::clone(&backup_status));
            server.extensions.insert(leader_view.source());
            server.extensions.insert(format_follower.source());
            server.fingerprint_key = cluster_key
                .as_ref()
                .map(cluster_key::ClusterKey::fingerprint_key);
            leaders.register(leader::idempotency_purge(
                Arc::clone(&store_dyn),
                server.http.idempotency.ttl,
            ));
            leaders.register(leader::used_challenges_purge(Arc::clone(&store_dyn)));
            // The metrics timer (gauges from the status interfaces of the services) and the
            // optional loopback listener; both stop with the server.
            let mut gauges = metrics::Sources::of(state.clone());
            gauges.store = Some(store.clone());
            gauges.engine = Some(engine.clone());
            gauges.connectors = Some(Arc::clone(connectors.host()));
            gauges.sessions = Some(Arc::clone(cluster.registry().sessions()));
            gauges.leader = Some(leader_view.source());
            gauges.kek = Some(Arc::clone(&kek_admin));
            gauges.backups = Some(backup_status);
            gauges.mirrors = mirrors;
            // The metrics topic shows the other controllers and answers their reads.
            gauges.peers = Some(cluster_peers.peers().clone());
            gauges.node_registry = Some(Arc::clone(cluster.registry()));
            let metrics_listen = config
                .metrics
                .listen_addr()
                .map_err(|error| StartError::new("api", "config.invalid", error.to_string()))?;
            let (mut metrics_tasks, metrics_summary) = Box::pin(metrics::start(
                gauges,
                Duration::from_secs(config.metrics.gauge_interval_secs),
                metrics_listen,
                &metrics_stop,
            ))
            .await
            .map_err(|error| StartError::new("api", "start.metrics.bind", error.to_string()))?;
            metrics_tasks.push(findings_task);
            metrics_tasks.push(disk_task);
            metrics_tasks.extend(sweep_task);
            metrics_tasks.push(tenko_api::routes::integrations::spawn_expiry_alarm(
                Arc::clone(&client_certs),
                state.clone(),
                metrics_stop.clone(),
            ));
            let events = state.events().clone();
            let warnings_state = state.clone();
            let running = tenko_api::start(server, state).await.map_err(|error| {
                let code = match &error {
                    tenko_api::ServeError::Bind { .. } => "start.api.bind",
                    tenko_api::ServeError::Config(_) => "start.api.config",
                    tenko_api::ServeError::Ui(_) => "start.api.ui",
                    tenko_api::ServeError::Runtime(_) => "start.api.runtime",
                };
                StartError::new("api", code, error.to_string())
            })?;
            let summary = format!(
                "listening on {}; metrics: {metrics_summary}",
                running
                    .local_addrs()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(((running, events, warnings_state, metrics_tasks), summary))
        })
        .await?;
    running.tasks.extend(metrics_tasks);
    // The clock guard's sampler: its file, its findings, and a last write at the stop.
    running.tasks.push(tokio::spawn(clock::run(
        resolved.data_dir.clone(),
        Some(warnings_state.clone()),
        (
            crate::node::enroll::host_name().unwrap_or_else(|| resolved.node_id.to_string()),
            resolved.node_id.to_string(),
        ),
        clock_logged,
        running.stop.subscribe(),
    )));
    // node-roles: the follower of the stored role set stops with the server.
    running.tasks.extend(role_task);
    let (api_tls, tls_policy) = (tls.service.clone(), tls.policy);
    let dns_role = steps
        .run("dns", async {
            if !dns_on {
                let why = if local_off.contains(Role::Dns) {
                    crate::local_role::reason(Role::Dns)
                } else if let Some(why) = fenced_off("dns", dns::runs(resolved, modules)) {
                    why
                } else if resolved.roles.contains(Role::Dns) {
                    format!(
                        "the DNS module is off ({}), so the dns role does not run",
                        crate::modules::describe(modules, config.modules)
                    )
                } else {
                    "the dns role is not on this node".to_owned()
                };
                return Ok((None, why));
            }
            let (role, summary) = dns::start(dns::Parts {
                resolved,
                store: Arc::clone(&store_dyn),
                metrics: warnings_state.metrics(),
                api_tls,
                tls_policy,
                // WP6.1: the transfer path reads the zones and keys through the zone service.
                transfers: secondaries.clone(),
            })
            .await?;
            Ok((Some(role), summary))
        })
        .await?;
    let dns_line = dns_role.as_ref().map(|role| role.announce().to_owned());
    if let Some(role) = dns_role {
        dns_slot.set(role.node());
        // WP13.2: the watcher of the account's keys hands them to the dns role's acceptor.
        if let (Some(kerberos), Some(keys)) = (&kerberos, role.gss_keys()) {
            running
                .tasks
                .push(tokio::spawn(tenko_dns::zone::kerberos::follow(
                    Arc::clone(kerberos),
                    Arc::new(keys) as Arc<dyn tenko_dns::zone::kerberos::KeySink>,
                    leader::stop_token(running.stop.subscribe()),
                )));
        }
        // WP13.2: end.
        running.dns = Some(role);
    }
    // WP7.5: the dhcp role, after the dns role and before the leader services start (it
    // registers expiry and the history retention).
    let dhcp_role = steps
        .run("dhcp", async {
            if !dhcp_on {
                let why = if local_off.contains(Role::Dhcp) {
                    crate::local_role::reason(Role::Dhcp)
                } else if let Some(why) = fenced_off("dhcp", dhcp::runs(resolved, modules)) {
                    why
                } else if resolved.roles.contains(Role::Dhcp) {
                    format!(
                        "the DHCP module is off ({}), so the dhcp role does not run",
                        crate::modules::describe(modules, config.modules)
                    )
                } else {
                    "the dhcp role is not on this node".to_owned()
                };
                return Ok((None, why));
            }
            let (role, summary) = dhcp::start(dhcp::Parts {
                resolved,
                store: Arc::clone(&store_dyn),
                metrics: warnings_state.metrics(),
                leaders: &leaders,
                // WP8.3: DDNS writes through the shared zone service (none without DNS).
                zones: zones.clone(),
            })
            .await?;
            Ok((Some(role), summary))
        })
        .await?;
    let dhcp_line = dhcp_role.as_ref().map(|role| role.announce().to_owned());
    if let Some(role) = dhcp_role {
        dhcp_slot.set(role.node());
        // WP8.1: the move job reaches the role from now on.
        dhcp_moves.set(tenko_dhcp::role::moves::MovePort::new(role.node()));
        running.dhcp = Some(role);
    }
    leaders.register(leader::clock::beat_service(
        Arc::clone(&store_dyn),
        resolved.node_id,
    ));
    if let Some(task) = leader::clock::follow(
        Arc::clone(&store_dyn),
        leader_view.clone(),
        running.stop.subscribe(),
    ) {
        running.tasks.push(task);
    }
    {
        let stop = running.stop.subscribe();
        running
            .tasks
            .push(tenko_api::routes::audit_export::follow_warnings(
                warnings_state,
                stop,
            ));
    }
    running.leader = Some(leader::spawn(
        Arc::clone(&store_dyn),
        &leaders,
        leader_view,
        Some(events),
        leader::SupervisorConfig::default(),
    ));

    if let Some(updates) = &updates {
        running
            .tasks
            .push(updates.spawn_checks(running.stop.subscribe()));
    }
    tracing::info!(
        elapsed_ms = millis(steps.started.elapsed()),
        "started in {} ms ({})",
        millis(steps.started.elapsed()),
        steps.summary()
    );
    Ok(Services {
        server,
        auth,
        ipam,
        engine,
        vault,
        setup_token,
        ca_root_sha256: tls.ca_root.as_ref().map(|(_, sha256)| sha256.clone()),
        updates: updates.clone(),
        https,
        elapsed: steps.started.elapsed(),
        lab_plain_http,
        dns: dns_line,
        dhcp: dhcp_line,
    })
}

/// The event routes of the server: the defaults, and a new release manifest on the `admin`
/// topic (OPS-24).
fn event_routes() -> EventRoutes {
    let mut routes = EventRoutes::default();
    routes.table(
        crate::upgrade::updates::MANIFEST.name().clone(),
        tenko_api::sse::Topic::Admin,
        None,
    );
    routes
}

/// Creates the data directory, private to the service account on Unix (R15).
fn create_data_dir(dir: &std::path::Path) -> Result<(), StartError> {
    let error = |error: std::io::Error| {
        StartError::new(
            "data_dir",
            "start.data_dir",
            format!("cannot create {}: {error}", dir.display()),
        )
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(error)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(error)
    }
}

/// The store settings of the configuration.
pub(crate) fn store_config(resolved: &Resolved) -> RaftStoreConfig {
    let section = &resolved.config.store;
    let mib = |value: usize| value.saturating_mul(1024 * 1024);
    let mut config = RaftStoreConfig::new(resolved.layout().store());
    config.node_id = resolved.node_id;
    config.address.clone_from(&resolved.config.node.address);
    config.log_cache_bytes = mib(section.log_cache_mib);
    config.sm_cache_bytes = mib(section.sm_cache_mib);
    config.durability = match section.durability {
        DurabilityName::Deferred => SmDurability::Deferred {
            checkpoint_interval: Duration::from_millis(section.checkpoint_interval_ms),
        },
        DurabilityName::Immediate => SmDurability::Immediate,
    };
    config.journal_retention = section.journal_retention;
    config.snapshot = SnapshotPolicy {
        every_entries: section.snapshot_every_entries,
        every_log_bytes: section.snapshot_every_log_mib.saturating_mul(1024 * 1024),
        keep_entries: section.snapshot_keep_entries,
    };
    config.write_timeout = Duration::from_secs(section.write_timeout_secs);
    config.read_wait = Duration::from_secs(section.read_wait_secs);
    config.fsync_probe_samples = section.fsync_probe_samples;
    config.verify_full_audit_chain = section.verify_full_audit_chain;
    config.journal_max_bytes = section.journal_max_mib.saturating_mul(1024 * 1024);
    config
}

#[allow(
    clippy::cast_precision_loss,
    reason = "a display value in milliseconds"
)]
fn micros_as_ms(micros: u64) -> f64 {
    micros as f64 / 1000.0
}

/// The authentication settings: relying party, cookie flag and breach-check sources.
async fn auth_config(resolved: &Resolved) -> Result<AuthConfig, StartError> {
    let config = &resolved.config;
    let rp_id = config.auth.rp_id.clone().or_else(|| match &resolved.tls {
        TlsSpec::ReverseProxy { public_host, .. } => Some(public_host.clone()),
        _ => None,
    });
    let hibp_online: Option<Arc<dyn tenko_auth::hibp::HibpRangeSource>> = if config.hibp.online {
        let source = match &config.hibp.range_url {
            Some(url) => tenko_auth::hibp::HttpRangeSource::with_base_url(url.clone()),
            None => tenko_auth::hibp::HttpRangeSource::new(),
        }
        .map_err(|error| StartError::new("auth", "start.auth.hibp", error.to_string()))?;
        Some(Arc::new(source))
    } else {
        None
    };
    let hibp_offline = match &config.hibp.offline_filter {
        Some(path) => {
            let path = path.clone();
            let filter = tokio::task::spawn_blocking(move || HibpFilter::open(&path))
                .await
                .map_err(|error| StartError::new("auth", "start.auth.hibp", error.to_string()))?
                .map_err(|error| {
                    StartError::new(
                        "auth",
                        "start.auth.hibp",
                        format!("the offline HIBP filter cannot be opened: {error}"),
                    )
                })?;
            Some(Arc::new(filter))
        }
        None => None,
    };
    let mut attestation_roots = Vec::new();
    for path in &config.auth.attestation_roots {
        attestation_roots.extend(read_certificates(path)?);
    }
    Ok(AuthConfig {
        rp_id,
        origins: config.auth.origins.clone(),
        rp_name: config.auth.rp_name.clone(),
        attestation_roots,
        listen_ports: resolved.listen.iter().map(SocketAddr::port).collect(),
        hibp_online,
        hibp_offline,
        password_hash_memory_mib: config
            .auth
            .password_hash_memory_mib
            .unwrap_or_else(tenko_auth::service::default_hash_memory_mib),
        ..AuthConfig::default()
    })
}

/// DER certificates from a DER or PEM file.
fn read_certificates(path: &std::path::Path) -> Result<Vec<Vec<u8>>, StartError> {
    let bytes = std::fs::read(path).map_err(|error| {
        StartError::new(
            "auth",
            "start.auth.attestation_roots",
            format!("{}: {error}", path.display()),
        )
    })?;
    if !bytes.starts_with(b"-----BEGIN") {
        return Ok(vec![bytes]);
    }
    let certificates = pem_certificates(&bytes);
    if certificates.is_empty() {
        return Err(StartError::new(
            "auth",
            "start.auth.attestation_roots",
            format!("{} holds no PEM certificate", path.display()),
        ));
    }
    Ok(certificates)
}

/// The DER bodies of the `CERTIFICATE` blocks of a PEM file. The base64 is read as the lax
/// text of RFC 7468 section 3 allows: standard alphabet, padding written or left out.
pub(crate) fn pem_certificates(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(encoded) = body.take()
                && let Ok(der) = STANDARD_PAD_INDIFFERENT.decode(&encoded)
            {
                out.push(der);
            }
        } else if let Some(encoded) = body.as_mut() {
            encoded.push_str(line);
        }
    }
    out
}

/// Logs readiness and prints the console notes: where to connect, and the setup token
/// while setup is open.
fn announce(resolved: &Resolved, services: &Services, ready: &Ready) {
    let url = public_url(resolved, services, &ready.addrs);
    tracing::info!(url = %url, "tenko {} ready", crate::upgrade::running_version());
    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "tenko {} ready at {url}",
        crate::upgrade::running_version()
    );
    if services.lab_plain_http {
        let _ = writeln!(
            out,
            "WARNING: plain HTTP from every source (Lab profile); do not use this in production"
        );
    }
    if let Some(line) = &services.dns {
        tracing::info!("{line}");
        let _ = writeln!(out, "{line}");
    }
    if let Some(line) = &services.dhcp {
        tracing::info!("{line}");
        let _ = writeln!(out, "{line}");
    }
    if let Some(sha256) = &services.ca_root_sha256 {
        let _ = writeln!(
            out,
            "internal CA root (install it on admin clients): {}",
            resolved.layout().ca_root().display()
        );
        let _ = writeln!(out, "  SHA-256 fingerprint: {sha256}");
        let _ = writeln!(
            out,
            "  download: {url}api/v1/system/ca-root, or `tenko ca-root --url {url} --fingerprint {sha256}`"
        );
    }
    if let Some(token) = &services.setup_token {
        use std::io::IsTerminal as _;

        // The setup token is single-use, changes at every start and only works until setup
        // completes (API-10). The log never carries it: it names the command that prints it
        // from `<data_dir>/setup-token`. Standard output shows it to a terminal only, so
        // that the journal or a container log never holds it either.
        tracing::warn!("{}", setup_token::open_notice(&resolved.data_dir));
        let rule = "=".repeat(72);
        let _ = writeln!(out, "{rule}");
        let _ = writeln!(out, "First-run setup is open.");
        let _ = writeln!(
            out,
            "{}",
            setup_token::console_line(
                token.expose(),
                &resolved.layout().setup_token(),
                &resolved.data_dir,
                out.is_terminal(),
            )
        );
        let _ = writeln!(out, "Open {url} in a browser, or run:");
        let _ = writeln!(
            out,
            "  tenko setup --url {url} --admin <name> --host-name <host> --setup-token <token>"
        );
        let _ = writeln!(
            out,
            "The token changes at every start until setup is complete."
        );
        let _ = writeln!(out, "{rule}");
    }
    let _ = out.flush();
}

/// Writes the setup token of this start to its file while setup is open, atomically and
/// before the server is ready; removes a leftover file when setup is closed.
fn publish_setup_token(
    path: &std::path::Path,
    token: Option<&tenko_auth::secret::SetupToken>,
) -> Result<(), StartError> {
    let Some(token) = token else {
        if let Err(error) = setup_token::remove(path) {
            tracing::warn!(
                %error,
                path = %path.display(),
                "a leftover setup token file could not be removed"
            );
        }
        return Ok(());
    };
    setup_token::write(path, token.expose()).map_err(|error| {
        StartError::new(
            "auth",
            "start.setup_token",
            format!(
                "cannot write the setup token file {}: {error}",
                path.display()
            ),
        )
    })
}

/// The integration listener of ADR 0035, unless `[integrations] listen = []` closes it.
fn integration_listener(
    config: &config::Config,
    api: &[std::net::SocketAddr],
    certs: &Arc<tenko_auth::client_cert::ClientCerts>,
    issuer: &Arc<tenko_api::routes::integrations::CaIssuer>,
    resolver: &Arc<tenko_cluster::ca::TlsResolver>,
) -> Option<tenko_api::server::integration::IntegrationListener> {
    // The configuration was validated at start, so the mode is known.
    let (listen, on_demand) = match config.integrations.listen_mode(api).ok()? {
        config::ClusterListen::Off => return None,
        config::ClusterListen::OnDemand(listen) => (listen, true),
        config::ClusterListen::Always(listen) => (listen, false),
    };
    Some(tenko_api::server::integration::IntegrationListener {
        listen,
        on_demand,
        certs: Arc::clone(certs),
        issuer: Arc::clone(issuer),
        resolver: Arc::clone(resolver) as _,
    })
}

/// The audit export's settings service and its exporter (WP3.3): file sinks write into
/// `[audit_export] file_dir`, TLS client keys come from the vault, and the syslog
/// HOSTNAME is this controller's TLS host name (`-` when it has none).
fn audit_export(
    resolved: &Resolved,
    store: &Arc<dyn Store>,
    vault: &Arc<StoreVault>,
) -> (
    Arc<tenko_auth::audit_export::admin::AuditExportAdmin>,
    Arc<dyn tenko_core::cluster::LeaderService>,
) {
    use tenko_auth::audit_export::{
        admin::AuditExportAdmin,
        exporter::AuditExporter,
        sink::{Opener, Timeouts},
    };
    let opener = Opener {
        file_dir: Some(resolved.audit_export_dir()),
        vault: Some(Arc::clone(vault) as Arc<dyn tenko_vault::Vault>),
        timeouts: Timeouts::default(),
    };
    let hostname = match &resolved.tls {
        TlsSpec::InternalCa { host_name, .. } => host_name.clone(),
        TlsSpec::ReverseProxy { public_host, .. } => public_host.clone(),
        _ => "-".to_owned(),
    };
    let version = crate::upgrade::running_version().to_string();
    let admin = AuditExportAdmin::new(
        Arc::clone(store),
        opener.clone(),
        hostname.clone(),
        version.clone(),
    );
    let exporter = AuditExporter::new(Arc::clone(store), opener, hostname, version);
    (Arc::new(admin), Arc::new(exporter))
}

/// The URL clients use: the public host behind a proxy, else the first bound address.
fn public_url(resolved: &Resolved, services: &Services, addrs: &[SocketAddr]) -> String {
    if let TlsSpec::ReverseProxy { public_host, .. } = &resolved.tls {
        return format!("https://{public_host}/");
    }
    let scheme = if services.https { "https" } else { "http" };
    let Some(addr) = addrs.first() else {
        return format!("{scheme}://localhost/");
    };
    let host = match (&resolved.tls, addr.ip()) {
        (TlsSpec::InternalCa { host_name, .. }, _) => host_name.clone(),
        (_, ip) if ip.is_unspecified() => "localhost".to_owned(),
        (_, IpAddr::V6(ip)) => format!("[{ip}]"),
        (_, IpAddr::V4(ip)) => ip.to_string(),
    };
    format!("{scheme}://{host}:{}/", addr.port())
}

/// How often the takeover's push wait and adoption look for a new push; a mirror pushes at
/// most every 10 s.
const TAKEOVER_POLL: Duration = Duration::from_secs(2);

/// When the dhcp role in `slot` last dropped a trusted relay's packet for a link; none while
/// the role does not run, so the takeover's check refuses a relayed scope.
fn relay_seen(
    slot: tenko_api::routes::dhcp::DhcpNodeSlot,
) -> tenko_migrate::takeover::job::RelaySeen {
    Arc::new(move |relay, link| slot.status()?.relays.seen_at(relay, link))
}

/// How the takeover findings, the revert and the start gate read the dhcp role in `slot`: none
/// while the role is kept off on this node (`dhcp_on` false), so that none of them waits for a
/// role that never comes; an empty slot under `dhcp_on` is a role that is still starting.
fn role_status(
    slot: &tenko_api::routes::dhcp::DhcpNodeSlot,
    dhcp_on: bool,
) -> Option<tenko_migrate::mirror::RoleStatus> {
    let slot = slot.clone();
    dhcp_on.then(|| Arc::new(move || slot.status()) as tenko_migrate::mirror::RoleStatus)
}

/// Registers the takeover job's steps, the restore's and the revert's on `engine` while the
/// DHCP module (`mirrors`) and the DNS module (`zones`, through which the chunks write their
/// records) run, and answers the writer the window's calls share with them; else registers
/// nothing. `dhcp_on`: this node's dhcp role runs, or is to.
fn takeover_steps(
    engine: &mut JobEngine,
    store: &Arc<dyn Store>,
    (mirrors, zones): (
        Option<&Arc<tenko_migrate::mirror::MirrorService>>,
        Option<&Arc<tenko_dns::zone::ZoneService>>,
    ),
    (slot, dhcp_on): (&tenko_api::routes::dhcp::DhcpNodeSlot, bool),
    (decline_hold_secs, node): (u32, tenko_core::NodeId),
) -> Option<tenko_migrate::takeover::images::Writer> {
    use tenko_migrate::takeover::job::{TakeoverSteps, check_with};
    let (mirrors, zones) = mirrors.zip(zones)?;
    let writer = tenko_migrate::takeover::images::Writer::new(Arc::clone(store), Arc::clone(zones));
    let held = Arc::clone(mirrors);
    let steps = Arc::new(TakeoverSteps {
        writer: writer.clone(),
        newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
        check: check_with(
            Arc::clone(mirrors),
            Arc::clone(store),
            relay_seen(slot.clone()),
            decline_hold_secs,
            node,
        ),
        poll: TAKEOVER_POLL,
    });
    for handler in steps.handlers() {
        engine.register(handler);
    }
    engine.register(Arc::new(tenko_migrate::takeover::restore::RestoreStep {
        writer: writer.clone(),
    }));
    let revert = Arc::new(tenko_migrate::takeover::revert::RevertSteps {
        writer: writer.clone(),
        role: role_status(slot, dhcp_on),
        poll: TAKEOVER_POLL,
    });
    for handler in revert.handlers() {
        engine.register(handler);
    }
    Some(writer)
}

/// What a takeover start asks under the start lock, and the notice and the silence call
/// before they write: the stored module choice keeps the DHCP and the DNS module, no update
/// waits for its restart or its confirmation, and this node serves the window's scopes and
/// names: it runs both roles (`dns_on`; `role` is none while the dhcp role is kept off) and
/// the dhcp role's report, read at each call, lists a DHCPv4 listener that leases.
#[allow(
    clippy::result_large_err,
    reason = "the error is the CodedError of the API, handed on to problem details as it is"
)]
fn takeover_start_gate(
    resolved: &Resolved,
    probation: Option<&crate::upgrade::probation::Probation>,
    role: Option<tenko_migrate::mirror::RoleStatus>,
    dns_on: bool,
) -> tenko_migrate::takeover::start::StartGate {
    let (pinned, data_dir) = (resolved.config.modules, resolved.data_dir.clone());
    let probation = probation.cloned();
    let role = role.filter(|_| dns_on);
    Arc::new(move |view| {
        crate::modules::refuse_start(view, pinned)?;
        crate::upgrade::probation::refuse_takeover_start(
            &data_dir,
            &crate::upgrade::running_version(),
            probation.as_ref(),
        )?;
        let detail = match role.as_ref().map(|report| report()) {
            Some(Some(status)) if status.leases_v4() => return Ok(()),
            None => {
                "this node does not run both the dhcp and the dns role (its roles lack \
                 one, or one is stopped on this machine), so it would not serve the \
                 window's scopes and names; run both roles on the node that answers the \
                 window"
            }
            Some(None) => {
                "the dhcp role of this node is still starting; try again in a few seconds"
            }
            Some(Some(_)) => {
                "the dhcp role of this node gives no DHCPv4 address: it has no IPv4 `relay` \
                 or `direct` entry in `[dhcp] listen` (DHCPv6 and proxy DHCP listeners do \
                 not count), or it was stopped. Correct that on the node that answers the \
                 window and restart it"
            }
        };
        Err(
            tenko_core::CodedError::new(tenko_core::migrate::codes::TAKEOVER_RUNNING, 409, detail)
                .with_param("reason", "role"),
        )
    })
}

/// The one log event of a start without the takeover's steps while takeover, revert or
/// restore jobs are open: the engine rolls them back without their compensation.
async fn log_open_takeovers(store: &dyn Store) {
    match crate::modules::open_takeovers(store, tenko_store::ReadConsistency::Local).await {
        Ok(open) if open.is_empty() => {}
        Ok(open) => tracing::error!(
            jobs = %crate::modules::job_list(&open),
            "takeover jobs are open but this node runs without the DHCP or DNS module: they \
             roll back without their compensation"
        ),
        Err(error) => tracing::warn!(%error, "the open takeover jobs could not be read"),
    }
}

/// Registers the step handlers of the IPAM module. The steps that write IPAM intent after
/// their request check every write with `scope_guard` against the rights their requester
/// holds when they run; their handlers cannot be built without it.
fn register_ipam_steps(
    engine: &mut JobEngine,
    scope_guard: &tenko_ipam::scope::ScopeGuard,
    vlan_controllers: &Arc<tenko_ipam::vlan::Controllers>,
    dhcp_moves: &tenko_ipam::moves::dhcp::DhcpMoves,
) {
    tenko_ipam::jobs::register_steps(engine, scope_guard);
    tenko_ipam::vlan::register_steps(engine, vlan_controllers, scope_guard);
    tenko_ipam::moves::register_steps(engine, vlan_controllers, scope_guard);
    // WP8.1: the automatic DHCP step and the cleanup that releases the old lease.
    tenko_ipam::moves::dhcp::register_steps(engine, dhcp_moves, scope_guard);
    // ADR 0028: the nudge after the network change sees the client's DHCP exchange.
    tenko_ipam::moves::nudge::register_steps(engine, vlan_controllers, dhcp_moves, scope_guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::upgrade::{
        layout::{CURRENT, Layout, PREVIOUS},
        probation::{self, Attempt},
    };
    use tenko_api::dto::release::ReleaseVersion;

    /// The default configuration over the data directory `data`.
    fn resolved_in(data: &std::path::Path) -> Resolved {
        load(&ServeArgs {
            config: None,
            data_dir: Some(data.to_path_buf()),
            roles: None,
            stop_on_eof: false,
        })
        .expect("configuration")
    }

    /// This version, just installed over 0.0.4 in `data`: its first start is on probation.
    fn just_installed(data: &std::path::Path) -> (Layout, ReleaseVersion, ReleaseVersion) {
        let layout = Layout::new(data);
        let previous: ReleaseVersion = "0.0.4".parse().expect("version");
        let own = crate::upgrade::running_version();
        let binary = data.join("binary");
        std::fs::write(&binary, b"binary").expect("binary");
        for version in [&previous, &own] {
            layout.install_binary(version, &binary).expect("install");
        }
        layout.point(PREVIOUS, &previous).expect("previous");
        layout.point(CURRENT, &own).expect("current");
        probation::write(
            &layout,
            &Attempt::restarting(previous.clone(), own.clone(), None, 180),
        )
        .expect("record");
        (layout, previous, own)
    }

    /// A newly installed version that does not accept the operator's file (a renamed key,
    /// here) stops with exit status 12 after switching back, instead of exit status 3 with
    /// nothing to start the previous version.
    #[test]
    fn a_new_version_that_refuses_the_configuration_switches_back() {
        let data = tempfile::tempdir().expect("dir");
        let (layout, previous, own) = just_installed(data.path());
        let file = data.path().join("tenko.toml");
        std::fs::write(&file, "[cluster]\nrenamed_ttl_secs = 600\n").expect("file");
        let args = ServeArgs {
            config: Some(file),
            data_dir: Some(data.path().to_path_buf()),
            roles: None,
            stop_on_eof: false,
        };
        let mut err = Vec::new();
        assert_eq!(command(&args, &mut err), exit::RESTART);
        let err = String::from_utf8(err).expect("text");
        assert!(err.contains("renamed_ttl_secs"), "{err}");
        assert!(err.contains("switched back to 0.0.4"), "{err}");
        assert_eq!(layout.current(), Some(previous.clone()));
        // Without a record of an install, the same file stops the start with exit status 3.
        std::fs::remove_file(data.path().join("updates").join(probation::ATTEMPT_FILE))
            .expect("remove the record");
        assert_eq!(command(&args, &mut Vec::new()), exit::CONFIG);

        // A start that ends after the configuration loaded but before it reads the record
        // (the runtime, the telemetry, the log) switches back the same way.
        layout.point(CURRENT, &own).expect("current");
        probation::write(
            &layout,
            &Attempt::restarting(previous.clone(), own.clone(), None, 180),
        )
        .expect("record");
        let mut err = Vec::new();
        let status =
            stopped_before_probation(&args.sources(), Some(data.path()), exit::FAILURE, &mut err);
        assert_eq!(status, exit::RESTART);
        assert!(String::from_utf8_lossy(&err).contains("cannot start"));
        let attempt = probation::read(&layout).expect("read").expect("record");
        assert_eq!(attempt.reason.as_deref(), Some("upgrade.start_failed"));
        assert_eq!(layout.current(), Some(previous));
    }

    /// When the probation deadline passes while a start copies the store before a
    /// migration, the watchdog switches back; the start then copies, opens and migrates
    /// nothing, so the previous version finds the store at the format it reads.
    #[tokio::test]
    async fn a_start_the_watchdog_switched_back_leaves_the_store_unchanged() {
        let data = tempfile::tempdir().expect("dir");
        let (layout, _, own) = just_installed(data.path());
        // A store without a format marker: the start copies it aside and migrates it.
        let store_dir = data.path().join("store");
        std::fs::create_dir_all(&store_dir).expect("store");
        std::fs::write(store_dir.join("log.redb"), b"old log").expect("log");
        let resolved = resolved_in(data.path());
        resolved
            .kek
            .load_with(KekInit::CreateIfMissing, &resolved.kek_options)
            .expect("key");
        let probation::StartAction::Probation(probation) =
            probation::on_start(data.path(), &own).expect("record")
        else {
            panic!("the first start is on probation");
        };
        // The watchdog's switch back, as its thread does when the deadline has passed.
        assert!(probation.switch_back("upgrade.not_ready"));
        let restart = crate::upgrade::restart::Restart::new();
        let mut running = Running::new();
        let started = Box::pin(start(&resolved, &mut running, &restart, Some(&probation))).await;
        running.stop().await;
        let Err(error) = started else {
            panic!("a start after the switch back goes on");
        };
        assert_eq!(error.code, "upgrade.switched_back");
        assert!(!data.path().join("upgrade-backups").exists(), "no copy");
        assert_eq!(
            std::fs::read(store_dir.join("log.redb")).expect("log"),
            b"old log"
        );
        assert!(!store_dir.join("format").exists(), "no format marker");
        let attempt = probation::read(&layout).expect("read").expect("record");
        assert_eq!(attempt.reason.as_deref(), Some("upgrade.not_ready"));
        assert!(!attempt.restore);
    }

    /// The takeover job's steps are registered with both the DHCP and the DNS module (the
    /// mirror service and the zone service), and with neither alone; the window's calls get
    /// their writer only then.
    #[tokio::test]
    async fn the_takeover_steps_need_the_dhcp_and_the_dns_module() {
        use tenko_migrate::takeover::{
            job::{ADOPT, CHECK, PUSH},
            revert::{APPLIED, CLOSE, DISABLE},
        };
        let env = tenko_auth::testing::TestEnv::new().await;
        let store: Arc<dyn tenko_store::Store> = env.store.clone();
        let mirrors = Arc::new(tenko_migrate::mirror::MirrorService::new(
            Arc::clone(&store),
            Arc::clone(&env.service),
        ));
        let zones = tenko_dns::zone::ZoneService::with_direct_jobs(
            Arc::clone(&store),
            None,
            tenko_dns::zone::ZoneConfig::default(),
        );
        let slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();
        let restore = tenko_migrate::takeover::restore::RESTORE_STEP;
        let ours = [
            CHECK,
            PUSH,
            ADOPT,
            tenko_jobs::TAKEOVER_SILENCE,
            restore,
            DISABLE,
            APPLIED,
            CLOSE,
        ];
        let wiring = [
            (Some(&mirrors), Some(&zones), true),
            (Some(&mirrors), None, false),
            (None, Some(&zones), false),
            (None, None, false),
        ];
        for (dhcp, dns, wired) in wiring {
            let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
            let writer = takeover_steps(
                &mut engine,
                &store,
                (dhcp, dns),
                (&slot, true),
                (3_600, tenko_core::NodeId(1)),
            );
            assert_eq!(
                writer.is_some(),
                wired,
                "dhcp {} dns {}",
                dhcp.is_some(),
                dns.is_some()
            );
            let kinds = engine.kinds();
            for kind in &ours {
                assert_eq!(kinds.contains(kind), wired, "{kind}");
            }
        }
    }

    /// A committed window reverted on a node whose dhcp role is kept off (stopped on this
    /// machine, not among the node's roles, or fenced): the role never reports, so step 2 does
    /// not wait for it and the job succeeds. A role that is to run and has not reported yet is
    /// still asked, so step 2 waits for it. The window is fabricated: one scope without its row.
    #[tokio::test]
    async fn a_revert_ends_on_a_node_whose_dhcp_role_is_kept_off() {
        use tenko_core::{
            DelegationId, ObjectRef, PrefixId, Timestamp, UserId, VrfId,
            ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
            migrate::{Takeover, TakeoverCounts, TakeoverId, TakeoverState, tables::TAKEOVERS},
        };
        use tenko_jobs::{JobState, tables::JOBS};
        use tenko_migrate::{mirror::service::NewMirror, takeover::revert};
        use tenko_store::{ReadConsistency, ReadViewExt as _, WriteBatch};

        let profile = tenko_auth::settings::Profile::Home;
        let (env, session) = tenko_auth::testing::TestEnv::installed(profile).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let store: Arc<dyn tenko_store::Store> = env.store.clone();
        let mirrors = Arc::new(tenko_migrate::mirror::MirrorService::new(
            Arc::clone(&store),
            Arc::clone(&env.service),
        ));
        let zones = tenko_dns::zone::ZoneService::with_direct_jobs(
            Arc::clone(&store),
            None,
            tenko_dns::zone::ZoneConfig::default(),
        );
        let new = NewMirror {
            name: "dhcp1".to_owned(),
            kind: tenko_core::ir::SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: None,
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (mirror, _) = mirrors.create(&admin, new).await.expect("the mirror");
        let prefix = Prefix {
            id: PrefixId::generate(),
            vrf: VrfId::generate(),
            cidr: "192.0.2.0/24".parse().expect("a network"),
            role: PrefixRole::Network,
            status: Status::Active,
            vlan: None,
            site: None,
            alarm: None,
            alloc: AllocPolicy::Lowest,
            dns_reverse: None,
            meta: Meta::new(Stamp::new(admin.now, admin.principal.clone())),
        };
        let kind = tenko_core::migrate::jobs::TAKEOVER;
        let id = crate::modules::testing::open_job(&store, kind).await;
        let view = store.read(ReadConsistency::Local).await.expect("a view");
        let (mut job, _) = (view.get_typed(&JOBS, &id).expect("read")).expect("the job");
        job.spec.targets = vec![ObjectRef::from(prefix.id)];
        let at = Timestamp::now();
        let row = Takeover {
            id: TakeoverId::for_job(id),
            mirror: mirror.mirror.id,
            scope: prefix.cidr,
            sequence: 1,
            state: TakeoverState::Done,
            counts: TakeoverCounts::default(),
            partner: None,
            job: id,
            at,
            by: UserId::generate(),
            run: Some(DelegationId::generate()),
            silencing_at: Some(at),
            restore: std::collections::BTreeMap::new(),
            committed_at: Some(at),
            final_seq: std::collections::BTreeMap::new(),
        };
        let mut batch = WriteBatch::for_request(&admin);
        (batch.put_typed(&tenko_ipam::tables::PREFIXES, &prefix.id, &prefix)).expect("encode");
        batch.put_typed(&JOBS, &id, &job).expect("encode");
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
        store.propose(batch).await.expect("the window");

        let slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();
        let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
        takeover_steps(
            &mut engine,
            &store,
            (Some(&mirrors), Some(&zones)),
            (&slot, false),
            (3_600, tenko_core::NodeId(1)),
        )
        .expect("wired");
        #[allow(
            clippy::result_large_err,
            reason = "the authorization callback answers the port's coded error"
        )]
        let revert = revert::submit(&engine, &admin, row.id, &|_| Ok(())).await;
        let driven = engine.drive_once(revert.expect("submitted"));
        let done = tokio::time::timeout(tenko_core::testing::WAIT_LIMIT, driven)
            .await
            .expect("step 2 waits for no role")
            .expect("driven");
        assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);

        assert!(role_status(&slot, false).is_none());
        let starting = role_status(&slot, true).expect("a role that is to run");
        assert!(starting().is_none(), "it has not reported yet");
    }

    /// A real dhcp role over `store` with the listeners of the `[dhcp]` table `section`.
    async fn dhcp_role(store: &Arc<dyn Store>, section: &str) -> tenko_dhcp::role::Role {
        let section: crate::config::DhcpSection = toml::from_str(section).expect("a section");
        let node = tenko_core::NodeId(1);
        let settings = tenko_dhcp::role::RoleSettings {
            server: dhcp::server_config(&section, node),
            commit: tenko_dhcp::lease::CommitSettings::default(),
            probe: false,
            probe_expected: false,
            server6: dhcp::server6_config(&section, node),
        };
        tenko_dhcp::role::Role::start(Arc::clone(store), node, settings)
            .await
            .expect("the role starts")
    }

    /// The detail with which `gate` refuses for the node's roles.
    #[track_caller]
    fn refused_for_role(
        gate: &tenko_migrate::takeover::start::StartGate,
        view: &dyn tenko_store::ReadView,
    ) -> String {
        let error = gate(view).expect_err("refused");
        let running = tenko_core::migrate::codes::TAKEOVER_RUNNING;
        assert_eq!((error.code.as_ref(), error.status), (running, 409));
        let reason = error.params.get("reason").map(String::as_str);
        assert_eq!(reason, Some("role"));
        error.detail
    }

    /// One start gate, built before the role runs, reads the role at each call: it refuses
    /// while the role starts, passes once it leases DHCPv4 and refuses again when the role is
    /// stopped in place. A node without one of the roles is told so, not to wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_start_gate_reads_the_dhcp_role_at_each_call() {
        let data = tempfile::tempdir().expect("dir");
        let resolved = resolved_in(data.path());
        let store: Arc<dyn Store> = tenko_auth::testing::TestEnv::new().await.store.clone();
        let read = store.read(tenko_store::ReadConsistency::Local).await;
        let view = read.expect("a view");
        let slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();

        for (dhcp_on, dns_on) in [(false, true), (true, false), (false, false)] {
            let off = takeover_start_gate(&resolved, None, role_status(&slot, dhcp_on), dns_on);
            let detail = refused_for_role(&off, view.as_ref());
            assert!(detail.contains("does not run both"), "{detail}");
        }

        let gate = takeover_start_gate(&resolved, None, role_status(&slot, true), true);
        let detail = refused_for_role(&gate, view.as_ref());
        assert!(detail.contains("still starting"), "{detail}");

        let role = dhcp_role(&store, "listen = [\"127.0.0.1\"]\nport = 0\nworkers = 1").await;
        slot.set(role.node());
        gate(view.as_ref()).expect("the role leases DHCPv4");

        role.stop().await;
        let detail = refused_for_role(&gate, view.as_ref());
        assert!(detail.contains("gives no DHCPv4 address"), "{detail}");
    }

    /// Only an IPv4 entry of `[dhcp] listen` opens the start gate: DHCPv6 listeners make the
    /// role `serving` and a proxy DHCP listener answers boot clients, but neither gives a
    /// client of a takeover's scope an address.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_start_gate_asks_for_a_dhcpv4_listener_that_leases() {
        let data = tempfile::tempdir().expect("dir");
        let resolved = resolved_in(data.path());
        let store: Arc<dyn Store> = tenko_auth::testing::TestEnv::new().await.store.clone();
        let read = store.read(tenko_store::ReadConsistency::Local).await;
        let view = read.expect("a view");
        // The DHCPv4, DHCPv6 and proxy DHCP listeners the role must report for each table.
        for (section, listeners) in [
            ("workers = 1", (0, 0, 0)),
            ("listen = [\"::1\"]\nworkers = 1\n[v6]\nport = 0", (0, 1, 0)),
            (
                "proxy = [\"127.0.0.1\"]\nproxy_port = 0\nworkers = 1",
                (0, 0, 1),
            ),
            ("listen = [\"127.0.0.1\"]\nport = 0\nworkers = 1", (1, 0, 0)),
        ] {
            let role = dhcp_role(&store, section).await;
            let report = tenko_dhcp::role::DhcpNode::status(role.node().as_ref());
            let (v4, v6, proxies) = (report.listeners, report.listeners6, report.proxies);
            assert_eq!((v4.len(), v6.len(), proxies.len()), listeners, "{section}");
            let slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();
            slot.set(role.node());
            let gate = takeover_start_gate(&resolved, None, role_status(&slot, true), true);
            if listeners.0 > 0 {
                gate(view.as_ref()).expect(section);
            } else {
                let detail = refused_for_role(&gate, view.as_ref());
                assert!(
                    detail.contains("gives no DHCPv4 address"),
                    "{section}: {detail}"
                );
            }
            role.stop().await;
        }
    }

    /// The start gate's order: the module choice, the installed update, then the roles. All
    /// three refuse at first, and each is lifted in turn.
    #[tokio::test]
    async fn the_start_gate_judges_the_modules_then_the_update_then_the_roles() {
        let data = tempfile::tempdir().expect("dir");
        just_installed(data.path());
        let mut resolved = resolved_in(data.path());
        let store: Arc<dyn Store> = tenko_auth::testing::TestEnv::new().await.store.clone();
        let read = store.read(tenko_store::ReadConsistency::Local).await;
        let view = read.expect("a view");
        let slot = tenko_api::routes::dhcp::DhcpNodeSlot::default();
        let reason = |resolved: &Resolved| {
            let gate = takeover_start_gate(resolved, None, role_status(&slot, true), true);
            let error = gate(view.as_ref()).expect_err("refused");
            assert_eq!(error.code, tenko_core::migrate::codes::TAKEOVER_RUNNING);
            error.params["reason"].clone()
        };
        let dhcp_alone = crate::modules::ModuleSet::only(crate::modules::Module::Dhcp);
        resolved.config.modules = Some(dhcp_alone);
        assert_eq!(reason(&resolved), "module");
        resolved.config.modules = None;
        assert_eq!(reason(&resolved), "update");
        std::fs::remove_file(data.path().join("updates").join(probation::ATTEMPT_FILE))
            .expect("remove the record");
        assert_eq!(reason(&resolved), "role");
    }

    /// The check reads the relays the dhcp role saw; while the role does not run there is
    /// none, so the check refuses a relayed scope.
    #[test]
    fn the_check_sees_no_relay_while_the_dhcp_role_does_not_run() {
        let seen = relay_seen(tenko_api::routes::dhcp::DhcpNodeSlot::default());
        let relay = "192.0.2.1/32".parse().expect("a relay");
        let link = "192.0.2.0/24".parse().expect("a link");
        assert_eq!(seen(relay, link), None);
    }

    /// Every step kind the server's IPAM wiring registers is classified: a kind that
    /// writes intent after its request and cannot be built without the scope guard, a kind
    /// that writes no intent (with the reason), or the engine's own. A kind added later
    /// without a class fails here.
    #[tokio::test]
    async fn every_ipam_step_kind_the_server_registers_is_classified() {
        use tenko_ipam::jobs::{STEP_KINDS, StepWrites};
        /// The engine's own kinds.
        const ENGINE: &[&str] = &["jobs.manual"];
        let env = tenko_auth::testing::TestEnv::new().await;
        let store: Arc<dyn tenko_store::Store> = env.store.clone();
        let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
        let scope = Arc::new(tenko_ipam::scope::ScopeIndex::new());
        let guard = tenko_ipam::scope::ScopeGuard::new(env.service.authorizer(), scope);
        let controllers = tenko_ipam::vlan::Controllers::new();
        let dhcp = tenko_ipam::moves::dhcp::DhcpMoves::new();
        register_ipam_steps(&mut engine, &guard, &controllers, &dhcp);
        // The import service registers its steps over the same engine (`imports.rs`).
        let ipam = IpamService::new(
            Arc::clone(&store),
            Arc::new(engine.clone()),
            IpamConfig::default(),
        )
        .expect("the IPAM service");
        let staging = tempfile::tempdir().expect("a staging directory");
        let _imports = tenko_ipam::import::ImportService::new(
            ipam,
            engine.clone(),
            None,
            tenko_ipam::import::ImportConfig {
                staging_dir: staging.path().to_path_buf(),
                ..tenko_ipam::import::ImportConfig::default()
            },
        )
        .expect("the import service");
        let mut unclassified = Vec::new();
        for kind in engine.kinds() {
            let kind = kind.as_str();
            if ENGINE.contains(&kind) {
                continue;
            }
            if !STEP_KINDS.iter().any(|(known, _)| *known == kind) {
                unclassified.push(kind.to_owned());
            }
        }
        assert!(
            unclassified.is_empty(),
            "step kinds without a class in tenko_ipam::jobs::STEP_KINDS: {unclassified:?}"
        );
        let registered: Vec<String> = engine
            .kinds()
            .iter()
            .map(|kind| kind.as_str().to_owned())
            .collect();
        for (kind, writes) in STEP_KINDS {
            assert!(
                registered.iter().any(|known| known == kind),
                "{kind} is classified but the server does not register it"
            );
            if let StepWrites::NoIntent(reason) = writes {
                assert!(!reason.is_empty(), "{kind} needs a reason");
            }
        }
    }

    /// Uses about 4 MiB of stack: more than the 1 MiB of the main thread of a Windows
    /// executable and the 2 MiB of a test thread, as a deep router does in a debug build.
    #[inline(never)]
    #[expect(
        clippy::large_stack_arrays,
        reason = "the test needs a deep stack of known size"
    )]
    fn deep(depth: usize) -> usize {
        let mut frame = [0u8; 32 * 1024];
        std::hint::black_box(&mut frame);
        if depth == 0 {
            return usize::from(frame[0]);
        }
        usize::from(frame[depth % frame.len()]) + deep(depth - 1)
    }

    #[test]
    fn the_start_up_future_runs_on_a_thread_with_a_large_stack() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let (name, sum) = on_start_thread("tenko-serve", move || {
            runtime.block_on(async {
                let name = std::thread::current().name().map(str::to_owned);
                (name, deep(128))
            })
        })
        .expect("the start thread spawns");
        assert_eq!(name.as_deref(), Some("tenko-serve"));
        assert_eq!(sum, 0);
    }

    #[test]
    fn a_panic_on_the_start_thread_reaches_the_caller() {
        let payload = std::panic::catch_unwind(|| {
            on_start_thread::<()>("tenko-serve", || panic!("start failed"))
        })
        .expect_err("the panic continues on the caller");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"start failed"));
    }

    #[test]
    fn start_order_names_every_step_once() {
        let names: Vec<&str> = START_ORDER.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "kek",
                "store",
                "cluster",
                "vault",
                "tls",
                "auth",
                "languages",
                "ipam",
                "jobs",
                "connectors",
                "nodes",
                "scans",
                "api",
                "dns",
                "dhcp"
            ]
        );
    }

    #[test]
    fn roles_without_the_controller_are_refused() {
        let mut err = Vec::new();
        let status = check_roles("dns,dhcp".parse().expect("roles"), &mut err);
        assert_eq!(status, Some(exit::USAGE));
        let text = String::from_utf8(err).expect("UTF-8");
        assert!(
            text.contains("dns, dhcp: not implemented without the controller role"),
            "{text}"
        );
    }

    #[test]
    fn a_controller_runs_dns_dhcp_and_probe() {
        let mut err = Vec::new();
        assert_eq!(check_roles(RoleSet::ALL, &mut err), None);
        assert_eq!(err, b"");
        for roles in [
            "controller",
            "controller,dns",
            "controller,dns,probe",
            "controller,dhcp",
            "controller,dns,dhcp",
        ] {
            let mut err = Vec::new();
            assert_eq!(check_roles(roles.parse().expect("roles"), &mut err), None);
            assert_eq!(err, b"", "{roles}");
        }
    }

    #[test]
    fn the_status_lists_the_probe_role_the_controller_runs_in_process() {
        let probe: RoleSet = "controller,dns,probe".parse().expect("roles");
        assert_eq!(
            status_roles(probe, true, false),
            ["controller", "dns", "probe"]
        );
        assert_eq!(
            status_roles(RoleSet::ALL, true, true),
            ["controller", "dns", "dhcp", "probe"]
        );
        let without: RoleSet = "controller,dns".parse().expect("roles");
        assert_eq!(status_roles(without, true, false), ["controller", "dns"]);
        // A role whose module is off does not start, so the status does not list it.
        assert_eq!(
            status_roles(RoleSet::ALL, false, false),
            ["controller", "probe"]
        );
    }

    #[test]
    fn start_errors_name_step_and_code() {
        let error = StartError::new("kek", "vault.kek_unavailable", "no usable key");
        assert_eq!(
            error.to_string(),
            "start step `kek` failed [vault.kek_unavailable]: no usable key"
        );
        assert_eq!(ServeError::Start(error).exit_code(), exit::START);
    }

    #[test]
    fn pem_certificates_are_decoded() {
        let pem = b"-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(pem), vec![vec![0, 1, 2, 3]]);
        // RFC 7468 lax text: the padding may be left out; the base64url alphabet is not base64.
        let unpadded = b"-----BEGIN CERTIFICATE-----\nAAEC\nAw\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(unpadded), vec![vec![0, 1, 2, 3]]);
        let url_safe = b"-----BEGIN CERTIFICATE-----\n-_8=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(url_safe), Vec::<Vec<u8>>::new());
        let extra_padding =
            b"-----BEGIN CERTIFICATE-----\nAAEC\nAw===\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(extra_padding), Vec::<Vec<u8>>::new());
    }

    /// Every fence reason, decided: an older copy and a superseded history stop the roles,
    /// a conflict keeps them serving, and the others stay as they were (serving).
    #[test]
    fn roles_stop_on_reverted_and_superseded_only() {
        let table = [
            (FenceReason::Reverted, true),
            (FenceReason::Superseded, true),
            (FenceReason::Conflict, false),
            (FenceReason::MajorityAlive, false),
            (FenceReason::Diverged, false),
            (FenceReason::Unknown, false),
        ];
        for (reason, stops) in table {
            assert_eq!(fence_stops_roles(reason), stops, "{reason:?}");
        }
    }

    /// The watcher resolves on a fence that stops the roles, set before or after it
    /// subscribed, and not on a fence that keeps them.
    #[test]
    fn the_roles_watcher_waits_for_a_fence_that_stops_them() {
        use futures::FutureExt as _;

        let fenced = |reason| QuorumState::Fenced {
            since: tenko_core::Timestamp::now(),
            applied: tenko_core::Revision(1),
            reason,
        };
        let (tx, rx) = watch::channel(QuorumState::Healthy);
        let mut watcher = Box::pin(roles_fenced(rx));
        assert_eq!((&mut watcher).now_or_never(), None);
        tx.send_replace(fenced(FenceReason::Conflict));
        assert_eq!((&mut watcher).now_or_never(), None);
        tx.send_replace(fenced(FenceReason::Superseded));
        assert_eq!(watcher.now_or_never(), Some(FenceReason::Superseded));

        let (_tx, rx) = watch::channel(fenced(FenceReason::Reverted));
        assert_eq!(roles_fenced(rx).now_or_never(), Some(FenceReason::Reverted));
    }

    /// While the server runs, a fence that stops the roles stops them, and the run still ends
    /// when it is asked to; without a role running nothing is stopped.
    #[tokio::test]
    async fn a_fence_stops_the_running_roles_beside_the_run() {
        use tokio::sync::oneshot;

        for roles in [true, false] {
            let (quorum, rx) = watch::channel(QuorumState::Healthy);
            let (finish, finished) = oneshot::channel::<()>();
            let (stopped, mut was_stopped) = oneshot::channel();
            let run = tokio::spawn(run_fenceable(
                async move { finished.await.is_ok() },
                Some(rx),
                roles,
                |reason| async move {
                    let _ = stopped.send(reason);
                },
            ));
            quorum.send_replace(QuorumState::Fenced {
                since: tenko_core::Timestamp::now(),
                applied: tenko_core::Revision(1),
                reason: FenceReason::Superseded,
            });
            if roles {
                let reason = tokio::time::timeout(Duration::from_secs(10), &mut was_stopped).await;
                assert_eq!(reason.expect("in time").ok(), Some(FenceReason::Superseded));
            }
            finish.send(()).expect("the run waits");
            assert!(run.await.expect("the run ends"));
            if !roles {
                assert_eq!(was_stopped.await.ok(), None, "nothing to stop");
            }
        }
    }
}
