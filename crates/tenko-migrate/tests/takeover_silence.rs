//! The silence step of the takeover (WP14.2, package T4c) as its frozen contract states it:
//! the notice, the silence call with its evidence and its delta, the commit, and the
//! rollback at the window's deadline. The tests drive the real store, the real job engine
//! with the takeover job's own step handlers, the real mirror service with its pushes, and
//! a mock clock; the package's functions are called directly (it ships no route).
//! Documentation addresses (RFC 5737; RFC 2544 for the window's scopes), MACs (RFC 7042)
//! and names (`example.test`).
//!
//! | # | Line | Given | Action | Expected |
//! |---|---|---|---|---|
//! | 1 | 1 | 3 scopes, one job canceled | notice | 409 `migrate.takeover.state`; store revision unchanged |
//! | 2 | 1 | 3 scopes, one job not yet waiting (queued) | notice | 409 `state`; nothing written |
//! | 3 | 1 | 3 scopes, the window lists a job of another kind | notice | 409 `state`; nothing written |
//! | 4 | 1 | 3 scopes, one job of another run | notice | 409 `state`; nothing written |
//! | 5 | 1 | clock held | notice | 503 `sys.clock.held`; nothing written |
//! | 6 | 1 | newest push read 61 s off Tenko's clock | notice | 409 `migrate.takeover.clock`; nothing written |
//! | 7 | 1 | an active window scope the plan leaves out | notice | UNTESTABLE here: plan and bound snapshot are the ones step 1 passed |
//! | 8 | 1 | 3 scopes; after step 1 a person's host for another client takes the address scope 1 reserves (R3) | notice | 409 `migrate.takeover.diff` naming the address; nothing written; every job waits |
//! | 9 | 2 | 3 scopes, newest push with a bound interface | notice | one row per scope, `Silencing`, `silencing_at` = now, `restore` = newest bindings; answer equal |
//! | 10 | 2 | a pair | notice | `restore` holds each mirror's own list |
//! | 11 | 2 | newest push without bindings | notice | 409 `migrate.takeover.no_final_push` `reason=unread`; nothing written |
//! | 12 | 2 | newest push with an empty binding list | notice | 409 `no_final_push` `reason=unread`; nothing written |
//! | 13 | 2 | newest push, every binding off (one or two) | notice | 409 `no_final_push` `reason=quiet`; nothing written |
//! | 14 | 2 | newest push, one binding on and one off | notice | accepted |
//! | 15 | 2 | every row `Silencing`, a newer push with other bindings | notice again | the stored answer; store revision unchanged |
//! | 16 | 2 | every row `Silencing`, one job's deadline missing | notice again | that deadline set to the window's; rows unchanged |
//! | 17 | 3 | scope lease 691 200 s | notice | deadline = `silencing_at` + 600 (cap) on every job and in the answer |
//! | 18 | 3 | scope lease 1 382 s / 1 380 s / 1 378 s | notice | 600 / 600 / 599 |
//! | 19 | 3 | scope lease 420 s | notice | 120 (the floor holds) |
//! | 20 | 3 | scope lease 418 s | notice | 409 `migrate.takeover.budget`; nothing written |
//! | 21 | 3 | enabled policy of the scope, 1 000 s | notice | 410 |
//! | 22 | 3 | the same policy disabled | notice | 600 |
//! | 23 | 3 | server-wide enabled policy, 1 000 s | notice | 410 |
//! | 24 | 3 | enabled policy of a scope outside the window | notice | 600 |
//! | 25 | 3 | failover relation listing the scope, MCLT 1 000 s | notice | 410 |
//! | 26 | 3 | failover relation not listing the scope | notice | 600 |
//! | 27 | 3 | two scopes, the second 1 000 s | notice | 410 on both jobs: one deadline per window |
//! | 28 | 3 | scope lease unknown, policy 1 000 s | notice | 409 `budget` `reason=unknown`; nothing written |
//! | 29 | 3 | job deadline = notice + 600 | notice | accepted |
//! | 30 | 3 | job deadline = notice + 599 | notice | 409 `budget` `reason=job`; nothing written |
//! | 31 | 3 | any accepted notice | notice | rows and job deadlines carry one store revision (one batch) |
//! | 32 | 4 | one quiet push after the notice | silence | 409 `no_final_push` `reason=second`; nothing written; pending |
//! | 33 | 4 | quiet A, B with a binding on | silence | `reason=bound`; nothing but one audit written; pending |
//! | 34 | 4 | A with a binding on, quiet B | silence | `reason=bound` |
//! | 35 | 4 | quiet A, B of another configuration | silence | `reason=hash`; nothing written |
//! | 36 | 4 | quiet A, B read 61 s off | silence | `reason=stale`; nothing written |
//! | 37 | 4 | B with a lease A lacks | silence | `reason=granted`; nothing but one audit written |
//! | 38 | 4 | B with a lease ending later than in A | silence | `reason=granted` |
//! | 39 | 4 | B with a lease of A held by another client | silence | `reason=granted` |
//! | 40 | 4 | B lacks a lease of A, and B ends a lease earlier | silence | commit |
//! | 41 | 4 | `[bound, quiet]` then one more quiet push | silence, silence | `bound`, then commit (A and B slide) |
//! | 42 | 4 | one quiet push, then one more | silence, silence | `second`, then commit |
//! | 43 | 4 | a pair, one mirror with two quiet pushes, the other with one | silence | `reason=second` for the other (`mirror`) |
//! | 44 | 4 | step-3 lease absent from A and B, ending at now + 60 s | silence | commit |
//! | 45 | 4 | the same ending at now + 61 s | silence | 409 `migrate.takeover.absent`; nothing written |
//! | 46 | 4 | a lease new since step 3 whose name the delta skips | silence | 409 `migrate.takeover.skips` with the list; pending |
//! | 47 | 4 | the same skip already made by step 3 | silence | commit |
//! | 47b | 4 | a lease new since step 3 at an address IPAM holds for no client | silence | commit, the lease counted and in the audit; at the job's own row, or reserved for another client: 409 `skips` |
//! | 48 | 4 | `granted` twice | silence, silence | one audit, then none |
//! | 49 | 4 | `granted` after a restart | silence | one audit again |
//! | 50 | 4 | the newest push moves during the call | silence | `reason=moved`; pending, no scope on, no commit audit |
//! | 51 | 5 | 3 scopes, two quiet pushes | silence | every scope on and not authoritative, rows `Done`, jobs succeeded, one `dhcp.scope.takeover` per scope, one revision |
//! | 52 | 5 | the middle scope's row changed after the notice | silence | refused; every job waiting, every row `Silencing`, every scope off, no commit audit |
//! | 53 | 5 | every row `Done` | silence again | success; store revision unchanged |
//! | 54 | 5 | no notice yet | silence | 409 `state`; nothing written |
//! | 55 | 5 | 256 scopes | notice, silence | commits under the store's batch bound (16 MiB, enforced by the memory store) |
//! | 56 | 6 | notice, clock past the deadline | drive the jobs | lease rows and RRsets as before the jobs, rows `RolledBack`, scopes off |
//! | 57 | 6 | clock held past the deadline | drive | jobs still waiting, rows `Silencing`; trusted again: rolled back |
//! | 58 | 6 | clock held | cancel every job, drive | rows `RolledBack`, data as before |
//! | 59 | 6 | commit and deadline racing (before, at, after) | silence and drive together | all committed or all rolled back, never a mix |
//! | 60 | 6 | restart between notice and commit | one push, silence; one more, silence | deadline unchanged; `second`, then commit |
//! | 61 | 6 | an accepted notice | an older binary decodes the row | the frozen copy of the old `Takeover` decodes the new bytes |
//! | 62 | 6 | `RunWindow.jobs` in the run read | — | UNTESTABLE here: the run read is a route of T5 |
//! | 63 | 6 | the script switches the bindings back on | — | UNTESTABLE here: script part (T9) |
//! | 64 | 7 | no route | — | not a behavior to test |
//! | 65 | M | `spec.timeout` from the measured adoption time | — | UNTESTABLE: not measured |
//! | 66 | M | floor 120 s, margin 30 s | — | tested as numbers (rows 17-20); their truth waits for L10 |
//! | 67 | M | no answer after the bindings go off | — | UNTESTABLE: lab measurement L5 |
//!
//! Package P0 of T5 (its frozen contract, section 4.0 and the row N1 it takes from P2b): the
//! notice counts the bytes of the commit that follows it and refuses a window the store would
//! refuse for its size, before Windows is told to be silent. The engine of these tests runs
//! over [`Probe::over`], a store that reports a limit the test sets and records every batch.
//!
//! | Row | Given | Action | Expected |
//! |---|---|---|---|
//! | Z1 | any window | notice | the count proposes nothing: one batch, the notice's own |
//! | Z2 | the count above the limit | notice | 409 `budget`, `reason=size`, the size, the limit and the parts; nothing written |
//! | Z3 | the count at the limit | notice | accepted; one byte under the count it is refused |
//! | Z4 | 256 scopes, a pair, the measured sizes (771 IPv6 bindings per mirror here) | notice | Z2's refusal (16 MiB store) |
//! | Z5 | windows (a), (b), (c), (d) | notice, silence | the commit's real size at most the count; the rest per scope at most half the headroom |
//! | Z6 | a note, or none | silence | one success audit `migrate.takeover.silence` in the commit, with the note |
//! | Z7 | every row `silencing`, the limit at 1 B | notice again | the stored answer, no count |
//! | Z8 | a scope, takeover or zone row written after the notice | silence | refused; a scope row grown past the limit on its size first |
//! | N1 | a scope or zone row written after step 1, or while the notice runs | notice | 409 `state`, `reason=changed`, the scope or zone named; nothing written |
//! | N2 | a note over `MAX_NOTE_BYTES` bytes, or with a hidden character | silence | 400 before any read |
//! | N3 | a server option of Windows that Tenko gave at step 1 and lacks now | notice | 409 `migrate.takeover.diff` naming `server:6`; nothing written; every job waits |
//! | names.rs | DNS updates, or the reverse names, off on both sides; the DDNS worker running | step 3, then the commit or a cancel | Windows' names stand frozen; the release's dry run lists them |
//! | rows.rs | what a person changes in Tenko after step 1 so that a scope differs from Windows', or step 1's stored forward zone | notice | 409 `diff`, `zone` or `state` as its table says; nothing written |
//! | N4 | the profile goes to Standard after step 1, under which a zone that says nothing takes no DHCP updates | notice | 409 `migrate.takeover.zone`, the forward zone, or the reverse zone when the forward zone says it takes them; nothing written; back under Home it is accepted |

// The package's refusals are coded errors, as the routes of T5 will answer them.
#![allow(clippy::result_large_err)]

use std::{
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use tenko_auth::{settings::Profile, testing::TestEnv};
use tenko_core::{
    AddressId, AuthStrength, CodedError, CounterKey, DelegationId, HostId, InterfaceId, JobId,
    MacAddr, MirrorId, NodeId, ObjectRef, PrefixId, Principal, RequestCtx, Revision, SessionId,
    SystemComponent, TableName, TenantId, Timestamp, UserId, VrfId,
    audit::AuditOutcome,
    codec::{from_cbor, to_cbor},
    dhcp::{
        ClientKey, DdnsPolicy, Join, OptionOwner, OptionSet, OptionValue, Scope,
        audit::SCOPE_TAKEOVER,
        tables::{LEASES, LEASES_BY_CLIENT, OPTION_SETS, SCOPES},
    },
    dns::{
        DnsName, Origin, Rdata, RecordData, RrSet, RrSetKey, Rtype, ScopeName, SerialPolicy,
        SoaDefaults, Zone, ZoneId, ZoneKind,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::{
        Address, AllocPolicy, AssignmentMode, Host, Interface, Meta, Prefix, PrefixRole, Stamp,
        Status,
    },
    ir::{
        MirrorSnapshot, SourceLocation,
        dhcp::{
            DhcpIr, IrBinding, IrClientId, IrFailover, IrFailoverMode, IrLease, IrLeaseState,
            IrOption, IrPolicy, IrRange, IrReservation,
        },
    },
    migrate::{
        SkippedItem, Takeover, TakeoverCounts, TakeoverId, TakeoverPartner, TakeoverState,
        audit::{TAKEOVER_NOTICE, TAKEOVER_SILENCE},
        codes,
        plan::TakeoverPlan,
        run::{RunMirror, RunWindow, Sitting, WindowMirror},
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS, TAKEOVER_IMAGES, TAKEOVERS},
    },
    net::HostName,
    serde_util::HexBytes,
};
use tenko_dhcp::ddns::{dhcid::dhcid, plan::DHCID};
use tenko_dns::zone::{NewZone, ZoneConfig, ZoneService};
use tenko_ipam::tables::{
    ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES,
    INTERFACE_MACS, INTERFACES, PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES,
};
use tenko_jobs::{
    Clock as _, EngineConfig, Job, JobEngine, JobState, MockClock, StepState, tables::JOBS, testing,
};
use tenko_migrate::{
    mirror::{MirrorService, body, service::Decoded},
    takeover::{
        check::Checked,
        images::Writer,
        job::{self, Adopted, Params, TakeoverSteps},
        silence::{Notice, Silence},
    },
};
use tenko_store::{
    ChangeStream, CoalescerConfig, Committed, DerivedIndex, KeyRange, Leadership, MemStore,
    Mutation, Precondition, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError,
    StoreStatus, WatchFilter, WriteBatch, tables::AUDIT,
};

mod prepared;

const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");
const DOMAIN: &str = "corp.example.test";
const REVERSE: &str = "18.198.in-addr.arpa";
/// The refusal of a window whose jobs or rows are not where the call needs them.
const STATE: &str = "migrate.takeover.state";
/// The scope lease time of the fixture: eight days, far above every bound.
const LONG: u32 = 691_200;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("a name")
}

/// Scope `k` of the window: `198.18.k.0/24`.
fn net(k: u16) -> Ipv4Net {
    let k = u8::try_from(k).expect("at most 256 scopes");
    Ipv4Net::new(Ipv4Addr::new(198, 18, k, 0), 24).expect("net")
}

fn addr(k: u16, host: u8) -> Ipv4Addr {
    let octets = net(k).network().octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], host)
}

fn mac(client: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, client]
}

fn secs(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).expect("time")
}

/// Client `client`'s active lease of `host` in scope `k`, ending at `ends`.
fn lease(k: u16, host: u8, client: u8, label: Option<&str>, ends: Timestamp) -> IrLease {
    IrLease {
        ip: addr(k, host).into(),
        scope: net(k).into(),
        client: IrClientId {
            mac: Some(MacAddr::new(mac(client))),
            client_id: None,
        },
        hostname: label.map(str::to_owned),
        expires: Some(ends),
        state: IrLeaseState::Active,
        origin: SourceLocation::default(),
    }
}

/// Mirror `m`'s one interface, on or off.
fn binding(m: usize, bound: bool) -> IrBinding {
    let last = 21 + u8::try_from(m).expect("two mirrors");
    IrBinding {
        address: IpAddr::from([192, 0, 2, last]),
        bound,
    }
}

fn policy(scope: Option<IpNet>, enabled: bool, lease_secs: u32) -> IrPolicy {
    IrPolicy {
        name: "short".to_owned(),
        scope,
        order: 1,
        enabled,
        join: Join::Or,
        conditions: Vec::new(),
        ranges: Vec::new(),
        options: Vec::new(),
        lease_secs: Some(lease_secs),
        ddns: None,
        description: None,
        origin: SourceLocation::default(),
    }
}

fn failover(scopes: Vec<IpNet>, mclt_secs: u32) -> IrFailover {
    IrFailover {
        name: "dhcp1-dhcp2".to_owned(),
        partner: "dhcp2.corp.example.test".to_owned(),
        mode: IrFailoverMode::HotStandby,
        mclt_secs: Some(mclt_secs),
        load_balance_percent: None,
        reserve_percent: Some(5),
        scopes,
        origin: SourceLocation::default(),
    }
}

/// The code, status and params of a refusal.
fn refusal<T: std::fmt::Debug>(
    result: Result<T, CodedError>,
) -> (String, u16, BTreeMap<String, String>) {
    let error = result.expect_err("refused");
    (error.code.to_string(), error.status, error.params)
}

/// The code and `reason` of a refusal.
fn reason<T: std::fmt::Debug>(result: Result<T, CodedError>) -> (String, Option<String>) {
    let (code, _, params) = refusal(result);
    (code, params.get("reason").cloned())
}

fn no_final_push(why: &str) -> (String, Option<String>) {
    (
        codes::TAKEOVER_NO_FINAL_PUSH.to_owned(),
        Some(why.to_owned()),
    )
}

/// The tenko-auth clock of the mirror service, reading the engine's mock clock.
#[derive(Debug)]
struct Shared(MockClock);

impl tenko_auth::clock::Clock for Shared {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The writer's store: before its first proposal after [`Probe::before_next`], a hook runs.
/// Made by [`Probe::over`], the store of a test's engine: it also reports the limit the test
/// sets, records every batch proposed through it, and, once told to, refuses a batch above
/// that limit as a store does, before the batch reaches the store.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    hook: Mutex<Option<Hook>>,
    /// The limit reported; 0, the writer's store: the inner store's, and nothing recorded.
    limit: AtomicUsize,
    enforce: AtomicBool,
    batches: Mutex<Vec<WriteBatch>>,
    /// Counts the proposals since [`Probe::stop_after`].
    proposed: AtomicUsize,
    stop: Mutex<Option<Stop>>,
    /// The error the next proposal answers after it landed: an outcome the proposer cannot
    /// know.
    landed: Mutex<Option<fn() -> StoreError>>,
    /// The next proposal is handed to the store and held there: see [`Probe::hold_next`].
    late: Mutex<Option<Late>>,
    /// Held by a held proposal: every later one waits behind it, in log order.
    log: Arc<tokio::sync::Mutex<()>>,
    /// The reads of each table through the views given out: single rows, and scans.
    reads: Arc<Mutex<BTreeMap<TableName, [usize; 2]>>>,
}

/// A view of a [`Probe`]'s store that counts its reads there.
struct Counted {
    view: Arc<dyn ReadView>,
    reads: Arc<Mutex<BTreeMap<TableName, [usize; 2]>>>,
}

impl Counted {
    fn count(&self, table: &TableName, scan: usize) {
        let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
        reads.entry(table.clone()).or_default()[scan] += 1;
    }
}

impl ReadView for Counted {
    fn revision(&self) -> Revision {
        self.view.revision()
    }

    fn get(
        &self,
        table: &TableName,
        key: &[u8],
    ) -> Result<Option<tenko_store::Versioned>, StoreError> {
        self.count(table, 0);
        self.view.get(table, key)
    }

    fn scan(
        &self,
        table: &TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(Bytes, tenko_store::Versioned)>, StoreError> {
        self.count(table, 1);
        self.view.scan(table, range, limit, reverse)
    }

    fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError> {
        self.view.counter(counter)
    }
}

/// A proposal held in the store: told when held, applied on `release`, then told `landed`.
#[derive(Clone, Default)]
struct Late {
    held: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    landed: Arc<tokio::sync::Notify>,
}

/// What the probe does from the proposal after `after` on: refuses it with `refuse`, or,
/// without one, holds it for ever after telling `held` (a process that dies before it).
struct Stop {
    after: usize,
    refuse: Option<fn() -> StoreError>,
    held: Arc<tokio::sync::Notify>,
}

impl Probe {
    /// A probe over `store`'s data, reporting the default limit and refusing nothing.
    fn over(store: &MemStore) -> Arc<Self> {
        Arc::new(Self {
            inner: store.clone(),
            limit: AtomicUsize::new(CoalescerConfig::default().max_batch_bytes),
            ..Self::default()
        })
    }

    fn before_next(&self, hook: Hook) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    /// Lets `after` more proposals through, then refuses every later one with `refuse`, or
    /// holds it for ever without one; the answer is told when a proposal is held.
    fn stop_after(
        &self,
        after: usize,
        refuse: Option<fn() -> StoreError>,
    ) -> Arc<tokio::sync::Notify> {
        let held = Arc::new(tokio::sync::Notify::new());
        self.proposed.store(0, Ordering::SeqCst);
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner) = Some(Stop {
            after,
            refuse,
            held: Arc::clone(&held),
        });
        held
    }

    /// The next proposal lands, then answers `error`.
    fn land_then(&self, error: fn() -> StoreError) {
        *self.landed.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
    }

    /// The next proposal is held in the store until [`Late::release`] and then applied, also
    /// when its proposer has stopped waiting for it, and every later proposal after it: a
    /// replicated log applies its entries in order.
    fn hold_next(&self) -> Late {
        let late = Late::default();
        *self.late.lock().unwrap_or_else(PoisonError::into_inner) = Some(late.clone());
        late
    }

    /// Ends [`Probe::stop_after`].
    fn go_on(&self) {
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn report(&self, limit: usize) {
        self.limit.store(limit, Ordering::SeqCst);
    }

    fn enforce(&self) {
        self.enforce.store(true, Ordering::SeqCst);
    }

    /// The single rows and the scans of `table` read so far.
    fn reads_of(&self, table: &TableName) -> [usize; 2] {
        let reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
        reads.get(table).copied().unwrap_or_default()
    }

    fn batches(&self) -> Vec<WriteBatch> {
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The last batch proposed with an audit of `action`.
    fn with_audit(&self, action: &str) -> WriteBatch {
        (self.batches().into_iter().rev())
            .find(|batch| {
                batch
                    .audit
                    .iter()
                    .any(|draft| draft.action.as_str() == action)
            })
            .unwrap_or_else(|| panic!("no batch audits {action}"))
    }
}

#[async_trait::async_trait]
impl Store for Probe {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let hook = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook.await;
        }
        let n = self.proposed.fetch_add(1, Ordering::SeqCst);
        let stop = (self
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref())
        .filter(|stop| n >= stop.after)
        .map(|stop| (stop.refuse, Arc::clone(&stop.held)));
        match stop {
            Some((Some(refuse), _)) => return Err(refuse()),
            Some((None, held)) => {
                held.notify_one();
                std::future::pending::<()>().await;
            }
            None => {}
        }
        if self.limit.load(Ordering::SeqCst) != 0 {
            (self.batches.lock().unwrap_or_else(PoisonError::into_inner)).push(batch.clone());
        }
        if self.enforce.load(Ordering::SeqCst) {
            batch.validate(self.max_batch_bytes())?;
        }
        let late = (self.late.lock().unwrap_or_else(PoisonError::into_inner)).take();
        if let Some(late) = late {
            let (inner, entry) = (self.inner.clone(), Arc::clone(&self.log).lock_owned().await);
            return tokio::spawn(async move {
                let _entry = entry;
                late.held.notify_one();
                late.release.notified().await;
                let committed = inner.propose(batch).await;
                late.landed.notify_one();
                committed
            })
            .await
            .expect("the held proposal");
        }
        drop(self.log.lock().await);
        let landed = (self.landed.lock().unwrap_or_else(PoisonError::into_inner)).take();
        let committed = self.inner.propose(batch).await;
        match landed {
            Some(error) => Err(error()),
            None => committed,
        }
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        Ok(Arc::new(Counted {
            view: self.inner.read(consistency).await?,
            reads: Arc::clone(&self.reads),
        }))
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

    fn max_batch_bytes(&self) -> usize {
        match self.limit.load(Ordering::SeqCst) {
            0 => self.inner.max_batch_bytes(),
            limit => limit,
        }
    }
}

/// The window's run row with `RunWindow.jobs`, the field the package adds; the tests write
/// it, as the start route of T5 will.
#[derive(Serialize)]
struct RunRow<'a> {
    id: DelegationId,
    domain: &'a DnsName,
    created_at: Timestamp,
    sittings: &'a [Sitting],
    mirrors: &'a [RunMirror],
    window: WindowRow<'a>,
}

#[derive(Serialize)]
struct WindowRow<'a> {
    started_by: &'a str,
    started_at: Timestamp,
    mirrors: &'a [WindowMirror],
    jobs: &'a [JobId],
}

/// What the tests read of a takeover row, by field name; the rest is the package's.
#[derive(Debug, Deserialize)]
struct Row {
    state: TakeoverState,
    #[serde(default)]
    silencing_at: Option<Timestamp>,
    #[serde(default)]
    restore: BTreeMap<MirrorId, Vec<IrBinding>>,
}

/// A frozen copy of `Takeover` as the binary before the package stores it.
#[allow(
    dead_code,
    reason = "decoded to prove it reads; the fields are compared whole"
)]
#[derive(Debug, Deserialize)]
struct OldTakeover {
    id: TakeoverId,
    mirror: MirrorId,
    scope: IpNet,
    sequence: u64,
    state: TakeoverState,
    #[serde(default)]
    counts: TakeoverCounts,
    #[serde(default)]
    adopted_leases: Vec<IpAddr>,
    #[serde(default)]
    adopted_names: Vec<DnsName>,
    #[serde(default)]
    frozen_names: Vec<DnsName>,
    #[serde(default)]
    skipped: Vec<SkippedItem>,
    #[serde(default)]
    before: Vec<tenko_core::migrate::RrSetImage>,
    #[serde(default)]
    partner: Option<TakeoverPartner>,
    job: JobId,
    at: Timestamp,
    by: UserId,
    #[serde(default)]
    run: Option<DelegationId>,
    #[serde(default)]
    silencing_at: Option<Timestamp>,
    #[serde(default)]
    source_back_at: Option<Timestamp>,
    #[serde(default)]
    committed_at: Option<Timestamp>,
    #[serde(default)]
    final_seq: BTreeMap<MirrorId, u64>,
    #[serde(default)]
    stopped_at: Option<Timestamp>,
}

/// How a test's window is built.
#[derive(Clone, Copy)]
struct Setup {
    scopes: u16,
    paired: bool,
    /// The source's configuration beyond the scopes; bound by the window, so every push
    /// carries it.
    config: fn(&mut DhcpIr),
    /// Windows' leases at the start, from the start time.
    leases: fn(Timestamp) -> Vec<IrLease>,
    /// The job's own timeout in place of the spec's, in seconds.
    job_secs: Option<u64>,
    /// The node's gate: refuses with `reason` `role` while [`ROLE_OFF`] is set.
    gated: bool,
}

/// Set while the gated node's role is stopped. A process-wide flag: each test runs in its own
/// process under nextest.
static ROLE_OFF: AtomicBool = AtomicBool::new(false);

impl Default for Setup {
    fn default() -> Self {
        Self {
            scopes: 1,
            paired: false,
            config: |_| {},
            leases: |_| Vec::new(),
            job_secs: None,
            gated: false,
        }
    }
}

/// One job of the window made wrong for the notice's all-or-nothing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Odd {
    None,
    Canceled,
    Queued,
    OtherKind,
    OtherRun,
}

struct Lab {
    env: TestEnv,
    admin: RequestCtx,
    clock: MockClock,
    store: Arc<MemStore>,
    probe: Arc<Probe>,
    service: Arc<MirrorService>,
    engine: JobEngine,
    writer: Writer,
    silence: OnceLock<Silence>,
    run: DelegationId,
    mirrors: Vec<(MirrorId, RequestCtx)>,
    sequences: Vec<AtomicU64>,
    prefixes: Vec<PrefixId>,
    forward: ZoneId,
    reverse: ZoneId,
    jobs: Vec<JobId>,
    setup: Setup,
    /// The leases Windows serves now: every push carries them.
    leases: Vec<IrLease>,
}

impl Lab {
    /// The window of `setup`, every job waiting at step 4.
    async fn new(setup: Setup) -> Self {
        let mut lab = Self::prepare(setup).await;
        lab.start(Odd::None).await;
        lab
    }

    /// Everything before the jobs: the mirrors with one push each, the prefixes and scopes
    /// switched off, the zones the run flipped, the run and its plan with the window bound.
    async fn prepare(setup: Setup) -> Self {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let clock = MockClock::default();
        let store = Arc::clone(&env.store);
        let mut service = MirrorService::new(store.clone(), Arc::clone(&env.service))
            .with_clock(Arc::new(Shared(clock.clone())));
        if setup.gated {
            service = service.with_start_gate(Arc::new(|_| {
                if !ROLE_OFF.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let refused = CodedError::new(codes::TAKEOVER_RUNNING, 409, "the role stopped");
                Err(refused.with_param("reason", "role"))
            }));
        }
        let service = Arc::new(service);
        let run = DelegationId::generate();
        let run_ctx = RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Password,
            delegation: Some(run),
        })
        .at(clock.now());
        let zones = ZoneService::with_direct_jobs(store.clone(), None, ZoneConfig::default());
        let forward = zone(&zones, &run_ctx, DOMAIN).await;
        let reverse = zone(&zones, &run_ctx, REVERSE).await;
        let probe = Arc::new(Probe {
            inner: (*store).clone(),
            ..Probe::default()
        });
        let mut writer = Writer::new(Arc::clone(&probe) as Arc<dyn Store>, zones);
        writer.clock = Arc::new(clock.clone());
        let engine = JobEngine::with_clock(
            store.clone(),
            EngineConfig::default(),
            Arc::new(clock.clone()),
        );
        let mut lab = Self {
            env,
            admin,
            clock,
            store,
            probe,
            service,
            engine,
            writer,
            silence: OnceLock::new(),
            run,
            mirrors: Vec::new(),
            sequences: Vec::new(),
            prefixes: Vec::new(),
            forward,
            reverse,
            jobs: Vec::new(),
            setup,
            leases: Vec::new(),
        };
        lab.engine = lab.engine_on(&lab.service);
        for (m, server) in ["dhcp1", "dhcp2"]
            .into_iter()
            .take(if setup.paired { 2 } else { 1 })
            .enumerate()
        {
            let created = lab.create(server).await;
            lab.mirrors.push(created);
            lab.sequences.push(AtomicU64::new(0));
            debug_assert_eq!(lab.mirrors.len(), m + 1);
        }
        if setup.paired {
            let pair = tenko_migrate::mirror::MirrorPatch {
                partner: Some(Some(lab.mirrors[1].0)),
                ..tenko_migrate::mirror::MirrorPatch::default()
            };
            lab.service
                .update(&lab.admin, lab.mirrors[0].0, pair)
                .await
                .expect("paired");
        }
        lab.put_scopes(&run_ctx, forward).await;
        lab.leases = (setup.leases)(lab.clock.now());
        lab.serving().await;
        lab.write_run(&[]).await;
        lab
    }

    /// The window's jobs, one per scope, driven to step 4, with `odd` made of the last one.
    async fn start(&mut self, odd: Odd) {
        let starts: BTreeMap<MirrorId, u64> = (self.mirrors.iter().zip(&self.sequences))
            .map(|((id, _), seq)| (*id, seq.load(Ordering::SeqCst)))
            .collect();
        let mut jobs = Vec::new();
        for k in 0..self.setup.scopes {
            let last = k + 1 == self.setup.scopes;
            let params = Params {
                run: self.run,
                mirror: self.mirrors[0].0,
                scope: net(k).into(),
                starts: starts.clone(),
            };
            let silence = Duration::from_secs(3_600);
            let view = self.view().await;
            let mut spec = job::spec(
                view.as_ref(),
                &params,
                self.prefixes[usize::from(k)],
                silence,
            )
            .expect("spec");
            if let Some(secs) = self.setup.job_secs {
                spec.timeout = Duration::from_secs(secs);
            }
            if last && odd == Odd::OtherKind {
                spec = testing::spec(vec![testing::manual("jobs.test.reconfigure", None, None)]);
            }
            jobs.push(
                self.engine
                    .submit(spec, &self.cx())
                    .await
                    .expect("submitted"),
            );
        }
        self.jobs = jobs;
        self.write_run(&self.jobs.clone()).await;
        // Step 2 and 3 wait for a push after the start.
        self.serving().await;
        for (i, id) in self.jobs.iter().enumerate() {
            if odd == Odd::Queued && i + 1 == self.jobs.len() {
                continue;
            }
            let job = self.engine.drive_once(*id).await.expect("driven");
            assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
        }
        if odd == Odd::OtherRun {
            self.move_to_other_run().await;
        }
        if odd == Odd::Canceled {
            let last = *self.jobs.last().expect("a job");
            self.engine.cancel(last, &self.cx()).await.expect("cancel");
        }
    }

    /// An engine on the lab's store and clock with the takeover job's handlers over `service`.
    fn engine_on(&self, service: &Arc<MirrorService>) -> JobEngine {
        self.engine_over(self.store.clone(), service)
    }

    /// An engine on `store` and the lab's clock with the takeover job's handlers over
    /// `service`.
    fn engine_over(&self, store: Arc<dyn Store>, service: &Arc<MirrorService>) -> JobEngine {
        let mut engine =
            JobEngine::with_clock(store, EngineConfig::default(), Arc::new(self.clock.clone()));
        let held = Arc::clone(service);
        let steps = Arc::new(TakeoverSteps {
            writer: self.writer.clone(),
            newest: Arc::new(move |mirror, token| held.newest(mirror, token)),
            check: job::check_with(
                Arc::clone(service),
                self.store.clone(),
                Arc::new(|_, _| None),
                3_600,
                NodeId(1),
            ),
            poll: Duration::from_millis(10),
        });
        for handler in steps.handlers() {
            engine.register(handler);
        }
        engine.register(Arc::new(tenko_migrate::takeover::restore::RestoreStep {
            writer: self.writer.clone(),
        }));
        let revert = Arc::new(tenko_migrate::takeover::revert::RevertSteps {
            writer: self.writer.clone(),
            role: None,
            poll: Duration::from_millis(10),
        });
        for handler in revert.handlers() {
            engine.register(handler);
        }
        engine
    }

    /// A process restart: the mirror service's memory, the engine and the package's memory
    /// are new; the store stays.
    fn restart(&mut self) {
        self.service = Arc::new(
            MirrorService::new(self.store.clone(), Arc::clone(&self.env.service))
                .with_clock(Arc::new(Shared(self.clock.clone()))),
        );
        self.engine = self.engine_on(&self.service);
        self.silence = OnceLock::new();
    }

    fn silence_calls(&self) -> &Silence {
        self.silence.get_or_init(|| {
            Silence::new(
                self.engine.clone(),
                Arc::clone(&self.service),
                self.writer.clone(),
            )
        })
    }

    fn cx(&self) -> RequestCtx {
        self.admin.clone().at(self.clock.now())
    }

    async fn notice(&self) -> Result<Notice, CodedError> {
        self.silence_calls().notice(&self.cx(), self.run).await
    }

    async fn silence(&self) -> Result<(), CodedError> {
        self.silence_calls()
            .silence(&self.cx(), self.run, None)
            .await
    }

    fn later(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    async fn create(&self, server: &str) -> (MirrorId, RequestCtx) {
        let new = tenko_migrate::mirror::service::NewMirror {
            name: server.to_owned(),
            kind: tenko_core::ir::SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: Some(300),
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (item, _) = self.service.create(&self.admin, new).await.expect("mirror");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        (item.mirror.id, pusher)
    }

    async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::for_request(&self.admin);
        put(&mut batch);
        self.store.propose(batch).await.expect("written");
    }

    /// The scopes' prefixes in the default tenant and VRF, and Tenko's scopes as the prepare
    /// writes the setup's, their names in `forward`.
    async fn put_scopes(&mut self, by: &RequestCtx, forward: ZoneId) {
        let (tenant, vrf) = (TenantId::generate(), VrfId::generate());
        let stamp = Stamp::new(self.clock.now(), by.principal.clone());
        let mut rows = Vec::new();
        for source in self.source().dhcp.scopes {
            let id = PrefixId::generate();
            self.prefixes.push(id);
            let prefix = Prefix {
                id,
                vrf,
                cidr: source.cidr,
                role: PrefixRole::Network,
                status: Status::Active,
                vlan: None,
                site: None,
                alarm: None,
                alloc: AllocPolicy::Lowest,
                dns_reverse: None,
                meta: Meta::new(stamp.clone()),
            };
            let scope = prepared::scope(id, &source, Some(forward), &stamp);
            rows.push((prefix, scope, source));
        }
        for chunk in rows.chunks(64) {
            self.write(|batch| {
                let default = "default".to_owned();
                batch
                    .put_typed(&TENANT_NAMES, &default, &tenant)
                    .expect("tenant");
                batch
                    .put_typed(&VRF_NAMES, &(tenant, default), &vrf)
                    .expect("vrf");
                for (prefix, scope, source) in chunk {
                    batch
                        .put_typed(&PREFIXES, &prefix.id, prefix)
                        .expect("prefix");
                    batch
                        .put_typed(&PREFIX_CIDRS, &(vrf, prefix.cidr), &prefix.id)
                        .expect("index");
                    batch.put_typed(&SCOPES, &prefix.id, scope).expect("scope");
                    prepared::stage_ranges(batch, prefix.id, source, &stamp);
                }
            })
            .await;
        }
    }

    /// The run, its plan of the window's scopes and its window bound to each mirror's
    /// stored configuration, listing `jobs`.
    async fn write_run(&self, jobs: &[JobId]) {
        let mut plan: TakeoverPlan =
            serde_json::from_value(tenko_auth::testing::approval::plan()).expect("plan");
        plan.scopes = (0..self.setup.scopes).map(net).collect();
        // The zones the run flipped.
        plan.zones = vec![name(DOMAIN), name(REVERSE)];
        let mut window = Vec::new();
        let mut members = Vec::new();
        for (m, (id, _)) in self.mirrors.iter().enumerate() {
            let hash = self
                .service
                .snapshot(*id)
                .await
                .expect("stored")
                .hash
                .clone();
            window.push(WindowMirror { mirror: *id, hash });
            let server = format!("dhcp{}.{DOMAIN}", m + 1);
            members.push(RunMirror {
                server: server.parse().expect("fqdn"),
                mirror: *id,
            });
        }
        self.write_run_row(self.run, &plan, &members, &window, jobs)
            .await;
    }

    async fn write_run_row(
        &self,
        id: DelegationId,
        plan: &TakeoverPlan,
        members: &[RunMirror],
        window: &[WindowMirror],
        jobs: &[JobId],
    ) {
        let row = RunRow {
            id,
            domain: &name(DOMAIN),
            created_at: self.clock.now(),
            sittings: &[],
            mirrors: members,
            window: WindowRow {
                started_by: "admin",
                started_at: self.clock.now(),
                mirrors: window,
                jobs,
            },
        };
        let bytes = to_cbor(&row).expect("run row");
        self.write(|batch| {
            batch.put(RUNS.name().clone(), RUNS.key(&id), bytes);
            batch.put_typed(&RUN_PLANS, &id, plan).expect("plan");
        })
        .await;
    }

    /// The last job, waiting at step 4, made a job of another run with the same plan and
    /// window (step 1 checks the zones against its own run, so it ran as this run's).
    async fn move_to_other_run(&self) {
        let other = self.other_run().await;
        let id = *self.jobs.last().expect("a job");
        let view = self.view().await;
        let (mut record, _) = view.get_typed(&JOBS, &id).expect("read").expect("job");
        drop(view);
        for step in &mut record.spec.steps {
            let mut params: Params = from_cbor(&step.params.0).expect("params");
            params.run = other;
            step.params = HexBytes(to_cbor(&params).expect("params").to_vec());
        }
        self.write(|batch| {
            batch.put_typed(&JOBS, &id, &record).expect("job");
        })
        .await;
    }

    /// Another run with the same plan and window.
    async fn other_run(&self) -> DelegationId {
        let view = self.view().await;
        let (run, _) = view
            .get_typed(&RUNS, &self.run)
            .expect("read")
            .expect("run");
        let (plan, _) = view
            .get_typed(&RUN_PLANS, &self.run)
            .expect("read")
            .expect("plan");
        let window: RunWindow = run.window.expect("window");
        let other = DelegationId::generate();
        self.write_run_row(other, &plan, &run.mirrors, &window.mirrors, &[])
            .await;
        other
    }

    /// Windows' configuration, which every push holds: the window's scopes, changed by the
    /// setup, and no lease.
    fn source(&self) -> MirrorSnapshot {
        let mut snapshot = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
        let dhcp = &mut snapshot.dhcp;
        dhcp.server_options.clear();
        dhcp.policies.clear();
        dhcp.filters.clear();
        dhcp.failover.clear();
        dhcp.classes.clear();
        dhcp.superscopes.clear();
        let template = dhcp.scopes[0].clone();
        dhcp.scopes = (0..self.setup.scopes)
            .map(|k| tenko_core::ir::dhcp::IrScope {
                cidr: net(k).into(),
                lease_secs: Some(LONG),
                ranges: vec![IrRange {
                    first: addr(k, 100).into(),
                    last: addr(k, 199).into(),
                }],
                exclusions: Vec::new(),
                reservations: Vec::new(),
                options: Vec::new(),
                ..template.clone()
            })
            .collect();
        dhcp.leases.clear();
        snapshot.losses.entries.clear();
        (self.setup.config)(&mut snapshot.dhcp);
        snapshot
    }

    /// Mirror `m`'s push of Windows' configuration and `self.leases`, read at `taken_at`,
    /// with `bindings`, changed by `change`.
    fn snapshot(
        &self,
        m: usize,
        bindings: Option<Vec<IrBinding>>,
        taken_at: Timestamp,
        change: impl FnOnce(&mut MirrorSnapshot),
    ) -> Decoded {
        let mut snapshot = self.source();
        snapshot.dhcp.leases.clone_from(&self.leases);
        snapshot.dhcp.bindings = bindings;
        snapshot.sequence = self.sequences[m].fetch_add(1, Ordering::SeqCst) + 1;
        snapshot.taken_at = taken_at;
        snapshot.source.server = format!("dhcp{}.{DOMAIN}", m + 1);
        change(&mut snapshot);
        Decoded::of(snapshot).expect("decoded")
    }

    async fn push_with(
        &self,
        m: usize,
        bindings: Option<Vec<IrBinding>>,
        taken_at: Timestamp,
        change: impl FnOnce(&mut MirrorSnapshot),
    ) {
        let decoded = self.snapshot(m, bindings, taken_at, change);
        let (id, pusher) = &self.mirrors[m];
        (self.service.push(pusher, *id, decoded, ()).await).expect("accepted");
    }

    async fn push(&self, m: usize, bindings: Option<Vec<IrBinding>>) {
        self.push_with(m, bindings, self.clock.now(), |_| {}).await;
    }

    /// A push of every mirror while Windows serves: its interface bound.
    async fn serving(&self) {
        for m in 0..self.mirrors.len() {
            self.push(m, Some(vec![binding(m, true)])).await;
        }
    }

    /// One second later, a push of mirror `m` with its interface off.
    async fn quiet_one(&self, m: usize) {
        self.later(1);
        self.push(m, Some(vec![binding(m, false)])).await;
    }

    /// One second later, a quiet push of every mirror.
    async fn quiet(&self) {
        for m in 0..self.mirrors.len() {
            self.quiet_one(m).await;
        }
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn revision(&self) -> Revision {
        self.view().await.revision()
    }

    async fn job(&self, id: JobId) -> Job {
        self.engine.job(id).await.expect("job")
    }

    /// Each job's step-4 deadline.
    async fn deadlines(&self) -> Vec<Option<Timestamp>> {
        let mut deadlines = Vec::new();
        for id in &self.jobs {
            let job = self.job(*id).await;
            deadlines.push(match &job.steps[3].state {
                StepState::WaitingForManual { deadline, .. } => *deadline,
                _ => None,
            });
        }
        deadlines
    }

    async fn job_states(&self) -> Vec<JobState> {
        let mut states = Vec::new();
        for id in &self.jobs {
            states.push(self.job(*id).await.state);
        }
        states
    }

    /// Each job's takeover row, with its revision.
    async fn rows(&self) -> Vec<Option<(Row, Revision)>> {
        let view = self.view().await;
        (self.jobs.iter())
            .map(|job| {
                let key = TAKEOVERS.key(&TakeoverId::for_job(*job));
                let row = view.get(TAKEOVERS.name(), &key).expect("read")?;
                Some((from_cbor::<Row>(&row.value).expect("a row"), row.revision))
            })
            .collect()
    }

    async fn row_states(&self) -> Vec<Option<TakeoverState>> {
        (self.rows().await.into_iter())
            .map(|row| row.map(|(row, _)| row.state))
            .collect()
    }

    /// Each scope's `enabled` and `authoritative`, with the row's revision.
    async fn scopes(&self) -> Vec<(bool, Option<bool>, Revision)> {
        let view = self.view().await;
        (self.prefixes.iter())
            .map(|id| {
                let (scope, revision) = view.get_typed(&SCOPES, id).expect("read").expect("scope");
                (scope.enabled, scope.authoritative, revision)
            })
            .collect()
    }

    async fn audits(&self, action: &str) -> usize {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.action.as_str() == action)
            .count()
    }

    /// The records of `action` that failed with `migrate.takeover.no_final_push` for `reason`.
    async fn no_final_push_audits(&self, action: &str, reason: &str) -> usize {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| {
                record.draft.action.as_str() == action
                    && matches!(&record.draft.outcome,
                        AuditOutcome::Failed { code } if code == codes::TAKEOVER_NO_FINAL_PUSH)
                    && record
                        .draft
                        .details
                        .context
                        .get("reason")
                        .map(String::as_str)
                        == Some(reason)
            })
            .count()
    }

    async fn all_audits(&self) -> usize {
        let view = self.view().await;
        view.scan(AUDIT.name(), KeyRange::all(), usize::MAX, false)
            .expect("audit")
            .len()
    }

    /// Every row a silence call can write but the audit, as bytes.
    async fn written(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let tables = [
            TAKEOVERS.name().clone(),
            JOBS.name().clone(),
            SCOPES.name().clone(),
            LEASES.name().clone(),
            LEASES_BY_CLIENT.name().clone(),
            RRSETS.name().clone(),
            NAME_OWNERS.name().clone(),
            TAKEOVER_IMAGES.name().clone(),
        ];
        self.scan(&tables).await
    }

    /// The lease rows, client index, RRsets and owner rows without the zones' SOA, whose
    /// serial a rollback steps again.
    async fn data(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let tables = [
            LEASES.name().clone(),
            LEASES_BY_CLIENT.name().clone(),
            RRSETS.name().clone(),
            NAME_OWNERS.name().clone(),
            TAKEOVER_IMAGES.name().clone(),
        ];
        let soa = [
            RRSETS.key(&key(self.forward, &name(DOMAIN), Rtype::SOA)),
            RRSETS.key(&key(self.reverse, &name(REVERSE), Rtype::SOA)),
        ];
        (self.scan(&tables).await.into_iter())
            .filter(|(_, key, _)| !soa.iter().any(|soa| soa[..] == key[..]))
            .collect()
    }

    async fn scan(&self, tables: &[TableName]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let view = self.view().await;
        (tables.iter())
            .flat_map(|table| {
                (view
                    .scan(table, KeyRange::all(), usize::MAX, false)
                    .expect("scan"))
                .into_iter()
                .map(move |(key, row)| (table.to_string(), key.to_vec(), row.value.to_vec()))
            })
            .collect()
    }

    /// Every job waiting at step 4 without a cancel, every row `Silencing`, every scope off.
    async fn assert_pending(&self) {
        for id in &self.jobs {
            let job = self.job(*id).await;
            assert_eq!(job.state, JobState::Waiting, "{:?}", job.error);
            assert!(job.cancel_requested.is_none());
        }
        let states = self.row_states().await;
        assert!(
            states
                .iter()
                .all(|state| *state == Some(TakeoverState::Silencing)),
            "{states:?}"
        );
        assert!(self.scopes().await.iter().all(|(on, ..)| !on));
        assert_eq!(self.audits(SCOPE_TAKEOVER.as_str()).await, 0);
    }

    /// Every job, row and scope committed.
    async fn assert_committed(&self) {
        assert!(
            self.job_states()
                .await
                .iter()
                .all(|state| *state == JobState::Succeeded)
        );
        let states = self.row_states().await;
        assert!(
            states
                .iter()
                .all(|state| *state == Some(TakeoverState::Done)),
            "{states:?}"
        );
        for (on, authoritative, _) in self.scopes().await {
            assert_eq!((on, authoritative), (true, Some(false)));
        }
    }

    /// Every job rolled back or canceled, every row `RolledBack`, every scope off.
    async fn assert_rolled_back(&self, end: JobState) {
        assert!(self.job_states().await.iter().all(|state| *state == end));
        let states = self.row_states().await;
        assert!(
            states
                .iter()
                .all(|state| *state == Some(TakeoverState::RolledBack)),
            "{states:?}"
        );
        assert!(self.scopes().await.iter().all(|(on, ..)| !on));
    }

    async fn drive(&self) {
        for id in &self.jobs {
            self.engine.drive_once(*id).await.expect("driven");
        }
    }

    /// Windows' A, DHCID and PTR of `label` at `host` of scope 0, the DHCID of client
    /// `client`, as the flip left them.
    async fn windows(&self, host: u8, client: u8, label: &str) {
        let owner = name(&format!("{label}.{DOMAIN}"));
        let ptr = name(&format!("{host}.0.{REVERSE}"));
        let key = ClientKey {
            htype: 1,
            chaddr: HexBytes(mac(client).to_vec()),
            client_id: None,
        };
        let data = [
            (
                self.forward,
                owner.clone(),
                Rtype::A,
                RecordData::A {
                    address: addr(0, host),
                },
            ),
            (
                self.forward,
                owner.clone(),
                DHCID,
                RecordData::Unknown {
                    rtype: DHCID,
                    data: HexBytes(dhcid(&key, &owner)),
                },
            ),
            (
                self.reverse,
                ptr,
                Rtype::PTR,
                RecordData::Ptr { target: owner },
            ),
        ];
        let stamp = Stamp::new(self.clock.now(), Principal::system(SystemComponent::Dns));
        self.write(|batch| {
            for (zone, owner, rtype, data) in data {
                let set = RrSet {
                    zone,
                    scope: ScopeName::DEFAULT,
                    name: owner,
                    rtype,
                    ttl: 1_200,
                    rdata: vec![Rdata::from_data(&data)],
                    origin: Origin::Transfer,
                    key: None,
                    principal: None,
                    updated: stamp.clone(),
                };
                batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
                // As every zone write counts it: a release reads the count of `transfer` (5).
                batch.bump(CounterKey::with("dns.rrsets.added", &(zone, 5_u8)));
            }
        })
        .await;
    }
}

fn key(zone: ZoneId, owner: &DnsName, rtype: Rtype) -> RrSetKey {
    RrSetKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: owner.clone(),
        rtype,
    }
}

/// A primary zone at `apex`, created by the run's session.
async fn zone(zones: &ZoneService, by: &RequestCtx, apex: &str) -> ZoneId {
    let new = NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(
            name("tenko.corp.example.test"),
            name("hostmaster.example.test"),
        ),
        name_servers: vec![name("tenko.corp.example.test")],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    };
    zones.create(by, new).await.expect("zone").zone.id
}

// ---------------------------------------------------------------------------------------
// Line 1: the notice holds for the whole window or for nothing.

/// Rows 1-4: one wrong job among three refuses the notice for all, and nothing is written:
/// no row, no deadline.
#[tokio::test]
async fn one_wrong_job_refuses_the_notice_for_the_whole_window() {
    for odd in [Odd::Canceled, Odd::Queued, Odd::OtherKind, Odd::OtherRun] {
        let mut lab = Lab::prepare(Setup {
            scopes: 3,
            ..Setup::default()
        })
        .await;
        lab.start(odd).await;
        let before = lab.revision().await;
        let (code, status, _) = refusal(lab.notice().await);
        assert_eq!((code.as_str(), status), (STATE, 409), "{odd:?}");
        assert_eq!(lab.revision().await, before, "{odd:?}: nothing written");
        assert!(
            lab.row_states().await.iter().all(Option::is_none),
            "{odd:?}"
        );
    }
}

/// Row 5: while the node's clock guard holds the clock, the notice answers 503 and writes
/// nothing.
#[tokio::test]
async fn the_notice_waits_for_a_trusted_clock() {
    let lab = Lab::new(Setup::default()).await;
    let before = lab.revision().await;
    let held = tenko_core::clock::testing::hold_jump(3_600_000, lab.clock.now());
    let (code, status, _) = refusal(lab.notice().await);
    drop(held);
    assert_eq!((code.as_str(), status), (tenko_core::clock::HELD, 503));
    assert_eq!(lab.revision().await, before);
    assert_eq!(lab.deadlines().await, [None]);
}

/// Row 6: the notice runs step 1's clock probe again on the newest pushes.
#[tokio::test]
async fn the_notice_refuses_a_newest_push_read_off_tenkos_clock() {
    let lab = Lab::new(Setup::default()).await;
    let at = lab.clock.now();
    lab.later(61);
    lab.push_with(0, Some(vec![binding(0, true)]), at, |_| {})
        .await;
    let before = lab.revision().await;
    let (code, status, _) = refusal(lab.notice().await);
    assert_eq!((code.as_str(), status), (codes::TAKEOVER_CLOCK, 409));
    assert_eq!(lab.revision().await, before);
}

/// A reservation of `198.18.1.10` for client 1 in scope 1, which every push carries.
fn reserved(ir: &mut DhcpIr) {
    ir.scopes[1].reservations = vec![IrReservation {
        ip: addr(1, 10).into(),
        client: IrClientId {
            mac: Some(MacAddr::new(mac(1))),
            client_id: None,
        },
        name: None,
        source_name: None,
        description: None,
        bootp: false,
        options: Vec::new(),
        origin: SourceLocation::default(),
    }];
}

impl Lab {
    /// A person's reserved host with `eth0` of client `client`'s MAC address at `ip` of
    /// scope `k`, as IPAM stores one; with the address's id.
    async fn host_at(&self, k: u16, host: u8, client: u8) -> AddressId {
        let view = self.view().await;
        let default = "default".to_owned();
        let (tenant, _) = (view.get_typed(&TENANT_NAMES, &default).expect("read")).expect("tenant");
        let prefix = self.prefixes[usize::from(k)];
        let (row, _) = (view.get_typed(&PREFIXES, &prefix).expect("read")).expect("prefix");
        let meta = || Meta::new(Stamp::new(self.clock.now(), self.admin.principal.clone()));
        let owner = Host {
            id: HostId::generate(),
            tenant,
            name: HostName::new(&format!("h{client}")).expect("a name"),
            mode: AssignmentMode::Reserved,
            lock: false,
            site: None,
            decommissioned: None,
            meta: meta(),
        };
        let mac = MacAddr::new(mac(client));
        let interface = Interface {
            id: InterfaceId::generate(),
            host: owner.id,
            name: "eth0".to_owned(),
            mac: Some(mac),
            duid: None,
            client_id: None,
            windows_key: None,
            meta: meta(),
        };
        let address = Address {
            id: AddressId::generate(),
            vrf: row.vrf,
            ip: addr(k, host).into(),
            prefix,
            status: Status::Active,
            interface: Some(interface.id),
            dns_name: None,
            meta: meta(),
        };
        self.write(|batch| {
            let (h, i, a) = (owner.id, interface.id, address.id);
            batch.put_typed(&HOSTS, &h, &owner).expect("host");
            let name = (tenant, owner.name.clone());
            batch.put_typed(&HOST_NAMES, &name, &h).expect("index");
            batch.put_typed(&INTERFACES, &i, &interface).expect("eth0");
            batch
                .put_typed(&HOST_INTERFACES, &(h, i), &())
                .expect("index");
            batch
                .put_typed(&INTERFACE_MACS, &(mac, i), &())
                .expect("index");
            batch.put_typed(&ADDRESSES, &a, &address).expect("address");
            batch
                .put_typed(&ADDRESS_IPS, &(address.vrf, address.ip), &a)
                .expect("index");
            batch
                .put_typed(&INTERFACE_ADDRESSES, &(i, a), &())
                .expect("index");
        })
        .await;
        address.id
    }

    /// IPAM holds `host` of scope 0: reserved for client 9, or an address of no DHCP client.
    async fn hold(&self, host: u8, reserved: bool) {
        let id = self.host_at(0, host, 9).await;
        if reserved {
            return;
        }
        let view = self.view().await;
        let (address, _) = (view.get_typed(&ADDRESSES, &id).expect("read")).expect("address");
        let interface = address.interface.expect("eth0");
        let alone = Address {
            interface: None,
            ..address
        };
        self.write(|batch| {
            batch.put_typed(&ADDRESSES, &id, &alone).expect("address");
            batch.delete_typed(&INTERFACE_ADDRESSES, &(interface, id));
        })
        .await;
    }

    /// The address row `id` and its interface's index entry deleted, as IPAM deletes one.
    async fn delete_address(&self, id: AddressId) {
        let view = self.view().await;
        let (address, _) = (view.get_typed(&ADDRESSES, &id).expect("read")).expect("address");
        self.write(|batch| {
            batch.delete_typed(&ADDRESSES, &id);
            batch.delete_typed(&ADDRESS_IPS, &(address.vrf, address.ip));
            if let Some(interface) = address.interface {
                batch.delete_typed(&INTERFACE_ADDRESSES, &(interface, id));
            }
        })
        .await;
    }
}

/// Row 8: the notice runs the reservation rule of step 1 again per scope. Step 1 passed
/// with the person's row of the reservation; after it, a person gives the address to a host
/// of another client, so the reservation is a row to decide again: the notice is refused as
/// step 1 refuses it, nothing is written and every job still waits.
#[tokio::test]
async fn the_notice_reruns_the_reservation_rule() {
    let mut lab = Lab::prepare(Setup {
        scopes: 3,
        config: reserved,
        ..Setup::default()
    })
    .await;
    let written = lab.host_at(1, 10, 1).await;
    lab.start(Odd::None).await;
    lab.delete_address(written).await;
    lab.host_at(1, 10, 9).await;
    let before = lab.revision().await;
    let (code, status, params) = refusal(lab.notice().await);
    assert_eq!((code.as_str(), status), (codes::TAKEOVER_DIFF, 409));
    assert_eq!(params.get("item"), Some(&addr(1, 10).to_string()));
    assert_eq!(lab.revision().await, before, "nothing written");
    assert!(lab.row_states().await.iter().all(Option::is_none));
    assert!(
        lab.job_states()
            .await
            .iter()
            .all(|state| *state == JobState::Waiting)
    );
    assert_eq!(lab.deadlines().await, [None; 3]);
}

impl Lab {
    /// Tenko's server options.
    async fn server_options(&self, values: Vec<OptionValue>) {
        let owner = OptionOwner::Server;
        let updated = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let set = OptionSet {
            owner,
            values,
            updated,
        };
        self.write(|batch| {
            batch.put_typed(&OPTION_SETS, &owner, &set).expect("set");
        })
        .await;
    }

    async fn profile(&self, profile: Profile) {
        let view = self.view().await;
        let settings = view.get_typed(&tenko_auth::model::SETTINGS, &());
        let (mut settings, _) = settings.expect("read").expect("settings");
        settings.profile = profile;
        self.write(|batch| {
            batch
                .put_typed(&tenko_auth::model::SETTINGS, &(), &settings)
                .expect("settings");
        })
        .await;
    }

    /// The notice refused with `code`: its params, after a look that nothing was written and
    /// every job still waits.
    async fn unnoticed(&self, code: &str) -> BTreeMap<String, String> {
        let before = self.revision().await;
        let (found, status, params) = refusal(self.notice().await);
        assert_eq!((found.as_str(), status), (code, 409));
        assert_eq!(self.revision().await, before, "nothing written");
        assert!(self.row_states().await.iter().all(Option::is_none));
        let jobs = self.job_states().await;
        assert!(jobs.iter().all(|state| *state == JobState::Waiting));
        params
    }
}

/// Windows updates DNS for no scope of the window.
fn updates_off(dhcp: &mut DhcpIr) {
    for scope in &mut dhcp.scopes {
        let ddns = scope.ddns.as_mut();
        ddns.expect("the fixture's DNS settings").enabled = false;
    }
}

fn server_option(code: u16, value: &str) -> IrOption {
    IrOption {
        code,
        vendor_class: None,
        user_class: None,
        values: vec![value.to_owned()],
        origin: SourceLocation::default(),
    }
}

/// Row N3: the notice runs step 1's rule for the options and the filters again. Nothing holds
/// Tenko's server options during a window, so a person can take one away after step 1.
#[tokio::test]
async fn the_notice_reruns_the_rule_for_the_options() {
    let mut lab = Lab::prepare(Setup {
        scopes: 2,
        config: |dhcp| dhcp.server_options = vec![server_option(6, "192.0.2.53")],
        ..Setup::default()
    })
    .await;
    let given = vec![OptionValue::v4(6, vec![192, 0, 2, 53])];
    lab.server_options(given.clone()).await;
    lab.start(Odd::None).await;
    lab.server_options(Vec::new()).await;
    let params = lab.unnoticed(codes::TAKEOVER_DIFF).await;
    assert_eq!(params["item"], "server:6");
    lab.server_options(given).await;
    lab.notice().await.expect("noticed");
}

impl Lab {
    /// Tenko's scope `k` changed by `change`.
    async fn change_scope(&self, k: usize, change: impl FnOnce(&mut Scope)) {
        let prefix = self.prefixes[k];
        let view = self.view().await;
        let (mut row, _) = (view.get_typed(&SCOPES, &prefix).expect("read")).expect("scope");
        drop(view);
        change(&mut row);
        self.write(|batch| {
            batch.put_typed(&SCOPES, &prefix, &row).expect("scope");
        })
        .await;
    }

    /// The zone `id` changed by `change`.
    async fn change_zone(&self, id: ZoneId, change: impl FnOnce(&mut Zone)) {
        let view = self.view().await;
        let (mut row, _) = (view.get_typed(&ZONES, &id).expect("read")).expect("zone");
        drop(view);
        change(&mut row);
        self.write(|batch| {
            batch.put_typed(&ZONES, &id, &row).expect("zone");
        })
        .await;
    }
}

/// Row N4: the notice runs step 1's rule for the zones again. The profile decides for a zone
/// that says nothing, and changing it moves no zone's revision, which the notice compares.
/// Option 15 chooses the forward zone here; when that zone says it takes DHCP updates, the
/// reverse zone alone is refused.
#[tokio::test]
async fn the_notice_reruns_the_rule_for_the_zones() {
    for (forward, zone) in [(None, DOMAIN), (Some(true), REVERSE)] {
        let mut lab = Lab::prepare(Setup {
            scopes: 2,
            config: |dhcp| dhcp.server_options = vec![server_option(15, DOMAIN)],
            ..Setup::default()
        })
        .await;
        lab.server_options(vec![OptionValue::v4(15, DOMAIN.as_bytes().to_vec())])
            .await;
        for k in 0..2 {
            lab.change_scope(k, |scope| scope.ddns.forward_zone = None)
                .await;
        }
        lab.change_zone(lab.forward, |zone| zone.update.dhcp = forward)
            .await;
        lab.start(Odd::None).await;
        lab.profile(Profile::Standard).await;
        let params = lab.unnoticed(codes::TAKEOVER_ZONE).await;
        let refused = (params["zone"].as_str(), params["reason"].as_str());
        assert_eq!(refused, (zone, "no_dhcp_updates"));
        lab.profile(Profile::Home).await;
        lab.notice().await.expect("noticed");
    }
}

// ---------------------------------------------------------------------------------------
// Line 2: the rows, `restore`, and the second notice.

/// Row 9: one `Silencing` row per scope with the notice's time and the newest push's
/// bindings, and the answer says the same.
#[tokio::test]
async fn the_notice_writes_a_silencing_row_per_scope() {
    let lab = Lab::new(Setup {
        scopes: 3,
        ..Setup::default()
    })
    .await;
    let now = lab.clock.now();
    let notice = lab.notice().await.expect("noticed");
    let restore = BTreeMap::from([(lab.mirrors[0].0, vec![binding(0, true)])]);
    assert_eq!((notice.silencing_at, &notice.restore), (now, &restore));
    for row in lab.rows().await {
        let (row, _) = row.expect("a row per scope");
        assert_eq!(row.state, TakeoverState::Silencing);
        assert_eq!(row.silencing_at, Some(now));
        assert_eq!(row.restore, restore);
    }
}

/// Row 10: a pair's rows hold each mirror's own bindings.
#[tokio::test]
async fn the_notice_keeps_each_mirrors_own_bindings() {
    let lab = Lab::new(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    let notice = lab.notice().await.expect("noticed");
    let restore = BTreeMap::from([
        (lab.mirrors[0].0, vec![binding(0, true)]),
        (lab.mirrors[1].0, vec![binding(1, true)]),
    ]);
    assert_eq!(notice.restore, restore);
    let (row, _) = lab.rows().await.remove(0).expect("row");
    assert_eq!(row.restore, restore);
}

/// Rows 11-14: the newest push's bindings decide what the rollback can restore: none read
/// or an empty list is `unread`, no interface on is `quiet` (a notice after the bindings
/// went off), one on is accepted.
#[tokio::test]
async fn the_notice_refuses_a_restore_it_cannot_trust() {
    let cases: [(Option<Vec<IrBinding>>, Option<&str>); 5] = [
        (None, Some("unread")),
        (Some(Vec::new()), Some("unread")),
        (Some(vec![binding(0, false)]), Some("quiet")),
        (
            Some(vec![binding(0, false), binding(1, false)]),
            Some("quiet"),
        ),
        (Some(vec![binding(0, true), binding(1, false)]), None),
    ];
    for (bindings, refused) in cases {
        let lab = Lab::new(Setup::default()).await;
        lab.push(0, bindings.clone()).await;
        let before = lab.revision().await;
        let result = lab.notice().await;
        if let Some(why) = refused {
            assert_eq!(reason(result), no_final_push(why), "{bindings:?}");
            assert_eq!(lab.revision().await, before, "{bindings:?}");
        } else {
            let notice = result.expect("a bound interface");
            assert_eq!(notice.restore[&lab.mirrors[0].0], bindings.expect("list"));
        }
    }
}

/// Row 15: a second notice answers the stored values, not the newer push's, and writes
/// nothing.
#[tokio::test]
async fn a_second_notice_answers_the_stored_values_and_writes_nothing() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let first = lab.notice().await.expect("noticed");
    lab.later(5);
    lab.push(0, Some(vec![binding(0, true), binding(1, true)]))
        .await;
    let before = lab.revision().await;
    let second = lab.notice().await.expect("again");
    assert_eq!(second, first);
    assert_eq!(lab.revision().await, before);
}

/// Row 16: a second notice sets a deadline that is still missing, to the window's one, and
/// changes no row.
#[tokio::test]
async fn a_second_notice_sets_a_missing_deadline() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let first = lab.notice().await.expect("noticed");
    let view = lab.view().await;
    let (mut record, _) = view
        .get_typed(&JOBS, &lab.jobs[1])
        .expect("read")
        .expect("job");
    drop(view);
    if let StepState::WaitingForManual { deadline, .. } = &mut record.steps[3].state {
        *deadline = None;
    }
    lab.write(|batch| {
        batch.put_typed(&JOBS, &lab.jobs[1], &record).expect("job");
    })
    .await;
    let rows = lab.scan(&[TAKEOVERS.name().clone()]).await;
    lab.later(5);
    let second = lab.notice().await.expect("again");
    assert_eq!(second, first);
    assert_eq!(lab.deadlines().await, [Some(first.deadline); 2]);
    assert_eq!(lab.scan(&[TAKEOVERS.name().clone()]).await, rows);
}

// ---------------------------------------------------------------------------------------
// Line 3: the budget and the one deadline.

/// The cases of [`the_budget_follows_the_shortest_lease_any_server_can_grant`]: the scope
/// count, the configuration and the budget in seconds, or the refusal's reason.
type BudgetCase = (
    &'static str,
    u16,
    fn(&mut DhcpIr),
    Result<u64, Option<&'static str>>,
);

fn budget_cases() -> [BudgetCase; 14] {
    [
        ("eight days", 1, |_| {}, Ok(600)),
        (
            "1382 s",
            1,
            |ir| ir.scopes[0].lease_secs = Some(1_382),
            Ok(600),
        ),
        (
            "1380 s",
            1,
            |ir| ir.scopes[0].lease_secs = Some(1_380),
            Ok(600),
        ),
        (
            "1378 s",
            1,
            |ir| ir.scopes[0].lease_secs = Some(1_378),
            Ok(599),
        ),
        (
            "420 s",
            1,
            |ir| ir.scopes[0].lease_secs = Some(420),
            Ok(120),
        ),
        (
            "418 s",
            1,
            |ir| ir.scopes[0].lease_secs = Some(418),
            Err(None),
        ),
        (
            "scope policy",
            1,
            |ir| ir.policies = vec![policy(Some(net(0).into()), true, 1_000)],
            Ok(410),
        ),
        (
            "disabled policy",
            1,
            |ir| ir.policies = vec![policy(Some(net(0).into()), false, 1_000)],
            Ok(600),
        ),
        (
            "server policy",
            1,
            |ir| ir.policies = vec![policy(None, true, 1_000)],
            Ok(410),
        ),
        (
            "other scope's policy",
            1,
            |ir| ir.policies = vec![policy(Some(net(9).into()), true, 1_000)],
            Ok(600),
        ),
        (
            "failover MCLT",
            1,
            |ir| ir.failover = vec![failover(vec![net(0).into()], 1_000)],
            Ok(410),
        ),
        (
            "other failover",
            1,
            |ir| ir.failover = vec![failover(vec![net(9).into()], 1_000)],
            Ok(600),
        ),
        (
            "second scope",
            2,
            |ir| ir.scopes[1].lease_secs = Some(1_000),
            Ok(410),
        ),
        (
            "unknown own lease time",
            1,
            |ir| {
                ir.scopes[0].lease_secs = None;
                ir.policies = vec![policy(Some(net(0).into()), true, 1_000)];
            },
            Err(Some("unknown")),
        ),
    ]
}

/// Rows 17-28: budget = min(600, `L_min` / 2 - 30 - 60) over the scope's own lease time,
/// every enabled policy of the scope or of the server, and the MCLT of a failover relation
/// that lists the scope; below 120 s, or with the scope's own lease time unknown, refused.
#[tokio::test]
async fn the_budget_follows_the_shortest_lease_any_server_can_grant() {
    for (case, scopes, config, expected) in budget_cases() {
        let lab = Lab::new(Setup {
            scopes,
            config,
            ..Setup::default()
        })
        .await;
        let before = lab.revision().await;
        let now = lab.clock.now();
        let result = lab.notice().await;
        match expected {
            Ok(budget) => {
                let deadline = secs(now, budget);
                let notice = result.unwrap_or_else(|error| panic!("{case}: {error:?}"));
                assert_eq!(notice.deadline, deadline, "{case}");
                let all = vec![Some(deadline); usize::from(scopes)];
                assert_eq!(
                    lab.deadlines().await,
                    all,
                    "{case}: one deadline per window"
                );
            }
            Err(why) => {
                let (code, status, params) = refusal(result);
                assert_eq!(
                    (code.as_str(), status),
                    (codes::TAKEOVER_BUDGET, 409),
                    "{case}"
                );
                if let Some(why) = why {
                    assert_eq!(
                        params.get("reason").map(String::as_str),
                        Some(why),
                        "{case}"
                    );
                }
                assert_eq!(lab.revision().await, before, "{case}: nothing written");
            }
        }
    }
}

/// Rows 29-30: each job's own deadline must reach the window's; one second short is
/// `reason=job`.
#[tokio::test]
async fn a_job_deadline_short_of_the_budget_is_refused() {
    for (job_secs, accepted) in [(600, true), (599, false)] {
        let lab = Lab::new(Setup {
            job_secs: Some(job_secs),
            ..Setup::default()
        })
        .await;
        let before = lab.revision().await;
        let result = lab.notice().await;
        if accepted {
            result.expect("the job's deadline reaches the budget");
        } else {
            assert_eq!(
                reason(result),
                (codes::TAKEOVER_BUDGET.to_owned(), Some("job".to_owned()))
            );
            assert_eq!(lab.revision().await, before);
        }
    }
}

/// Row 31: the rows and the job records' deadlines are written in one batch: one store
/// revision.
#[tokio::test]
async fn the_deadline_is_written_in_the_batch_of_the_rows() {
    let lab = Lab::new(Setup {
        scopes: 3,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    let view = lab.view().await;
    let mut revisions: Vec<Revision> = (lab.rows().await.into_iter())
        .map(|row| row.expect("row").1)
        .collect();
    for id in &lab.jobs {
        revisions.push(view.get_typed(&JOBS, id).expect("read").expect("job").1);
    }
    revisions.dedup();
    assert_eq!(revisions.len(), 1, "{revisions:?}");
}

// ---------------------------------------------------------------------------------------
// Line 4: the evidence, absent leases and new skips.

/// The leases of [`evidence_refusals`]: two of scope 0 that Windows serves through the
/// whole test.
fn two_leases(t0: Timestamp) -> Vec<IrLease> {
    vec![
        lease(0, 120, 1, None, secs(t0, 3_600)),
        lease(0, 121, 2, None, secs(t0, 3_600)),
    ]
}

/// The pushes after the notice of each case of
/// [`silence_needs_two_quiet_pushes_that_grant_nothing`], given the start time.
type Pushes = fn(&mut Lab, Timestamp) -> Pin<Box<dyn Future<Output = ()> + '_>>;

/// The cases of [`silence_needs_two_quiet_pushes_that_grant_nothing`]: the pushes, the
/// reason and whether the refusal is audited.
fn evidence_cases() -> [(&'static str, Pushes, &'static str, bool); 8] {
    [
        (
            "one quiet push",
            |lab, _| Box::pin(lab.quiet_one(0)),
            "second",
            false,
        ),
        (
            "B bound",
            |lab, _| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    lab.later(1);
                    lab.push(0, Some(vec![binding(0, true)])).await;
                })
            },
            "bound",
            true,
        ),
        (
            "A bound",
            |lab, _| {
                Box::pin(async move {
                    lab.later(1);
                    lab.push(0, Some(vec![binding(0, true)])).await;
                    lab.quiet_one(0).await;
                })
            },
            "bound",
            true,
        ),
        (
            "B of another configuration",
            |lab, _| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    lab.later(1);
                    let at = lab.clock.now();
                    lab.push_with(0, Some(vec![binding(0, false)]), at, |snapshot| {
                        snapshot.dhcp.scopes[0].description = Some("changed".to_owned());
                    })
                    .await;
                })
            },
            "hash",
            false,
        ),
        (
            "B read 61 s off",
            |lab, _| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    let at = lab.clock.now();
                    lab.later(61);
                    lab.push_with(0, Some(vec![binding(0, false)]), at, |_| {})
                        .await;
                })
            },
            "stale",
            false,
        ),
        (
            "B with a new lease",
            |lab, t0| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    lab.leases.push(lease(0, 122, 3, None, secs(t0, 3_600)));
                    lab.quiet_one(0).await;
                })
            },
            "granted",
            true,
        ),
        (
            "B with an extended lease",
            |lab, t0| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    lab.leases[0].expires = Some(secs(t0, 7_200));
                    lab.quiet_one(0).await;
                })
            },
            "granted",
            true,
        ),
        (
            "B with another client at an address",
            |lab, _| {
                Box::pin(async move {
                    lab.quiet_one(0).await;
                    lab.leases[1].client.mac = Some(MacAddr::new(mac(9)));
                    lab.quiet_one(0).await;
                })
            },
            "granted",
            true,
        ),
    ]
}

/// Rows 32-39: A and B must be two quiet pushes after the notice, B newer, of the bound
/// configuration, read within 60 s of Tenko's clock, granting nothing; each failure is
/// refused with its reason, the jobs wait, and nothing is written (`granted` and `bound`
/// write one audit record).
#[tokio::test]
async fn silence_needs_two_quiet_pushes_that_grant_nothing() {
    for (case, pushes, why, audited) in evidence_cases() {
        let mut lab = Lab::new(Setup {
            leases: two_leases,
            ..Setup::default()
        })
        .await;
        let t0 = lab.clock.now();
        lab.notice().await.expect("noticed");
        let notices = lab.audits(TAKEOVER_NOTICE.as_str()).await;
        assert_eq!(notices, 1, "{case}: the notice is audited as a notice");
        pushes(&mut lab, t0).await;
        let (written, audits) = (lab.written().await, lab.all_audits().await);
        let (code, status, params) = refusal(lab.silence().await);
        assert_eq!(
            (code.as_str(), status),
            (codes::TAKEOVER_NO_FINAL_PUSH, 409),
            "{case}"
        );
        assert_eq!(
            params.get("reason").map(String::as_str),
            Some(why),
            "{case}"
        );
        assert_eq!(lab.written().await, written, "{case}: nothing written");
        assert_eq!(
            lab.all_audits().await,
            audits + usize::from(audited),
            "{case}"
        );
        assert_eq!(
            lab.no_final_push_audits(TAKEOVER_SILENCE.as_str(), why)
                .await,
            usize::from(audited),
            "{case}: the refusal is audited as the silence step's"
        );
        assert_eq!(
            lab.audits(TAKEOVER_NOTICE.as_str()).await,
            notices,
            "{case}"
        );
        lab.assert_pending().await;
    }
}

/// Row 40: a lease of A missing from B (it ended while off) and a lease B ends earlier
/// grant nothing.
#[tokio::test]
async fn an_ended_or_shortened_lease_is_no_grant() {
    let mut lab = Lab::new(Setup {
        leases: |t0| {
            vec![
                lease(0, 120, 1, None, secs(t0, 3_600)),
                lease(0, 121, 2, None, secs(t0, 30)),
            ]
        },
        ..Setup::default()
    })
    .await;
    let t0 = lab.clock.now();
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.leases.pop();
    lab.leases[0].expires = Some(secs(t0, 1_800));
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
}

/// Rows 41-42: a refused call is tried again with the next push; A and B are always the two
/// newest accepted pushes.
#[tokio::test]
async fn a_retry_slides_a_and_b_to_the_two_newest_pushes() {
    // A bound push after the notice, then two quiet ones.
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    lab.later(1);
    lab.push(0, Some(vec![binding(0, true)])).await;
    lab.quiet_one(0).await;
    assert_eq!(reason(lab.silence().await), no_final_push("bound"));
    lab.quiet_one(0).await;
    lab.silence()
        .await
        .expect("A and B slid past the bound push");
    lab.assert_committed().await;

    // One quiet push, then a second.
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    lab.quiet_one(0).await;
    assert_eq!(reason(lab.silence().await), no_final_push("second"));
    lab.quiet_one(0).await;
    lab.silence().await.expect("two quiet pushes");
    lab.assert_committed().await;
}

/// Row 43: each mirror of a pair needs its own two quiet pushes.
#[tokio::test]
async fn each_mirror_of_a_pair_needs_its_own_two_pushes() {
    let lab = Lab::new(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet_one(0).await;
    let before = lab.written().await;
    let (code, _, params) = refusal(lab.silence().await);
    assert_eq!(code, codes::TAKEOVER_NO_FINAL_PUSH);
    let mirror = lab.mirrors[1].0.to_string();
    assert_eq!(
        (
            params.get("reason").map(String::as_str),
            params.get("mirror")
        ),
        (Some("second"), Some(&mirror))
    );
    assert_eq!(lab.written().await, before);
    lab.assert_pending().await;
}

/// Rows 44-45: a lease step 3 adopted that A and B no longer hold must end within 60 s of
/// the call; ending later it is refused before any chunk.
#[tokio::test]
async fn an_absent_lease_must_end_within_sixty_seconds() {
    for (left, refused) in [(60, false), (61, true)] {
        let mut lab = Lab::new(Setup {
            leases: |t0| {
                vec![
                    lease(0, 120, 1, None, secs(t0, 3_600)),
                    lease(0, 121, 2, None, secs(t0, 300)),
                ]
            },
            ..Setup::default()
        })
        .await;
        let ends = lab.leases[1].expires.expect("ends");
        lab.notice().await.expect("noticed");
        lab.leases.pop();
        lab.quiet().await;
        lab.quiet().await;
        lab.clock
            .set(ends.checked_sub(Duration::from_secs(left)).expect("time"));
        let before = lab.revision().await;
        let result = lab.silence().await;
        if refused {
            let (code, status, _) = refusal(result);
            assert_eq!((code.as_str(), status), ("migrate.takeover.absent", 409));
            assert_eq!(lab.revision().await, before);
            lab.assert_pending().await;
        } else {
            result.expect("ends within 60 s");
            lab.assert_committed().await;
        }
    }
}

/// Rows 46-47: a skip in the delta that step 3 did not make (here at an address step 3 did
/// not see) is refused with the list and the jobs wait; the same skip made by step 3 is not
/// new.
#[tokio::test]
async fn a_new_skip_in_the_delta_is_refused() {
    for known in [false, true] {
        let mut lab = Lab::prepare(Setup::default()).await;
        // Windows' name `pc1` carries the DHCID of client 2; client 1 takes the lease.
        lab.windows(120, 2, "pc1").await;
        let t0 = lab.clock.now();
        let skipped = lease(0, 120, 1, Some("pc1"), secs(t0, 3_600));
        if known {
            lab.leases.push(skipped.clone());
            lab.serving().await;
        }
        lab.start(Odd::None).await;
        if !known {
            // Windows grants it after step 3, before the notice.
            lab.leases.push(skipped);
            lab.serving().await;
        }
        lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let result = lab.silence().await;
        if known {
            result.expect("the skip is step 3's");
            lab.assert_committed().await;
        } else {
            let (code, status, params) = refusal(result);
            assert_eq!((code.as_str(), status), ("migrate.takeover.skips", 409));
            // The skip is listed by its item: the lease's address or the name.
            let items = [addr(0, 120).to_string(), format!("pc1.{DOMAIN}")];
            let listed =
                (params.values()).any(|value| items.iter().any(|item| value.contains(item)));
            assert!(listed, "the list names the skip: {params:?}");
            lab.assert_pending().await;
        }
    }
}

/// Row 47b: IPAM holds an address that Windows' range has too, so Tenko leases it to nobody.
/// When Windows gives a client that address after step 3, nobody changed anything and a
/// refusal would mend nothing: the delta skips the lease and the window commits, the lease
/// counted in the answer and named in the audit, the commit's own too. The job's own row there still refuses, since
/// the address was given away after step 3; so does an address reserved for another client.
#[tokio::test]
async fn a_client_windows_put_at_an_address_of_ipam_does_not_stop_the_commit() {
    const HOST: u8 = 130;
    for (case, own, reserved) in [
        ("held all along", false, false),
        ("the job's own row", true, false),
        ("reserved for another client", false, true),
    ] {
        let mut lab = Lab::prepare(Setup::default()).await;
        let ends = secs(lab.clock.now(), 3_600);
        let client = lease(0, HOST, 1, None, ends);
        if own {
            lab.leases.push(client.clone());
            lab.serving().await;
        } else {
            lab.hold(HOST, reserved).await;
        }
        lab.start(Odd::None).await;
        if own {
            lab.hold(HOST, reserved).await;
        } else {
            lab.leases.push(client);
        }
        lab.serving().await;
        lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let result = lab.silence().await;
        let code = if reserved {
            "migrate.skip.reserved_other"
        } else {
            "migrate.skip.outside_pool"
        };
        let item = format!("{}={code}", addr(0, HOST));
        let skipped = lab.adopt_skips().await;
        assert_eq!(skipped.last(), Some(&item), "{case}: {skipped:?}");
        if own || reserved {
            let (code, status, params) = refusal(result);
            assert_eq!((code.as_str(), status), ("migrate.takeover.skips", 409));
            assert_eq!(params["items"], item, "{case}");
            lab.assert_pending().await;
            continue;
        }
        result.unwrap_or_else(|error| panic!("{case}: {error:?}"));
        lab.assert_committed().await;
        let view = lab.view().await;
        let row = view.scan_typed(&TAKEOVERS, KeyRange::all(), 10, false);
        let counts = row.expect("the takeover's row")[0].1.counts;
        assert_eq!((counts.leases_adopted, counts.leases_skipped), (0, 1));
        let rows = view.scan_typed(&LEASES, KeyRange::all(), 10, false);
        assert!(rows.expect("leases").is_empty(), "no row holds the address");
        let named = format!("1: {}", addr(0, HOST));
        assert_eq!(lab.skipped_new().await, [Some(named)]);
    }
}

/// Row 47c: the commit's own audit record holds the number of the new skips and the first 20
/// addresses, since the notice bounds the size of the commit; one that step 3 skipped is not
/// new, and without a new one the record does not speak of any.
#[tokio::test]
async fn the_commits_own_audit_counts_the_new_skips_and_names_the_first() {
    for new in [0, 21] {
        let mut lab = Lab::prepare(Setup::default()).await;
        let ends = secs(lab.clock.now(), 3_600);
        // Outside the scope's pool.
        lab.leases.push(lease(0, 200, 1, None, ends));
        lab.serving().await;
        lab.start(Odd::None).await;
        let hosts = 201..=200 + new;
        let after = hosts.clone().map(|host| lease(0, host, host, None, ends));
        lab.leases.extend(after);
        lab.serving().await;
        lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        lab.silence().await.expect("committed");
        lab.assert_committed().await;
        let first: Vec<String> = hosts
            .take(20)
            .map(|host| addr(0, host).to_string())
            .collect();
        let named = (new > 0).then(|| format!("{new}: {}", first.join(",")));
        assert_eq!(lab.skipped_new().await, [named]);
    }
}

/// Rows 48-49: `granted` is audited at most once per window and mirror; the memory of it
/// is gone after a restart, which also needs two new pushes.
#[tokio::test]
async fn a_granted_refusal_is_audited_once_until_a_restart() {
    let mut lab = Lab::new(Setup {
        leases: two_leases,
        ..Setup::default()
    })
    .await;
    let t0 = lab.clock.now();
    lab.notice().await.expect("noticed");
    lab.quiet_one(0).await;
    lab.leases.push(lease(0, 122, 3, None, secs(t0, 3_600)));
    lab.quiet_one(0).await;
    let audits = lab.all_audits().await;
    assert_eq!(reason(lab.silence().await), no_final_push("granted"));
    assert_eq!(lab.all_audits().await, audits + 1);
    assert_eq!(reason(lab.silence().await), no_final_push("granted"));
    assert_eq!(
        lab.all_audits().await,
        audits + 1,
        "once per window and mirror"
    );

    lab.restart();
    lab.quiet_one(0).await;
    lab.leases.push(lease(0, 123, 4, None, secs(t0, 3_600)));
    lab.quiet_one(0).await;
    assert_eq!(reason(lab.silence().await), no_final_push("granted"));
    assert_eq!(
        lab.all_audits().await,
        audits + 2,
        "again after the restart"
    );
}

/// Row 50: a push landing while the call runs its delta moves the newest away from B: the
/// call refuses `moved` before the commit and the jobs wait.
#[tokio::test]
async fn a_push_during_the_delta_is_refused_as_moved() {
    let mut lab = Lab::new(Setup::default()).await;
    let t0 = lab.clock.now();
    // A lease Windows granted after step 3, so the delta has a chunk to write.
    lab.leases.push(lease(0, 130, 5, None, secs(t0, 3_600)));
    lab.serving().await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    let decoded = lab.snapshot(0, Some(vec![binding(0, false)]), t0, |_| {});
    let (id, pusher) = lab.mirrors[0].clone();
    let service = Arc::clone(&lab.service);
    lab.probe.before_next(Box::pin(async move {
        service
            .push(&pusher, id, decoded, ())
            .await
            .expect("accepted");
    }));
    assert_eq!(reason(lab.silence().await), no_final_push("moved"));
    lab.assert_pending().await;
}

impl Lab {
    /// A DHCID of client `client` at `owner` in `zone`, and an A of `address` there when
    /// given, as Windows left them.
    async fn dhcid_at(&self, zone: ZoneId, owner: &str, client: u8, address: Option<Ipv4Addr>) {
        let owner = name(owner);
        let key = ClientKey {
            htype: 1,
            chaddr: HexBytes(mac(client).to_vec()),
            client_id: None,
        };
        let mut data = vec![(
            DHCID,
            RecordData::Unknown {
                rtype: DHCID,
                data: HexBytes(dhcid(&key, &owner)),
            },
        )];
        if let Some(address) = address {
            data.push((Rtype::A, RecordData::A { address }));
        }
        let stamp = Stamp::new(self.clock.now(), Principal::system(SystemComponent::Dns));
        self.write(|batch| {
            for (rtype, data) in data {
                let set = RrSet {
                    zone,
                    scope: ScopeName::DEFAULT,
                    name: owner.clone(),
                    rtype,
                    ttl: 1_200,
                    rdata: vec![Rdata::from_data(&data)],
                    origin: Origin::Transfer,
                    key: None,
                    principal: None,
                    updated: stamp.clone(),
                };
                batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
            }
        })
        .await;
    }

    /// What the chunks of the adoption audited as skipped (`item=code`), for a message.
    async fn adopt_skips(&self) -> Vec<String> {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.action.as_str() == "migrate.takeover.adopt")
            .filter_map(|(_, record, _)| record.draft.details.context.get("skipped").cloned())
            .collect()
    }

    /// What each commit of a window said of its new skips in its own audit record.
    async fn skipped_new(&self) -> Vec<Option<String>> {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .map(|(_, record, _)| record.draft)
            .filter(|draft| draft.action.as_str() == TAKEOVER_SILENCE.as_str())
            .map(|draft| draft.details.context.get("skipped_new").cloned())
            .collect()
    }
}

/// What happens to the address step 3 adopted (whose name step 3 skipped) before the notice,
/// in [`a_new_skipped_item_at_a_known_address_is_refused`]: Windows gives it to another client,
/// or IPAM does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reuse {
    /// Nothing changes: the delta skips the same name again.
    Same,
    /// Client 1 keeps the address, which IPAM now reserves for client 9: its adopted lease
    /// skips, since Tenko would refuse its renewal.
    Registered,
    /// Client 3 takes the address, which IPAM now reserves for client 9: its lease skips.
    Lease,
    /// Client 3 takes it named `pc3`, a name holding client 4's DHCID: its name skips.
    Name,
    /// Client 3 takes it named `pc3` (its own name); the address's PTR names `pc3` beside
    /// client 9's DHCID: its PTR skips.
    Ptr,
}

/// Review finding 1 (contract line 4, "a new skip in the delta"): a skip is new by its
/// ITEM, not by its address. Step 3 skipped only the forward name `pc1` at 198.18.0.120;
/// another client's lease, name or PTR skipped at that address is new and refused with the
/// item listed; the same name skipped again is not.
#[tokio::test]
async fn a_new_skipped_item_at_a_known_address_is_refused() {
    let host = 120;
    for reuse in [
        Reuse::Same,
        Reuse::Registered,
        Reuse::Lease,
        Reuse::Name,
        Reuse::Ptr,
    ] {
        let mut lab = Lab::prepare(Setup {
            leases: named_lease,
            ..Setup::default()
        })
        .await;
        // `pc1` carries client 2's DHCID: step 3 adopts client 1's lease and skips the name.
        lab.windows(host, 2, "pc1").await;
        lab.start(Odd::None).await;
        let t0 = lab.clock.now();
        let ends = secs(t0, 3_600);
        let ptr = format!("{host}.0.{REVERSE}");
        let pc3 = format!("pc3.{DOMAIN}");
        let item = match reuse {
            Reuse::Same => None,
            Reuse::Registered => {
                lab.host_at(0, host, 9).await;
                Some(addr(0, host).to_string())
            }
            Reuse::Lease => {
                lab.host_at(0, host, 9).await;
                lab.leases = vec![lease(0, host, 3, None, ends)];
                Some(addr(0, host).to_string())
            }
            Reuse::Name => {
                lab.dhcid_at(lab.forward, &pc3, 4, Some(addr(0, host)))
                    .await;
                lab.leases = vec![lease(0, host, 3, Some("pc3"), ends)];
                Some(pc3.clone())
            }
            Reuse::Ptr => {
                lab.dhcid_at(lab.forward, &pc3, 3, Some(addr(0, host)))
                    .await;
                // Windows' PTR of the address names `pc3`, with client 9's DHCID beside it.
                let set = RrSet {
                    zone: lab.reverse,
                    scope: ScopeName::DEFAULT,
                    name: name(&ptr),
                    rtype: Rtype::PTR,
                    ttl: 1_200,
                    rdata: vec![Rdata::from_data(&RecordData::Ptr { target: name(&pc3) })],
                    origin: Origin::Transfer,
                    key: None,
                    principal: None,
                    updated: Stamp::new(lab.clock.now(), Principal::system(SystemComponent::Dns)),
                };
                lab.write(|batch| {
                    batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
                })
                .await;
                lab.dhcid_at(lab.reverse, &ptr, 9, None).await;
                lab.leases = vec![lease(0, host, 3, Some("pc3"), ends)];
                Some(ptr.clone())
            }
        };
        lab.serving().await;
        lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let result = lab.silence().await;
        let Some(item) = item else {
            result.expect("the same item skipped again is not new");
            lab.assert_committed().await;
            continue;
        };
        let skips = lab.adopt_skips().await;
        let (code, status, params) = match result {
            Ok(()) => panic!("{reuse:?}: committed; the adoption skipped {skips:?}"),
            Err(error) => (error.code.to_string(), error.status, error.params),
        };
        assert_eq!(
            (code.as_str(), status),
            (codes::TAKEOVER_SKIPS, 409),
            "{reuse:?}"
        );
        let listed = params.values().any(|value| value.contains(item.as_str()));
        assert!(listed, "{reuse:?}: {item} in {params:?}");
        lab.assert_pending().await;
    }
}

/// A lease of client 1 at `host` that Windows grants after step 3, named `pc1` when `named`
/// (a name carrying client 2's DHCID, which the delta skips); with the data before the jobs.
async fn granted_after_step_3(host: u8, named: bool) -> (Lab, Vec<(String, Vec<u8>, Vec<u8>)>) {
    let mut lab = Lab::prepare(Setup::default()).await;
    if named {
        lab.windows(host, 2, "pc1").await;
    }
    let before = lab.data().await;
    lab.start(Odd::None).await;
    let t0 = lab.clock.now();
    lab.leases
        .push(lease(0, host, 1, Some("pc1"), secs(t0, 3_600)));
    lab.serving().await;
    (lab, before)
}

/// Review finding 3 (contract line 6, "lease rows and RRsets as before"): a refusal after
/// the delta's chunks landed (`skips`, `moved`) leaves them to the rollback, which restores
/// the data from before the job at the deadline, also across a restart between the refusal
/// and the deadline.
#[tokio::test]
async fn the_rollback_restores_what_the_delta_wrote() {
    for (refusal_code, restart) in [
        ("skips", false),
        ("skips", true),
        ("moved", false),
        ("moved", true),
    ] {
        let (mut lab, before) = granted_after_step_3(140, refusal_code == "skips").await;
        let notice = lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let images = lab.scan(&[TAKEOVER_IMAGES.name().clone()]).await.len();
        if refusal_code == "moved" {
            let decoded = lab.snapshot(0, Some(vec![binding(0, false)]), lab.clock.now(), |_| {});
            let (id, pusher) = lab.mirrors[0].clone();
            let service = Arc::clone(&lab.service);
            lab.probe.before_next(Box::pin(async move {
                service
                    .push(&pusher, id, decoded, ())
                    .await
                    .expect("accepted");
            }));
            assert_eq!(reason(lab.silence().await), no_final_push("moved"));
        } else {
            let (code, ..) = refusal(lab.silence().await);
            assert_eq!(code, codes::TAKEOVER_SKIPS);
        }
        let landed = lab.scan(&[TAKEOVER_IMAGES.name().clone()]).await.len();
        assert!(landed > images, "{refusal_code}: the delta's chunks landed");
        if restart {
            lab.restart();
        }
        lab.clock.set(secs(notice.deadline, 1));
        lab.drive().await;
        lab.assert_rolled_back(JobState::RolledBack).await;
        assert_eq!(
            lab.data().await,
            before,
            "{refusal_code}, restart {restart}"
        );
    }
}

/// Review finding 2 (contract line 1): a cancel that commits between the notice's read of
/// the jobs and its write refuses the notice on its retry, and nothing of the notice is
/// written.
#[tokio::test]
async fn a_cancel_during_the_notice_refuses_it() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    // The notice's engine writes through the probe, which lets the cancel in first.
    let engine = JobEngine::with_clock(
        Arc::clone(&lab.probe) as Arc<dyn Store>,
        EngineConfig::default(),
        Arc::new(lab.clock.clone()),
    );
    let silence = Silence::new(engine, Arc::clone(&lab.service), lab.writer.clone());
    let (canceler, cx, id) = (lab.engine.clone(), lab.cx(), lab.jobs[1]);
    lab.probe.before_next(Box::pin(async move {
        canceler.cancel(id, &cx).await.expect("cancel");
    }));
    let (code, status, _) = refusal(silence.notice(&lab.cx(), lab.run).await);
    assert_eq!((code.as_str(), status), (STATE, 409));
    assert!(lab.row_states().await.iter().all(Option::is_none));
    assert_eq!(lab.deadlines().await, [None; 2]);
}

/// Review finding 6 (contract line 4, "all bindings off"): an interface `restore` holds as
/// bound that B does not list is not proven off: `bound`. Listing it off passes.
#[tokio::test]
async fn an_interface_missing_from_b_is_not_proven_off() {
    let other = IrBinding {
        address: IpAddr::from([192, 0, 2, 99]),
        bound: false,
    };
    for listed in [false, true] {
        let lab = Lab::new(Setup::default()).await;
        lab.notice().await.expect("noticed");
        let quiet = if listed {
            vec![binding(0, false), other]
        } else {
            vec![other]
        };
        for _ in 0..2 {
            lab.later(1);
            lab.push(0, Some(quiet.clone())).await;
        }
        let result = lab.silence().await;
        if listed {
            result.expect("every restored interface off");
            lab.assert_committed().await;
        } else {
            assert_eq!(reason(result), no_final_push("bound"));
            lab.assert_pending().await;
        }
    }
}

/// The `bound` refusal for an interface B leaves out names it (`address`), so the person sees
/// which interface is not proven off.
#[tokio::test]
async fn the_interface_missing_from_b_is_named() {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    let other = IrBinding {
        address: IpAddr::from([192, 0, 2, 99]),
        bound: false,
    };
    for _ in 0..2 {
        lab.later(1);
        lab.push(0, Some(vec![other])).await;
    }
    let (code, _, params) = refusal(lab.silence().await);
    assert_eq!(
        (code, params.get("reason"), params.get("address")),
        (
            codes::TAKEOVER_NO_FINAL_PUSH.to_owned(),
            Some(&"bound".to_owned()),
            Some(&binding(0, true).address.to_string())
        ),
        "{params:?}"
    );
    lab.assert_pending().await;
}

/// The items step 3 skipped are kept in its output, which the commit writes with the job's
/// record. A guard: a window's worst case, every address of both mirrors' bounds
/// (2 x `MAX_LEASES`) with its lease, a 253-octet name and its PTR owner skipped, encodes
/// within three quarters of one batch, leaving a quarter for the commit's other writes (the
/// scopes' rows, records and audits).
#[test]
fn the_skipped_items_of_the_largest_window_fit_one_batch() {
    let items = 2 * tenko_core::ir::mirror::MAX_LEASES;
    let label = |i: usize| format!("h{i:060}");
    let skipped = (0..items)
        .flat_map(|i| {
            let [_, _, c, d] = u32::try_from(i).expect("small").to_be_bytes();
            // 61 + 1 + 61 + 1 + 61 + 1 + 59 + 1 + 7 = 253 octets.
            let name = format!(
                "{}.{}.{}.{}.example",
                label(i),
                label(i),
                label(i),
                &label(i)[..59]
            );
            assert_eq!(name.len(), 253);
            [
                format!("198.18.{c}.{d}"),
                name,
                format!("{d}.{c}.18.198.in-addr.arpa"),
            ]
        })
        .collect();
    let output = job::Adopted {
        skipped,
        ..job::Adopted::default()
    };
    let encoded = to_cbor(&output).expect("cbor");
    let batch = tenko_store::CoalescerConfig::default().max_batch_bytes;
    println!(
        "{} skipped items: {} octets of {batch}",
        3 * items,
        encoded.len()
    );
    assert!(
        encoded.len() <= batch / 4 * 3,
        "{} octets of {batch}",
        encoded.len()
    );
}

/// Review finding 7: the largest window with full scopes, 256 x 254 leases; the silence
/// call is timed and must stay under 60 s on the machine that runs it. A measurement: not
/// in the normal suite; whoever changes the silence step runs it by name in a release build
/// (`cargo test --release -p tenko-migrate --test takeover_silence
/// the_largest_window_silences_within_its_budget -- --ignored --nocapture`).
#[tokio::test]
#[ignore = "a measurement of the largest window; runner: crates/tenko-migrate/tests/takeover_silence.rs"]
async fn the_largest_window_silences_within_its_budget() {
    let lab = Lab::new(Setup {
        scopes: 256,
        config: |ir| {
            for scope in &mut ir.scopes {
                let IpNet::V4(net) = scope.cidr else { continue };
                let [a, b, c, _] = net.network().octets();
                scope.ranges = vec![IrRange {
                    first: Ipv4Addr::new(a, b, c, 1).into(),
                    last: Ipv4Addr::new(a, b, c, 254).into(),
                }];
            }
        },
        leases: |t0| {
            (0..256)
                .flat_map(|k| (1..=254).map(move |host| (k, host)))
                .map(|(k, host)| lease(k, host, host, None, secs(t0, 3_600)))
                .collect()
        },
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    let started = std::time::Instant::now();
    lab.silence().await.expect("committed");
    let took = started.elapsed();
    println!("silence of 256 x 254 leases took {took:?}");
    lab.assert_committed().await;
    assert!(took < Duration::from_secs(60), "{took:?}");
}

// ---------------------------------------------------------------------------------------
// Line 5: the commit.

/// Row 51: the commit enables every scope, not authoritative, ends every row `Done` and
/// every job succeeded, audits each scope once, all in one batch.
#[tokio::test]
async fn the_commit_is_one_batch() {
    let lab = Lab::new(Setup {
        scopes: 3,
        leases: two_leases,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
    assert_eq!(lab.audits(SCOPE_TAKEOVER.as_str()).await, 3);
    let view = lab.view().await;
    let mut revisions: Vec<Revision> = lab.scopes().await.iter().map(|(.., rev)| *rev).collect();
    revisions.extend(lab.rows().await.into_iter().map(|row| row.expect("row").1));
    for id in &lab.jobs {
        revisions.push(view.get_typed(&JOBS, id).expect("read").expect("job").1);
    }
    revisions.dedup();
    assert_eq!(revisions.len(), 1, "{revisions:?}");
}

/// Row 52: a commit that cannot land for one scope lands for none: every job waits, every
/// row stays `Silencing`, every scope stays off.
#[tokio::test]
async fn a_commit_failing_in_the_middle_leaves_everything_pending() {
    let lab = Lab::new(Setup {
        scopes: 3,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    // Someone writes the middle scope's row after step 1 read it.
    let view = lab.view().await;
    let row = view
        .get(SCOPES.name(), &SCOPES.key(&lab.prefixes[1]))
        .expect("read")
        .expect("scope");
    drop(view);
    lab.write(|batch| {
        batch.put(
            SCOPES.name().clone(),
            SCOPES.key(&lab.prefixes[1]),
            Bytes::from(row.value.to_vec()),
        );
    })
    .await;
    // The commit's precondition on the scope row fails: `migrate.takeover.state`,
    // `reason=changed` (contract line 5 names no code; this is the call's state refusal).
    assert_eq!(
        reason(lab.silence().await),
        (STATE.to_owned(), Some("changed".to_owned()))
    );
    lab.assert_pending().await;
}

/// Row 53: the call again after the commit answers success and writes nothing.
#[tokio::test]
async fn a_commit_called_again_writes_nothing() {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    let before = lab.revision().await;
    lab.silence().await.expect("already done");
    assert_eq!(lab.revision().await, before);
}

/// Row 54: the silence call before any notice is refused and writes nothing.
#[tokio::test]
async fn silence_before_the_notice_is_refused() {
    let lab = Lab::new(Setup::default()).await;
    lab.quiet().await;
    lab.quiet().await;
    let before = lab.revision().await;
    let (code, status, _) = refusal(lab.silence().await);
    assert_eq!((code.as_str(), status), (STATE, 409));
    assert_eq!(lab.revision().await, before);
}

/// The notice is written, then the node's role stops, then the silence call: refused with the
/// node's reason, nothing written, and the refusal says how the source answers again if the
/// role does not come back before the deadline. Once the role runs again the call commits.
#[tokio::test]
async fn a_role_stopped_after_the_notice_refuses_the_silence_call() {
    let lab = Lab::new(Setup {
        gated: true,
        ..Setup::default()
    })
    .await;
    let notice = lab.notice().await.expect("noticed");
    lab.quiet_one(0).await;
    lab.quiet_one(0).await;
    ROLE_OFF.store(true, Ordering::SeqCst);
    let before = lab.revision().await;
    let error = lab.silence().await.expect_err("refused");
    assert_eq!(
        (error.code.as_ref(), error.status),
        (codes::TAKEOVER_RUNNING, 409)
    );
    assert_eq!(error.params.get("reason").map(String::as_str), Some("role"));
    assert!(
        error.detail.contains(&notice.deadline.to_string()),
        "{}",
        error.detail
    );
    assert!(
        error.detail.contains("turn their bindings on again"),
        "{}",
        error.detail
    );
    assert_eq!(lab.revision().await, before, "nothing written");
    ROLE_OFF.store(false, Ordering::SeqCst);
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
}

/// Row 55: the largest window, 256 scopes, commits in one batch under the store's bound.
#[tokio::test]
async fn the_largest_window_commits() {
    let lab = Lab::new(Setup {
        scopes: 256,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("within the batch bound");
    lab.assert_committed().await;
    assert_eq!(lab.audits(SCOPE_TAKEOVER.as_str()).await, 256);
}

// ---------------------------------------------------------------------------------------
// Line 6: the rollback at the deadline, the held clock, the cancel, the race, the restart
// and the stored format.

/// The leases of the rollback tests: one with Windows' own names, which step 3 converts.
fn named_lease(t0: Timestamp) -> Vec<IrLease> {
    vec![lease(0, 120, 1, Some("pc1"), secs(t0, 3_600))]
}

/// A window whose step 3 adopted a named lease, with the data before the jobs.
async fn adopted() -> (Lab, Vec<(String, Vec<u8>, Vec<u8>)>) {
    let mut lab = Lab::prepare(Setup {
        leases: named_lease,
        ..Setup::default()
    })
    .await;
    lab.windows(120, 1, "pc1").await;
    let before = lab.data().await;
    lab.start(Odd::None).await;
    assert_ne!(lab.data().await, before, "setup: step 3 adopted");
    (lab, before)
}

/// Row 56: past the deadline every job rolls back: lease rows and RRsets as before the
/// job, rows `RolledBack`, scopes off.
#[tokio::test]
async fn past_the_deadline_every_job_rolls_back() {
    let (lab, before) = adopted().await;
    let notice = lab.notice().await.expect("noticed");
    lab.clock.set(secs(notice.deadline, 1));
    lab.drive().await;
    lab.assert_rolled_back(JobState::RolledBack).await;
    assert_eq!(lab.data().await, before);
}

/// Row 57: the deadline does not pass while the clock guard holds the clock.
#[tokio::test]
async fn the_deadline_waits_for_a_trusted_clock() {
    let (lab, before) = adopted().await;
    let notice = lab.notice().await.expect("noticed");
    lab.clock.set(secs(notice.deadline, 1));
    let held = tenko_core::clock::testing::hold_jump(3_600_000, notice.silencing_at);
    lab.drive().await;
    assert_eq!(lab.job_states().await, [JobState::Waiting]);
    assert_eq!(lab.row_states().await, [Some(TakeoverState::Silencing)]);
    drop(held);
    lab.drive().await;
    lab.assert_rolled_back(JobState::RolledBack).await;
    assert_eq!(lab.data().await, before);
}

/// Row 58: the script's cancel at the budget's end needs no trusted clock and rolls back.
#[tokio::test]
async fn a_cancel_rolls_back_without_a_trusted_clock() {
    let (lab, before) = adopted().await;
    lab.notice().await.expect("noticed");
    lab.later(600);
    let held = tenko_core::clock::testing::hold_jump(3_600_000, lab.clock.now());
    for id in &lab.jobs {
        lab.engine.cancel(*id, &lab.cx()).await.expect("cancel");
    }
    lab.drive().await;
    drop(held);
    lab.assert_rolled_back(JobState::Canceled).await;
    assert_eq!(lab.data().await, before);
}

/// Row 59: a commit racing the deadline: either every job commits or every job rolls back,
/// never a mix.
#[tokio::test]
async fn a_commit_racing_the_deadline_never_mixes() {
    for offset in [-1_i64, 0, 1] {
        let lab = Lab::new(Setup {
            scopes: 3,
            leases: two_leases,
            ..Setup::default()
        })
        .await;
        let notice = lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let at = match offset {
            -1 => notice.deadline.checked_sub(Duration::from_secs(1)),
            0 => Some(notice.deadline),
            _ => notice.deadline.checked_add(Duration::from_secs(1)),
        };
        let (committed, ()) = tokio::join!(lab.silence(), async {
            lab.clock.set(at.expect("time"));
            lab.drive().await;
        });
        lab.drive().await;
        let states = lab.row_states().await;
        let done = states
            .iter()
            .all(|state| *state == Some(TakeoverState::Done));
        let back = states
            .iter()
            .all(|state| *state == Some(TakeoverState::RolledBack));
        assert!(done ^ back, "offset {offset}: {states:?}");
        assert_eq!(committed.is_ok(), done, "offset {offset}");
        if done {
            lab.assert_committed().await;
        } else {
            lab.assert_rolled_back(JobState::RolledBack).await;
        }
    }
}

/// Row 60: a restart between the notice and the commit keeps the deadline and needs two
/// pushes after it.
#[tokio::test]
async fn a_restart_keeps_the_deadline_and_needs_two_new_pushes() {
    let mut lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let notice = lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.restart();
    assert_eq!(lab.deadlines().await, [Some(notice.deadline); 2]);
    lab.quiet().await;
    assert_eq!(reason(lab.silence().await), no_final_push("second"));
    lab.quiet().await;
    lab.silence().await.expect("two pushes after the restart");
    lab.assert_committed().await;
}

/// Row 61: the row the notice writes decodes, and the binary before the package (a frozen
/// copy of its `Takeover`) reads the new bytes.
#[tokio::test]
async fn an_older_binary_reads_the_new_takeover_row() {
    let lab = Lab::new(Setup::default()).await;
    let notice = lab.notice().await.expect("noticed");
    let view = lab.view().await;
    let id = TakeoverId::for_job(lab.jobs[0]);
    let raw = view
        .get(TAKEOVERS.name(), &TAKEOVERS.key(&id))
        .expect("read")
        .expect("row");
    view.get_typed(&TAKEOVERS, &id)
        .expect("the new binary decodes it");
    let old: OldTakeover = from_cbor(&raw.value).expect("the old binary decodes it");
    assert_eq!(
        (old.id, old.job, old.state),
        (id, lab.jobs[0], TakeoverState::Silencing)
    );
    assert_eq!(old.silencing_at, Some(notice.silencing_at));
}

// ---------------------------------------------------------------------------------------
// Package P0: the notice refuses a window whose commit the store would refuse for its size.

/// What the count adds per scope for the commit's other writes (`COMMIT_HEADROOM`).
const COMMIT_HEADROOM: usize = 8_192;
/// The note at its largest and its context key (`NOTE_TERM`).
const NOTE_TERM: usize = tenko_jobs::MAX_NOTE_BYTES + 64;
/// The store's error for a batch above its limit.
const TOO_LARGE: &str = "sys.store.batch_too_large";

/// The exact terms of the count as the notice reads them, summed over the window's jobs: B,
/// the job records; C, the scope rows; D, one precondition per zone step 1 found; E, the
/// targets each job audit names.
#[derive(Debug, Default)]
struct Terms {
    jobs: usize,
    scopes: usize,
    zones: usize,
    targets: usize,
}

impl Terms {
    fn read(view: &dyn ReadView, jobs: &[JobId]) -> Self {
        let mut terms = Self::default();
        for id in jobs {
            let key = JOBS.key(id);
            let raw = (view.get(JOBS.name(), &key).expect("read")).expect("a job");
            terms.jobs += JOBS.name().as_str().len() + key.len() + raw.value.len();
            let job: Job = from_cbor(&raw.value).expect("a job");
            let found = checked_of(&job);
            let key = SCOPES.key(&found.scope);
            let scope = (view.get(SCOPES.name(), &key).expect("read")).expect("a scope");
            terms.scopes += SCOPES.name().as_str().len() + key.len() + scope.value.len();
            let zones =
                (found.forward.iter().map(|(zone, ..)| *zone)).chain(found.reverse.keys().copied());
            terms.zones += zones
                .map(|zone| ZONES.name().as_str().len() + ZONES.key(&zone).len() + 8)
                .sum::<usize>();
            terms.targets += to_cbor(&job.spec.targets).expect("cbor").len();
        }
        terms
    }
}

/// Step 1's output of `job`.
fn checked_of(job: &Job) -> Checked {
    let output = job.steps[0].output.as_ref().expect("step 1's output");
    from_cbor(&output.0).expect("step 1's output")
}

/// Step 3's output of `job`.
fn adopted_of(job: &Job) -> Adopted {
    let output = job.steps[2].output.as_ref().expect("step 3's output");
    from_cbor(&output.0).expect("step 3's output")
}

/// The takeover row puts of `batch` and their preconditions, as the store counts them (A's
/// rows, without the notice's audit or the mirror rows).
fn takeover_rows(batch: &WriteBatch) -> usize {
    rows_of(batch, &[TAKEOVERS.name()])
}

/// The puts of `batch` in `tables` and their preconditions, as the store counts them.
fn rows_of(batch: &WriteBatch, tables: &[&TableName]) -> usize {
    let puts = (batch.mutations.iter())
        .map(|mutation| match mutation {
            Mutation::Put {
                table: at,
                key,
                value,
            } if tables.contains(&at) => at.as_str().len() + key.len() + value.len(),
            _ => 0,
        })
        .sum::<usize>();
    let expected = (batch.preconditions.iter())
        .map(|precondition| match precondition {
            Precondition::Version { table: at, key, .. } if tables.contains(&at) => {
                at.as_str().len() + key.len() + 8
            }
            _ => 0,
        })
        .sum::<usize>();
    puts + expected
}

/// Param `key` of `error` as a number.
#[track_caller]
fn number(error: &CodedError, key: &str) -> usize {
    let value = (error.params.get(key)).unwrap_or_else(|| panic!("no {key}: {error:?}"));
    value.parse().unwrap_or_else(|_| panic!("{key}={value}"))
}

/// The size a refusal for the commit's size states (row Z2), after its code, reason, limit
/// and scope count are checked.
#[track_caller]
fn counted(result: Result<Notice, CodedError>, limit: usize, scopes: usize) -> usize {
    sized(
        &result.expect_err("refused for the commit's size"),
        limit,
        scopes,
    )
}

/// [`counted`] of a refusal already taken.
#[track_caller]
fn sized(error: &CodedError, limit: usize, scopes: usize) -> usize {
    assert_eq!(
        (
            error.code.as_ref(),
            error.status,
            error.params.get("reason").map(String::as_str)
        ),
        (codes::TAKEOVER_BUDGET, 409, Some("size")),
        "{error:?}"
    );
    assert_eq!(
        (number(error, "limit"), number(error, "scopes")),
        (limit, scopes)
    );
    let size = number(error, "size");
    assert!(size > limit, "{error:?}");
    size
}

/// `count` IPv6 interface bindings, every one on.
fn v6(count: usize) -> Vec<IrBinding> {
    (0..count)
        .map(|i| IrBinding {
            address: IpAddr::from([
                0x2001_u16,
                0xdb8,
                0,
                0,
                0,
                0,
                1,
                u16::try_from(i).expect("few"),
            ]),
            bound: true,
        })
        .collect()
}

/// `leases` skipped leases of scope `k`, three items each as step 3 keeps them: the
/// address, a name of `name_len` octets and the PTR owner.
fn skipped(k: usize, leases: usize, name_len: usize) -> Vec<String> {
    let domain = ".example.test";
    (0..leases)
        .flat_map(|i| {
            let [_, _, c, d] = u32::try_from(i).expect("few").to_be_bytes();
            let label = format!("h{k:03}x{i:05}");
            let name = format!("{label:-<width$}{domain}", width = name_len - domain.len());
            [
                format!("198.19.{c}.{d}"),
                name,
                format!("{d}.{c}.19.198.in-addr.arpa"),
            ]
        })
        .collect()
}

impl Lab {
    /// The package's calls over an engine on `meter`, with the takeover job's handlers.
    fn metered(&self, meter: &Arc<Probe>) -> Silence {
        let engine = self.engine_over(Arc::clone(meter) as Arc<dyn Store>, &self.service);
        Silence::new(engine, Arc::clone(&self.service), self.writer.clone())
    }

    /// The run's session at its widest: a user with the longest strength name and the run's
    /// delegation, from an IPv6 address.
    fn session(&self) -> RequestCtx {
        RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::PasswordTotp,
            delegation: Some(self.run),
        })
        .with_source_ip(IpAddr::from([0x2001_u16, 0xdb8, 0, 0, 0, 0, 0, 0x53]))
    }

    /// One second later, a push of every mirror with `bindings`.
    async fn push_all(&self, bindings: &[IrBinding]) {
        self.later(1);
        for m in 0..self.mirrors.len() {
            self.push(m, Some(bindings.to_vec())).await;
        }
    }

    /// Job `k`'s record with its spec and step 1's and step 3's outputs changed by `change`,
    /// written directly (fabricated: the outputs of a larger window).
    async fn reshape(&self, k: usize, change: impl FnOnce(&mut Job, &mut Checked, &mut Adopted)) {
        let view = self.view().await;
        let (mut record, _) = (view.get_typed(&JOBS, &self.jobs[k]).expect("read")).expect("job");
        drop(view);
        let (mut found, mut kept) = (checked_of(&record), adopted_of(&record));
        change(&mut record, &mut found, &mut kept);
        record.steps[0].output = Some(HexBytes(to_cbor(&found).expect("cbor").to_vec()));
        record.steps[2].output = Some(HexBytes(to_cbor(&kept).expect("cbor").to_vec()));
        self.write(|batch| {
            batch.put_typed(&JOBS, &self.jobs[k], &record).expect("job");
        })
        .await;
    }

    /// The row a case names: scope 1's, scope 1's takeover row, the forward or the reverse
    /// zone's.
    fn named(&self, what: &str) -> (TableName, Bytes) {
        match what {
            "scope" => (SCOPES.name().clone(), SCOPES.key(&self.prefixes[1])),
            "takeover" => (
                TAKEOVERS.name().clone(),
                TAKEOVERS.key(&TakeoverId::for_job(self.jobs[1])),
            ),
            "forward" => (ZONES.name().clone(), ZONES.key(&self.forward)),
            _ => (ZONES.name().clone(), ZONES.key(&self.reverse)),
        }
    }

    /// The row `what` names written again unchanged: the same bytes at a new revision.
    async fn touch(&self, what: &str) {
        let (table, key) = self.named(what);
        let view = self.view().await;
        let row = (view.get(&table, &key).expect("read")).unwrap_or_else(|| panic!("{what}"));
        drop(view);
        self.write(|batch| {
            batch.put(table, key, Bytes::from(row.value.to_vec()));
        })
        .await;
    }

    /// The row `what` names written again unchanged, as [`Lab::touch`] writes it, before
    /// `probe`'s next proposal.
    async fn touch_before_next(&self, probe: &Probe, what: &str) {
        let (table, key) = self.named(what);
        let view = self.view().await;
        let row = (view.get(&table, &key).expect("read")).unwrap_or_else(|| panic!("{what}"));
        drop(view);
        let (store, admin) = (Arc::clone(&self.store), self.admin.clone());
        probe.before_next(Box::pin(async move {
            let mut batch = WriteBatch::for_request(&admin);
            batch.put(table, key, Bytes::from(row.value.to_vec()));
            store.propose(batch).await.expect("written");
        }));
    }
}

/// Row Z1 (green on today's notice; a guard): the count only reads. An accepted notice
/// proposes one batch, its own, and no other write.
#[tokio::test]
async fn z1_the_count_adds_no_batch_to_the_notice() {
    let lab = Lab::new(Setup {
        scopes: 3,
        ..Setup::default()
    })
    .await;
    let meter = Probe::over(&lab.store);
    let calls = lab.metered(&meter);
    calls.notice(&lab.cx(), lab.run).await.expect("noticed");
    let batches = meter.batches();
    assert_eq!(batches.len(), 1, "one batch");
    assert!(
        (batches[0].audit.iter()).any(|draft| draft.action.as_str() == TAKEOVER_NOTICE.as_str()),
        "the notice's own batch"
    );
}

/// Row Z2: a count above the store's limit refuses the notice with the size, the limit, the
/// scope count and the three large parts, each exact; the size is their sum with the scope
/// rows, the headroom of each scope and the note's term. Nothing is written and nothing is
/// proposed, so Windows still answers. The bindings' part is the accepted notice's takeover
/// and mirror rows and its audit: the scope and zone revisions its batch expects are counted
/// in the zones and the headroom, not again.
#[tokio::test]
async fn z2_a_commit_above_the_limit_refuses_the_notice_with_its_size_and_parts() {
    let lab = Lab::new(Setup {
        scopes: 2,
        paired: true,
        ..Setup::default()
    })
    .await;
    let meter = Probe::over(&lab.store);
    let calls = lab.metered(&meter);
    let terms = Terms::read(lab.view().await.as_ref(), &lab.jobs);
    let before = (lab.revision().await, lab.all_audits().await);
    meter.report(1);
    let error = (calls.notice(&lab.cx(), lab.run).await).expect_err("refused for its size");
    let size = sized(&error, 1, 2);
    let (bindings, jobs, zones) = (
        number(&error, "bindings"),
        number(&error, "jobs"),
        number(&error, "zones"),
    );
    assert_eq!(jobs, terms.jobs, "B, the job records");
    assert_eq!(zones, terms.zones + terms.targets, "D + E, the zones");
    assert_eq!(
        size,
        bindings + jobs + terms.scopes + zones + 2 * COMMIT_HEADROOM + NOTE_TERM,
        "A + B + C + D + E + n x headroom + the note"
    );
    let detail = format!(
        "the commit of this window would need up to {size} bytes in one write and the store \
         takes at most 1. A window takes every scope of its servers, so it cannot be made \
         smaller. The largest parts: the servers' interface bindings stored with each scope \
         ({bindings} B), the job records with their skipped items ({jobs} B), the zones \
         ({zones} B). Reduce those (fewer interface bindings on the DHCP servers, fewer \
         skipped items), or this release cannot take over this window."
    );
    assert_eq!(error.detail, detail);
    assert_eq!((lab.revision().await, lab.all_audits().await), before);
    assert!(meter.batches().is_empty(), "nothing proposed");
    assert!(lab.row_states().await.iter().all(Option::is_none));
    assert_eq!(lab.deadlines().await, [None; 2]);
    meter.report(CoalescerConfig::default().max_batch_bytes);
    calls.notice(&lab.cx(), lab.run).await.expect("noticed");
    let notice = meter.with_audit(TAKEOVER_NOTICE.as_str());
    assert!(
        takeover_rows(&notice) <= bindings && bindings <= notice.payload_size(),
        "A = {bindings} B against rows {} B and the batch {} B",
        takeover_rows(&notice),
        notice.payload_size()
    );
    let audit = (notice.audit.iter())
        .find(|draft| draft.action.as_str() == TAKEOVER_NOTICE.as_str())
        .expect("the notice's audit");
    let own = rows_of(&notice, &[TAKEOVERS.name(), MIRRORS.name()])
        + to_cbor(&[audit]).expect("cbor").len();
    assert_eq!(bindings, own, "A without the step-1 revisions it expects");
}

/// Row Z3: a count at the limit itself lets the notice go on as before the count; one byte
/// under the count it is Z2's refusal, with the same size.
#[tokio::test]
async fn z3_a_count_at_the_limit_lets_the_notice_go_on() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let meter = Probe::over(&lab.store);
    let calls = lab.metered(&meter);
    meter.report(1);
    let size = counted(calls.notice(&lab.cx(), lab.run).await, 1, 2);
    meter.report(size - 1);
    let again = counted(calls.notice(&lab.cx(), lab.run).await, size - 1, 2);
    assert_eq!(again, size, "the count does not depend on the limit");
    assert!(lab.row_states().await.iter().all(Option::is_none));
    meter.report(size);
    calls
        .notice(&lab.cx(), lab.run)
        .await
        .expect("at the limit");
    assert_eq!(lab.row_states().await, [Some(TakeoverState::Silencing); 2]);
}

/// Row Z4, the measured case: 256 scopes of a failover pair, a notice of about 16.6 MB that
/// the store accepted and a commit of about 16.9 MB that it refused after Windows went
/// silent. The contract names 642 IPv6 interface bindings per mirror; this test's bindings
/// encode shorter, and 642 of them give a notice of 13,998,532 B and a commit of
/// 14,282,455 B, which fits. 771 per mirror give the measured sizes on the base of the
/// package (notice 16,638,916 B accepted, commit 16,922,839 B refused). Under the memory
/// store's own limit the notice now refuses the window for its size and writes nothing.
#[tokio::test]
async fn z4_the_measured_window_is_refused_at_the_notice() {
    let lab = Lab::new(Setup {
        scopes: 256,
        paired: true,
        ..Setup::default()
    })
    .await;
    lab.push_all(&v6(771)).await;
    let before = lab.revision().await;
    let limit = CoalescerConfig::default().max_batch_bytes;
    let size = counted(lab.notice().await, limit, 256);
    println!("the measured window: count {size} B against {limit} B");
    assert_eq!(lab.revision().await, before, "nothing written");
}

/// Row Z5's method on `lab`'s window, every mirror's newest push with `on`: the count from a
/// refusal at 1 B, the refusal one byte under it and the notice at it; then the commit, with
/// the largest note, timestamps with nine fraction digits and the widest session, under a
/// store that refuses above the count. The commit's real size is at most the count, and what
/// the count leaves to the headroom is at most half of it per scope.
async fn measured(lab: &Lab, on: &[IrBinding]) {
    lab.clock.advance(Duration::from_nanos(123_456_789));
    lab.push_all(on).await;
    let meter = Probe::over(&lab.store);
    let calls = lab.metered(&meter);
    let session = lab.session();
    let now = || session.clone().at(lab.clock.now());
    let n = lab.jobs.len();
    let terms = Terms::read(lab.view().await.as_ref(), &lab.jobs);
    meter.report(1);
    let size = counted(calls.notice(&now(), lab.run).await, 1, n);
    meter.report(size - 1);
    let above = counted(calls.notice(&now(), lab.run).await, size - 1, n);
    assert_eq!(above, size, "one byte under the count");
    meter.report(size);
    calls.notice(&now(), lab.run).await.expect("at the count");
    let rows = takeover_rows(&meter.with_audit(TAKEOVER_NOTICE.as_str()));
    let off: Vec<IrBinding> = (on.iter())
        .map(|binding| IrBinding {
            address: binding.address,
            bound: false,
        })
        .collect();
    lab.push_all(&off).await;
    lab.push_all(&off).await;
    meter.enforce();
    let note = "n".repeat(tenko_jobs::MAX_NOTE_BYTES);
    (calls.silence(&now(), lab.run, Some(&note)).await).expect("the commit within the count");
    lab.assert_committed().await;
    let real = meter.with_audit(SCOPE_TAKEOVER.as_str()).payload_size();
    let known = rows + terms.jobs + terms.scopes + terms.zones + terms.targets + NOTE_TERM;
    let rest = real.saturating_sub(known);
    println!(
        "{n} scopes: count {size} B, commit {real} B, rest {rest} B ({} B per scope)",
        rest / n
    );
    assert!(
        real <= size,
        "the commit ({real} B) above the count ({size} B)"
    );
    assert!(
        rest <= n * COMMIT_HEADROOM / 2,
        "rest {rest} B over {n} scopes above half the headroom"
    );
}

/// Row Z5, window (a): 64 scopes of a pair, two bindings, 512 skipped leases of three items
/// with 40-octet names (fabricated in step 3's outputs).
#[tokio::test]
async fn z5_the_count_holds_the_commit_of_64_scopes_of_a_pair() {
    let lab = Lab::new(Setup {
        scopes: 64,
        paired: true,
        ..Setup::default()
    })
    .await;
    for k in 0..lab.jobs.len() {
        let items = skipped(k, 8, 40);
        lab.reshape(k, |_, _, kept| kept.skipped.extend(items))
            .await;
    }
    measured(&lab, &[binding(0, true), binding(1, true)]).await;
}

/// Row Z5, window (b): 16 scopes with 16 reverse zones each and 2,000 skipped leases of
/// three items each (the zones created, step 1's and step 3's outputs and the targets
/// fabricated). The scopes are the lab's /24s, not /20s: a network's encoded length does not
/// depend on its prefix length.
#[tokio::test]
async fn z5_the_count_holds_the_commit_of_scopes_with_many_zones_and_skips() {
    let lab = Lab::new(Setup {
        scopes: 16,
        ..Setup::default()
    })
    .await;
    let zones = ZoneService::with_direct_jobs(lab.store.clone(), None, ZoneConfig::default());
    for k in 0..lab.jobs.len() {
        let mut reverse = BTreeMap::new();
        for j in 0..16 {
            let apex = format!("{}.19.198.in-addr.arpa", k * 16 + j);
            let id = zone(&zones, &lab.cx(), &apex).await;
            let view = lab.view().await;
            let row = (view.get(ZONES.name(), &ZONES.key(&id)).expect("read")).expect("zone");
            reverse.insert(id, row.revision);
        }
        let items = skipped(k, 2_000, 40);
        lab.reshape(k, |record, found, kept| {
            (record.spec.targets).extend(reverse.keys().map(|id| ObjectRef::from(*id)));
            found.reverse.extend(reverse);
            kept.skipped.extend(items);
        })
        .await;
    }
    measured(&lab, &[binding(0, true)]).await;
}

/// Row Z5, window (c): one scope, no forward zone, one binding. DNS updates are off on both
/// sides, so step 1 stores no forward zone and the notice agrees with it.
#[tokio::test]
async fn z5_the_count_holds_the_commit_of_one_scope_without_a_forward_zone() {
    let lab = Lab::new(Setup {
        config: updates_off,
        ..Setup::default()
    })
    .await;
    let forward = ObjectRef::from(lab.forward);
    lab.reshape(0, |record, found, _| {
        found.forward = None;
        record.spec.targets.retain(|target| *target != forward);
    })
    .await;
    measured(&lab, &[binding(0, true)]).await;
}

/// Row Z5, window (d) (review 2 of P0): four scopes of a pair with 700 IPv6 interface
/// bindings on each mirror, so that a write of the commit that grows with the bindings is
/// larger than the headroom.
#[tokio::test]
async fn z5_the_count_holds_the_commit_of_scopes_with_many_bindings() {
    let lab = Lab::new(Setup {
        scopes: 4,
        paired: true,
        ..Setup::default()
    })
    .await;
    measured(&lab, &v6(700)).await;
}

/// Row Z6: the commit holds one success audit `migrate.takeover.silence` naming the window's
/// scopes, with the note as its context `note`; without a note, the same audit without it.
#[tokio::test]
async fn z6_the_commit_audits_the_silence_with_its_note() {
    for note in [Some("the source servers are switched off"), None] {
        let lab = Lab::new(Setup {
            scopes: 2,
            ..Setup::default()
        })
        .await;
        let meter = Probe::over(&lab.store);
        let calls = lab.metered(&meter);
        calls.notice(&lab.cx(), lab.run).await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        calls
            .silence(&lab.cx(), lab.run, note)
            .await
            .expect("committed");
        let commit = meter.with_audit(SCOPE_TAKEOVER.as_str());
        let audits: Vec<_> = (commit.audit.iter())
            .filter(|draft| draft.action.as_str() == TAKEOVER_SILENCE.as_str())
            .collect();
        assert_eq!(audits.len(), 1, "{note:?}: {:?}", commit.audit);
        assert!(
            matches!(audits[0].outcome, AuditOutcome::Success),
            "{note:?}"
        );
        assert_eq!(
            audits[0].details.context.get("note").map(String::as_str),
            note
        );
        assert_eq!(audits[0].objects.len(), 2, "{note:?}: the window's scopes");
    }
}

/// Row Z7 (green on today's notice; a guard): a second notice while every row is
/// `silencing` is not counted again: with the limit at 1 B it answers the stored values and
/// proposes nothing.
#[tokio::test]
async fn z7_a_second_notice_is_not_counted_again() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let meter = Probe::over(&lab.store);
    let calls = lab.metered(&meter);
    let first = calls.notice(&lab.cx(), lab.run).await.expect("noticed");
    meter.report(1);
    lab.later(5);
    let proposed = meter.batches().len();
    let second = (calls.notice(&lab.cx(), lab.run).await).expect("the stored values");
    assert_eq!(second, first);
    assert_eq!(meter.batches().len(), proposed, "nothing proposed");
}

/// Row Z8 (green on today's commit; a guard): a write between the notice and the commit of a
/// window scope row or a zone row step 1 found refuses the commit on its precondition, so no
/// such growth reaches a committed batch.
#[tokio::test]
async fn z8_a_scope_or_zone_row_written_after_the_notice_refuses_the_commit() {
    for what in ["scope", "forward", "reverse"] {
        written_after_the_notice(what).await;
    }
}

impl Lab {
    /// Scope 1's takeover row as the store holds it.
    async fn takeover_row(&self) -> Takeover {
        let id = TakeoverId::for_job(self.jobs[1]);
        let view = self.view().await;
        let (row, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("a row");
        row
    }

    /// Scope 1's takeover row changed by `change` and written back, or deleted when `change`
    /// answers false.
    async fn write_takeover(&self, change: impl FnOnce(&mut Takeover) -> bool) {
        let id = TakeoverId::for_job(self.jobs[1]);
        let mut row = self.takeover_row().await;
        let keep = change(&mut row);
        self.write(|batch| {
            if keep {
                batch.put_typed(&TAKEOVERS, &id, &row).expect("row");
            } else {
                batch.delete_typed(&TAKEOVERS, &id);
            }
        })
        .await;
    }
}

/// Row Z8, the takeover row (a): a write of a window's takeover row after the notice that
/// leaves it `silencing` is no hazard. The silence call reads the row itself, requires its
/// state and expects that revision in the commit, so the commit goes through and the done row
/// builds on the newest row: a field the commit does not set (`sequence`) keeps the value that
/// write gave it.
#[tokio::test]
async fn z8_a_takeover_row_still_silencing_after_the_notice_commits_on_its_newest_value() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.write_takeover(|row| {
        row.sequence = 4_711;
        true
    })
    .await;
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
    let row = lab.takeover_row().await;
    assert_eq!((row.state, row.sequence), (TakeoverState::Done, 4_711));
}

/// Row Z8, the takeover row (b): a row moved out of `silencing` (here `reverted`) or deleted
/// after the notice refuses the commit as a window not where the call needs it
/// (`migrate.takeover.state`, `state=not_silencing`), and nothing is written.
#[tokio::test]
async fn z8_a_takeover_row_moved_or_deleted_after_the_notice_refuses_the_commit() {
    for deleted in [false, true] {
        let lab = Lab::new(Setup {
            scopes: 2,
            ..Setup::default()
        })
        .await;
        lab.notice().await.expect("noticed");
        lab.write_takeover(|row| {
            row.state = TakeoverState::Reverted;
            !deleted
        })
        .await;
        lab.quiet().await;
        lab.quiet().await;
        let before = lab.revision().await;
        let (code, status, params) = refusal(lab.silence().await);
        assert_eq!(
            (
                code.as_str(),
                status,
                params.get("state").map(String::as_str)
            ),
            (STATE, 409, Some("not_silencing")),
            "deleted {deleted}: {params:?}"
        );
        assert_eq!(lab.revision().await, before, "deleted {deleted}");
        assert_eq!(lab.audits(SCOPE_TAKEOVER.as_str()).await, 0);
        assert!(
            lab.job_states()
                .await
                .iter()
                .all(|state| *state == JobState::Waiting)
        );
    }
}

/// Row Z8, the takeover row (c): a write of the row between the silence call's own read and
/// its commit (the engine's store lets it in before its first proposal) refuses the commit
/// on the revision it read: `reason=changed`, everything pending.
#[tokio::test]
async fn z8_a_takeover_row_written_inside_the_silence_call_refuses_the_commit() {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    let probe = Probe::over(&lab.store);
    let calls = lab.metered(&probe);
    lab.touch_before_next(&probe, "takeover").await;
    assert_eq!(
        reason(calls.silence(&lab.cx(), lab.run, None).await),
        (STATE.to_owned(), Some("changed".to_owned()))
    );
    lab.assert_pending().await;
}

/// Row Z8, the takeover row (d): a row grown after the notice past the store's limit, still
/// `silencing`, is in the commit's own batch, so the store refuses the commit for its size.
#[tokio::test]
async fn z8_a_takeover_row_grown_past_the_limit_refuses_the_commit_for_its_size() {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    let id = TakeoverId::for_job(lab.jobs[0]);
    let view = lab.view().await;
    let (mut row, _) = (view.get_typed(&TAKEOVERS, &id).expect("read")).expect("a row");
    drop(view);
    // Under a mirror the window does not bind, so the evidence does not read it.
    row.restore.insert(MirrorId::generate(), v6(20_000));
    lab.write(|batch| {
        batch.put_typed(&TAKEOVERS, &id, &row).expect("row");
    })
    .await;
    lab.quiet().await;
    lab.quiet().await;
    let meter = Probe::over(&lab.store);
    meter.report(256 * 1024);
    meter.enforce();
    let calls = lab.metered(&meter);
    let (code, status, _) = refusal(calls.silence(&lab.cx(), lab.run, None).await);
    assert_eq!((code.as_str(), status), (TOO_LARGE, 413));
    lab.assert_pending().await;
}

/// Z8's case `what`: the row it names written after the notice, then the silence call. The
/// refusal names that row as the notice's does.
async fn written_after_the_notice(what: &str) {
    let lab = Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.touch(what).await;
    let error = (lab.silence().await)
        .err()
        .unwrap_or_else(|| panic!("{what}: committed"));
    let (key, name) = changed_name(what);
    assert_eq!(
        (
            error.code.as_ref(),
            error.params.get("reason").map(String::as_str),
            error.params.get(key)
        ),
        (STATE, Some("changed"), Some(&name)),
        "{what}: {error:?}"
    );
    lab.assert_pending().await;
}

/// Row Z8 (green on today's commit; a guard), the size first: a scope row grown after the
/// notice past the store's limit refuses the commit for its size, which the store checks
/// before the batch's preconditions, and the engine's error passes through unchanged.
#[tokio::test]
async fn z8_a_scope_row_grown_past_the_limit_refuses_the_commit_for_its_size() {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    let view = lab.view().await;
    let (mut scope, _) = (view.get_typed(&SCOPES, &lab.prefixes[0]).expect("read")).expect("scope");
    drop(view);
    scope.description = Some("d".repeat(512 * 1024));
    lab.write(|batch| {
        batch
            .put_typed(&SCOPES, &lab.prefixes[0], &scope)
            .expect("scope");
    })
    .await;
    let meter = Probe::over(&lab.store);
    meter.report(256 * 1024);
    meter.enforce();
    let calls = lab.metered(&meter);
    let (code, status, _) = refusal(calls.silence(&lab.cx(), lab.run, None).await);
    assert_eq!((code.as_str(), status), (TOO_LARGE, 413));
    lab.assert_pending().await;
}

/// The param and its value that name the row `what` in a `changed` refusal: scope 1's
/// network, or the zone's name as the zone's own refusals give it, never its id.
fn changed_name(what: &str) -> (&'static str, String) {
    match what {
        "scope" => ("scope", net(1).to_string()),
        "forward" => ("zone", name(DOMAIN).to_string()),
        _ => ("zone", name(REVERSE).to_string()),
    }
}

/// N1's refusal of the notice for the row `what` names: 409 `migrate.takeover.state`,
/// `reason=changed`, the scope's network or the zone's name, and the way on (the window
/// canceled and started again); no row, no deadline.
async fn refused_as_changed(lab: &Lab, what: &str, result: Result<Notice, CodedError>) {
    let error = result.expect_err(what);
    let (key, name) = changed_name(what);
    assert_eq!(
        (
            error.code.as_ref(),
            error.status,
            error.params.get("reason").map(String::as_str),
            error.params.get(key)
        ),
        (STATE, 409, Some("changed"), Some(&name)),
        "{what}: {error:?}"
    );
    assert!(
        error
            .detail
            .contains("cancel this window and start a new one"),
        "{what}: {}",
        error.detail
    );
    assert!(lab.row_states().await.iter().all(Option::is_none), "{what}");
    assert_eq!(lab.deadlines().await, [None; 2], "{what}");
}

/// Row N1 (P2b's row to P0): a scope row, the forward zone's row or the reverse zone's row
/// written after step 1 read it (here unchanged, at a new revision) refuses the notice with
/// 409 `reason=changed` before Windows is told to be silent: no row, no deadline, nothing
/// written. The cases run one after the other, each on its own window.
#[tokio::test]
async fn n1_a_scope_or_zone_changed_after_step_1_refuses_the_notice() {
    for what in ["scope", "forward", "reverse"] {
        let lab = Lab::new(Setup {
            scopes: 2,
            ..Setup::default()
        })
        .await;
        lab.touch(what).await;
        let before = lab.revision().await;
        refused_as_changed(&lab, what, lab.notice().await).await;
        assert_eq!(lab.revision().await, before, "{what}: nothing written");
    }
}

/// Row N1, a write inside the notice (revision 3.4, review 1 of P0, B1): the row written
/// after the notice compared its revision and before its batch commits (the engine's store
/// lets it in before its first proposal) refuses the notice too, because the revisions it
/// compares are preconditions of its own batch.
#[tokio::test]
async fn n1_a_scope_or_zone_written_while_the_notice_runs_refuses_it() {
    for what in ["scope", "forward", "reverse"] {
        let lab = Lab::new(Setup {
            scopes: 2,
            ..Setup::default()
        })
        .await;
        let probe = Probe::over(&lab.store);
        let calls = lab.metered(&probe);
        lab.touch_before_next(&probe, what).await;
        refused_as_changed(&lab, what, calls.notice(&lab.cx(), lab.run).await).await;
    }
}

/// Row N2: the silence call refuses a note of more than `tenko_jobs::MAX_NOTE_BYTES` bytes
/// (here in two-byte characters, so fewer characters than the bound) or one with a hidden
/// character with 400 `sys.invalid_request`, as an override reason is refused, before any
/// read: the run does not exist, and nothing is written. A note of exactly the bound in the
/// same characters is the commit's note.
#[tokio::test]
async fn n2_the_silence_call_refuses_a_note_too_long_in_bytes_or_hidden() {
    let lab = Lab::new(Setup::default()).await;
    let max = "\u{e4}".repeat(tenko_jobs::MAX_NOTE_BYTES / 2);
    assert_eq!(max.len(), tenko_jobs::MAX_NOTE_BYTES);
    let before = lab.revision().await;
    for note in [format!("{max}n"), "switched off\u{202e}".to_owned()] {
        let (code, status, _) = refusal(
            (lab.silence_calls())
                .silence(&lab.cx(), DelegationId::generate(), Some(&note))
                .await,
        );
        assert_eq!(
            (code.as_str(), status),
            ("sys.invalid_request", 400),
            "{} bytes",
            note.len()
        );
    }
    assert_eq!(lab.revision().await, before, "nothing written");
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    (lab.silence_calls())
        .silence(&lab.cx(), lab.run, Some(&max))
        .await
        .expect("committed");
    lab.assert_committed().await;
}

#[path = "takeover_silence/restore.rs"]
mod restore;

/// Row A1c: a scope of another VRF switched on after the notice, at scope 0's network or
/// inside it, would still win addresses of it after the commit: the commit is refused,
/// `reason=changed`, scope 0 named, the other network named nowhere, nothing written. One
/// around scope 0 loses every address of it to scope 0 once on: the commit goes through.
#[tokio::test]
async fn a_scope_of_another_vrf_at_or_inside_the_network_refuses_the_commit() {
    let n = net(0);
    let around = Ipv4Net::new(n.network(), 23).expect("net");
    let inner = Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 128), 25).expect("net");
    for (other, refused) in [(n, true), (inner, true), (around, false)] {
        let lab = Lab::new(Setup::default()).await;
        lab.notice().await.expect("noticed");
        lab.quiet().await;
        lab.quiet().await;
        let id = PrefixId::generate();
        let stamp = Stamp::new(lab.clock.now(), lab.admin.principal.clone());
        let prefix = Prefix {
            id,
            vrf: VrfId::generate(),
            cidr: other.into(),
            role: PrefixRole::Network,
            status: Status::Active,
            vlan: None,
            site: None,
            alarm: None,
            alloc: AllocPolicy::Lowest,
            dns_reverse: None,
            meta: Meta::new(stamp.clone()),
        };
        let scope = Scope {
            prefix: id,
            enabled: true,
            lease: None,
            authoritative: Some(false),
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp.clone(),
            updated: stamp,
        };
        lab.write(|batch| {
            batch.put_typed(&PREFIXES, &id, &prefix).expect("prefix");
            batch.put_typed(&SCOPES, &id, &scope).expect("scope");
        })
        .await;
        let before = lab.revision().await;
        let result = lab.silence().await;
        if !refused {
            result.expect("a scope around commits");
            lab.assert_committed().await;
            continue;
        }
        let error = result.expect_err("refused");
        assert_eq!(
            (
                error.code.as_ref(),
                error.status,
                error.params.get("state").map(String::as_str),
                error.params.get("reason").map(String::as_str),
                error.params.get("scope"),
            ),
            (
                STATE,
                409,
                Some("changed"),
                Some("changed"),
                Some(&n.to_string())
            ),
            "{other}: {error:?}"
        );
        if other != n {
            assert!(
                !error.detail.contains(&other.to_string()),
                "{}",
                error.detail
            );
        }
        assert_eq!(lab.revision().await, before, "{other}: nothing written");
        lab.assert_pending().await;
    }
}

#[path = "takeover_silence/answer_set.rs"]
mod answer_set;

#[path = "takeover_silence/names.rs"]
mod names;

#[path = "takeover_silence/rows.rs"]
mod rows;

#[path = "takeover_silence/revert.rs"]
mod revert;

#[path = "takeover_silence/revert_independent.rs"]
mod revert_independent;
