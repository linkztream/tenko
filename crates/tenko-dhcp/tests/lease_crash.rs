//! The crash test (E24 single-node stand-in, M32; WP7.2 content 6): a node under load is
//! killed (`SIGKILL` on Unix, `TerminateProcess` on Windows) and restarted, over and over,
//! and after every kill the committed rows, the table rebuilt from them and the ACKs the
//! clients received are compared: no acknowledged lease lost, no address on two clients.
//!
//! The `dhcp` role does not exist in the binary yet (WP7.5), so the node is a child process
//! of this test binary that drives the lease path through its library entry points: the
//! Raft store on a data directory, the table rebuilt from it, the reference allocator over
//! one scope of 192.0.2.0/24 with the offer hold, the production lease store with its
//! committer, and a load of 200 clients that request, renew and release (the shape of a
//! perfdhcp run, at a few thousand changes per second). The child writes one line per ACK
//! to its standard output only after the ticket completed, which is after the durable
//! commit: a line the parent has read is an ACK a client received. The parent kills the
//! child at a pseudo-random moment, reads what reached the pipe, opens the data directory
//! and checks:
//!
//! 1. every ACK is in the rows: the row of its address was written at the ACK's revision or
//!    later, and at that revision it is the ACK's client, state and end;
//! 2. every ACK's history row is there once the start's catch-up ran (ADR 0030: the history
//!    is written by the asynchronous writer, and the catch-up rebuilds what the kill lost
//!    from the lease rows), except for an ACK that a later ACK of the same address
//!    superseded within the lost interval: those are counted as lost, as the ADR says;
//! 3. the table rebuilt from the store equals the rows and the stored client index, and the
//!    index is the one the rows imply;
//! 4. the history never shows an address granted to a client while another client's
//!    binding on it had not ended, and no client holds two bound rows in the scope.
//!
//! `TENKO_CRASH_KILLS` sets the number of kills (default 3; the results file runs 20 with
//! `bench/phase3-dhcp/scripts/crash-test.sh`), `TENKO_CRASH_REPORT` a file for the figures.
//!
//! The store runs with the default deferred durability of the state machine (one durable
//! checkpoint of `sm.redb` a second, the Raft log durable before every ACK), so a kill
//! falls between a log commit and the state machine's next durable commit nearly every
//! time: the restart replays the log from the last applied index of the durable state, and
//! check 1 holds only because it does (WP9.6, point (f) of the package).

mod lease_support;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    io::{BufRead, BufReader, Write as _},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use ipnet::Ipv4Net;
use lease_support::{NODE, client_id, mac};
use tenko_core::{
    PrefixId, Principal, RangeId, Revision, SystemComponent, Timestamp, VrfId,
    dhcp::{
        BindingState, ClientKey, DdnsPolicy, HistoryNames, HistoryRow, LeaseEvent, LeaseEventKind,
        LeaseTimes, lease::MAX_IDENTITY, tables, write_identity,
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    allocator::{AdmitAll, Allocator, ReferenceAllocator, Request, SingleNode},
    image::{ConfigImage, ImageBuilder, PoolImage, ScopeImage},
    lease::{
        CommitSettings, LeaseTable, MemLeaseTable, OfferTable, PendingChange, SharedLeases,
        StoreLeases, derived, rebuild_from_view,
    },
    store::{LeaseStore, Ticket},
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt, Store, WriteBatch,
    raft::{NODE_ID_FILE, RaftStore, RaftStoreConfig},
};
use tokio_util::sync::CancellationToken;

/// The key of a `dhcp.history` row.
type HistoryKey = (Timestamp, VrfId, Ipv4Addr);

const CHILD: &str = "TENKO_LEASE_CRASH_CHILD";
const SEED: &str = "TENKO_LEASE_CRASH_SEED";
const CLIENTS: u32 = 200;
const OUTSTANDING: usize = 64;
const LEASE_SECS: u64 = 3_600;

fn scope_id() -> PrefixId {
    "0190b7b2-0000-7000-8000-00000000d4c2"
        .parse()
        .expect("an id")
}

fn vrf_id() -> VrfId {
    "0190b7b2-0000-7000-8000-00000000d4c1"
        .parse()
        .expect("an id")
}

fn image() -> ConfigImage {
    let mut builder = ImageBuilder::new(Revision::ZERO);
    builder.scope(ScopeImage {
        prefix: scope_id(),
        vrf: vrf_id(),
        network: "192.0.2.0/24".parse::<Ipv4Net>().expect("a network"),
        authoritative: true,
        restricted: false,
        server_id: None,
        lease: LeaseTimes::fixed(u32::try_from(LEASE_SECS).expect("small")),
        shared_network: None,
        pools: vec![PoolImage {
            range: "0190b7b2-0000-7000-8000-00000000d4c3"
                .parse::<RangeId>()
                .expect("an id"),
            first: Ipv4Addr::new(192, 0, 2, 10),
            last: Ipv4Addr::new(192, 0, 2, 249),
            lease: LeaseTimes::fixed(u32::try_from(LEASE_SECS).expect("small")),
            classes: Vec::new(),
            options: Vec::new(),
        }],
        excluded: Vec::new(),
        options: Vec::new(),
        classes: Vec::new(),
        ddns: DdnsPolicy::default(),
    });
    builder.build()
}

fn identity(client: u32) -> Vec<u8> {
    let mut out = [0u8; MAX_IDENTITY];
    let len = write_identity(1, &mac(client), client_id(client).as_deref(), &mut out);
    out[..len].to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// A small deterministic generator (`SplitMix64`).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn store_config(dir: &Path) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(dir);
    config.fsync_probe_samples = 0;
    config
}

// ---------------------------------------------------------------------------------------
// The node (child process)

#[test]
#[ignore = "the node of the crash test, started by the_node_loses_no_acknowledged_lease"]
fn child_node() {
    let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let seed = std::env::var(SEED)
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(node(dir, seed));
}

#[allow(
    clippy::too_many_lines,
    reason = "the node's load loop, read top to bottom"
)]
async fn node(dir: PathBuf, seed: u64) {
    let started = Instant::now();
    let raft = Arc::new(
        RaftStore::open(store_config(&dir))
            .await
            .expect("the store opens"),
    );
    let opened = started.elapsed();
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let rebuilding = Instant::now();
    let table = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
    let rebuilt = rebuilding.elapsed();
    let rows = table.len();
    drop(view);
    let recent: Vec<_> = table.sorted_rows().into_values().collect();
    let leases = SharedLeases::new(table);
    let store: Arc<dyn Store> = raft.clone();
    let (lease_store, committer) = StoreLeases::new(
        Arc::clone(&store),
        leases.clone(),
        NODE,
        CommitSettings::default(),
    );
    let stop = CancellationToken::new();
    tokio::spawn(committer.run(stop.clone()));
    // ADR 0030: the start rebuilds the history a kill lost, as the role does.
    derived::catch_up(store.as_ref(), recent, lease_store.derived())
        .await
        .expect("the catch-up");
    let image = image();
    let scope = image.scope(scope_id()).expect("the scope").clone();
    let offers = OfferTable::new(Duration::from_secs(10), 4_096);
    let identities: Vec<Vec<u8>> = (0..CLIENTS).map(identity).collect();
    let mut rng = Rng(seed);
    let mut outstanding: HashMap<Ticket, (u32, PendingChange)> = HashMap::new();
    let mut ticket = 0u64;
    let mut done = Vec::new();
    let stdout = std::io::stdout();
    {
        let mut out = stdout.lock();
        writeln!(
            out,
            "READY rows={rows} open_ms={} rebuild_ms={}",
            opened.as_millis(),
            rebuilt.as_millis()
        )
        .expect("stdout");
        out.flush().expect("stdout");
    }
    loop {
        while outstanding.len() < OUTSTANDING {
            let client = u32::try_from(rng.below(u64::from(CLIENTS))).expect("small");
            if outstanding.values().any(|(busy, _)| *busy == client) {
                break;
            }
            let id = &identities[client as usize];
            let now = Timestamp::now();
            let ends = now
                .checked_add(Duration::from_secs(LEASE_SECS))
                .expect("a time");
            let change = {
                let table = leases.read();
                match table.by_client(scope.prefix, id) {
                    Some(lease) if lease.is_bound(now) => {
                        let (kind, state, ends) = if rng.below(100) < 15 {
                            (LeaseEventKind::Released, BindingState::Released, now)
                        } else {
                            (LeaseEventKind::Renewed, BindingState::Active, ends)
                        };
                        PendingChange::new(
                            kind,
                            scope.vrf,
                            scope.prefix,
                            lease.addr,
                            1,
                            &mac(client),
                            client_id(client).as_deref(),
                            state,
                            now,
                            ends,
                        )
                    }
                    _ => {
                        let request = Request {
                            image: &image,
                            scope: &scope,
                            identity: id,
                            hardware: id,
                            admission: &AdmitAll,
                            requested: None,
                            leases: &*table,
                            offers: &offers,
                            ownership: &SingleNode,
                            now,
                        };
                        let Some(choice) = ReferenceAllocator.pick(&request) else {
                            break;
                        };
                        if !offers.hold(scope.prefix, choice.addr(), id, now) {
                            break;
                        }
                        PendingChange::new(
                            LeaseEventKind::Granted,
                            scope.vrf,
                            scope.prefix,
                            choice.addr(),
                            1,
                            &mac(client),
                            client_id(client).as_deref(),
                            BindingState::Active,
                            now,
                            ends,
                        )
                    }
                }
            };
            ticket += 1;
            if lease_store.submit(&change, Ticket(ticket)).is_ok() {
                outstanding.insert(Ticket(ticket), (client, change));
            } else {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_millis(50), lease_store.completed()).await;
        lease_store.completions(&mut done);
        if done.is_empty() {
            continue;
        }
        let mut out = stdout.lock();
        for completion in done.drain(..) {
            let Some((client, change)) = outstanding.remove(&completion.ticket) else {
                continue;
            };
            offers.release(change.scope, change.addr);
            if let Ok(revision) = completion.outcome {
                writeln!(
                    out,
                    "ACK {} {:?} {} {} {:?} {} {}",
                    revision.0,
                    change.kind,
                    change.addr,
                    hex(&identities[client as usize]),
                    change.state,
                    change.ends.unix_nanos(),
                    change.cltt.unix_nanos(),
                )
                .expect("stdout");
            }
        }
        out.flush().expect("stdout");
    }
}

// ---------------------------------------------------------------------------------------
// The harness (parent)

#[derive(Debug, Clone)]
struct Ack {
    revision: u64,
    kind: String,
    addr: Ipv4Addr,
    identity: String,
    state: String,
    ends: i128,
}

fn parse_ack(line: &str) -> Option<Ack> {
    let mut parts = line.strip_prefix("ACK ")?.split(' ');
    Some(Ack {
        revision: parts.next()?.parse().ok()?,
        kind: parts.next()?.to_owned(),
        addr: parts.next()?.parse().ok()?,
        identity: parts.next()?.to_owned(),
        state: parts.next()?.to_owned(),
        ends: parts.next()?.parse().ok()?,
    })
}

/// One run of the node: started, killed after `after`, its lines collected.
struct Run {
    ready: String,
    acks: Vec<Ack>,
}

fn run_node(dir: &Path, seed: u64, after: Duration) -> Run {
    let mut child = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "child_node",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, dir)
        .env(SEED, seed.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the node starts");
    let stdout = child.stdout.take().expect("piped");
    let (lines, received) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let ready = loop {
        let line = received
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the node reports ready");
        // libtest writes "test child_node ... " before the node's first line.
        if let Some(at) = line.find("READY") {
            break line[at..].to_owned();
        }
    };
    std::thread::sleep(after);
    // The kill of the node's own pid: SIGKILL on Unix, TerminateProcess on Windows.
    child.kill().expect("the node is killed");
    child.wait().expect("the node is gone");
    reader.join().expect("the reader");
    let acks = received
        .try_iter()
        .filter_map(|line| parse_ack(&line))
        .collect();
    Run { ready, acks }
}

/// The start's catch-up of the derived rows on a reopened store (ADR 0030), as the role
/// runs it, through a writer flushed before it returns.
async fn catch_up(raft: &RaftStore) -> derived::CatchUp {
    let store: Arc<dyn Store> = Arc::new(raft.clone());
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let table = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
    drop(view);
    let (writer, flusher) =
        derived::DerivedWriter::new(Arc::clone(&store), derived::DerivedSettings::default());
    let stop = CancellationToken::new();
    let task = tokio::spawn(flusher.run(stop.clone()));
    let rebuilt = derived::catch_up(store.as_ref(), table.sorted_rows().into_values(), &writer)
        .await
        .expect("the catch-up");
    writer.flush().await;
    stop.cancel();
    task.await.expect("the flusher");
    rebuilt
}

/// Every `dhcp.history` row as an event with its key and the row's store revision (ADR
/// 0031: rows written by earlier versions decode as well as lean ones).
fn read_history(view: &dyn ReadView) -> Vec<(HistoryKey, LeaseEvent, Revision)> {
    view.scan_typed(&tables::HISTORY, KeyRange::all(), usize::MAX, false)
        .expect("the history")
        .into_iter()
        .map(|(key, row, revision)| (key, row.into_event(key, revision), revision))
        .collect()
}

/// What the check of the ACKs looks up in the history: the address, the client, the end
/// and the kind of every event.
fn history_events(
    history: &[(HistoryKey, LeaseEvent, Revision)],
) -> HashSet<(Ipv4Addr, String, i128, String)> {
    history
        .iter()
        .map(|(_, event, _)| {
            (
                event.addr,
                hex(&event.client.identity()),
                event.ends.unix_nanos(),
                format!("{:?}", event.kind),
            )
        })
        .collect()
}

/// One cut of the data directory, as the check right after it saw it: the highest lease
/// revision a surviving history row names (`flushed`), the highest lease revision
/// (`head`), and the addresses whose history the start's catch-up rebuilt.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cut {
    flushed: u64,
    head: u64,
    rebuilt: BTreeSet<Ipv4Addr>,
}

/// What the checks of one data directory carry from cut to cut: the directory's identity,
/// the highest ACK revision checked, and the cuts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Carried {
    identity: Option<String>,
    checked: Option<u64>,
    cuts: Vec<Cut>,
}

impl Carried {
    /// The cut whose window excuses a lost history row of `addr` at `revision`: a cut that
    /// rebuilt the address, with `flushed < revision <= head`.
    fn excused(&self, addr: Ipv4Addr, revision: u64) -> Option<usize> {
        self.cuts.iter().position(|cut| {
            cut.flushed < revision && revision <= cut.head && cut.rebuilt.contains(&addr)
        })
    }

    /// Refuses carried state of another directory or another campaign.
    fn refuse_stale(&self, identity: Option<&str>, acks: &[Ack]) -> Result<(), String> {
        if let (Some(known), Some(identity)) = (self.identity.as_deref(), identity)
            && known != identity
        {
            return Err(format!(
                "the gaps file belongs to another data directory ({known}; this one is \
                 {identity}): remove it before the first run of a campaign"
            ));
        }
        if let Some(checked) = self.checked
            && !acks.iter().any(|ack| ack.revision == checked)
        {
            return Err(format!(
                "the gaps file was written after the ACK of revision {checked}, which the ACK \
                 file lacks: it belongs to another campaign"
            ));
        }
        Ok(())
    }
}

const GAPS_MAGIC: &str = "tenko-lease-crash-gaps 1";

/// The carried state in `path`; an absent file is the empty state of a first run.
fn load_carried(path: &Path) -> Carried {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Carried::default(),
        Err(error) => panic!("the gaps file {}: {error}", path.display()),
    };
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(GAPS_MAGIC),
        "{} is no gaps file",
        path.display()
    );
    let mut carried = Carried::default();
    for line in lines {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "identity" => carried.identity = Some(rest.to_owned()),
            "checked" => carried.checked = Some(rest.parse().expect("a revision")),
            "cut" => {
                let mut parts = rest.split(' ');
                let mut revision = || {
                    parts
                        .next()
                        .and_then(|part| part.parse().ok())
                        .expect("a revision")
                };
                let (flushed, head) = (revision(), revision());
                carried.cuts.push(Cut {
                    flushed,
                    head,
                    rebuilt: parts
                        .map(|addr| addr.parse().expect("an address"))
                        .collect(),
                });
            }
            _ => panic!("an unknown line in the gaps file: {line}"),
        }
    }
    carried
}

/// Writes the carried state to `path` atomically.
fn save_carried(path: &Path, carried: &Carried) {
    let mut text = format!("{GAPS_MAGIC}\n");
    if let Some(identity) = &carried.identity {
        let _ = writeln!(text, "identity {identity}");
    }
    if let Some(checked) = carried.checked {
        let _ = writeln!(text, "checked {checked}");
    }
    for cut in &carried.cuts {
        let _ = write!(text, "cut {} {}", cut.flushed, cut.head);
        for addr in &cut.rebuilt {
            let _ = write!(text, " {addr}");
        }
        text.push('\n');
    }
    tenko_store::fs::write_private(path, text.as_bytes()).expect("the gaps file");
}

/// The excused ACKs per cut, as "cut 1: 3, cut 2: 0".
fn per_cut(carried: &Carried, lost: &[(u64, Ipv4Addr, usize)]) -> String {
    (0..carried.cuts.len())
        .map(|index| {
            let count = lost.iter().filter(|(_, _, cut)| *cut == index).count();
            format!("cut {}: {count}", index + 1)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What one check found.
struct Verified {
    rows: usize,
    history: usize,
    /// The ACKs whose history row a later change superseded within a cut: revision,
    /// address and the index of the cut that excuses it.
    lost: Vec<(u64, Ipv4Addr, usize)>,
}

/// Checks the data directory against every ACK received so far and records this cut in
/// `carried` (the module comment lists the four checks).
///
/// What the windows leave checked. Check 1 and the bound-row check hold for every ACK and
/// row. Check 2 excuses a missing history row only for an address the catch-up of some cut
/// rebuilt, and only for an ACK inside that cut's window (flushed, head]: an ACK before the
/// window must have its row, and so must every ACK of a later run. Check 4 reads every
/// history row: a row inside a window of its address is the catch-up's rebuilt row, the
/// lease row's state at the cut, so it sets the address's holder without being checked
/// against the holder before it (the rows between are lost). What they cannot check: a
/// double allocation whose rows were all lost in a window, which check 1 and the bound-row
/// check cover only for the end state. The window rests on the history rows reaching the
/// log in the order of their lease revisions (the writer's queue is in commit order); a row
/// below `flushed` lost out of that order fails check 2, naming the window.
#[allow(clippy::too_many_lines, reason = "the four checks, read top to bottom")]
async fn verify(dir: &Path, acks: &[Ack], carried: &mut Carried) -> Verified {
    let raft = RaftStore::open(store_config(dir))
        .await
        .expect("the store reopens");
    let before = raft.read(ReadConsistency::Local).await.expect("a view");
    let flushed = read_history(before.as_ref())
        .iter()
        .filter_map(|(_, event, _)| event.revision.map(|revision| revision.0))
        .max()
        .unwrap_or(0);
    let head = before
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases")
        .into_iter()
        .map(|(_, _, revision)| revision.0)
        .max()
        .unwrap_or(0);
    drop(before);
    let rebuilt: BTreeSet<Ipv4Addr> = catch_up(&raft)
        .await
        .addresses
        .into_iter()
        .map(|(_, addr)| addr)
        .collect();
    if !rebuilt.is_empty() {
        carried.cuts.push(Cut {
            flushed,
            head,
            rebuilt,
        });
    }
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let mut rows = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    for (key, lease, revision) in view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases")
    {
        rows.insert(key, lease);
        revisions.insert(key, revision);
    }
    let index: BTreeMap<_, _> = view
        .scan_typed(
            &tables::LEASES_BY_CLIENT,
            KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("the index")
        .into_iter()
        .map(|(key, value, _)| (key, value))
        .collect();
    let history = read_history(view.as_ref());
    // The node id and the oldest history row: equal on the copies of one directory.
    let node = std::fs::read_to_string(dir.join(NODE_ID_FILE)).unwrap_or_default();
    let identity = history.first().map(|((at, _, addr), _, _)| {
        format!("node={} first={}/{addr}", node.trim(), at.unix_nanos())
    });
    if let Err(reason) = carried.refuse_stale(identity.as_deref(), acks) {
        panic!("{reason}");
    }

    // 1. No acknowledged lease lost.
    let vrf = vrf_id();
    for ack in acks {
        let key = (vrf, ack.addr);
        let row = rows
            .get(&key)
            .unwrap_or_else(|| panic!("the row of {ack:?} is lost"));
        let revision = revisions[&key];
        assert!(
            revision.0 >= ack.revision,
            "{ack:?} regressed to revision {revision}"
        );
        if revision.0 == ack.revision {
            assert_eq!(hex(&row.client.identity()), ack.identity, "{ack:?}");
            assert_eq!(format!("{:?}", row.state), ack.state, "{ack:?}");
            assert_eq!(row.ends.unix_nanos(), ack.ends, "{ack:?}");
        }
    }
    // 2. Every ACK's history row is there, or a later ACK of its address superseded it
    // within the window of a cut (ADR 0030). A rebuilt row records the state of the lease
    // row; a renewal's rebuilt row reads as a grant.
    let events = history_events(&history);
    let mut lost = Vec::new();

    for ack in acks {
        let kinds = if ack.kind == "Renewed" {
            vec![ack.kind.clone(), "Granted".to_owned()]
        } else {
            vec![ack.kind.clone()]
        };
        let found = kinds
            .into_iter()
            .any(|kind| events.contains(&(ack.addr, ack.identity.clone(), ack.ends, kind)));
        if found {
            continue;
        }
        // A later commit of the address (acknowledged or not before the kill) took the
        // lease row on; the catch-up rebuilt its history row only.
        let superseded = revisions[&(vrf, ack.addr)].0 > ack.revision;
        assert!(superseded, "the history row of {ack:?} is missing");
        let Some(cut) = carried.excused(ack.addr, ack.revision) else {
            panic!(
                "{ack:?} lost its history row outside its cut window; the cuts: {:?}",
                carried.cuts
            );
        };
        lost.push((ack.revision, ack.addr, cut));
    }
    // 3. The rebuilt table equals the rows and the index.
    let table = rebuild_from_view(view.as_ref()).expect("rebuilt");
    assert_eq!(table.sorted_rows(), rows);
    assert_eq!(table.client_index(), index);
    let implied = MemLeaseTable::from_rows(rows.values().cloned());
    for ((scope, identity), target) in &index {
        let lease = implied.by_client(*scope, identity).expect("indexed");
        assert_eq!((lease.vrf, lease.addr), (target.vrf, target.addr));
    }
    // 4. No address on two clients, read from the history; a rebuilt row (inside a window
    // of its address) starts the address's holder anew.
    let mut holder: HashMap<Ipv4Addr, (Vec<u8>, BindingState, Timestamp)> = HashMap::new();
    for (_, event, _) in &history {
        let identity = event.client.identity();
        let rebuilt = event
            .revision
            .is_some_and(|revision| carried.excused(event.addr, revision.0).is_some());
        if !rebuilt
            && event.state.holds_address()
            && let Some((held, state, ends)) = holder.get(&event.addr)
        {
            assert!(
                !(state.holds_address() && *held != identity && *ends > event.at),
                "{} was given to a second client while the first held it: {event:?}",
                event.addr
            );
        }
        holder.insert(event.addr, (identity, event.state, event.ends));
    }
    let now = Timestamp::now();
    let mut bound: HashMap<(PrefixId, Vec<u8>), usize> = HashMap::new();
    for lease in rows.values().filter(|lease| lease.is_bound(now)) {
        *bound
            .entry((lease.scope, lease.client.identity()))
            .or_default() += 1;
    }
    assert!(
        bound.values().all(|count| *count == 1),
        "a client holds two bound rows"
    );
    let verified = Verified {
        rows: rows.len(),
        history: history.len(),
        lost,
    };
    drop(view);
    raft.shutdown().await.expect("the store shuts down");
    if identity.is_some() {
        carried.identity = identity;
    }
    carried.checked = acks
        .iter()
        .map(|ack| ack.revision)
        .max()
        .or(carried.checked);
    verified
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_loses_no_acknowledged_lease() {
    let kills: u64 = std::env::var("TENKO_CRASH_KILLS")
        .ok()
        .and_then(|kills| kills.parse().ok())
        .unwrap_or(3);
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut rng = Rng(0x00E2_4C4A);
    let mut acks: Vec<Ack> = Vec::new();
    let mut carried = Carried::default();
    let mut report = String::new();
    for kill in 1..=kills {
        let after = Duration::from_millis(if kill % 5 == 0 {
            20
        } else {
            300 + rng.below(1_200)
        });
        let seed = rng.next();
        let data_dir = data.clone();
        let run = tokio::task::spawn_blocking(move || run_node(&data_dir, seed, after))
            .await
            .expect("the run");
        acks.extend(run.acks.iter().cloned());
        let verified = verify(&data, &acks, &mut carried).await;
        let line = format!(
            "kill {kill}: after {} ms, {} ACKs (total {}), {} rows, {} history rows, \
             {} superseded history rows lost ({}); {}",
            after.as_millis(),
            run.acks.len(),
            acks.len(),
            verified.rows,
            verified.history,
            verified.lost.len(),
            per_cut(&carried, &verified.lost),
            run.ready
        );
        println!("{line}");
        report.push_str(&line);
        report.push('\n');
    }
    assert!(!acks.is_empty(), "the load produced ACKs");
    let summary = format!(
        "CRASH OK: {kills} kills, {} ACKs checked, none lost, no address on two clients",
        acks.len()
    );
    println!("{summary}");
    report.push_str(&summary);
    report.push('\n');
    if let Some(path) = std::env::var_os("TENKO_CRASH_REPORT") {
        std::fs::write(path, report).expect("the report");
    }
}

/// The check after a power-off (the lab VM runs of M32, the owner's step): the node ran as
/// `child_node` on the VM with its standard output kept on another host, the VM was powered
/// off and on again, and this checks the data directory `TENKO_LEASE_CRASH_VERIFY` (a copy
/// of the directory the cut left: the check opens the store and writes) against the ACK
/// lines in the file `TENKO_LEASE_CRASH_ACKS` (the procedure is in
/// `bench/phase3-dhcp/results/`).
///
/// The file `TENKO_LEASE_CRASH_GAPS` carries the cut windows from run to run ([`verify`]
/// says what they leave checked), with the directory's identity and the last ACK revision
/// checked: a file of another directory or campaign is refused. Absent, it starts empty;
/// it is rewritten after a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the check of a power-off run; run by hand on the lab VM"]
async fn verify_after_power_off() {
    const SHOWN: usize = 20;
    let (Some(dir), Some(acks)) = (
        std::env::var_os("TENKO_LEASE_CRASH_VERIFY").map(PathBuf::from),
        std::env::var_os("TENKO_LEASE_CRASH_ACKS").map(PathBuf::from),
    ) else {
        return;
    };
    let gaps_file = std::env::var_os("TENKO_LEASE_CRASH_GAPS").map(PathBuf::from);
    let text = std::fs::read_to_string(&acks).expect("the ACK file");
    let acks: Vec<Ack> = text
        .lines()
        .filter_map(|line| line.find("ACK ").and_then(|at| parse_ack(&line[at..])))
        .collect();
    let mut carried = gaps_file.as_deref().map(load_carried).unwrap_or_default();
    let verified = verify(&dir, &acks, &mut carried).await;
    for (revision, addr, cut) in verified.lost.iter().take(SHOWN) {
        println!(
            "superseded history row lost: revision {revision}, {addr}, cut {}",
            cut + 1
        );
    }
    if verified.lost.len() > SHOWN {
        println!("... and {} more", verified.lost.len() - SHOWN);
    }
    if let Some(path) = gaps_file {
        save_carried(&path, &carried);
    }
    println!(
        "POWER-OFF OK: {} ACKs checked, {} rows, {} history rows ({} superseded lost: {}), none lost, no address on two clients",
        acks.len(),
        verified.rows,
        verified.history,
        verified.lost.len(),
        per_cut(&carried, &verified.lost)
    );
}

/// A data directory after one cut: one address granted and renewed, both history rows
/// lost; returns the two ACKs.
async fn one_cut(data: &Path) -> Vec<Ack> {
    let raft = RaftStore::open(store_config(data)).await.expect("opens");
    let store: Arc<dyn Store> = Arc::new(raft.clone());
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let table = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
    drop(view);
    let (lease_store, committer) = StoreLeases::new(
        Arc::clone(&store),
        SharedLeases::new(table),
        NODE,
        CommitSettings::default(),
    );
    let stop = CancellationToken::new();
    let task = tokio::spawn(committer.run(stop.clone()));
    let start = Timestamp::now();
    let mut acks = Vec::new();
    for (ticket, kind) in [(1, LeaseEventKind::Granted), (2, LeaseEventKind::Renewed)] {
        let cltt = start
            .checked_add(Duration::from_secs(ticket))
            .expect("a time");
        let ends = cltt
            .checked_add(Duration::from_secs(LEASE_SECS))
            .expect("a time");
        let change = PendingChange::new(
            kind,
            vrf_id(),
            scope_id(),
            CUT_ADDR,
            1,
            &mac(0),
            client_id(0).as_deref(),
            BindingState::Active,
            cltt,
            ends,
        );
        lease_store
            .submit(&change, Ticket(ticket))
            .expect("submitted");
        // One change in flight: its completion is the one `completed` reports.
        tokio::time::timeout(Duration::from_secs(30), lease_store.completed())
            .await
            .expect("completed");
        let mut done = Vec::new();
        lease_store.completions(&mut done);
        let revision = done.pop().expect("completed").outcome.expect("committed");
        acks.push(Ack {
            revision: revision.0,
            kind: format!("{kind:?}"),
            addr: CUT_ADDR,
            identity: hex(&identity(0)),
            state: "Active".to_owned(),
            ends: ends.unix_nanos(),
        });
    }
    stop.cancel();
    task.await.expect("the committer");
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let mut cut = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    for (key, _, _) in read_history(view.as_ref()) {
        cut.delete(tables::HISTORY.name().clone(), tables::HISTORY.key(&key));
    }
    drop(view);
    raft.propose(cut).await.expect("the history is cut");
    raft.shutdown().await.expect("shuts down");
    acks
}

const CUT_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

/// The panic message of a check that must fail.
async fn refused(dir: PathBuf, acks: Vec<Ack>, mut carried: Carried) -> String {
    let panic = tokio::spawn(async move {
        verify(&dir, &acks, &mut carried).await;
    })
    .await
    .expect_err("the check fails")
    .into_panic();
    panic.downcast_ref::<String>().cloned().unwrap_or_default()
}

/// A history row lost at an earlier cut stays excused at later checks through the gaps
/// file (saved and loaded between them); without it the check fails.
///
/// Regression: the lab's fourth power-off of one directory failed with "lost its history
/// row outside a cut" because each check started from an empty set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_history_row_lost_at_an_earlier_cut_stays_excused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let acks = one_cut(&data).await;
    let excused = [(acks[0].revision, CUT_ADDR, 0)];
    let mut carried = load_carried(&gaps);
    assert_eq!(verify(&data, &acks, &mut carried).await.lost, excused);
    save_carried(&gaps, &carried);
    let mut loaded = load_carried(&gaps);
    assert_eq!(loaded, carried);
    assert_eq!(verify(&data, &acks, &mut loaded).await.lost, excused);
    assert_eq!(loaded.cuts.len(), 1, "the second open rebuilt nothing");
    let message = refused(data, acks, Carried::default()).await;
    assert!(message.contains("outside its cut window"), "{message}");
}

/// An address with an excused row is still checked outside its window: a second client
/// granted it while the first one's binding had not ended fails check 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_double_allocation_outside_the_window_is_found() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let acks = one_cut(&data).await;
    let mut carried = Carried::default();
    let head = verify(&data, &acks, &mut carried).await;
    assert_eq!(head.lost.len(), 1);
    let raft = RaftStore::open(store_config(&data)).await.expect("opens");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    let later = carried.cuts[0].head + 100;
    for (offset, client) in [(0, 1), (1, 2)] {
        let at = Timestamp::now()
            .checked_add(Duration::from_secs(10 + offset))
            .expect("a time");
        let event = LeaseEvent {
            at,
            kind: LeaseEventKind::Granted,
            addr: CUT_ADDR,
            vrf: vrf_id(),
            scope: scope_id(),
            client: ClientKey {
                htype: 1,
                chaddr: HexBytes(mac(client).to_vec()),
                client_id: client_id(client).map(HexBytes),
            },
            state: BindingState::Active,
            ends: at
                .checked_add(Duration::from_secs(LEASE_SECS))
                .expect("a time"),
            hostname: None,
            node: NODE,
            revision: Some(Revision(later + offset)),
            names: None,
        };
        batch
            .put_typed(
                &tables::HISTORY,
                &(event.at, event.vrf, event.addr),
                &HistoryRow::of(&event),
            )
            .expect("the row encodes");
    }
    raft.propose(batch).await.expect("written");
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    let message = refused(data, acks, carried).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
}

/// A gaps file of another data directory or another campaign is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_gaps_file_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let acks = one_cut(&data).await;
    let mut carried = Carried::default();
    verify(&data, &acks, &mut carried).await;
    let mut other = carried.clone();
    other.checked = Some(u64::MAX);
    assert!(
        other
            .refuse_stale(carried.identity.as_deref(), &acks)
            .expect_err("another campaign")
            .contains("another campaign")
    );
    other = carried.clone();
    other.identity = Some("node=1 first=0/192.0.2.99".to_owned());
    save_carried(&gaps, &other);
    let message = refused(data, acks, load_carried(&gaps)).await;
    assert!(message.contains("another data directory"), "{message}");
}

/// A history row written before ADR 0031 (a whole `LeaseEvent` as a CBOR map, put as raw
/// octets) decodes next to a lean one and is counted by the reading the crash check uses.
#[tokio::test]
async fn a_history_row_of_the_old_shape_is_read_and_counted() {
    let store = lease_support::mem_store();
    let (vrf, scope) = (vrf_id(), scope_id());
    let event = |second: u64, last: u8, kind, hostname: Option<&str>| LeaseEvent {
        at: lease_support::at(second),
        kind,
        addr: Ipv4Addr::new(192, 0, 2, last),
        vrf,
        scope,
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(mac(7).to_vec()),
            client_id: client_id(7).map(HexBytes),
        },
        state: BindingState::Active,
        ends: lease_support::at(second + LEASE_SECS),
        hostname: hostname.map(str::to_owned),
        node: NODE,
        revision: None,
        names: None,
    };
    let old = event(10, 20, LeaseEventKind::Renewed, Some("laptop"));
    let lean = LeaseEvent {
        revision: Some(Revision(5)),
        ..event(20, 21, LeaseEventKind::Granted, None)
    };
    let octets = tenko_core::codec::to_cbor(&old).expect("the old shape encodes");
    assert_eq!(octets[0] >> 5, 5, "the old shape is a CBOR map");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    batch.put(
        tables::HISTORY.name().clone(),
        tables::HISTORY.key(&(old.at, old.vrf, old.addr)),
        octets,
    );
    batch
        .put_typed(
            &tables::HISTORY,
            &(lean.at, lean.vrf, lean.addr),
            &HistoryRow::of(&lean),
        )
        .expect("the lean row encodes");
    store.propose(batch).await.expect("the rows are written");

    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let history = read_history(view.as_ref());
    assert_eq!(history.len(), 2);
    let read_old = &history[0].1;
    assert_eq!(read_old.hostname.as_deref(), Some("laptop"));
    assert_eq!(read_old.names, Some(HistoryNames::Stored));
    assert_eq!(read_old.revision, None);
    let read_lean = &history[1].1;
    assert_eq!(read_lean.hostname, None);
    assert_eq!(read_lean.names, None);
    assert_eq!(read_lean.revision, Some(Revision(5)));
    let events = history_events(&history);
    for expected in [&old, &lean] {
        assert!(events.contains(&(
            expected.addr,
            hex(&expected.client.identity()),
            expected.ends.unix_nanos(),
            format!("{:?}", expected.kind),
        )));
    }
}
