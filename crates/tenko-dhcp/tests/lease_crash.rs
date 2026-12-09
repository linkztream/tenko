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
//! 1. every ACK is in the rows, at its revision or later;
//! 2. every ACK has its history row after the start's catch-up (ADR 0030), or the cut lost
//!    it within the writer's promised delay;
//! 3. the table rebuilt from the store equals the rows and the client index;
//! 4. no address went to a second client while the first one's binding ran, walked over
//!    every lease commit of the runs, and no client holds two bound rows (`verify` has the
//!    rules).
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
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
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
        StoreLeases, batch, derived, rebuild_from_view,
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
/// How long the node holds each ACK line before it prints it (milliseconds; the lab runs
/// with 0): a slow link to the collecting host, for the local test.
const HOLD: &str = "TENKO_LEASE_CRASH_HOLD_MS";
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
    // The check reads every commit of a campaign from the journal: keep it whole. The
    // limits only trim, in the same apply as the batch.
    config.journal_retention = usize::MAX;
    config.journal_max_bytes = 0;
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
    let hold: u64 = std::env::var(HOLD)
        .ok()
        .and_then(|hold| hold.parse().ok())
        .unwrap_or(0);
    // Drained in order on each pass of the load: a sleep would stall the load, a timer per
    // line could reorder the lines.
    let mut waiting: VecDeque<(Instant, String)> = VecDeque::new();
    let mut reported = 0;
    let stdout = std::io::stdout();
    {
        let mut out = stdout.lock();
        writeln!(
            out,
            "READY rows={rows} open_ms={} rebuild_ms={} hold_ms={hold} clock={}",
            opened.as_millis(),
            rebuilt.as_millis(),
            Timestamp::now().unix_nanos()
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
        for completion in done.drain(..) {
            let Some((client, change)) = outstanding.remove(&completion.ticket) else {
                continue;
            };
            offers.release(change.scope, change.addr);
            if let Ok(revision) = completion.outcome {
                let ack = Ack {
                    revision: revision.0,
                    kind: format!("{:?}", change.kind),
                    addr: change.addr,
                    identity: hex(&identities[client as usize]),
                    state: format!("{:?}", change.state),
                    ends: change.ends.unix_nanos(),
                    cltt: change.cltt.unix_nanos(),
                };
                waiting.push_back((Instant::now() + Duration::from_millis(hold), ack_line(&ack)));
            }
        }
        let mut out = stdout.lock();
        let dropped = lease_store.derived().stats().dropped;
        if dropped != reported {
            reported = dropped;
            writeln!(out, "DROPPED {dropped}").expect("stdout");
        }
        while waiting
            .front()
            .is_some_and(|(due, _)| *due <= Instant::now())
        {
            let (_, line) = waiting.pop_front().expect("a held line");
            writeln!(out, "{line}").expect("stdout");
        }
        out.flush().expect("stdout");
    }
}

// ---------------------------------------------------------------------------------------
// The harness (parent)

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ack {
    revision: u64,
    kind: String,
    addr: Ipv4Addr,
    identity: String,
    state: String,
    ends: i128,
    /// The change's client time.
    cltt: i128,
}

fn parse_ack(line: &str) -> Option<Ack> {
    let mut parts = line.strip_prefix("ACK ")?.split(' ');
    let ack = Ack {
        revision: parts.next()?.parse().ok()?,
        kind: parts.next()?.to_owned(),
        addr: parts.next()?.parse().ok()?,
        identity: parts.next()?.to_owned(),
        state: parts.next()?.to_owned(),
        ends: parts.next()?.parse().ok()?,
        cltt: parts.next()?.parse().ok()?,
    };
    (parts.next() == Some("END") && parts.next().is_none()).then_some(ack)
}

/// One run of the ACK log: the node's clock from its `READY` line, the run's ACKs, and the
/// history rows its writer dropped (its last `DROPPED` line; informative).
#[derive(Debug, Clone, Default)]
struct Logged {
    clock: i128,
    acks: Vec<Ack>,
    dropped: u64,
}

/// A run of the regression tests: no hold, its clock now.
fn logged(acks: Vec<Ack>) -> Logged {
    Logged {
        clock: Timestamp::now().unix_nanos(),
        acks,
        dropped: 0,
    }
}

fn parse_dropped(line: &str) -> Option<u64> {
    line.strip_prefix("DROPPED ")?.parse().ok()
}

/// The hold and the clock of a `READY` line (from `READY` on).
fn parse_ready(line: &str) -> Option<(u64, i128)> {
    let field = |name: &str| line.split(' ').find_map(|word| word.strip_prefix(name));
    Some((
        field("hold_ms=")?.parse().ok()?,
        field("clock=")?.parse().ok()?,
    ))
}

/// One run of the node: started, killed after `after`, its lines collected.
struct Run {
    ready: String,
    acks: Vec<Ack>,
    dropped: u64,
}

fn run_node(dir: &Path, seed: u64, after: Duration, hold: u64) -> Run {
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
        .env(HOLD, hold.to_string())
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
    let lines: Vec<String> = received.try_iter().collect();
    Run {
        ready,
        acks: lines.iter().filter_map(|line| parse_ack(line)).collect(),
        dropped: lines
            .iter()
            .rev()
            .find_map(|line| parse_dropped(line))
            .unwrap_or(0),
    }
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

/// How long after its lease commit a history row is promised to be written (ADR 0030,
/// `docs/dhcp.md` section 8.8: eventual within one second); a cut may lose no older row.
fn promised_delay() -> Duration {
    derived::DerivedSettings::default().tolerance
}

/// A lease commit of a run with neither an ACK nor a history row at its cut, from the
/// store's journal: its revision, its proposer's time, its address, and the clients whose
/// client index entry it moved (hex identities).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Commit {
    revision: u64,
    at: i128,
    addr: Ipv4Addr,
    moved: Vec<String>,
}

/// A step of the walk of check 4: the revision, the ACK or the commit known from its
/// history row (or the lease row a journal commit wrote last), and the journal commit.
type Step<'a> = (u64, Option<&'a Ack>, Option<&'a Commit>);

/// One cut, as the check right after it saw it: the highest lease revision (`head`), the
/// proposer's time of the journal's newest change set (`at`, the end of the run), the
/// acknowledged commits whose history row the cut lost with their journal time, the
/// commits known only from the journal, the lease rows such a commit wrote last, and why
/// the cut does not count, when it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cut {
    head: u64,
    at: i128,
    lost: Vec<(u64, i128)>,
    commits: Vec<Commit>,
    rows: Vec<Ack>,
    not_counted: Option<String>,
}

/// What the checks of one data directory carry from cut to cut: the directory's identity,
/// the highest ACK revision checked, and one cut per run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Carried {
    identity: Option<String>,
    checked: Option<u64>,
    cuts: Vec<Cut>,
}

const GAPS_MAGIC: &str = "tenko-lease-crash-gaps 5";

/// The ACK line of `ack`, as the node prints it; the end marker shows a whole line.
fn ack_line(ack: &Ack) -> String {
    format!(
        "ACK {} {} {} {} {} {} {} END",
        ack.revision, ack.kind, ack.addr, ack.identity, ack.state, ack.ends, ack.cltt
    )
}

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
        let fields: Vec<&str> = rest.split(' ').collect();
        let cut = carried.cuts.last_mut();
        let number = |field: &str| field.parse::<i128>().expect("a number");
        match (word, fields.as_slice()) {
            ("identity", _) => carried.identity = Some(rest.to_owned()),
            ("checked", _) => carried.checked = Some(rest.parse().expect("a revision")),
            ("cut", [head, at]) => carried.cuts.push(Cut {
                head: head.parse().expect("a revision"),
                at: number(at),
                lost: Vec::new(),
                commits: Vec::new(),
                rows: Vec::new(),
                not_counted: None,
            }),
            ("not-counted", _) => cut.expect("a cut first").not_counted = Some(rest.to_owned()),
            ("lost", [revision, at]) => cut
                .expect("a cut first")
                .lost
                .push((revision.parse().expect("a revision"), number(at))),
            ("commit", [revision, at, addr, moved]) => {
                cut.expect("a cut first").commits.push(Commit {
                    revision: revision.parse().expect("a revision"),
                    at: number(at),
                    addr: addr.parse().expect("an address"),
                    moved: moved
                        .split(',')
                        .filter(|id| *id != "-")
                        .map(str::to_owned)
                        .collect(),
                });
            }
            ("row", _) => cut
                .expect("a cut first")
                .rows
                .push(parse_ack(rest).expect("an ACK line")),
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
        let _ = writeln!(text, "cut {} {}", cut.head, cut.at);
        if let Some(why) = &cut.not_counted {
            let _ = writeln!(text, "not-counted {why}");
        }
        for (revision, at) in &cut.lost {
            let _ = writeln!(text, "lost {revision} {at}");
        }
        for commit in &cut.commits {
            let moved = if commit.moved.is_empty() {
                "-".to_owned()
            } else {
                commit.moved.join(",")
            };
            let (revision, at, addr) = (commit.revision, commit.at, commit.addr);
            let _ = writeln!(text, "commit {revision} {at} {addr} {moved}");
        }
        for row in &cut.rows {
            let _ = writeln!(text, "row {}", ack_line(row));
        }
    }
    tenko_store::fs::write_private(path, text.as_bytes()).expect("the gaps file");
}

/// The runs of an ACK file: a `READY` line starts a run (it carries the node's hold of its
/// ACK lines and its clock), an `ACK` line belongs to the run before it. A line the
/// power-off cut short lacks the end marker: it is dropped as the last line of a run (before
/// the next `READY` line, or at the end of the file), and refused anywhere else. A `DROPPED`
/// line gives the run's dropped history rows. A run that held its ACK lines is refused: the
/// lab runs with a hold of 0.
fn parse_runs(text: &str) -> Vec<Logged> {
    let lines: Vec<&str> = text.lines().collect();
    let mut runs: Vec<Logged> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some(at) = line.find("READY") {
            let (hold, clock) = parse_ready(&line[at..])
                .unwrap_or_else(|| panic!("a READY line without its hold and clock: {line}"));
            assert_eq!(
                hold,
                0,
                "run {} held its ACK lines (READY hold_ms): the lab runs with 0",
                runs.len() + 1
            );
            runs.push(Logged {
                clock,
                ..Logged::default()
            });
        } else if let (Some(dropped), Some(run)) = (parse_dropped(line), runs.last_mut()) {
            run.dropped = dropped;
        } else if let Some(at) = line.find("ACK ") {
            let Some(ack) = parse_ack(line[at..].trim_end()) else {
                assert!(
                    lines
                        .get(index + 1)
                        .is_none_or(|next| next.contains("READY")),
                    "a malformed ACK line inside a run: {line}"
                );
                continue;
            };
            runs.last_mut()
                .expect("an ACK line after a READY line")
                .acks
                .push(ack);
        }
    }
    runs
}

/// What one check proved, with its counts.
#[derive(Debug, Default)]
struct Verified {
    acks: usize,
    rows: usize,
    /// Check 2: the excused ACKs and the largest age before the end of their run.
    excused: (usize, Duration),
    /// Check 4: steps walked; commits without an ACK known from their history row; commits
    /// known only from the journal; acknowledged hand-overs (each passed the commit's
    /// guard); the address of each residual hand-over (`verify` says which those are).
    walked: usize,
    known: usize,
    inferred: usize,
    acked_hand_overs: usize,
    residual: Vec<Ipv4Addr>,
    /// Clients with a second bound row from an unacknowledged commit.
    doubled: usize,
    /// The run this cut ended (counted from 1), whether the cut was checked before, and why
    /// it does not count, when it does not.
    run: usize,
    recheck: bool,
    not_counted: Option<String>,
    /// The journal's oldest and newest revision, and the history rows the last run's
    /// writer dropped (informative).
    journal: (u64, u64),
    dropped: u64,
}

impl Verified {
    /// The result line: `<name> OK` counts the cut, a re-check prints `RECHECK OK`.
    fn line(&self, name: &str) -> String {
        let verdict = match (&self.not_counted, self.recheck) {
            (Some(why), _) => format!("{name} NOT COUNTED ({why})"),
            (None, true) => "RECHECK OK".to_owned(),
            (None, false) => format!("{name} OK"),
        };
        let addresses: BTreeSet<_> = self.residual.iter().collect();
        format!(
            "{verdict} run {}: residual {} hand-overs {addresses:?}, {} acknowledged \
             hand-overs passed the guard, {} commits without an ACK known from history, {} \
             clients with a second bound row from an unacknowledged commit, journal {}..{}, \
             writer dropped {} rows; 1: {} ACKs in the rows; 2: their history \
             rows, {} excused (the oldest {} ms before the end of its run); 3: the table \
             equals the {} rows and the index; 4: {} steps walked ({} commits inferred from \
             the journal), no address given to a second client within the first one's binding",
            self.run,
            self.residual.len(),
            self.acked_hand_overs,
            self.known,
            self.doubled,
            self.journal.0,
            self.journal.1,
            self.dropped,
            self.acks,
            self.excused.0,
            self.excused.1.as_millis(),
            self.rows,
            self.walked,
            self.inferred
        )
    }
}

/// The highest lease revision of `view`, the journal's oldest and newest revision, and the
/// proposer's time of its newest change set.
fn reach(view: &dyn ReadView) -> (u64, (u64, u64), i128) {
    let head = view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases")
        .iter()
        .map(|(_, _, revision)| revision.0)
        .max()
        .unwrap_or(0);
    let end = |newest| {
        view.scan_typed(
            &tenko_store::api::tables::JOURNAL,
            KeyRange::all(),
            1,
            newest,
        )
        .expect("the journal")
        .first()
        .map_or((0, 0), |(revision, set, _)| {
            (revision.0, set.at.unix_nanos())
        })
    };
    let ((oldest, _), (newest, at)) = (end(false), end(true));
    (head, (oldest, newest), at)
}

/// Reads this cut from the store before the catch-up writes anything: the end of the run,
/// and from the journal the run's commits whose history row is missing.
fn read_cut(view: &dyn ReadView, acked: &HashSet<u64>, previous: u64) -> Cut {
    let named: HashSet<u64> = read_history(view)
        .iter()
        .filter_map(|(_, event, _)| event.revision.map(|revision| revision.0))
        .collect();
    let (head, (oldest, _), at) = reach(view);
    assert!(
        oldest <= previous + 1,
        "the journal does not reach back to the previous cut: the cut cannot be verified \
         (oldest revision {oldest}, previous cut {previous})"
    );
    let leases = view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases");
    let journal = &tenko_store::api::tables::JOURNAL;
    // A lease commit is one change set (one batch, `batch::build`) with the client index
    // entries it moves: a commit that moves a client's entry gives it the address.
    let clients: HashMap<_, _> = (0..CLIENTS)
        .map(identity)
        .map(|id| {
            (
                tables::LEASES_BY_CLIENT.key(&(scope_id(), id.clone())),
                hex(&id),
            )
        })
        .collect();
    let addrs: HashMap<_, _> = leases
        .iter()
        .map(|(key, _, _)| (tables::LEASES.key(key), key.1))
        .collect();
    let rows: HashMap<u64, Ack> = leases
        .into_iter()
        .map(|(key, lease, revision)| {
            let row = Ack {
                revision: revision.0,
                kind: "Unacknowledged".to_owned(),
                addr: key.1,
                identity: hex(&lease.client.identity()),
                state: format!("{:?}", lease.state),
                ends: lease.ends.unix_nanos(),
                cltt: lease.cltt.unix_nanos(),
            };
            (revision.0, row)
        })
        .collect();
    let mut cut = Cut {
        head,
        at,
        lost: Vec::new(),
        commits: Vec::new(),
        rows: Vec::new(),
        not_counted: None,
    };
    let range = KeyRange::between(
        journal.key(&Revision(previous + 1)),
        journal.key(&Revision(head + 1)),
    );
    for (revision, set, _) in view
        .scan_typed(journal, range, usize::MAX, false)
        .expect("the journal")
    {
        let (revision, at) = (revision.0, set.at.unix_nanos());
        let Some(addr) = set
            .changes
            .iter()
            .find(|change| change.table == *tables::LEASES.name())
            .map(|change| addrs[&change.key])
        else {
            continue;
        };
        if named.contains(&revision) {
            continue;
        }
        if acked.contains(&revision) {
            cut.lost.push((revision, at));
            continue;
        }
        let moved = set
            .changes
            .iter()
            .filter(|change| change.table == *tables::LEASES_BY_CLIENT.name())
            .map(|change| {
                clients.get(&change.key).cloned().unwrap_or_else(|| {
                    panic!("revision {revision} moves the entry of no known client")
                })
            })
            .collect();
        cut.commits.push(Commit {
            revision,
            at,
            addr,
            moved,
        });
        cut.rows.extend(rows.get(&revision).cloned());
    }
    cut
}

/// Checks the data directory against the ACKs of every run so far (`runs`, the last one
/// ended by this cut) and records the cut in `carried`.
///
/// What each check proves. 1: every ACK is in the rows at its revision or later. 2: every
/// ACK has its history row, except one that a later change of its address superseded and
/// whose row the cut lost no longer than the promised delay (ADR 0030) before the end of
/// its run (both times from the journal at the cut: the commit's and the newest change
/// set's): a loss beyond the writer's promise fails. 3: the table equals the rows and the
/// index. 4, the proof of no address on two clients, walks per address in revision order
/// every lease commit of the runs: an ACK; a commit without an ACK known from its history
/// row (a commit slower than the commit's wait completes without an ACK and still lands:
/// the product's path, not a failure); and a commit whose history row the cut lost, read
/// from the journal (a lease commit is one change set and moves the client index entry of
/// the client that takes the address; a renewal or a release by the row's client moves
/// none) with the lease row it wrote last. A grant to client B fails while another client A
/// still holds the address (A's end later than the grant's time) and A made no commit of
/// its own since its last known `Active` state; A stops holding by a release, its end (the
/// node acknowledges no expiry), or a final row that is not `Active`; a release by a client
/// that does not hold the address fails; a final row must name the client the walk
/// reached, and a history row of an acknowledged or inferred commit must match its ACK or
/// final row. So a hand-over to B is proven when A's acknowledged or known release, A's
/// end, or a final row of A that is not `Active` came before it; it fails while A's
/// binding runs and A made no journal commit since its last known `Active` state; and it is
/// residual while A's binding runs after such a journal commit of A, which the journal
/// cannot tell as a release (the load's path) or a renewal (a defect of the guard). A grant
/// that moves no index entry of its client is read as the holder's own commit: such a
/// misread can occur only inside the journal's part, and it lands in the residual or fails
/// at the final row. The residual is counted with its addresses, beside the acknowledged
/// hand-overs, each of which passed the same guard.
///
/// The store keeps the whole journal (`store_config`); a journal trimmed past the previous
/// cut fails. Blind: a clock step inside a run; the check that a client holds one bound
/// row sees the final rows only. A cut does not count when its run committed nothing, or
/// when the run's clock (its `READY` line) is earlier than the end of the run before (the
/// clock stepped back across the reboot); a re-check of a cut keeps its verdict.
#[allow(clippy::too_many_lines, reason = "the four checks, read top to bottom")]
async fn verify(dir: &Path, runs: &[Logged], carried: &mut Carried) -> Verified {
    assert!(
        carried.cuts.len() + 1 == runs.len() || carried.cuts.len() == runs.len(),
        "the gaps file holds {} cuts, the ACK file {} runs",
        carried.cuts.len(),
        runs.len()
    );
    let acks: Vec<Ack> = runs.iter().flat_map(|run| run.acks.clone()).collect();
    let acked: HashSet<u64> = acks.iter().map(|ack| ack.revision).collect();
    assert!(
        carried
            .checked
            .is_none_or(|checked| acked.contains(&checked)),
        "the gaps file was written after the ACK of revision {:?}, which the ACK file lacks: \
         it belongs to another campaign",
        carried.checked
    );
    let raft = RaftStore::open(store_config(dir))
        .await
        .expect("the store reopens");
    let before = raft.read(ReadConsistency::Local).await.expect("a view");
    let (previous, ended) = carried
        .cuts
        .last()
        .map_or((0, i128::MIN), |cut| (cut.head, cut.at));
    let recheck = carried.cuts.len() == runs.len();
    let (head, journal, _) = reach(before.as_ref());
    if recheck {
        assert_eq!(
            head, previous,
            "the data directory moved on since its last cut, but the ACK file has no READY \
             line for that run (the cut came before READY reached the log): the cut cannot \
             be counted"
        );
    } else {
        let mut cut = read_cut(before.as_ref(), &acked, previous);
        cut.not_counted = if cut.head == previous {
            Some("the run committed nothing; repeat the power-off".to_owned())
        } else if runs.last().is_some_and(|run| run.clock < ended) {
            Some("the clock stepped back across the reboot".to_owned())
        } else {
            None
        };
        carried.cuts.push(cut);
    }
    drop(before);
    catch_up(&raft).await;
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
    assert!(!node.trim().is_empty(), "the directory has no node id");
    // Absent while no history row exists (a cut before the first commit): then the cut
    // holds nothing to check and the next check names the directory.
    let identity = history.first().map(|((at, _, addr), _, _)| {
        format!("node={} first={}/{addr}", node.trim(), at.unix_nanos())
    });
    assert!(
        carried.identity.is_none() || identity.is_none() || carried.identity == identity,
        "the gaps file belongs to another data directory ({:?}; this one is {identity:?}): \
         remove it before the first run of a campaign",
        carried.identity
    );
    let mut verified = Verified {
        acks: acks.len(),
        rows: rows.len(),
        run: runs.len(),
        recheck,
        not_counted: carried.cuts.last().and_then(|cut| cut.not_counted.clone()),
        journal,
        dropped: runs.last().map_or(0, |run| run.dropped),
        ..Verified::default()
    };

    // 1. No acknowledged lease lost.
    let vrf = vrf_id();
    for ack in &acks {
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
            let read = (
                hex(&row.client.identity()),
                format!("{:?}", row.state),
                row.ends.unix_nanos(),
            );
            assert_eq!(
                read,
                (ack.identity.clone(), ack.state.clone(), ack.ends),
                "the row at the revision of {ack:?} differs"
            );
        }
    }
    // 2. Every ACK's history row is there, or a later change of its address superseded it
    // and the cut lost it within the promised delay (ADR 0030). A rebuilt row records the
    // state of the lease row; a renewal's rebuilt row reads as a grant.
    let events = history_events(&history);
    let promised = promised_delay();
    for (run, cut) in runs.iter().zip(&carried.cuts) {
        for ack in &run.acks {
            let kinds = if ack.kind == "Renewed" {
                vec![ack.kind.clone(), "Granted".to_owned()]
            } else {
                vec![ack.kind.clone()]
            };
            if kinds
                .into_iter()
                .any(|kind| events.contains(&(ack.addr, ack.identity.clone(), ack.ends, kind)))
            {
                continue;
            }
            let superseded = revisions[&(vrf, ack.addr)].0 > ack.revision;
            assert!(superseded, "the history row of {ack:?} is missing");
            let (_, committed) = cut
                .lost
                .iter()
                .find(|(revision, _)| *revision == ack.revision)
                .unwrap_or_else(|| {
                    panic!("{ack:?} lost its history row, but not in the cut of its run")
                });
            let age = Duration::from_nanos(u64::try_from(cut.at - committed).unwrap_or(0));
            assert!(
                age <= promised,
                "{ack:?} lost its history row {} ms before the end of its run, beyond the \
                 promised {} ms",
                age.as_millis(),
                promised.as_millis()
            );
            verified.excused.0 += 1;
            verified.excused.1 = verified.excused.1.max(age);
        }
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
    // 4. No address on two clients, from the ACKs, the history and the journal.
    let commits: Vec<&Commit> = carried.cuts.iter().flat_map(|cut| &cut.commits).collect();
    let inferred: HashSet<u64> = commits.iter().map(|commit| commit.revision).collect();
    let finals: HashMap<u64, &Ack> = carried
        .cuts
        .iter()
        .flat_map(|cut| &cut.rows)
        .map(|row| (row.revision, row))
        .collect();
    let logged: HashMap<u64, &Ack> = acks.iter().map(|ack| (ack.revision, ack)).collect();
    let known: BTreeMap<u64, Ack> = history
        .iter()
        .filter_map(|(_, event, _)| {
            let revision = event.revision?.0;
            // A history row of an acknowledged or inferred commit is that commit's row.
            if let Some(row) = logged.get(&revision).or(finals.get(&revision)) {
                let read = (
                    event.addr,
                    hex(&event.client.identity()),
                    event.ends.unix_nanos(),
                );
                assert_eq!(
                    read,
                    (row.addr, row.identity.clone(), row.ends),
                    "the history row of revision {revision} differs from {row:?}"
                );
            }
            (!acked.contains(&revision) && !inferred.contains(&revision)).then(|| {
                let known = Ack {
                    revision,
                    kind: "Known".to_owned(),
                    addr: event.addr,
                    identity: hex(&event.client.identity()),
                    state: format!("{:?}", event.state),
                    ends: event.ends.unix_nanos(),
                    cltt: event.at.unix_nanos(),
                };
                (revision, known)
            })
        })
        .collect();
    verified.known = known.len();
    let mut walk: BTreeMap<Ipv4Addr, Vec<Step>> = BTreeMap::new();
    for ack in acks.iter().chain(known.values()) {
        let steps = walk.entry(ack.addr).or_default();
        steps.push((ack.revision, Some(ack), None));
    }
    for commit in commits {
        verified.inferred += 1;
        let last = finals.get(&commit.revision).copied();
        let steps = walk.entry(commit.addr).or_default();
        steps.push((commit.revision, last, Some(commit)));
    }
    let unbounded = i128::MAX;
    for (addr, mut steps) in walk {
        steps.sort_by_key(|(revision, _, _)| *revision);
        // The client of the row, the client that may hold the address with its end, and
        // whether the holder made a journal commit of its own since its last known
        // `Active` state (a release or a renewal: the journal cannot tell which).
        let mut row: Option<&str> = None;
        let mut holder: Option<(&str, i128)> = None;
        let mut own = false;
        for (revision, entry, commit) in steps {
            verified.walked += 1;
            let (client, at, active, ends) = if let Some(commit) = commit {
                let mut moved = commit.moved.iter().map(String::as_str);
                if let Some(client) = moved.find(|id| Some(*id) != row) {
                    (client, commit.at, true, unbounded)
                } else {
                    let client = row.unwrap_or_else(|| {
                        panic!("{addr} at revision {revision}: a commit of no client")
                    });
                    // A commit of the row's client: it holds the address again or still,
                    // or released it.
                    if holder.is_none() {
                        holder = Some((client, unbounded));
                    }
                    own = true;
                    (client, commit.at, false, unbounded)
                }
            } else {
                let entry = entry.expect("an ACK or a known commit");
                let active = entry.state == "Active";
                (entry.identity.as_str(), entry.cltt, active, entry.ends)
            };
            let handed = row.is_some_and(|row| row != client);
            let acknowledged = commit.is_none() && entry.is_some_and(|e| e.kind != "Known");
            if acknowledged && active && handed {
                verified.acked_hand_overs += 1;
            }
            if active {
                if let Some((held, held_ends)) = holder
                    && held != client
                    && at < held_ends
                {
                    // A hand-over after the holder's own journal commit: its release (the
                    // load's path) or its renewal (a defect of the guard); the residual.
                    assert!(
                        own,
                        "{addr} was given to a second client while the first held it: \
                         revision {revision} to {client} at {at}, while {held} held it to \
                         {held_ends}"
                    );
                    verified.residual.push(addr);
                }
                holder = Some((client, ends));
                own = false;
            } else if commit.is_none() {
                assert!(
                    holder.is_some_and(|(held, _)| held == client),
                    "{entry:?} released an address its client did not hold"
                );
                holder = None;
            }
            row = Some(client);
            // The lease row the journal commit wrote last: the one whole row known.
            if let (Some(_), Some(last)) = (commit, entry) {
                assert_eq!(
                    client, last.identity,
                    "{addr}: the final row's client differs from the walk's"
                );
                holder = (last.state == "Active").then_some((client, last.ends));
                own = false;
            }
        }
    }
    let now = Timestamp::now();
    // A commit past the commit's wait still lands (commit.rs), so a client the node picked
    // again meanwhile can hold a second address it was never told of: counted, not failed.
    let mut bound: HashMap<(PrefixId, Vec<u8>), Vec<u64>> = HashMap::new();
    for (key, lease) in rows.iter().filter(|(_, lease)| lease.is_bound(now)) {
        bound
            .entry((lease.scope, lease.client.identity()))
            .or_default()
            .push(revisions[key].0);
    }
    for held in bound.values().filter(|held| held.len() > 1) {
        assert!(
            held.iter()
                .filter(|revision| acked.contains(revision))
                .count()
                < 2,
            "a client holds two bound rows it was told of (revisions {held:?})"
        );
        verified.doubled += 1;
    }
    drop(view);
    raft.shutdown().await.expect("the store shuts down");
    carried.identity = identity.or(carried.identity.take());
    carried.checked = acks
        .iter()
        .map(|ack| ack.revision)
        .max()
        .or(carried.checked);
    verified
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_loses_no_acknowledged_lease() {
    let setting = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let (kills, hold) = (
        setting("TENKO_CRASH_KILLS", 3),
        setting("TENKO_CRASH_HOLD_MS", 0),
    );
    let started = Instant::now();
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut rng = Rng(0x00E2_4C4A);
    let mut runs: Vec<Logged> = Vec::new();
    let mut carried = Carried::default();
    let mut report = String::new();
    let mut last = Verified::default();
    let mut counted = 0;
    for kill in 1..=kills {
        // Every fifth kill comes 20 ms after READY: its run may commit nothing (not counted).
        let after = Duration::from_millis(if kill % 5 == 0 {
            20
        } else {
            300 + rng.below(1_200)
        });
        let seed = rng.next();
        let data_dir = data.clone();
        let run = tokio::task::spawn_blocking(move || run_node(&data_dir, seed, after, hold))
            .await
            .expect("the run");
        let (printed, clock) = parse_ready(&run.ready).expect("the READY line");
        assert_eq!(printed, hold, "the node's hold");
        let acked = run.acks.len();
        runs.push(Logged {
            clock,
            acks: run.acks,
            dropped: run.dropped,
        });
        last = verify(&data, &runs, &mut carried).await;
        counted += usize::from(last.not_counted.is_none());
        let line = format!(
            "kill {kill}: after {} ms, {acked} ACKs; {}; {}",
            after.as_millis(),
            last.line("CRASH"),
            run.ready
        );
        println!("{line}");
        report.push_str(&line);
        report.push('\n');
    }
    let total: usize = runs.iter().map(|run| run.acks.len()).sum();
    assert!(total > 0, "the load produced ACKs");
    if hold > 0 {
        assert!(
            last.known + last.inferred > 0,
            "a hold of {hold} ms left no commit without an ACK"
        );
    }
    let summary = format!(
        "CRASH OK: {counted} kills counted of {kills}, {total} ACKs checked, hold {hold} ms, \
         {} known from history, {} inferred from the journal, residual {} hand-overs, {} \
         acknowledged hand-overs, {} clients with a second bound row from an unacknowledged \
         commit, journal {}..{}, {} s",
        last.known,
        last.inferred,
        last.residual.len(),
        last.acked_hand_overs,
        last.doubled,
        last.journal.0,
        last.journal.1,
        started.elapsed().as_secs()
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
/// file `TENKO_LEASE_CRASH_ACKS` (every run so far, each starting with its `READY` line;
/// the procedure is in `bench/phase3-dhcp/results/`).
///
/// The file `TENKO_LEASE_CRASH_GAPS` carries one cut per run ([`verify`] says what the
/// checks prove), with the directory's identity and the last ACK revision checked: a file
/// of another directory or campaign is refused. It is required (without it every check
/// would read as the first); absent as a file, it starts empty; it is rewritten after the
/// check, also for a cut that does not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the check of a power-off run; run by hand on the lab VM"]
async fn verify_after_power_off() {
    let (Some(dir), Some(acks)) = (
        std::env::var_os("TENKO_LEASE_CRASH_VERIFY").map(PathBuf::from),
        std::env::var_os("TENKO_LEASE_CRASH_ACKS").map(PathBuf::from),
    ) else {
        return;
    };
    let gaps_file = std::env::var_os("TENKO_LEASE_CRASH_GAPS")
        .map(PathBuf::from)
        .expect("TENKO_LEASE_CRASH_GAPS names the gaps file of the campaign");
    let runs = parse_runs(&std::fs::read_to_string(&acks).expect("the ACK file"));
    let mut carried = load_carried(&gaps_file);
    let verified = verify(&dir, &runs, &mut carried).await;
    save_carried(&gaps_file, &carried);
    println!("{}", verified.line("POWER-OFF"));
}

/// A node on a data directory with its committer, for the regression tests.
struct TestNode {
    raft: RaftStore,
    leases: StoreLeases,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    ticket: u64,
}

impl TestNode {
    async fn open(data: &Path) -> Self {
        let raft = RaftStore::open(store_config(data)).await.expect("opens");
        let store: Arc<dyn Store> = Arc::new(raft.clone());
        let view = raft.read(ReadConsistency::Local).await.expect("a view");
        let table = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
        drop(view);
        let (leases, committer) = StoreLeases::new(
            store,
            SharedLeases::new(table),
            NODE,
            CommitSettings::default(),
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(committer.run(stop.clone()));
        Self {
            raft,
            leases,
            stop,
            task,
            ticket: 0,
        }
    }

    /// Commits a change of `client` at `addr` and returns its ACK.
    async fn commit(
        &mut self,
        client: u32,
        addr: Ipv4Addr,
        kind: LeaseEventKind,
        cltt: Timestamp,
        ends: Timestamp,
    ) -> Ack {
        let state = if kind == LeaseEventKind::Released {
            BindingState::Released
        } else {
            BindingState::Active
        };
        let change = PendingChange::new(
            kind,
            vrf_id(),
            scope_id(),
            addr,
            1,
            &mac(client),
            client_id(client).as_deref(),
            state,
            cltt,
            ends,
        );
        self.ticket += 1;
        self.leases
            .submit(&change, Ticket(self.ticket))
            .expect("submitted");
        // One change in flight: its completion is the one `completed` reports.
        tokio::time::timeout(Duration::from_secs(30), self.leases.completed())
            .await
            .expect("completed");
        let mut done = Vec::new();
        self.leases.completions(&mut done);
        let revision = done.pop().expect("completed").outcome.expect("committed");
        Ack {
            revision: revision.0,
            kind: format!("{kind:?}"),
            addr,
            identity: hex(&identity(client)),
            state: format!("{state:?}"),
            ends: ends.unix_nanos(),
            cltt: cltt.unix_nanos(),
        }
    }

    /// The cut: the writer flushes, the history rows whose lease revision `lost` names are
    /// deleted, and the node stops.
    async fn cut(self, lost: impl Fn(u64) -> bool) {
        self.stop.cancel();
        self.task.await.expect("the committer");
        let view = self
            .raft
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let mut cut = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
        for (key, event, _) in read_history(view.as_ref()) {
            if event.revision.is_some_and(|revision| lost(revision.0)) {
                cut.delete(tables::HISTORY.name().clone(), tables::HISTORY.key(&key));
            }
        }
        drop(view);
        self.raft.propose(cut).await.expect("the history is cut");
        self.raft.shutdown().await.expect("shuts down");
    }
}

const X: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const Y: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);

/// `start` plus `millis`.
fn plus(start: Timestamp, millis: u64) -> Timestamp {
    start
        .checked_add(Duration::from_millis(millis))
        .expect("a time")
}

/// The panic message of a check that must fail.
async fn refused(dir: PathBuf, runs: Vec<Logged>, mut carried: Carried) -> String {
    let panic = tokio::spawn(async move {
        verify(&dir, &runs, &mut carried).await;
    })
    .await
    .expect_err("the check fails")
    .into_panic();
    let fixed = panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned());
    panic
        .downcast_ref::<String>()
        .cloned()
        .or(fixed)
        .unwrap_or_default()
}

/// One run: a grant and its renewal, both history rows lost in the cut.
async fn grant_and_renew_lost(data: &Path) -> Vec<Logged> {
    let mut node = TestNode::open(data).await;
    let start = Timestamp::now();
    let ends = plus(start, LEASE_SECS * 1_000);
    let run = vec![
        node.commit(0, X, LeaseEventKind::Granted, start, ends)
            .await,
        node.commit(
            0,
            X,
            LeaseEventKind::Renewed,
            plus(start, 100),
            plus(ends, 100),
        )
        .await,
    ];
    node.cut(|_| true).await;
    vec![logged(run)]
}

/// A history row lost at a cut stays excused at later checks through the gaps file (saved
/// and loaded between them).
///
/// Regression: the lab's fourth power-off of one directory failed with "lost its history
/// row outside a cut" because each check started from an empty set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_history_row_lost_at_an_earlier_cut_stays_excused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let runs = grant_and_renew_lost(&data).await;
    let mut carried = load_carried(&gaps);
    let first = verify(&data, &runs, &mut carried).await;
    assert_eq!(first.excused.0, 1);
    save_carried(&gaps, &carried);
    let mut loaded = load_carried(&gaps);
    assert_eq!(loaded, carried);
    let again = verify(&data, &runs, &mut loaded).await;
    assert_eq!(again.excused.0, 1);
    // A re-check of a counted cut is no second count.
    let line = again.line("POWER-OFF");
    assert!(line.starts_with("RECHECK OK run 1: "), "{line}");
}

/// A history row lost further back than the promised delay before the end of its run
/// fails: the writer's promise of ADR 0030 is tested (the commit's time in the carried cut
/// is moved back, as an old loss would read).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_loss_beyond_the_promised_delay_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let runs = grant_and_renew_lost(&data).await;
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let grant = runs[0].acks[0].revision;
    let back = i128::try_from(promised_delay().as_nanos()).expect("small") * 2;
    for (revision, at) in &mut carried.cuts[0].lost {
        if *revision == grant {
            *at -= back;
        }
    }
    let message = refused(data, runs, carried).await;
    assert!(message.contains("beyond the promised"), "{message}");
}

/// The load's hand-overs pass: a release then another client's grant, and another
/// client's grant after the first binding ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legitimate_hand_overs_pass() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let past = now.checked_sub(Duration::from_secs(10)).expect("a time");
    let run = vec![
        node.commit(1, X, LeaseEventKind::Granted, now, ends).await,
        node.commit(1, X, LeaseEventKind::Released, plus(now, 10), plus(now, 10))
            .await,
        node.commit(2, X, LeaseEventKind::Granted, plus(now, 20), ends)
            .await,
        node.commit(3, Y, LeaseEventKind::Granted, past, plus(past, 5_000))
            .await,
        node.commit(4, Y, LeaseEventKind::Granted, plus(now, 30), ends)
            .await,
    ];
    node.cut(|_| false).await;
    let verified = verify(&data, &[logged(run)], &mut Carried::default()).await;
    assert_eq!(
        (
            verified.walked,
            verified.acked_hand_overs,
            verified.residual.len()
        ),
        (5, 2, 0)
    );
}

/// One run with two commits that complete without an ACK and still land (a commit slower
/// than the commit's wait): on `X` client 1's release between its acknowledged grant and
/// client 2's acknowledged grant; on `Y` client 3's grant before its acknowledged release.
/// The cut loses the history rows of the two when `lose` is set. Returns the run and the
/// two revisions without an ACK.
async fn late_commits(data: &Path, lose: bool) -> (Vec<Ack>, [u64; 2]) {
    let mut node = TestNode::open(data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let mut run = vec![node.commit(1, X, LeaseEventKind::Granted, now, ends).await];
    let release = plus(now, 10);
    let late = [
        node.commit(1, X, LeaseEventKind::Released, release, release)
            .await
            .revision,
        node.commit(3, Y, LeaseEventKind::Granted, plus(now, 20), ends)
            .await
            .revision,
    ];
    run.push(
        node.commit(2, X, LeaseEventKind::Granted, plus(now, 30), ends)
            .await,
    );
    let gone = plus(now, 40);
    run.push(
        node.commit(3, Y, LeaseEventKind::Released, gone, gone)
            .await,
    );
    node.cut(|revision| lose && late.contains(&revision)).await;
    (run, late)
}

/// A commit without an ACK whose history row survived is a known step: a late release
/// before another client's grant, and a late grant before its client's release, pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_commits_are_known_from_history() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let (run, _) = late_commits(&data, false).await;
    let verified = verify(&data, &[logged(run)], &mut Carried::default()).await;
    assert_eq!(
        (verified.known, verified.inferred, verified.residual.len()),
        (2, 0, 0)
    );
}

/// The same commits with their history rows lost are read from the journal: the late grant
/// names its client and passes; the late release is the holder's own commit, so the grant
/// after it is the residual (rule b). Without that commit the grant fails while the first
/// client held the address (rule a: the commit is taken out of the carried cut).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_commits_with_lost_rows_are_read_from_the_journal() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let (run, [release, _]) = late_commits(&data, true).await;
    let runs = vec![logged(run)];
    let mut carried = Carried::default();
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!(
        (verified.known, verified.inferred, verified.residual.clone()),
        (0, 2, vec![X])
    );
    assert!(
        verified
            .line("POWER-OFF")
            .starts_with("POWER-OFF OK run 1: residual 1 hand-overs ")
    );
    carried.cuts[0]
        .commits
        .retain(|commit| commit.revision != release);
    let message = refused(data, runs, carried).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
}

/// The refusal of a run of one acknowledged grant to client 1 on `X`, after a history row of
/// client 2 (`kind`, at the grant's revision plus `offset`) is forged into the store.
async fn forged_row(kind: LeaseEventKind, offset: u64) -> String {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let first = node.commit(1, X, LeaseEventKind::Granted, now, ends).await;
    node.cut(|_| false).await;
    let raft = RaftStore::open(store_config(&data)).await.expect("opens");
    let (state, ends) = if kind == LeaseEventKind::Released {
        (BindingState::Released, plus(now, 10))
    } else {
        (BindingState::Active, ends)
    };
    let forged = LeaseEvent {
        at: plus(now, 10),
        kind,
        addr: X,
        vrf: vrf_id(),
        scope: scope_id(),
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(mac(2).to_vec()),
            client_id: client_id(2).map(HexBytes),
        },
        state,
        ends,
        hostname: None,
        node: NODE,
        revision: None,
        names: None,
    };
    let row = batch::history_batch(&forged, Some(Revision(first.revision + offset)), now);
    raft.propose(row.expect("encodes")).await.expect("forged");
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    refused(data, vec![logged(vec![first])], Carried::default()).await
}

/// A history row that names a commit the ACK log contradicts fails: a second client's grant
/// while the first held the address, a release by a client that does not hold it, and a
/// second row at the acknowledged revision that names another client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_commit_that_contradicts_the_log_fails() {
    for (kind, offset, expected) in [
        (LeaseEventKind::Granted, 1, "was given to a second client"),
        (
            LeaseEventKind::Released,
            1,
            "released an address its client did not hold",
        ),
        (LeaseEventKind::Granted, 0, "differs from"),
    ] {
        let message = forged_row(kind, offset).await;
        assert!(message.contains(expected), "{message}");
    }
}

/// Check 1 fails on an acknowledged lease whose row is lost, whose row is older than its
/// ACK, or whose row names another client at its revision; check 2 on an ACK without its
/// history row that nothing superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_ack_fails() {
    for (case, expected) in [
        (0, "is lost"),
        (1, "regressed"),
        (2, "the row at the revision of"),
        (3, "is missing"),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        let now = Timestamp::now();
        let ack = node
            .commit(1, X, LeaseEventKind::Granted, now, plus(now, 1_000))
            .await;
        node.cut(|_| false).await;
        let mut wrong = ack.clone();
        match case {
            0 => wrong.addr = Y,
            1 => wrong.revision += 1_000,
            2 => wrong.identity = hex(&identity(9)),
            _ => wrong.kind = "Rebound".to_owned(),
        }
        let message = refused(data, vec![logged(vec![ack, wrong])], Carried::default()).await;
        assert!(message.contains(expected), "{message}");
    }
}

/// A client with two bound rows fails when it was told of both; a second row from a commit
/// without an ACK (one past the commit's wait) is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_bound_rows_of_one_client() {
    for told in [true, false] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        let now = Timestamp::now();
        let ends = plus(now, LEASE_SECS * 1_000);
        let mut run = vec![
            node.commit(1, X, LeaseEventKind::Granted, now, ends).await,
            node.commit(1, Y, LeaseEventKind::Granted, plus(now, 10), ends)
                .await,
        ];
        node.cut(|_| false).await;
        if told {
            let message = refused(data, vec![logged(run)], Carried::default()).await;
            assert!(
                message.contains("two bound rows it was told of"),
                "{message}"
            );
        } else {
            run.pop();
            let verified = verify(&data, &[logged(run)], &mut Carried::default()).await;
            assert_eq!((verified.doubled, verified.known), (1, 1));
        }
    }
}

/// A journal trimmed past the previous cut fails by name: the commits between cannot be
/// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trimmed_journal_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let run = vec![
        node.commit(1, X, LeaseEventKind::Granted, now, plus(now, 1_000))
            .await,
    ];
    node.cut(|_| false).await;
    // The shipped limits on a small journal: one more change set trims all others.
    let mut config = store_config(&data);
    config.journal_retention = 1;
    let raft = RaftStore::open(config).await.expect("opens");
    let mut trim = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    trim.delete(tables::HISTORY.name().clone(), vec![0]);
    raft.propose(trim).await.expect("trimmed");
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    let message = refused(data, vec![logged(run)], Carried::default()).await;
    assert!(
        message.contains("the journal does not reach back to the previous cut"),
        "{message}"
    );
}

/// A run of journal commits in which one client takes part is proven whatever its length
/// (rule c); a final row naming another client than the store's fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_commits_of_one_client_are_proven() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let run = vec![node.commit(1, X, LeaseEventKind::Granted, now, ends).await];
    for millis in 1..=4 {
        node.commit(1, X, LeaseEventKind::Renewed, plus(now, millis), ends)
            .await;
    }
    node.commit(1, X, LeaseEventKind::Released, plus(now, 5), plus(now, 5))
        .await;
    let acked = run[0].revision;
    node.cut(|revision| revision > acked).await;
    let runs = vec![logged(run)];
    let mut carried = Carried::default();
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!((verified.inferred, verified.residual.len()), (5, 0));
    // The catch-up's history row of the final row catches it first.
    carried.cuts[0].rows[0].identity = hex(&identity(9));
    let message = refused(data, runs, carried).await;
    assert!(message.contains("differs from"), "{message}");
}

/// A journal grant to another client after the holder's binding ended passes (rule d); the
/// same grant read as moving no index entry (a misread) is taken as the holder's own commit
/// and fails at the final row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_journal_grant_after_an_expired_binding_passes() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let past = now.checked_sub(Duration::from_secs(10)).expect("a time");
    let run = vec![
        node.commit(1, X, LeaseEventKind::Granted, past, plus(past, 5_000))
            .await,
    ];
    let ends = plus(now, LEASE_SECS * 1_000);
    node.commit(2, X, LeaseEventKind::Granted, now, ends).await;
    let acked = run[0].revision;
    node.cut(|revision| revision > acked).await;
    let runs = vec![logged(run)];
    let mut carried = Carried::default();
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!((verified.inferred, verified.residual.len()), (1, 0));
    carried.cuts[0].commits[0].moved.clear();
    let message = refused(data, runs, carried).await;
    assert!(message.contains("final row"), "{message}");
}

/// Journal commits that end in a release leave no holder: the next run's grant to another
/// client passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_commits_ending_in_a_release_leave_no_holder() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let mut runs = vec![logged(vec![
        node.commit(1, X, LeaseEventKind::Granted, now, ends).await,
    ])];
    for (client, kind, millis) in [
        (1, LeaseEventKind::Released, 10),
        (2, LeaseEventKind::Granted, 20),
        (2, LeaseEventKind::Released, 30),
    ] {
        let at = plus(now, millis);
        let ends = if kind == LeaseEventKind::Released {
            at
        } else {
            ends
        };
        node.commit(client, X, kind, at, ends).await;
    }
    let acked = runs[0].acks[0].revision;
    node.cut(|revision| revision > acked).await;
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    runs.push(logged(vec![
        node.commit(3, X, LeaseEventKind::Granted, now, plus(now, 1_000))
            .await,
    ]));
    node.cut(|_| false).await;
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!((verified.inferred, verified.acked_hand_overs), (3, 1));
}

/// A holder known only from the journal holds across runs: the next run's acknowledged
/// grant to another client within its binding fails without the release between (taken out
/// of the carried cut, as a lost one would read).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_from_the_journal_holds_across_runs() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    node.commit(1, X, LeaseEventKind::Granted, now, ends).await;
    node.cut(|_| true).await;
    let mut runs = vec![logged(Vec::new())];
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let mut node = TestNode::open(&data).await;
    let release = plus(now, 10);
    let late = node
        .commit(1, X, LeaseEventKind::Released, release, release)
        .await
        .revision;
    runs.push(logged(vec![
        node.commit(2, X, LeaseEventKind::Granted, plus(now, 20), ends)
            .await,
    ]));
    node.cut(|revision| revision == late).await;
    verify(&data, &runs, &mut carried).await;
    carried.cuts[1]
        .commits
        .retain(|commit| commit.revision != late);
    let message = refused(data, runs, carried).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
}

/// A cut whose run committed nothing, and one whose run's clock is earlier than the end of
/// the run before, do not count; the checks still run and the cut is carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cuts_that_do_not_count() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let mut runs = vec![logged(vec![
        node.commit(1, X, LeaseEventKind::Granted, now, ends).await,
    ])];
    node.cut(|_| false).await;
    let mut carried = Carried::default();
    let counted = verify(&data, &runs, &mut carried).await;
    assert_eq!(counted.not_counted, None);
    TestNode::open(&data).await.cut(|_| false).await;
    runs.push(logged(Vec::new()));
    let idle = verify(&data, &runs, &mut carried).await;
    let idle = idle.line("POWER-OFF");
    assert!(
        idle.starts_with("POWER-OFF NOT COUNTED (the run committed nothing"),
        "{idle}"
    );
    // A re-check through the gaps file keeps the verdict.
    let gaps = dir.path().join("gaps");
    save_carried(&gaps, &carried);
    carried = load_carried(&gaps);
    let again = verify(&data, &runs, &mut carried).await.line("POWER-OFF");
    assert_eq!(again, idle);
    let mut node = TestNode::open(&data).await;
    let ack = node.commit(2, Y, LeaseEventKind::Granted, now, ends).await;
    node.cut(|_| false).await;
    runs.push(Logged {
        clock: 0,
        ..logged(vec![ack])
    });
    let stepped = verify(&data, &runs, &mut carried).await;
    assert_eq!(
        stepped.not_counted.as_deref(),
        Some("the clock stepped back across the reboot")
    );
    assert_eq!(carried.cuts.len(), 3);
}

/// An ACK line the power-off cut short is dropped (at the end of the file, or run into the
/// next `READY` line); a malformed line anywhere else, and a run that held its ACK lines,
/// are refused.
#[test]
fn the_ack_file_is_read_strictly() {
    let ack = "ACK 7 Granted 192.0.2.10 aa Active 2 1 END";
    // The last line was cut inside its final number: every field parses, the marker lacks.
    let cut = "ACK 9 Granted 192.0.2.10 aa Active 2 1";
    let ready = "READY rows=0 hold_ms=0 clock=1";
    let runs = parse_runs(&format!("{ready}\n{ack}\nACK 8 Gr{ready}\n{ack}\n{cut}"));
    let lengths: Vec<_> = runs.iter().map(|run| (run.acks.len(), run.clock)).collect();
    assert_eq!(lengths, [(1, 1), (1, 1)]);
    let refusal = |text: String| {
        let panic = std::panic::catch_unwind(|| parse_runs(&text)).expect_err("refused");
        panic.downcast_ref::<String>().cloned().unwrap_or_default()
    };
    let inside = refusal(format!("{ready}\nACK 9 Gra\n{ack}\n"));
    assert!(
        inside.contains("a malformed ACK line inside a run"),
        "{inside}"
    );
    let held = refusal("READY hold_ms=50 clock=1\n".to_owned());
    assert!(held.contains("the lab runs with 0"), "{held}");
}

/// A gaps file of another data directory or another campaign is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_gaps_file_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let runs = grant_and_renew_lost(&data).await;
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let mut other = carried.clone();
    other.checked = Some(u64::MAX);
    let message = refused(data.clone(), runs.clone(), other).await;
    assert!(message.contains("another campaign"), "{message}");
    let mut other = carried.clone();
    other.identity = Some("node=1 first=0/192.0.2.99".to_owned());
    save_carried(&gaps, &other);
    let message = refused(data, runs, load_carried(&gaps)).await;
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
