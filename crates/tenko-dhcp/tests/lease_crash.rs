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
//! perfdhcp run). The child writes one line per ACK
//! to its standard output only after the ticket completed, which is after the durable
//! commit (a line the parent has read is an ACK a client received), a `REL` line per
//! release it handed off, and its clock every `CLOCK_EVERY`. The parent kills the child at a
//! pseudo-random moment, closes the run's log with a `CUT` marker, opens the data directory
//! and checks the whole log (`verify`): every ACK in the rows, no address on two clients,
//! every ACK's history row (ADR 0030), and the table rebuilt equal to the rows.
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
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt::Write as _,
    io::{BufRead, BufReader, Write as _},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use ipnet::Ipv4Net;
use lease_support::{NODE, client_id, decided_on, mac, scope_row_of};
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
        CommitSettings, LeaseIndex, LeaseTable, MemLeaseTable, OfferTable, PendingChange,
        SharedLeases, StoreLeases, batch, derived, rebuild_from_view,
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
/// How often the node prints its clock (`T` lines), so the check sees where its log ends.
const CLOCK_EVERY: Duration = Duration::from_millis(100);
/// How far the end of a cut (the proposer's time of its last lease commit) may lie after
/// the last clock line of its run: far above `CLOCK_EVERY`, below any reboot, so a larger
/// gap is a lost tail of the log or a run missing from it.
const LOG_TAIL: Duration = Duration::from_secs(2);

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
        revision: Revision::ZERO,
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
    let (head, _, _) = reach(view.as_ref());
    drop(view);
    let node_id = std::fs::read_to_string(dir.join(NODE_ID_FILE)).expect("the node id");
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
    // The lease fence: the first start on a data directory writes the scope's row.
    let fence = scope_row_of(store.as_ref(), scope_id()).await;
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
    let mut clocked = Instant::now();
    let stdout = std::io::stdout();
    {
        let mut out = stdout.lock();
        writeln!(
            out,
            "READY rows={rows} open_ms={} rebuild_ms={} hold_ms={hold} clock={} head={head} \
             node={}",
            opened.as_millis(),
            rebuilt.as_millis(),
            Timestamp::now().unix_nanos(),
            node_id.trim()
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
            let change = decided_on(change, fence);
            ticket += 1;
            if lease_store.submit(&change, Ticket(ticket)).is_ok() {
                // A RELEASE gets no reply: the line says the client let the address go. It
                // follows the submit (a refused hand-off makes no release) through the same
                // queue as the ACK lines, so the log keeps their order.
                if change.kind == LeaseEventKind::Released {
                    let line = format!("REL {} {} END", hex(id), change.addr);
                    waiting.push_back((Instant::now() + Duration::from_millis(hold), line));
                }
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
            writeln!(out, "DROPPED {dropped} END").expect("stdout");
        }
        while waiting
            .front()
            .is_some_and(|(due, _)| *due <= Instant::now())
        {
            let (_, line) = waiting.pop_front().expect("a held line");
            writeln!(out, "{line}").expect("stdout");
        }
        if clocked.elapsed() >= CLOCK_EVERY {
            clocked = Instant::now();
            writeln!(out, "T {} END", Timestamp::now().unix_nanos()).expect("stdout");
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

/// The ACK line of `ack`, as the node prints it; the end marker shows a whole line.
fn ack_line(ack: &Ack) -> String {
    format!(
        "ACK {} {} {} {} {} {} {} END",
        ack.revision, ack.kind, ack.addr, ack.identity, ack.state, ack.ends, ack.cltt
    )
}

/// The body of a whole protocol line (`<prefix><body> END`).
fn whole<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.strip_prefix(prefix)?.strip_suffix(" END")
}

/// What a client learned: an ACK, or that the client released an address (`REL`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Ack(Ack),
    Rel(String, Ipv4Addr),
}

/// One run of the log, from its `READY` line to its `CUT` marker: the node's hold of its
/// lines, its clock, the highest lease revision before the run (`head`) and its node id; its
/// ACK and REL lines in log order; the clock of its last clock line and the largest gap
/// between two of them; and the history rows its writer dropped.
#[derive(Debug, Clone, Default)]
struct Logged {
    hold: u64,
    clock: i128,
    head: u64,
    node: String,
    events: Vec<Event>,
    last: i128,
    gap: i128,
    dropped: u64,
}

impl Logged {
    fn acks(&self) -> impl Iterator<Item = &Ack> {
        self.events.iter().filter_map(|event| match event {
            Event::Ack(ack) => Some(ack),
            Event::Rel(..) => None,
        })
    }

    /// Reads one line of the run: false for a protocol line that does not parse (any other
    /// line is ignored).
    fn read(&mut self, line: &str) -> bool {
        if line.starts_with("ACK ") {
            let Some(ack) = parse_ack(line) else {
                return false;
            };
            self.events.push(Event::Ack(ack));
        } else if line.starts_with("REL ") {
            let Some((client, addr)) = whole(line, "REL ").and_then(|rest| rest.split_once(' '))
            else {
                return false;
            };
            let Ok(addr) = addr.parse() else {
                return false;
            };
            self.events.push(Event::Rel(client.to_owned(), addr));
        } else if line.starts_with("T ") {
            let Some(clock) = whole(line, "T ").and_then(|clock| clock.parse::<i128>().ok()) else {
                return false;
            };
            self.gap = self.gap.max(clock - self.last);
            self.last = clock;
        } else if line.starts_with("DROPPED ") {
            let Some(dropped) = whole(line, "DROPPED ").and_then(|count| count.parse().ok()) else {
                return false;
            };
            self.dropped = dropped;
        }
        true
    }
}

/// The figures of a `READY` line (from `READY` on).
fn parse_ready(line: &str) -> Option<Logged> {
    let field = |name: &str| line.split(' ').find_map(|word| word.strip_prefix(name));
    let clock = field("clock=")?.parse().ok()?;
    Some(Logged {
        hold: field("hold_ms=")?.parse().ok()?,
        clock,
        head: field("head=")?.parse().ok()?,
        node: field("node=")?.to_owned(),
        last: clock,
        ..Logged::default()
    })
}

/// The runs of a log. A `READY` line opens a run (libtest may write before it on its line);
/// the marker `CUT <n>`, which the campaign writes after the n-th power-off, closes it: the
/// markers count from 1 and each closes exactly one run. `ACK`, `REL`, `T` and `DROPPED`
/// lines belong to the open run; any other line is ignored. A protocol line the power-off
/// cut short is accepted only as the last line of its run.
fn parse_log(text: &str) -> Vec<Logged> {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut runs = Vec::new();
    let mut open: Option<Logged> = None;
    for (index, line) in lines.iter().enumerate() {
        if let Some(number) = line.strip_prefix("CUT ") {
            let run = open
                .take()
                .unwrap_or_else(|| panic!("`{line}` closes no run: its READY line is missing"));
            assert_eq!(
                number.parse::<usize>().ok(),
                Some(runs.len() + 1),
                "the marker `{line}` is out of order"
            );
            runs.push(run);
        } else if let Some(at) = line.find("READY") {
            assert!(
                open.is_none(),
                "two READY lines before the marker CUT {}: a marker is missing",
                runs.len() + 1
            );
            open = Some(
                parse_ready(&line[at..])
                    .unwrap_or_else(|| panic!("a READY line without its figures: {line}")),
            );
        } else if let Some(run) = open.as_mut() {
            let last = lines
                .get(index + 1)
                .is_none_or(|next| next.starts_with("CUT "));
            assert!(
                run.read(line) || last,
                "a malformed line inside run {}: {line}",
                runs.len() + 1
            );
        }
    }
    assert!(open.is_none(), "the log does not end with a CUT marker");
    runs
}

/// One run of the node: started, killed `after` its `READY` line, its lines from `READY` on.
fn run_node(dir: &Path, seed: u64, after: Duration, hold: u64) -> String {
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
    std::iter::once(ready)
        .chain(received.try_iter())
        .collect::<Vec<_>>()
        .join("\n")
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

/// A lease commit read from the journal: its address, the proposer's time (the clock of
/// the node when it built the batch, not the commit's), and the clients whose client index
/// entry it moved (hex identities).
struct Commit {
    addr: Ipv4Addr,
    at: i128,
    moved: Vec<String>,
}

/// Every lease commit of the journal, by revision. A lease change is one change set (one
/// batch, `batch::build`): the lease row and the index entries it moves, and the client's
/// other active row in the scope that it ends, written with its expired history row in the
/// same set; the commit's address is the row without one.
fn lease_commits(view: &dyn ReadView) -> BTreeMap<u64, Commit> {
    let clients: HashMap<_, _> = (0..CLIENTS)
        .map(identity)
        .map(|id| {
            (
                tables::LEASES_BY_CLIENT.key(&(scope_id(), id.clone())),
                hex(&id),
            )
        })
        .collect();
    let addrs: HashMap<_, _> = view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases")
        .into_iter()
        .map(|(key, _, _)| (tables::LEASES.key(&key), key.1))
        .collect();
    let journal = &tenko_store::api::tables::JOURNAL;
    view.scan_typed(journal, KeyRange::all(), usize::MAX, false)
        .expect("the journal")
        .into_iter()
        .filter_map(|(revision, set, _)| {
            let ended: Vec<Ipv4Addr> = set
                .changes
                .iter()
                .filter(|change| change.table == *tables::HISTORY.name())
                .filter_map(|change| tables::HISTORY.decode_key(&change.key).ok())
                .map(|(_, _, addr)| addr)
                .collect();
            let addr = set
                .changes
                .iter()
                .filter(|change| change.table == *tables::LEASES.name())
                .map(|change| addrs[&change.key])
                .find(|addr| !ended.contains(addr))?;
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
            let at = set.at.unix_nanos();
            Some((revision.0, Commit { addr, at, moved }))
        })
        .collect()
}

/// How long after its lease commit a history row is promised to be written (ADR 0030,
/// `docs/dhcp.md` section 8.8: eventual within one second); a cut may lose no older row.
fn promised_delay() -> Duration {
    derived::DerivedSettings::default().tolerance
}

/// What the check proved, with its counts.
#[derive(Debug, Default)]
struct Verified {
    cuts: usize,
    node: String,
    /// Claim 1: the ACKs checked.
    acks: usize,
    /// Claim 2: the hand-overs to another client, each residual one with its cause, and the
    /// releases before a hand-over whose history row a cut lost (unproven releases) with the
    /// largest age before the end of their cut.
    hand_overs: usize,
    residual: Vec<String>,
    unproven: (usize, Duration),
    /// Claim 3: the excused ACKs and the largest age before the end of their cut.
    excused: (usize, Duration),
    /// Claim 4: the rows, and the clients with two bound rows (one from a commit without an
    /// ACK): counted only.
    rows: usize,
    doubled: usize,
    journal: (u64, u64),
    /// The largest gap between two clock lines of each run, in milliseconds.
    gaps: Vec<u128>,
}

/// The version of the check, in its result lines: a result of an older check does not count.
const CHECK: u32 = 2;

impl Verified {
    /// The result line; the campaign counts `POWER-OFF OK check=<CHECK> cuts=<n>`.
    fn line(&self, name: &str) -> String {
        format!(
            "{name} OK check={CHECK} cuts={} node={} acks={} residual=[{}]; {} hand-overs to \
             another client, {} after a release whose history row a cut lost (unproven, the \
             oldest {} ms before the end of its cut); {} history rows excused (the oldest {} ms before the end of its cut); {} rows equal \
             the rebuilt table and the index; {} clients with a second bound row from a commit \
             without an ACK; journal {}..{}; largest clock gap per run {:?} ms",
            self.cuts,
            self.node,
            self.acks,
            self.residual.join("; "),
            self.hand_overs,
            self.unproven.0,
            self.unproven.1.as_millis(),
            self.excused.0,
            self.excused.1.as_millis(),
            self.rows,
            self.doubled,
            self.journal.0,
            self.journal.1,
            self.gaps
        )
    }
}

/// Checks the data directory the last cut left against the log of every run of the
/// campaign, from the start each time: nothing is carried between checks.
///
/// The campaign: the first run starts on an empty directory (`head=0`), every run on this
/// directory's node, no run's clock earlier than the end of the cut before it, and the log
/// of each run reaches to within `LOG_TAIL` of its cut. Cut k ends at the head the `READY`
/// line of run k+1 names (the last cut at this directory's head); its end time is the
/// proposer's time of that lease commit, the node's clock as the `T` lines are. Every ACK
/// of run k lies above the run's own `READY` head and at or below its cut's head: one above
/// is a commit the cut lost (the store's log is durable as a prefix), one at or below the
/// start a reused revision or a log of another campaign.
///
/// 1. Every ACK is in the rows: at its revision the row is the ACK's client, state and end;
///    a newer row of another client follows a commit that moves an index entry (judged by
///    2); an older row fails.
/// 2. No address went to a second client while the first held it. A client holds an
///    address from its ACK to its release (acknowledged, or its `REL` line) or the lease's
///    end. A hand-over (an acknowledged grant to another client, or a journal commit without an
///    ACK that moves another client's index entry) needs a commit on the address between
///    the holder's last ACK and the hand-over that moves no index entry: a holder's renewal
///    or release on its row moves none, a hand-over moves the taker's. None fails. That
///    commit must be the holder's release: its history row (ADR 0031: it names the lease
///    row's revision and the kind; the catch-up rebuilds the newest row of an address) says
///    so, and a row of another kind fails. A missing row is an unproven release: the cut
///    took the writer's unflushed queue (ADR 0030 accepts that loss) and the next grant
///    superseded the release, so the catch-up, which rebuilds only an address's newest row,
///    cannot bring it back. It passes only within the commit's wait and the promised delay
///    before the end of its cut (claim 3's excuse) and fails otherwise. Its largest age is
///    reported and should stay near the writer's flush interval; one near the bound is a
///    writer or store stall to explain before the run counts (the kill test asserts it
///    within the promised delay). In a kill run of 0.3 to 1.5 s a hand-over inside the writer's unflushed
///    window is common (some 15 to 20 percent of them); a lab run of about 55 s under the
///    same load has that window only at its end, so a cut should show far fewer. With the
///    holder's `REL` logged the hand-over passes; without, it is residual when that commit
///    lies above the highest ACK of its run (a release whose line the cut lost), and fails
///    otherwise. A client told a new address while its hold on another is open fails,
///    unless its own commit there came between (a cut lost its acknowledged row, or the
///    clock stepped back).
/// 3. Every ACK has its history row after the start's catch-up (ADR 0030), or a later
///    change of its address superseded it and its cut came no later than the commit's wait
///    plus the writer's promised delay after its proposal (journal times are proposal
///    times; an acknowledged commit landed within the wait after its proposal, a commit
///    without an ACK may land later: a store stall longer than the window can fail a late
///    release before a hand-over, which fails safe).
/// 4. The table rebuilt from the store equals the rows and the client index.
///
/// Blind: a graceful shutdown or an unsafe disk cache (the lab must exclude both); a clock
/// step inside a run; an edited log; a holder with a newer row elsewhere (a clock step);
/// whether an unproven release was a release; the end of a cut is its last lease commit, a
/// little before the power-off. Two bound rows of one client are counted, not failed: the
/// committer ends a client's other active row in the commit of its new one, but a commit
/// that lands after the store's own timeout reaches the table only through the feed or a
/// restart, after a newer row was built without it. A run whose writer dropped history rows
/// (a full queue, by design) fails first: claims 2 and 3 do not hold at that load.
#[allow(clippy::too_many_lines, reason = "the checks, read top to bottom")]
async fn verify(dir: &Path, runs: &[Logged]) -> Verified {
    assert!(!runs.is_empty(), "the log holds no run");
    for (index, run) in runs.iter().enumerate() {
        assert!(
            run.dropped == 0,
            "the writer dropped {} rows in run {}: the history claim does not hold at this load",
            run.dropped,
            index + 1
        );
    }
    let node = std::fs::read_to_string(dir.join(NODE_ID_FILE))
        .unwrap_or_default()
        .trim()
        .to_owned();
    assert!(!node.is_empty(), "the directory has no node id");
    let raft = RaftStore::open(store_config(dir))
        .await
        .expect("the store reopens");
    catch_up(&raft).await;
    let view = raft.read(ReadConsistency::Local).await.expect("a view");
    let (head, journal, _) = reach(view.as_ref());
    assert!(
        journal.0 <= 1,
        "the journal does not reach back to the campaign's start (its oldest revision is {}): \
         the cuts cannot be verified",
        journal.0
    );
    let commits = lease_commits(view.as_ref());
    let at = |revision: u64| commits.get(&revision).map_or(i128::MIN, |commit| commit.at);
    let mut verified = Verified {
        cuts: runs.len(),
        node: node.clone(),
        journal,
        ..Verified::default()
    };
    // The history rows by the revision of the lease row they record (ADR 0031).
    let history = read_history(view.as_ref());
    let recorded: HashMap<u64, &LeaseEvent> = history
        .iter()
        .filter_map(|(_, event, _)| Some((event.revision?.0, event)))
        .collect();
    let allowed = CommitSettings::default().commit_wait + promised_delay();

    // The campaign: the head chain, the node, the clocks and the tail of each run's log.
    let heads: Vec<u64> = runs
        .iter()
        .skip(1)
        .map(|run| run.head)
        .chain([head])
        .collect();
    assert_eq!(
        runs[0].head, 0,
        "the first run did not start on an empty directory: the log misses the campaign's start"
    );
    let mut ended = i128::MIN;
    let mut highest = Vec::new();
    for (index, (run, &cut)) in runs.iter().zip(&heads).enumerate() {
        let number = index + 1;
        assert_eq!(
            run.node, node,
            "run {number} ran on node {}, this directory is node {node}",
            run.node
        );
        for ack in run.acks() {
            assert!(
                run.head < ack.revision && ack.revision <= cut,
                "run {number}'s {ack:?} lies outside the run's revisions ({}, {cut}]: the cut \
                 lost an acknowledged commit, or a run is missing from the log",
                run.head
            );
            assert!(
                commits.contains_key(&ack.revision),
                "the journal lacks the commit of {ack:?}"
            );
        }
        assert!(
            run.clock >= ended,
            "run {number}'s clock stepped back across the reboot, to before the end of the cut \
             before it"
        );
        ended = if cut == 0 { i128::MIN } else { at(cut) };
        let tail = u64::try_from(ended.saturating_sub(run.last)).unwrap_or(0);
        assert!(
            Duration::from_nanos(tail) <= LOG_TAIL,
            "the log of run {number} ends {} ms before its cut: its tail, or a run after it, is \
             missing from the log",
            tail / 1_000_000
        );
        verified
            .gaps
            .push(u128::try_from(run.gap / 1_000_000).unwrap_or(0));
        highest.push(run.acks().map(|ack| ack.revision).max().unwrap_or(run.head));
    }
    let run_of = |revision: u64| {
        runs.iter()
            .zip(&heads)
            .position(|(run, &cut)| run.head < revision && revision <= cut)
            .expect("every lease commit belongs to a run")
    };
    // How long before the end of its cut a commit was proposed.
    let age = |revision: u64| {
        let ended = at(heads[run_of(revision)]);
        Duration::from_nanos(u64::try_from(ended - at(revision)).unwrap_or(0))
    };

    let mut rows = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    for (key, lease, revision) in view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases")
    {
        rows.insert(key, lease);
        revisions.insert(key, revision.0);
    }
    let acks: Vec<&Ack> = runs.iter().flat_map(Logged::acks).collect();
    verified.acks = acks.len();
    verified.rows = rows.len();

    // 1. No acknowledged lease lost.
    let vrf = vrf_id();
    for ack in &acks {
        let key = (vrf, ack.addr);
        let row = rows
            .get(&key)
            .unwrap_or_else(|| panic!("the row of {ack:?} is lost"));
        let revision = revisions[&key];
        assert!(
            revision >= ack.revision,
            "{ack:?} regressed to revision {revision}"
        );
        let client = hex(&row.client.identity());
        if revision == ack.revision {
            let read = (client, format!("{:?}", row.state), row.ends.unix_nanos());
            assert_eq!(
                read,
                (ack.identity.clone(), ack.state.clone(), ack.ends),
                "the row at the revision of {ack:?} differs"
            );
        } else if client != ack.identity {
            assert!(
                commits
                    .range(ack.revision + 1..=revision)
                    .any(|(_, commit)| commit.addr == ack.addr && !commit.moved.is_empty()),
                "the row of {} went from {ack:?} to another client with no commit that moves \
                 an index entry",
                ack.addr
            );
        }
    }

    // 2. No address on two clients. A commit of the holder on `addr` after its ACK at
    // `since` and before `before`: one that moves no index entry.
    let own = |addr: Ipv4Addr, since: u64, before: u64| {
        commits
            .range(since + 1..before.max(since + 1))
            .filter(|(_, commit)| commit.addr == addr && commit.moved.is_empty())
            .map(|(revision, _)| *revision)
            .next_back()
    };
    // The log in order: the ACKs a release of their client followed, and each client's open
    // hold (its address, the ACK's revision and end).
    let mut released: HashSet<u64> = HashSet::new();
    let mut last: HashMap<Ipv4Addr, (&str, u64)> = HashMap::new();
    let mut holds: HashMap<&str, (Ipv4Addr, u64, i128)> = HashMap::new();
    for event in runs.iter().flat_map(|run| &run.events) {
        match event {
            Event::Rel(client, addr) => {
                if let Some(&(holder, revision)) = last.get(addr)
                    && holder == client.as_str()
                {
                    released.insert(revision);
                }
            }
            Event::Ack(ack) if ack.state != "Active" => {
                if let Some(&(holder, revision)) = last.get(&ack.addr)
                    && holder == ack.identity
                {
                    released.insert(revision);
                }
            }
            Event::Ack(ack) => {
                let client = ack.identity.as_str();
                if let Some(&(held, since, ends)) = holds.get(client)
                    && held != ack.addr
                    && ends > ack.cltt
                    && !released.contains(&since)
                {
                    assert!(
                        own(held, since, ack.revision).is_some(),
                        "client {client} was told {} at revision {} while its hold on {held} \
                         (revision {since}) was open: a cut lost its acknowledged row, or the \
                         clock stepped back",
                        ack.addr,
                        ack.revision
                    );
                }
                holds.insert(client, (ack.addr, ack.revision, ack.ends));
                last.insert(ack.addr, (client, ack.revision));
            }
        }
    }
    // Per address in revision order: the ACKs, and the journal commits without an ACK that
    // move an index entry.
    let mut steps: BTreeMap<Ipv4Addr, BTreeMap<u64, Option<&Ack>>> = BTreeMap::new();
    for ack in &acks {
        steps
            .entry(ack.addr)
            .or_default()
            .insert(ack.revision, Some(*ack));
    }
    for (revision, commit) in &commits {
        if !commit.moved.is_empty() {
            steps
                .entry(commit.addr)
                .or_default()
                .entry(*revision)
                .or_insert(None);
        }
    }
    for (addr, steps) in steps {
        // The client the log says holds the address: its last ACK's revision and end.
        let mut holder: Option<(&str, u64, i128)> = None;
        for (revision, ack) in steps {
            let (taker, time) = match ack {
                Some(ack) if ack.state == "Active" => (ack.identity.clone(), ack.cltt),
                // An acknowledged release: the hold ends by it (`released`), the holder stays
                // the one to judge the next hand-over against.
                Some(_) => continue,
                None => {
                    let commit = &commits[&revision];
                    let others = commit
                        .moved
                        .iter()
                        .filter(|id| holder.is_none_or(|(held, ..)| held != id.as_str()));
                    let others: Vec<&str> = others.map(String::as_str).collect();
                    if others.is_empty() {
                        // The holder's own commit moved its own entry.
                        continue;
                    }
                    (others.join(","), commit.at)
                }
            };
            if let Some((held, since, ends)) = holder
                && held != taker
                && time < ends
            {
                verified.hand_overs += 1;
                let Some(release) = own(addr, since, revision) else {
                    panic!(
                        "{addr} was given to {taker} at revision {revision} while {held} held it \
                         (its ACK at revision {since}), with no commit of {held} between"
                    );
                };
                let proof = if let Some(event) = recorded.get(&release) {
                    assert_eq!(
                        (hex(&event.client.identity()), event.kind),
                        (held.to_owned(), LeaseEventKind::Released),
                        "{addr}: {held}'s commit at revision {release} before the grant to \
                         {taker} at revision {revision} is not its release"
                    );
                    ""
                } else {
                    assert!(
                        age(release) <= allowed,
                        "{addr}: the history row of {held}'s commit at revision {release} before \
                         the grant to {taker} at revision {revision} is missing beyond the \
                         commit's wait and the promised delay: it may not be a release"
                    );
                    verified.unproven.0 += 1;
                    verified.unproven.1 = verified.unproven.1.max(age(release));
                    ", unproven"
                };
                if !released.contains(&since) {
                    let run = run_of(release);
                    assert!(
                        release > highest[run],
                        "{addr}: {held}'s commit at revision {release} precedes the grant to \
                         {taker} at revision {revision}, but no release of {held} is logged \
                         and the commit lies below the highest ACK of run {}",
                        run + 1
                    );
                    verified.residual.push(format!(
                        "{addr} {held}->{taker} (a release at revision {release} in the lost \
                         tail of run {}{proof})",
                        run + 1
                    ));
                }
            }
            holder = ack.map(|ack| (ack.identity.as_str(), revision, ack.ends));
        }
    }

    // 3. Every ACK's history row is there, or a later change of its address superseded it
    // and the cut lost it within the commit's wait and the promised delay (ADR 0030). A
    // rebuilt row records the state of the lease row; a renewal's rebuilt row reads as a
    // grant.
    for ack in &acks {
        let found = recorded.get(&ack.revision).is_some_and(|event| {
            let kind = format!("{:?}", event.kind);
            (hex(&event.client.identity()), event.ends.unix_nanos())
                == (ack.identity.clone(), ack.ends)
                && (kind == ack.kind || ack.kind == "Renewed" && kind == "Granted")
        });
        if found {
            continue;
        }
        assert!(
            revisions[&(vrf, ack.addr)] > ack.revision,
            "the history row of {ack:?} is missing"
        );
        let age = age(ack.revision);
        assert!(
            age <= allowed,
            "{ack:?} lost its history row {} ms before the end of its cut, beyond the commit's \
             wait and the promised delay ({} ms)",
            age.as_millis(),
            allowed.as_millis()
        );
        verified.excused.0 += 1;
        verified.excused.1 = verified.excused.1.max(age);
    }

    // 4. The rebuilt table equals the rows and the index.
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
    let table = rebuild_from_view(view.as_ref()).expect("rebuilt");
    assert_eq!(table.sorted_rows(), rows);
    assert_eq!(table.client_index(), index);
    let implied = MemLeaseTable::from_rows(rows.values().cloned());
    for ((scope, identity), target) in &index {
        let lease = implied.by_client(*scope, identity).expect("indexed");
        assert_eq!((lease.vrf, lease.addr), (target.vrf, target.addr));
    }
    let now = Timestamp::now();
    let mut bound: HashMap<(PrefixId, Vec<u8>), usize> = HashMap::new();
    for lease in rows.values().filter(|lease| lease.is_bound(now)) {
        *bound
            .entry((lease.scope, lease.client.identity()))
            .or_default() += 1;
    }
    verified.doubled = bound.values().filter(|count| **count > 1).count();
    drop(view);
    raft.shutdown().await.expect("the store shuts down");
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
    let mut log = String::new();
    let mut report = String::new();
    let mut last = Verified::default();
    for kill in 1..=kills {
        // Every fifth kill comes 20 ms after READY: its run may commit nothing.
        let after = Duration::from_millis(if kill % 5 == 0 {
            20
        } else {
            300 + rng.below(1_200)
        });
        let seed = rng.next();
        let data_dir = data.clone();
        let text = tokio::task::spawn_blocking(move || run_node(&data_dir, seed, after, hold))
            .await
            .expect("the run");
        let _ = writeln!(log, "{text}\nCUT {kill}");
        let runs = parse_log(&log);
        let run = runs.last().expect("the run");
        assert_eq!(run.hold, hold, "the node's hold");
        let acked = run.acks().count();
        last = verify(&data, &runs).await;
        let line = format!(
            "kill {kill}: after {} ms, {acked} ACKs; {}",
            after.as_millis(),
            last.line("CRASH")
        );
        println!("{line}");
        report.push_str(&line);
        report.push('\n');
    }
    assert!(last.acks > 0, "the load produced ACKs");
    // An unproven release is one the kill took from the writer's unflushed queue: within
    // the writer's promise (ADR 0030) before the end of its cut. The printed largest age
    // should stay near the flush interval; one near the bound is a stall to explain.
    let bound = promised_delay();
    assert!(
        last.unproven.1 < bound,
        "an unproven release lies {} ms before the end of its cut, beyond the writer's \
         promised delay ({} ms): more was lost than the unflushed queue",
        last.unproven.1.as_millis(),
        bound.as_millis()
    );
    let summary = format!(
        "CRASH OK: {kills} kills, check={CHECK}, {} ACKs checked, hold {hold} ms, {} residual \
         hand-overs, {} hand-overs to another client, {} after an unproven release (the \
         oldest {} ms before the end of its cut), {} clients with a second bound row from a \
         commit without an ACK, journal {}..{}, {} s",
        last.acks,
        last.residual.len(),
        last.hand_overs,
        last.unproven.0,
        last.unproven.1.as_millis(),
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

/// The check after a power-off (the lab VM runs of M32, the owner's step, driven by
/// `bench/phase3-dhcp/scripts/power-off-campaign.sh`): the node ran as `child_node` on the
/// VM with its standard output appended to one log on another host, the VM was powered
/// off and on again, and this checks the data directory `TENKO_LEASE_CRASH_VERIFY` (a copy
/// of the directory the cut left: the check opens the store and writes) against the log
/// `TENKO_LEASE_CRASH_LOG` (every run of the campaign, each closed by its `CUT` marker).
/// [`verify`] says what it proves. Every run must have held no line (`hold_ms=0`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the check of a power-off run; run by hand on the lab VM"]
async fn verify_after_power_off() {
    let Some(dir) = std::env::var_os("TENKO_LEASE_CRASH_VERIFY").map(PathBuf::from) else {
        println!("POWER-OFF NOT RUN: TENKO_LEASE_CRASH_VERIFY names no data directory");
        return;
    };
    let log = std::env::var_os("TENKO_LEASE_CRASH_LOG")
        .map(PathBuf::from)
        .expect("TENKO_LEASE_CRASH_LOG names the log of the campaign");
    let runs = parse_log(&std::fs::read_to_string(&log).expect("the log"));
    for (index, run) in runs.iter().enumerate() {
        assert_eq!(
            run.hold,
            0,
            "run {} held its lines (READY hold_ms): the lab runs with 0",
            index + 1
        );
    }
    println!("{}", verify(&dir, &runs).await.line("POWER-OFF"));
}

/// The change of `client` at `addr`, as the load makes it.
fn change(
    client: u32,
    addr: Ipv4Addr,
    kind: LeaseEventKind,
    cltt: Timestamp,
    ends: Timestamp,
) -> PendingChange {
    let state = if kind == LeaseEventKind::Released {
        BindingState::Released
    } else {
        BindingState::Active
    };
    PendingChange::new(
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
    )
}

/// The ACK of `change` committed at `revision`.
fn ack_of(change: &PendingChange, client: u32, revision: Revision) -> Ack {
    Ack {
        revision: revision.0,
        kind: format!("{:?}", change.kind),
        addr: change.addr,
        identity: hex(&identity(client)),
        state: format!("{:?}", change.state),
        ends: change.ends.unix_nanos(),
        cltt: change.cltt.unix_nanos(),
    }
}

/// A node on a data directory with its committer, and the log of its run, for the
/// regression tests.
struct TestNode {
    raft: RaftStore,
    leases: StoreLeases,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    ticket: u64,
    /// The revision of the scope's stored row.
    fence: Revision,
    run: Logged,
}

impl TestNode {
    async fn open(data: &Path) -> Self {
        let raft = RaftStore::open(store_config(data)).await.expect("opens");
        let store: Arc<dyn Store> = Arc::new(raft.clone());
        let fence = scope_row_of(store.as_ref(), scope_id()).await;
        let view = raft.read(ReadConsistency::Local).await.expect("a view");
        let table = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
        let (head, _, _) = reach(view.as_ref());
        drop(view);
        let (leases, committer) = StoreLeases::new(
            store,
            SharedLeases::new(table),
            NODE,
            CommitSettings::default(),
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(committer.run(stop.clone()));
        let clock = Timestamp::now().unix_nanos();
        let node = std::fs::read_to_string(data.join(NODE_ID_FILE)).expect("the node id");
        Self {
            raft,
            leases,
            stop,
            task,
            ticket: 0,
            fence,
            run: Logged {
                clock,
                head,
                node: node.trim().to_owned(),
                last: clock,
                ..Logged::default()
            },
        }
    }

    /// Commits a change of `client` at `addr`, logs its ACK and returns it.
    async fn commit(
        &mut self,
        client: u32,
        addr: Ipv4Addr,
        kind: LeaseEventKind,
        cltt: Timestamp,
        ends: Timestamp,
    ) -> Ack {
        let change = decided_on(change(client, addr, kind, cltt, ends), self.fence);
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
        let ack = ack_of(&change, client, revision);
        self.run.events.push(Event::Ack(ack.clone()));
        ack
    }

    /// Logs a release of `client` at `addr` (`REL`).
    fn rel(&mut self, client: u32, addr: Ipv4Addr) {
        self.run
            .events
            .push(Event::Rel(hex(&identity(client)), addr));
    }

    /// The cut: the writer flushes, the history rows whose lease revision `lost` names are
    /// deleted, and the node stops. Returns the run's log, its last clock line now.
    async fn cut(self, lost: impl Fn(u64) -> bool) -> Logged {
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
        let mut run = self.run;
        run.last = Timestamp::now().unix_nanos();
        run
    }
}

/// Writes the lease row of `client`'s change at `addr` as built at `now`, past the guard
/// (as if no row were there) and without its history row, as a defective node would;
/// returns its ACK. A grant sees an empty index, so only the client's own entry moves; a
/// release sees the store's, so the holder's release moves none, as the node's does.
async fn forge(
    data: &Path,
    client: u32,
    addr: Ipv4Addr,
    kind: LeaseEventKind,
    now: Timestamp,
) -> Ack {
    let release = kind == LeaseEventKind::Released;
    let ends = if release {
        now
    } else {
        plus(now, LEASE_SECS * 1_000)
    };
    let change = change(client, addr, kind, now, ends);
    let raft = RaftStore::open(store_config(data)).await.expect("opens");
    let index = if release {
        let view = raft.read(ReadConsistency::Local).await.expect("a view");
        rebuild_from_view(view.as_ref()).expect("the table rebuilds")
    } else {
        LeaseIndex::new()
    };
    let built = batch::build(
        &change,
        NODE,
        None,
        |lease| index.index_after(lease, &[]),
        now,
    )
    .expect("the batch builds");
    let committed = raft.propose(built.batch).await.expect("forged");
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    ack_of(&change, client, committed.revision)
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
async fn refused(dir: PathBuf, runs: Vec<Logged>) -> String {
    let panic = tokio::spawn(async move {
        verify(&dir, &runs).await;
    })
    .await
    .expect_err("the check fails")
    .into_panic();
    message(panic.as_ref())
}

/// The message of a panic, formatted or fixed.
fn message(panic: &(dyn std::any::Any + Send)) -> String {
    let fixed = panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned());
    panic
        .downcast_ref::<String>()
        .cloned()
        .or(fixed)
        .unwrap_or_default()
}

/// A grant of `client` at `addr` now, for an hour.
async fn grant(node: &mut TestNode, client: u32, addr: Ipv4Addr) -> Ack {
    let now = Timestamp::now();
    node.commit(
        client,
        addr,
        LeaseEventKind::Granted,
        now,
        plus(now, LEASE_SECS * 1_000),
    )
    .await
}

/// A release of `client` at `addr` now, logged (`REL`) when `logged` is set.
async fn release(node: &mut TestNode, client: u32, addr: Ipv4Addr, logged: bool) -> Ack {
    if logged {
        node.rel(client, addr);
    }
    let now = Timestamp::now();
    node.commit(client, addr, LeaseEventKind::Released, now, now)
        .await
}

/// A history row lost at the cut of a superseded ACK is excused, and a second check reads
/// the same (nothing is carried between checks).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_history_row_lost_at_the_cut_is_excused() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 0, X).await;
    let now = Timestamp::now();
    node.commit(0, X, LeaseEventKind::Renewed, now, plus(now, 5_000))
        .await;
    let runs = vec![node.cut(|_| true).await];
    let first = verify(&data, &runs).await;
    assert_eq!(first.excused.0, 1);
    let again = verify(&data, &runs).await;
    assert_eq!(again.line("POWER-OFF"), first.line("POWER-OFF"));
}

/// A history row lost further back than the commit's wait and the promised delay before
/// the end of its cut fails: the grant is written as built ten seconds ago.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_loss_beyond_the_promised_delay_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let node = TestNode::open(&data).await;
    let run = node.run.clone();
    node.cut(|_| false).await;
    let old = Timestamp::now()
        .checked_sub(Duration::from_secs(10))
        .expect("a time");
    let grant_ack = forge(&data, 0, X, LeaseEventKind::Granted, old).await;
    let mut node = TestNode::open(&data).await;
    node.run = Logged {
        events: vec![Event::Ack(grant_ack)],
        ..run
    };
    let now = Timestamp::now();
    node.commit(0, X, LeaseEventKind::Renewed, now, plus(now, 5_000))
        .await;
    let runs = vec![node.cut(|_| true).await];
    let message = refused(data, runs).await;
    assert!(message.contains("beyond the commit's wait"), "{message}");
}

/// The load's hand-overs pass: a release (acknowledged and logged, only logged, only
/// acknowledged) then another client's grant, and another client's grant after the first
/// binding ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legitimate_hand_overs_pass() {
    for (logged, acknowledged) in [(true, true), (true, false), (false, true)] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        grant(&mut node, 1, X).await;
        release(&mut node, 1, X, logged).await;
        if !acknowledged {
            node.run.events.pop();
        }
        grant(&mut node, 2, X).await;
        let past = Timestamp::now()
            .checked_sub(Duration::from_secs(10))
            .expect("a time");
        node.commit(3, Y, LeaseEventKind::Granted, past, plus(past, 5_000))
            .await;
        grant(&mut node, 4, Y).await;
        let runs = vec![node.cut(|_| false).await];
        let verified = verify(&data, &runs).await;
        let counts = (
            verified.hand_overs,
            verified.residual.len(),
            verified.unproven.0,
        );
        assert_eq!(counts, (1, 0, 0), "{}", verified.line("CRASH"));
    }
}

/// A release whose `REL` line was logged but whose commit never landed, then another
/// client's grant (here written past the guard): no commit of the holder lies between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_logged_release_without_its_commit_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    node.rel(1, X);
    let mut run = node.cut(|_| false).await;
    let taken = forge(&data, 2, X, LeaseEventKind::Granted, Timestamp::now()).await;
    run.events.push(Event::Ack(taken));
    run.last = Timestamp::now().unix_nanos();
    let message = refused(data, vec![run]).await;
    assert!(message.contains("with no commit of"), "{message}");
}

/// A release whose lines the cut lost (no ACK, no `REL`) is residual when it lies above the
/// highest ACK of its run, unproven as well when the cut lost its history row, and fails
/// when an ACK of the run came after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_lost_in_the_tail_is_residual_and_elsewhere_fails() {
    for (tail, lose) in [(true, false), (true, true), (false, false)] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        grant(&mut node, 1, X).await;
        let released = release(&mut node, 1, X, false).await.revision;
        node.run.events.pop();
        if !tail {
            grant(&mut node, 3, Y).await;
        }
        let mut runs = vec![node.cut(|revision| lose && revision == released).await];
        let mut node = TestNode::open(&data).await;
        grant(&mut node, 2, X).await;
        runs.push(node.cut(|_| false).await);
        if tail {
            let verified = verify(&data, &runs).await;
            let counts = (verified.residual.len(), verified.unproven.0);
            assert_eq!(counts, (1, usize::from(lose)), "{}", verified.line("CRASH"));
        } else {
            let message = refused(data, runs).await;
            assert!(message.contains("below the highest ACK"), "{message}");
        }
    }
}

/// A renewal whose ACK the cut lost, then another client's grant (here written past the
/// guard): the holder's commit before the hand-over moves no index entry, but its history
/// row says it was no release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_before_a_hand_over_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    let now = Timestamp::now();
    node.commit(
        1,
        X,
        LeaseEventKind::Renewed,
        now,
        plus(now, LEASE_SECS * 1_000),
    )
    .await;
    node.run.events.pop();
    let mut run = node.cut(|_| false).await;
    let taken = forge(&data, 2, X, LeaseEventKind::Granted, Timestamp::now()).await;
    run.events.push(Event::Ack(taken));
    run.last = Timestamp::now().unix_nanos();
    let message = refused(data, vec![run]).await;
    assert!(message.contains("is not its release"), "{message}");
}

/// A logged release without its history row, proposed ten seconds before the end of its
/// cut, then another client's grant: the writer's unflushed queue cannot explain the
/// loss, so the release is not proven and the check fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_release_without_its_history_row_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    node.rel(1, X);
    let run = node.cut(|_| false).await;
    let old = Timestamp::now()
        .checked_sub(Duration::from_secs(10))
        .expect("a time");
    forge(&data, 1, X, LeaseEventKind::Released, old).await;
    let mut node = TestNode::open(&data).await;
    node.run = run;
    grant(&mut node, 2, X).await;
    let runs = vec![node.cut(|_| false).await];
    let message = refused(data, runs).await;
    assert!(message.contains("may not be a release"), "{message}");
}

/// An acknowledged row that went to another client by a commit that moves no index entry
/// (the row written alone, as no lease change writes it) fails claim 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_taken_without_an_index_move_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    let mut run = node.cut(|_| false).await;
    let now = Timestamp::now();
    let taken = change(2, X, LeaseEventKind::Granted, now, plus(now, 5_000));
    let built = batch::build(&taken, NODE, None, |_| Vec::new(), now).expect("built");
    let raft = RaftStore::open(store_config(&data)).await.expect("opens");
    raft.propose(built.batch).await.expect("written");
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    run.last = Timestamp::now().unix_nanos();
    let message = refused(data, vec![run]).await;
    assert!(message.contains("with no commit that moves"), "{message}");
}

/// An ACK whose revision is a change set without a lease row (here one that deletes no
/// history row) fails: the journal lacks its lease commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ack_without_its_lease_commit_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    let mut runs = vec![node.cut(|_| false).await];
    let raft = RaftStore::open(store_config(&data)).await.expect("opens");
    let mut other = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    other.delete(tables::HISTORY.name().clone(), vec![0]);
    let revision = raft.propose(other).await.expect("written").revision.0;
    raft.shutdown().await.expect("shuts down");
    drop(raft);
    let mut node = TestNode::open(&data).await;
    let mut wrong = grant(&mut node, 2, Y).await;
    wrong.revision = revision;
    node.run.events.push(Event::Ack(wrong));
    runs.push(node.cut(|_| false).await);
    let message = refused(data, runs).await;
    assert!(
        message.contains("the journal lacks the commit"),
        "{message}"
    );
}

/// An acknowledged binding overwritten by a commit without an ACK of another client (here
/// written past the guard) fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacknowledged_overwrite_of_an_acknowledged_row_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    let mut run = node.cut(|_| false).await;
    forge(&data, 2, X, LeaseEventKind::Granted, Timestamp::now()).await;
    run.last = Timestamp::now().unix_nanos();
    let message = refused(data, vec![run]).await;
    assert!(message.contains("was given to"), "{message}");
}

/// A client told a second address while its hold on the first is open fails, also when the
/// commit that told it ended the first row. Without the ACK the committer leaves no second
/// bound row: it ends the first row in the commit of the second. A second bound row written
/// past it (a commit that landed after the store's own timeout, built before the first row
/// reached the table) is only counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_told_two_addresses_fails() {
    for told in [true, false] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        grant(&mut node, 1, X).await;
        grant(&mut node, 1, Y).await;
        if !told {
            node.run.events.pop();
        }
        let runs = vec![node.cut(|_| false).await];
        if told {
            let message = refused(data, runs).await;
            assert!(message.contains("while its hold on"), "{message}");
        } else {
            assert_eq!(verify(&data, &runs).await.doubled, 0);
        }
    }
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    grant(&mut node, 1, X).await;
    let mut run = node.cut(|_| false).await;
    forge(&data, 1, Y, LeaseEventKind::Granted, Timestamp::now()).await;
    run.last = Timestamp::now().unix_nanos();
    assert_eq!(verify(&data, &[run]).await.doubled, 1);
}

/// Claims 1 and 2 on a wrong ACK: the row lost, the row older than the ACK, the row of
/// another client at the ACK's revision, and an ACK without its history row that nothing
/// superseded.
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
        let mut wrong = grant(&mut node, 1, X).await;
        let later = grant(&mut node, 2, Y).await;
        match case {
            0 => wrong.addr = Ipv4Addr::new(192, 0, 2, 12),
            1 => wrong.revision = later.revision,
            2 => wrong.identity = hex(&identity(9)),
            _ => wrong.kind = "Rebound".to_owned(),
        }
        let mut run = node.cut(|_| false).await;
        run.events.push(Event::Ack(wrong));
        let message = refused(data, vec![run]).await;
        assert!(message.contains(expected), "{message}");
    }
}

/// The campaign's chain: a first run that did not start empty, a run of another node, an
/// ACK above its cut (the cut lost it), a log that ends long before its cut, a journal
/// trimmed past the start, a writer that dropped history rows, a clock that stepped back
/// across a reboot, an ACK at or below its run's start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_campaign_fails() {
    for (case, expected) in [
        (0, "did not start on an empty directory"),
        (1, "ran on node"),
        (2, "lies outside the run's revisions"),
        (3, "before its cut"),
        (4, "does not reach back"),
        (5, "the writer dropped 3 rows in run 1"),
        (6, "stepped back"),
        (7, "lies outside the run's revisions"),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let data = dir.path().join("data");
        let mut node = TestNode::open(&data).await;
        let mut ack = grant(&mut node, 1, X).await;
        let mut run = node.cut(|_| false).await;
        // Cases 6 and 7 add a second run from the first one's head: its clock from before
        // that head's commit, or the first run's ACK again (at the second run's head).
        let second = Logged {
            head: ack.revision,
            clock: if case == 6 { run.clock } else { run.last },
            events: if case == 7 {
                run.events.clone()
            } else {
                Vec::new()
            },
            ..run.clone()
        };
        match case {
            0 => run.head = 1,
            1 => run.node = "7".to_owned(),
            2 => {
                ack.revision += 1_000;
                run.events.push(Event::Ack(ack));
            }
            3 => run.last -= 10_000_000_000,
            5 => run.dropped = 3,
            6 | 7 => {}
            _ => {
                // The shipped limits on a small journal: one more change set trims the rest.
                let mut config = store_config(&data);
                config.journal_retention = 1;
                let raft = RaftStore::open(config).await.expect("opens");
                let mut trim =
                    WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
                trim.delete(tables::HISTORY.name().clone(), vec![0]);
                raft.propose(trim).await.expect("trimmed");
                raft.shutdown().await.expect("shuts down");
            }
        }
        let mut runs = vec![run];
        if case >= 6 {
            runs.push(second);
        }
        let message = refused(data, runs).await;
        assert!(message.contains(expected), "{message}");
    }
}

/// The log is read strictly: a line the power-off cut short is dropped as the last line of
/// its run, a malformed line inside a run, a run without its marker, two READY lines before
/// one marker, a marker out of order and a log without a closing marker are refused.
#[test]
fn the_log_is_read_strictly() {
    let ready = "test child_node ... READY rows=0 hold_ms=0 clock=1 head=0 node=1";
    let ack = "ACK 7 Granted 192.0.2.10 aa Active 2 1 END";
    let rel = "REL aa 192.0.2.10 END";
    let runs = parse_log(&format!(
        "{ready}\n{ack}\nT 5 END\n{rel}\nACK 9 Gr\nCUT 1\n\n{ready}\nT 3 END\nCUT 2\n"
    ));
    let read: Vec<_> = runs
        .iter()
        .map(|run| (run.events.len(), run.last, run.gap))
        .collect();
    assert_eq!(read, [(2, 5, 4), (0, 3, 2)]);
    let refusal = |text: String| {
        message(
            std::panic::catch_unwind(|| parse_log(&text))
                .expect_err("refused")
                .as_ref(),
        )
    };
    for (text, expected) in [
        (
            format!("{ready}\nREL aa 192.0.2\n{ack}\nCUT 1\n"),
            "a malformed line",
        ),
        (format!("{ready}\n{ack}\nCUT 1\nCUT 2\n"), "closes no run"),
        (format!("{ready}\n{ready}\nCUT 1\n"), "two READY lines"),
        (format!("{ready}\nCUT 2\n"), "out of order"),
        (
            format!("{ready}\n{ack}\n"),
            "does not end with a CUT marker",
        ),
    ] {
        let message = refusal(text);
        assert!(message.contains(expected), "{message}");
    }
}

/// A history row written before ADR 0031 (a whole `LeaseEvent` as a CBOR map, put as raw
/// octets) decodes next to a lean one; only the lean one names the lease revision the crash
/// check matches by (a campaign starts empty, so it writes no row of the old shape).
#[tokio::test]
async fn a_history_row_of_the_old_shape_is_read() {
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
}
