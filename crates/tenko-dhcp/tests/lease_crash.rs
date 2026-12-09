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
//!    from the lease rows), except for an ACK that a later change of the same address
//!    superseded inside the cut's window and within the writer's promised delay;
//! 3. the table rebuilt from the store equals the rows and the stored client index, and the
//!    index is the one the rows imply;
//! 4. the history agrees with the leases: no surviving history row grants an address while
//!    another client's binding on it had not ended, and no client holds two bound rows;
//! 5. from the ACK log and the unacknowledged commits of each cut, no address was given to
//!    a second client while the first one's binding ran (the rule is at `verify`).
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
                let ack = Ack {
                    revision: revision.0,
                    kind: format!("{:?}", change.kind),
                    addr: change.addr,
                    identity: hex(&identities[client as usize]),
                    state: format!("{:?}", change.state),
                    ends: change.ends.unix_nanos(),
                    cltt: change.cltt.unix_nanos(),
                };
                writeln!(out, "{}", ack_line(&ack)).expect("stdout");
            }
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

/// How long after its lease commit a history row is promised to be written (ADR 0030,
/// `docs/dhcp.md` section 8.8: eventual within one second); a cut may lose no older row.
fn promised_delay() -> Duration {
    derived::DerivedSettings::default().tolerance
}

/// One commit on an address after its last ACK, from the store's journal: its revision, its
/// proposer's time and the clients whose client index entry it moved (hex identities).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Commit {
    revision: u64,
    at: i128,
    moved: Vec<String>,
}

/// An address's commits after its last ACK at a cut, and its lease row after the last one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tail {
    commits: Vec<Commit>,
    row: Ack,
}

/// A step of the walk of check 5: the revision, the ACK or the tail's final row, and the
/// tail commit.
type Step<'a> = (u64, &'a Ack, Option<&'a Commit>);

/// One cut, as the check right after it saw it: the highest lease revision a surviving
/// history row names (`flushed`), the highest lease revision (`head`), the proposer's time
/// of the journal's newest change set (`at`, the end of the run), and the run's
/// unacknowledged commits per address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cut {
    flushed: u64,
    head: u64,
    at: i128,
    tail: Vec<Tail>,
}

/// What the checks of one data directory carry from cut to cut: the directory's identity,
/// the highest ACK revision checked, and one cut per run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Carried {
    identity: Option<String>,
    checked: Option<u64>,
    cuts: Vec<Cut>,
}

const GAPS_MAGIC: &str = "tenko-lease-crash-gaps 3";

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
        match (word, fields.as_slice()) {
            ("identity", _) => carried.identity = Some(rest.to_owned()),
            ("checked", _) => carried.checked = Some(rest.parse().expect("a revision")),
            ("cut", [flushed, head, at]) => carried.cuts.push(Cut {
                flushed: flushed.parse().expect("a revision"),
                head: head.parse().expect("a revision"),
                at: at.parse().expect("a time"),
                tail: Vec::new(),
            }),
            ("tail", _) => cut.expect("a cut before its tail").tail.push(Tail {
                commits: Vec::new(),
                row: parse_ack(rest).expect("an ACK line"),
            }),
            ("commit", [revision, at, moved]) => cut
                .and_then(|cut| cut.tail.last_mut())
                .expect("a tail before its commit")
                .commits
                .push(Commit {
                    revision: revision.parse().expect("a revision"),
                    at: at.parse().expect("a time"),
                    moved: moved
                        .split(',')
                        .filter(|id| *id != "-")
                        .map(str::to_owned)
                        .collect(),
                }),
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
        let _ = writeln!(text, "cut {} {} {}", cut.flushed, cut.head, cut.at);
        for tail in &cut.tail {
            let _ = writeln!(text, "tail {}", ack_line(&tail.row));
            for commit in &tail.commits {
                let moved = if commit.moved.is_empty() {
                    "-".to_owned()
                } else {
                    commit.moved.join(",")
                };
                let _ = writeln!(text, "commit {} {} {moved}", commit.revision, commit.at);
            }
        }
    }
    tenko_store::fs::write_private(path, text.as_bytes()).expect("the gaps file");
}

/// The runs of an ACK file: a `READY` line starts a run, an `ACK` line belongs to the run
/// before it. A line the power-off cut short lacks the end marker: it is dropped as the
/// last line of a run (before the next `READY` line, or at the end of the file), and
/// refused anywhere else.
fn parse_runs(text: &str) -> Vec<Vec<Ack>> {
    let lines: Vec<&str> = text.lines().collect();
    let mut runs: Vec<Vec<Ack>> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if line.contains("READY") {
            runs.push(Vec::new());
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
            if runs.is_empty() {
                runs.push(Vec::new());
            }
            runs.last_mut().expect("a run").push(ack);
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
    /// Check 4: rows compared with the holder before them, rows taken as rebuilt.
    compared: usize,
    rebuilt: usize,
    /// Check 5: ACKs and tail commits walked; the addresses with tails; acknowledged
    /// hand-overs (each passed the commit's guard); hand-overs in the tails, and the
    /// address of each one left residual.
    walked: usize,
    tails: usize,
    acked_hand_overs: usize,
    tail_hand_overs: usize,
    residual: Vec<Ipv4Addr>,
}

impl Verified {
    fn line(&self, name: &str) -> String {
        let addresses: BTreeSet<_> = self.residual.iter().collect();
        format!(
            "{name} OK: residual {} of {} tail hand-overs {addresses:?}, {} acknowledged \
             hand-overs passed the guard; 1: {} ACKs in the rows; 2: their history rows, {} \
             excused (the oldest {} ms before the end of its run); 3: the table equals the {} \
             rows and the index; 4: {} history rows agree with the holder before them, {} \
             rebuilt rows taken as the state at their cut; 5: {} ACKs and tail commits walked \
             ({} addresses with tails), no address given to a second client within the first \
             one's binding",
            self.residual.len(),
            self.tail_hand_overs,
            self.acked_hand_overs,
            self.acks,
            self.excused.0,
            self.excused.1.as_millis(),
            self.rows,
            self.compared,
            self.rebuilt,
            self.walked,
            self.tails
        )
    }
}

/// Reads this cut from the store before the catch-up writes anything: the window of the
/// history writer, the end of the run and its unacknowledged commits.
#[allow(clippy::too_many_lines, reason = "one cut, read top to bottom")]
fn read_cut(view: &dyn ReadView, runs: &[Vec<Ack>], previous: u64) -> Cut {
    let flushed = read_history(view)
        .iter()
        .filter_map(|(_, event, _)| event.revision.map(|revision| revision.0))
        .max()
        .unwrap_or(0);
    let leases = view
        .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
        .expect("the leases");
    let head = leases
        .iter()
        .map(|(_, _, revision)| revision.0)
        .max()
        .unwrap_or(0);
    let journal = &tenko_store::api::tables::JOURNAL;
    let at = view
        .scan_typed(journal, KeyRange::all(), 1, true)
        .expect("the journal")
        .first()
        .map_or(0, |(_, set, _)| set.at.unix_nanos());
    let mut last: HashMap<Ipv4Addr, u64> = HashMap::new();
    for ack in runs.iter().flatten() {
        let at = last.entry(ack.addr).or_default();
        *at = (*at).max(ack.revision);
    }
    // A lease row above its address's last ACK (and above the cut before) was committed in
    // this run without an ACK line: the commits on one address run one after another, so
    // such commits come after the address's last ACK.
    let above: Vec<_> = leases
        .into_iter()
        .filter_map(|(key, lease, revision)| {
            let after = previous.max(last.get(&key.1).copied().unwrap_or(0));
            (revision.0 > after).then_some((key, lease, revision.0, after))
        })
        .collect();
    let mut tail = Vec::new();
    if let Some(from) = above.iter().map(|(_, _, _, after)| *after).min() {
        let oldest = view
            .scan_typed(journal, KeyRange::all(), 1, false)
            .expect("the journal")
            .first()
            .map_or(u64::MAX, |(revision, _, _)| revision.0);
        assert!(
            oldest <= from + 1,
            "the journal starts at revision {oldest}, after the tail from {from}: the \
             unacknowledged commits cannot be read"
        );
        let changes = view
            .scan_typed(
                journal,
                KeyRange::between(
                    journal.key(&Revision(from + 1)),
                    journal.key(&Revision(head + 1)),
                ),
                usize::MAX,
                false,
            )
            .expect("the journal");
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
        for (key, lease, revision, after) in above {
            let encoded = tables::LEASES.key(&key);
            let commits: Vec<Commit> = changes
                .iter()
                .filter(|(at, set, _)| {
                    at.0 > after
                        && set.changes.iter().any(|change| {
                            change.table == *tables::LEASES.name() && change.key == encoded
                        })
                })
                .map(|(at, set, _)| Commit {
                    revision: at.0,
                    at: set.at.unix_nanos(),
                    moved: set
                        .changes
                        .iter()
                        .filter(|change| change.table == *tables::LEASES_BY_CLIENT.name())
                        .map(|change| {
                            clients.get(&change.key).cloned().unwrap_or_else(|| {
                                panic!("revision {} moves the entry of no known client", at.0)
                            })
                        })
                        .collect(),
                })
                .collect();
            assert!(
                !commits.is_empty(),
                "the row of {} at revision {revision} has no commit in the journal",
                key.1
            );
            tail.push(Tail {
                commits,
                row: Ack {
                    revision,
                    kind: "Unacknowledged".to_owned(),
                    addr: key.1,
                    identity: hex(&lease.client.identity()),
                    state: format!("{:?}", lease.state),
                    ends: lease.ends.unix_nanos(),
                    cltt: lease.cltt.unix_nanos(),
                },
            });
        }
    }
    Cut {
        flushed,
        head,
        at,
        tail,
    }
}

/// Checks the data directory against the ACKs of every run so far (`runs`, the last one
/// ended by this cut) and records the cut in `carried`.
///
/// What each check proves. 1: every ACK is in the rows at its revision or later. 2: every
/// ACK has its history row, except one that a later change of its address superseded
/// inside its run's cut window (flushed, head] and no longer than the promised delay before
/// the end of its run (the time of the journal's newest change set at the cut): a loss
/// beyond the writer's promise (ADR 0030) fails. 3: the table equals the rows and the
/// index. 4: the history agrees with the leases: every surviving row is compared with the
/// holder before it; a rebuilt row (inside a window) is the lease row's state at its cut and
/// is taken without comparison, since the rows between were lost. 5, the proof of no
/// address on two clients, from the ACK log and each cut's tail: the commits on an address
/// after its last ACK, read from the store's journal (a lease commit is one change set; it
/// moves the client index entry of a client that takes the address, and none for a renewal
/// or a release by the row's client), with the address's final lease row. Per address in
/// revision order: a grant to client B (an `Active` ACK, or a tail commit naming B) fails
/// while another client A still holds the address (A's end later than the grant's time)
/// and A made no commit of its own since its last known `Active` state; A stops holding by
/// its `Released` ACK, its end (the node acknowledges no expiry), or a final row that is not
/// `Active`; a `Released` ACK of a client that does not hold the address fails; a tail's
/// final row must name the client the walk reached. A tail in which one client takes part
/// is proven whatever its length. Residual: a hand-over in a tail that follows a tail
/// commit of the holder, which the journal cannot tell as a release (the load's path) or a
/// renewal (a defect of the guard); it is counted, with its address, beside the
/// acknowledged hand-overs, each of which passed the same guard. Blind: the check that a
/// client holds one bound row sees the final rows only.
#[allow(clippy::too_many_lines, reason = "the five checks, read top to bottom")]
async fn verify(dir: &Path, runs: &[Vec<Ack>], carried: &mut Carried) -> Verified {
    assert!(
        carried.cuts.len() + 1 == runs.len() || carried.cuts.len() == runs.len(),
        "the gaps file holds {} cuts, the ACK file {} runs",
        carried.cuts.len(),
        runs.len()
    );
    let acks: Vec<Ack> = runs.iter().flatten().cloned().collect();
    assert!(
        carried
            .checked
            .is_none_or(|checked| acks.iter().any(|ack| ack.revision == checked)),
        "the gaps file was written after the ACK of revision {:?}, which the ACK file lacks: \
         it belongs to another campaign",
        carried.checked
    );
    let raft = RaftStore::open(store_config(dir))
        .await
        .expect("the store reopens");
    let before = raft.read(ReadConsistency::Local).await.expect("a view");
    let previous = carried.cuts.last().map_or(0, |cut| cut.head);
    if carried.cuts.len() < runs.len() {
        carried.cuts.push(read_cut(before.as_ref(), runs, previous));
    } else {
        let head = before
            .scan_typed(&tables::LEASES, KeyRange::all(), usize::MAX, false)
            .expect("the leases")
            .iter()
            .map(|(_, _, revision)| revision.0)
            .max()
            .unwrap_or(0);
        assert_eq!(
            head, previous,
            "the data directory moved on since its last cut, but the ACK file has no READY \
             line for that run (the cut came before READY reached the log): the cut cannot \
             be counted"
        );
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
            assert_eq!(hex(&row.client.identity()), ack.identity, "{ack:?}");
            assert_eq!(format!("{:?}", row.state), ack.state, "{ack:?}");
            assert_eq!(row.ends.unix_nanos(), ack.ends, "{ack:?}");
        }
    }
    // 2. Every ACK's history row is there, or a later change of its address superseded it
    // inside its cut's window, within the promised delay (ADR 0030). A rebuilt row records
    // the state of the lease row; a renewal's rebuilt row reads as a grant.
    let events = history_events(&history);
    let promised = promised_delay();
    for (run, cut) in runs.iter().zip(&carried.cuts) {
        for ack in run {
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
            assert!(
                cut.flushed < ack.revision && ack.revision <= cut.head,
                "{ack:?} lost its history row outside its cut window ({}, {}]",
                cut.flushed,
                cut.head
            );
            let age = Duration::from_nanos(u64::try_from(cut.at - ack.cltt).unwrap_or(0));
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
    // 4. The history agrees with the leases: a surviving row never gives an address to a
    // second client while the first one's binding had not ended.
    let mut holder: HashMap<Ipv4Addr, (Vec<u8>, BindingState, Timestamp)> = HashMap::new();
    for (_, event, _) in &history {
        let identity = event.client.identity();
        let rebuilt = event.revision.is_some_and(|revision| {
            carried
                .cuts
                .iter()
                .any(|cut| cut.flushed < revision.0 && revision.0 <= cut.head)
        });
        if rebuilt {
            verified.rebuilt += 1;
        } else {
            verified.compared += 1;
            if event.state.holds_address()
                && let Some((held, state, ends)) = holder.get(&event.addr)
            {
                assert!(
                    !(state.holds_address() && *held != identity && *ends > event.at),
                    "{} was given to a second client while the first held it: {event:?}",
                    event.addr
                );
            }
        }
        holder.insert(event.addr, (identity, event.state, event.ends));
    }
    // 5. No address on two clients, from the ACK log and the journal's tail commits.
    let mut walk: BTreeMap<Ipv4Addr, Vec<Step>> = BTreeMap::new();
    for ack in &acks {
        walk.entry(ack.addr)
            .or_default()
            .push((ack.revision, ack, None));
    }
    for tail in carried.cuts.iter().flat_map(|cut| &cut.tail) {
        verified.tails += 1;
        for commit in &tail.commits {
            let steps = walk.entry(tail.row.addr).or_default();
            steps.push((commit.revision, &tail.row, Some(commit)));
        }
    }
    let unbounded = i128::MAX;
    for (addr, mut steps) in walk {
        steps.sort_by_key(|(revision, _, _)| *revision);
        // The client of the row, the client that may hold the address with its end, and
        // whether the holder made a commit of its own since its last known `Active` state
        // (a release or a renewal: the journal cannot tell which).
        let mut row: Option<&str> = None;
        let mut holder: Option<(&str, i128)> = None;
        let mut own = false;
        for (revision, entry, commit) in steps {
            verified.walked += 1;
            let (client, at, active, ends) = match commit {
                None => (
                    entry.identity.as_str(),
                    entry.cltt,
                    entry.state == "Active",
                    entry.ends,
                ),
                Some(commit) => {
                    let mut moved = commit.moved.iter().map(String::as_str);
                    if let Some(client) = moved.find(|id| Some(*id) != row) {
                        (client, commit.at, true, unbounded)
                    } else {
                        let client = row.unwrap_or_else(|| {
                            panic!("{addr} at revision {revision}: a commit of no client")
                        });
                        // A commit of the row's client: it holds the address again or
                        // still, or released it.
                        if holder.is_none() {
                            holder = Some((client, unbounded));
                        }
                        own = true;
                        (client, commit.at, false, unbounded)
                    }
                }
            };
            let handed = row.is_some_and(|row| row != client);
            if commit.is_none() && active && handed {
                verified.acked_hand_overs += 1;
            }
            if commit.is_some() && handed && holder.is_some() {
                verified.tail_hand_overs += 1;
            }
            if active {
                if let Some((held, held_ends)) = holder
                    && held != client
                    && at < held_ends
                {
                    // A hand-over after the holder's own commit: its release (the load's
                    // path) or its renewal (a defect of the guard); the residual.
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
            // The tail's last commit wrote the lease row: the one whole row known.
            if let Some(commit) = commit
                && commit.revision == entry.revision
            {
                assert_eq!(
                    client, entry.identity,
                    "{addr}: the final row's client differs from the walk's"
                );
                holder = (entry.state == "Active").then_some((client, entry.ends));
                own = false;
            }
        }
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
    let kills: u64 = std::env::var("TENKO_CRASH_KILLS")
        .ok()
        .and_then(|kills| kills.parse().ok())
        .unwrap_or(3);
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut rng = Rng(0x00E2_4C4A);
    let mut runs: Vec<Vec<Ack>> = Vec::new();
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
        let acked = run.acks.len();
        runs.push(run.acks);
        let verified = verify(&data, &runs, &mut carried).await;
        let line = format!(
            "kill {kill}: after {} ms, {acked} ACKs; {}; {}",
            after.as_millis(),
            verified.line("CRASH"),
            run.ready
        );
        println!("{line}");
        report.push_str(&line);
        report.push('\n');
    }
    let total: usize = runs.iter().map(Vec::len).sum();
    assert!(total > 0, "the load produced ACKs");
    let summary = format!("CRASH OK: {kills} kills, {total} ACKs checked");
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
/// of another directory or campaign is refused. Absent, it starts empty; it is rewritten
/// after a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the check of a power-off run; run by hand on the lab VM"]
async fn verify_after_power_off() {
    let (Some(dir), Some(acks)) = (
        std::env::var_os("TENKO_LEASE_CRASH_VERIFY").map(PathBuf::from),
        std::env::var_os("TENKO_LEASE_CRASH_ACKS").map(PathBuf::from),
    ) else {
        return;
    };
    let gaps_file = std::env::var_os("TENKO_LEASE_CRASH_GAPS").map(PathBuf::from);
    let runs = parse_runs(&std::fs::read_to_string(&acks).expect("the ACK file"));
    let mut carried = gaps_file.as_deref().map(load_carried).unwrap_or_default();
    let verified = verify(&dir, &runs, &mut carried).await;
    if let Some(path) = gaps_file {
        save_carried(&path, &carried);
    }
    println!("{}; {} runs", verified.line("POWER-OFF"), runs.len());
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
async fn refused(dir: PathBuf, runs: Vec<Vec<Ack>>, mut carried: Carried) -> String {
    let panic = tokio::spawn(async move {
        verify(&dir, &runs, &mut carried).await;
    })
    .await
    .expect_err("the check fails")
    .into_panic();
    panic.downcast_ref::<String>().cloned().unwrap_or_default()
}

/// One run: a grant and its renewal `gap` milliseconds later, both history rows lost in
/// the cut.
async fn grant_and_renew_lost(data: &Path, gap: u64) -> Vec<Vec<Ack>> {
    let mut node = TestNode::open(data).await;
    // The grant `gap` before now: the end of the run is the journal's real time.
    let start = Timestamp::now()
        .checked_sub(Duration::from_millis(gap))
        .expect("a time");
    let ends = plus(start, LEASE_SECS * 1_000);
    let run = vec![
        node.commit(0, X, LeaseEventKind::Granted, start, ends)
            .await,
        node.commit(
            0,
            X,
            LeaseEventKind::Renewed,
            plus(start, gap),
            plus(ends, gap),
        )
        .await,
    ];
    node.cut(|_| true).await;
    vec![run]
}

/// A history row lost at a cut stays excused at later checks through the gaps file (saved
/// and loaded between them); a check without it fails.
///
/// Regression: the lab's fourth power-off of one directory failed with "lost its history
/// row outside a cut" because each check started from an empty set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_history_row_lost_at_an_earlier_cut_stays_excused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let runs = grant_and_renew_lost(&data, 100).await;
    let mut carried = load_carried(&gaps);
    let first = verify(&data, &runs, &mut carried).await;
    assert_eq!(first.excused.0, 1);
    save_carried(&gaps, &carried);
    let mut loaded = load_carried(&gaps);
    assert_eq!(loaded, carried);
    let again = verify(&data, &runs, &mut loaded).await;
    assert_eq!((again.excused.0, again.rebuilt), (1, 1));
    let message = refused(data, runs, Carried::default()).await;
    assert!(message.contains("outside its cut window"), "{message}");
}

/// A run whose history rows were lost further back than the promised delay fails: the
/// writer's promise of ADR 0030 is tested.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_loss_beyond_the_promised_delay_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let gap = u64::try_from(promised_delay().as_millis()).expect("small") * 2;
    let runs = grant_and_renew_lost(&data, gap).await;
    let message = refused(data, runs, Carried::default()).await;
    assert!(message.contains("beyond the promised"), "{message}");
}

/// Check 5 finds a second client on an address whose first client's binding runs on,
/// although the history hides it: the first grant's row survived, the second's was lost
/// and rebuilt (check 4 takes a rebuilt row without comparison). The release between them
/// was committed but its ACK line is left out, which is how the log reads a commit that
/// took the address from a bound client (the commit's guard refuses to make one).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_client_inside_the_window_fails_check_5() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let start = Timestamp::now();
    let ends = plus(start, LEASE_SECS * 1_000);
    let first = node
        .commit(1, X, LeaseEventKind::Granted, start, ends)
        .await;
    node.commit(
        1,
        X,
        LeaseEventKind::Released,
        plus(start, 10),
        plus(start, 10),
    )
    .await;
    let second = node
        .commit(2, X, LeaseEventKind::Granted, plus(start, 20), ends)
        .await;
    let kept = first.revision;
    node.cut(|revision| revision > kept).await;
    let message = refused(data, vec![vec![first, second]], Carried::default()).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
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
    let verified = verify(&data, &[run], &mut Carried::default()).await;
    assert_eq!(
        (
            verified.walked,
            verified.acked_hand_overs,
            verified.residual.len()
        ),
        (5, 2, 0)
    );
}

/// One run: client 1 granted `X` (acknowledged), then, unacknowledged, its release and
/// client 2's grant and release.
async fn hidden_hand_over(data: &Path) -> Vec<Ack> {
    let mut node = TestNode::open(data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    let run = vec![node.commit(1, X, LeaseEventKind::Granted, now, ends).await];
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
    node.cut(|_| false).await;
    run
}

/// The journal names the client of each tail commit. A hand-over after the holder's own
/// commit is the residual (rule b); without that commit, while the holder's binding runs, it
/// fails (rule a: the release is taken out of the carried tail, as a lost one would read).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tail_commits_are_attributed_from_the_journal() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let runs = vec![hidden_hand_over(&data).await];
    let mut carried = Carried::default();
    let verified = verify(&data, &runs, &mut carried).await;
    let moved: Vec<usize> = carried.cuts[0].tail[0]
        .commits
        .iter()
        .map(|commit| commit.moved.len())
        .collect();
    assert_eq!(
        moved,
        [0, 2, 0],
        "release, hand-over (both entries), release"
    );
    assert_eq!(
        (verified.residual.clone(), verified.tail_hand_overs),
        (vec![X], 1)
    );
    assert!(
        verified
            .line("POWER-OFF")
            .starts_with("POWER-OFF OK: residual 1 of 1 ")
    );
    carried.cuts[0].tail[0].commits.remove(0);
    let message = refused(data, runs, carried).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
}

/// A tail in which one client takes part is proven whatever its length (rule c); a final
/// row naming another client than the walk reached fails (rule e).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_of_one_client_is_proven() {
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
    node.cut(|_| false).await;
    let runs = vec![run];
    let mut carried = Carried::default();
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!(
        (
            verified.walked,
            verified.tail_hand_overs,
            verified.residual.len()
        ),
        (6, 0, 0)
    );
    carried.cuts[0].tail[0].row.identity = hex(&identity(9));
    let message = refused(data, runs, carried).await;
    assert!(message.contains("final row"), "{message}");
}

/// A tail grant to another client after the holder's binding ended passes (rule d).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_grant_after_an_expired_binding_passes() {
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
    node.cut(|_| false).await;
    let verified = verify(&data, &[run], &mut Carried::default()).await;
    assert_eq!((verified.tail_hand_overs, verified.residual.len()), (1, 0));
}

/// A tail that ends in a release leaves no holder: the next run's grant to another client
/// passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_ending_in_a_release_leaves_no_holder() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut runs = vec![hidden_hand_over(&data).await];
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    runs.push(vec![
        node.commit(3, X, LeaseEventKind::Granted, now, ends).await,
    ]);
    node.cut(|_| false).await;
    let verified = verify(&data, &runs, &mut carried).await;
    assert_eq!(verified.acked_hand_overs, 1);
}

/// A holder known only from a tail row holds across runs: the next run's acknowledged
/// grant to another client within its binding fails. The release between was committed but
/// its ACK line is left out, as in `a_second_client_inside_the_window_fails_check_5`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_from_a_tail_row_holds_across_runs() {
    let dir = tempfile::tempdir().expect("a directory");
    let data = dir.path().join("data");
    let mut node = TestNode::open(&data).await;
    let now = Timestamp::now();
    let ends = plus(now, LEASE_SECS * 1_000);
    node.commit(1, X, LeaseEventKind::Granted, now, ends).await;
    node.cut(|_| false).await;
    let mut runs = vec![Vec::new()];
    let mut carried = Carried::default();
    verify(&data, &runs, &mut carried).await;
    let mut node = TestNode::open(&data).await;
    node.commit(1, X, LeaseEventKind::Released, plus(now, 10), plus(now, 10))
        .await;
    runs.push(vec![
        node.commit(2, X, LeaseEventKind::Granted, plus(now, 20), ends)
            .await,
    ]);
    node.cut(|_| false).await;
    let message = refused(data, runs, carried).await;
    assert!(
        message.contains("was given to a second client"),
        "{message}"
    );
}

/// An ACK line the power-off cut short is dropped (at the end of the file, or run into the
/// next `READY` line); a malformed line anywhere else is refused.
#[test]
fn an_ack_line_cut_short_is_dropped_and_a_malformed_one_refused() {
    let ack = "ACK 7 Granted 192.0.2.10 aa Active 2 1 END";
    // The last line was cut inside its final number: every field parses, the marker lacks.
    let cut = "ACK 9 Granted 192.0.2.10 aa Active 2 1";
    let runs = parse_runs(&format!("READY\n{ack}\nACK 8 GrREADY\n{ack}\n{cut}"));
    assert_eq!(runs.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1]);
    let inside = format!("READY\nACK 9 Gra\n{ack}\n");
    let panic = std::panic::catch_unwind(|| parse_runs(&inside)).expect_err("refused");
    let message = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        message.contains("a malformed ACK line inside a run"),
        "{message}"
    );
}

/// A gaps file of another data directory or another campaign is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_gaps_file_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (data, gaps) = (dir.path().join("data"), dir.path().join("gaps"));
    let runs = grant_and_renew_lost(&data, 100).await;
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
