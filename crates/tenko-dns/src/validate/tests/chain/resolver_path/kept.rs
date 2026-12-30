//! A validated answer that a failed validation meets, on the resolver's whole path: the
//! client gets the answer kept while its own signatures hold, the log names the fault, and
//! the zone is left in peace until the hold ends (RFC 8767, RFC 9520 section 3.4). And what
//! ends it: the next good answer, and a change of the trust anchors.

use std::{
    sync::{Arc, PoisonError, atomic::AtomicU32},
    time::{Duration, Instant, SystemTime},
};

use tenko_core::dns::{DnsName, ExtendedError, SecurityState};
use tokio::sync::Semaphore;

use super::super::{LabKeys, name, root_anchor};
use super::{
    A, KeyFault, Node, SERVFAIL, Script, authorities, catalog, forwarding_settings, harness,
    lab_on, loopback, recursing_settings, start, upstream, variant,
};
use crate::{
    cache::{CacheKey, CacheSettings, STALE_TTL, Verdict},
    catalog::{Catalog, CatalogHandle},
    feed::DnsData,
    log::Resolution,
    recursion::{
        FailureCache as _, FailureCause, MemAuthority, TrustAnchors as _, ValidationCaps,
        WorkBudget, failure::FAILURE_MIN,
    },
    respond::Intake,
    wire,
};

const WWW: &str = "www.example.test";

/// The extended error "DNSKEY Missing".
const DNSKEY_MISSING: u16 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Recursing,
    Forwarding,
}

/// A node, the servers behind it and what the test may do to them.
struct Bench {
    node: Node,
    catalog: CatalogHandle,
    authority: Arc<MemAuthority>,
    script: Arc<Script>,
}

/// The node with entries of at most `max_ttl` seconds.
async fn bench(mode: Mode, keys: &LabKeys, max_ttl: u32, script: Script, wall: Duration) -> Bench {
    let script = Arc::new(script);
    let catalog = catalog(keys, &[]);
    let (authority, mut settings, hints) = match mode {
        Mode::Recursing => {
            let authority = Arc::new(lab_on(keys, variant(), loopback));
            let port = authorities(&authority, &script);
            let budget = WorkBudget {
                wall,
                ..WorkBudget::DEFAULT
            };
            let (settings, hints) = recursing_settings(port, budget, ValidationCaps::DEFAULT);
            (authority, settings, Some(hints))
        }
        Mode::Forwarding => {
            let harness = harness(keys, variant()).await;
            let authority = Arc::clone(&harness.authority);
            let address = upstream(harness, Arc::clone(&script));
            (
                authority,
                forwarding_settings(address, ValidationCaps::DEFAULT),
                None,
            )
        }
    };
    settings.cache = Some(CacheSettings {
        max_ttl,
        ..CacheSettings::default()
    });
    let node = start(settings, catalog.clone(), hints);
    if let Some(engine) = node.forwarder.engine() {
        // A flush in the middle of the first priming would leave the root without addresses.
        tenko_core::testing::wait_until("the first priming", || engine.report().priming.is_some());
    }
    Bench {
        node,
        catalog,
        authority,
        script,
    }
}

impl Bench {
    fn keys(&self, fault: Option<KeyFault>) {
        *self
            .script
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fault;
    }

    /// Forgets the validated keys of every zone, as when their TTL ends.
    fn forget_keys(&self) {
        self.node
            .forwarder
            .validator()
            .expect("a validator")
            .flush(None);
        if let Some(engine) = self.node.forwarder.engine() {
            engine.flush_infra(None);
        }
    }

    /// The failure cache holds a failed validation of the name.
    fn hold_a_failed_validation(&self) {
        self.node
            .forwarder
            .failures()
            .expect("a failure cache")
            .record(
                &www(),
                FailureCause::Bogus(ExtendedError::DNSKEY_MISSING),
                Instant::now(),
            );
    }

    /// A secure answer that has ended, and then `fault`.
    async fn ended(&self, fault: KeyFault) {
        let reply = self.node.ask(WWW, A, false).await;
        assert_eq!(read(&reply), (0, true, Some(300)));
        tenko_core::testing::wait_until("the entry ends", || {
            matches!(self.node.next_client(WWW, A).0, Intake::Forward)
        });
        self.keys(Some(fault));
        self.forget_keys();
    }

    /// The query log's newest entry for the name: RCODE, state, extended error, and how the
    /// answer was found.
    async fn newest(&self) -> (u16, Option<SecurityState>, Option<u16>, Option<Resolution>) {
        let asked = usize::try_from(self.node.forwarder.stats().submitted).expect("small");
        let wire = name(WWW).to_wire();
        tenko_core::testing::wait_until_async("the query log's entry", || {
            let log = self
                .node
                .log
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let found = (log.len() == asked)
                .then(|| log.last())
                .flatten()
                .filter(|entry| entry.0 == wire)
                .map(|entry| (entry.2, entry.3, entry.4, entry.5));
            async move { found }
        })
        .await
    }
}

fn www() -> CacheKey {
    CacheKey::new(None, &name(WWW).to_wire(), A, 1)
}

/// The RCODE, AD and the first record's TTL of `reply`.
fn read(reply: &[u8]) -> (u16, bool, Option<u32>) {
    let header = wire::parse_header(reply).expect("header");
    let end = wire::questions_end(reply, 1).expect("question");
    let ttl = (header.ancount > 0).then(|| wire::read_record(reply, end).expect("record").ttl);
    (u16::from(header.rcode), header.ad, ttl)
}

async fn a_kept_answer_and_a_failed_validation(mode: Mode) {
    let keys = LabKeys::new();
    let bench = bench(mode, &keys, 1, Script::default(), WorkBudget::DEFAULT.wall).await;
    bench.ended(KeyFault::Fails).await;
    let failed_at = Instant::now();
    let reply = bench.node.ask(WWW, A, false).await;
    assert_eq!(read(&reply), (0, true, Some(STALE_TTL)), "{mode:?}");
    let stale = (0, None, Some(DNSKEY_MISSING), Some(Resolution::Stale));
    assert_eq!(
        bench.newest().await,
        stale,
        "{mode:?}: the log names the fault"
    );
    // Held: neither the next client nor one with CD costs a query.
    let before = bench.authority.asked().len();
    for cd in [false, true] {
        let reply = bench.node.ask(WWW, A, cd).await;
        assert_eq!(read(&reply).2, Some(STALE_TTL), "{mode:?}, CD {cd}");
        assert_eq!(bench.newest().await, stale, "{mode:?}, CD {cd}");
    }
    let asked = bench.authority.asked().len() - before;
    // The hold is five seconds when recursing: a machine that slept past it proves nothing.
    if mode == Mode::Forwarding || failed_at.elapsed() < FAILURE_MIN {
        assert_eq!(asked, 0, "{mode:?}");
    }
    assert_eq!(bench.node.forwarder.stats().stale, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursion_a_kept_answer_outlives_a_failed_validation() {
    a_kept_answer_and_a_failed_validation(Mode::Recursing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_a_kept_answer_outlives_a_failed_validation() {
    a_kept_answer_and_a_failed_validation(Mode::Forwarding).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_validation_the_failure_cache_still_holds_leaves_the_kept_answer() {
    // The failure cache counts in finer steps than the answer cache: its hold ends later.
    let keys = LabKeys::new();
    let wall = WorkBudget::DEFAULT.wall;
    let bench = bench(Mode::Recursing, &keys, 1, Script::default(), wall).await;
    bench.ended(KeyFault::Fails).await;
    bench.hold_a_failed_validation();
    let reply = bench.node.ask(WWW, A, false).await;
    assert_eq!(read(&reply), (0, true, Some(STALE_TTL)));
    let stale = (0, None, Some(DNSKEY_MISSING), Some(Resolution::Stale));
    assert_eq!(bench.newest().await, stale);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_whose_signatures_have_expired_is_not_served_for_a_failed_validation() {
    let keys = LabKeys::new();
    let wall = WorkBudget::DEFAULT.wall;
    for held in [false, true] {
        let bench = bench(Mode::Recursing, &keys, 300, Script::default(), wall).await;
        let answer = bench.node.ask(WWW, A, false).await;
        let secure = Verdict {
            state: SecurityState::Secure,
            // A second and what is left of this one.
            signature_expiry: Some(SystemTime::now() + Duration::from_secs(2)),
            ..Verdict::UNVALIDATED
        };
        let cache = bench.node.forwarder.cache().expect("a cache");
        assert!(cache.insert_with(&www(), &answer, Instant::now(), None, &secure));
        tenko_core::testing::wait_until("the signatures expire", || {
            matches!(bench.node.next_client(WWW, A).0, Intake::Forward)
        });
        assert!(cache.has_stale(&www(), Instant::now()));
        bench.keys(Some(KeyFault::Fails));
        bench.forget_keys();
        if held {
            bench.hold_a_failed_validation();
        }
        let reply = bench.node.ask(WWW, A, false).await;
        assert_eq!(read(&reply), (SERVFAIL, false, None), "held {held}");
        let (_, _, ede, resolution) = bench.newest().await;
        assert_eq!(
            (ede, resolution),
            (Some(DNSKEY_MISSING), Some(Resolution::Recurse)),
            "held {held}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_good_answer_replaces_the_kept_one() {
    let keys = LabKeys::new();
    let wall = WorkBudget::DEFAULT.wall;
    let bench = bench(Mode::Recursing, &keys, 1, Script::default(), wall).await;
    bench.ended(KeyFault::Fails).await;
    let reply = bench.node.ask(WWW, A, false).await;
    assert_eq!(read(&reply).2, Some(STALE_TTL));
    bench.keys(None);
    tenko_core::testing::wait_until_async("the hold ends", async || {
        bench.forget_keys();
        read(&bench.node.ask(WWW, A, false).await) == (0, true, Some(300))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_with_cd_gets_the_new_data_when_the_validation_fails() {
    let keys = LabKeys::new();
    let wall = WorkBudget::DEFAULT.wall;
    let bench = bench(Mode::Recursing, &keys, 1, Script::default(), wall).await;
    bench.ended(KeyFault::Fails).await;
    // Nothing known of the zone's keys, so nothing judged; then the zone known as failed.
    for judged in [false, true] {
        if judged {
            bench.node.ask("txt.example.test", 16, false).await;
            // Its server is lame after the SERVFAIL; the validator's table keeps the fault.
            let engine = bench.node.forwarder.engine().expect("an engine");
            engine.flush_infra(None);
        }
        let reply = bench.node.ask(WWW, A, true).await;
        assert_eq!(read(&reply), (0, false, Some(300)), "judged {judged}");
    }
    let reply = bench.node.ask(WWW, A, false).await;
    assert_eq!(
        read(&reply),
        (0, true, Some(STALE_TTL)),
        "the entry is kept"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_validation_the_client_query_s_clock_stops_is_servfail_beside_a_kept_answer() {
    let keys = LabKeys::new();
    // Shorter than the three attempts at a silent server (300, 600 and 1,000 ms).
    let wall = Duration::from_millis(1_500);
    let bench = bench(Mode::Recursing, &keys, 1, Script::default(), wall).await;
    bench.ended(KeyFault::Late(4 * wall)).await;
    let reply = bench.node.ask(WWW, A, false).await;
    assert_eq!(read(&reply), (SERVFAIL, false, None));
    // The extended error 6 of a limit, not the 9 of the zone's fault.
    assert_eq!(
        bench.newest().await,
        (
            SERVFAIL,
            Some(SecurityState::Bogus),
            Some(6),
            Some(Resolution::Recurse)
        )
    );
}

/// The lab's catalog at `revision` with the root's anchor of `keys`, or none.
fn anchored(revision: u64, keys: Option<&LabKeys>, last_query: bool) -> Catalog {
    let mut data = DnsData::at(tenko_core::Revision(revision));
    if let Some(keys) = keys {
        let mut anchor = root_anchor(keys);
        anchor.last_query = last_query.then(tenko_core::Timestamp::now);
        data.trust_anchors.insert(DnsName::root(), anchor);
    }
    Catalog::build(&data)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_trusted_keys_flushes_the_answers_below_the_anchor() {
    let (keys, others) = (LabKeys::new(), LabKeys::new());
    let wall = WorkBudget::DEFAULT.wall;
    for (what, before, after) in [
        ("other keys", Some(&keys), Some(&others)),
        ("an anchor that comes", None, Some(&others)),
        ("an anchor that goes", Some(&keys), None),
    ] {
        let bench = bench(Mode::Recursing, &keys, 300, Script::default(), wall).await;
        let anchors = Arc::clone(bench.node.forwarder.anchors());
        let taken = |catalog: Catalog| {
            let generation = anchors.generation();
            bench.catalog.store(catalog);
            tenko_core::testing::wait_until("the anchors are read", || {
                anchors.generation() > generation
            });
        };
        if before.is_none() {
            taken(anchored(2, None, false));
        }
        // An answer asked while the flush of the last change runs is not kept: asked again.
        tenko_core::testing::wait_until_async("an entry", async || {
            bench.node.ask(WWW, A, false).await;
            matches!(
                bench.node.next_client(WWW, A).0,
                Intake::Answered { rcode: 0, .. }
            )
        })
        .await;
        if before.is_some() {
            // A row whose keys stay as they are flushes nothing. The second reading comes
            // after what the first one led to.
            taken(anchored(3, before, true));
            taken(anchored(4, before, true));
            assert!(
                matches!(
                    bench.node.next_client(WWW, A).0,
                    Intake::Answered { rcode: 0, .. }
                ),
                "{what}: a new time in the row"
            );
        }
        taken(anchored(5, after, false));
        tenko_core::testing::wait_until(what, || {
            matches!(bench.node.next_client(WWW, A).0, Intake::Forward)
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_judged_under_the_old_anchors_does_not_go_in_after_the_change() {
    let (keys, others) = (LabKeys::new(), LabKeys::new());
    let (arrived, gate) = (Arc::new(AtomicU32::new(0)), Arc::new(Semaphore::new(0)));
    let script = Script {
        gate_ds: Some((
            name("example.test").to_wire(),
            Arc::clone(&arrived),
            Arc::clone(&gate),
        )),
        ..Script::default()
    };
    let wall = Duration::from_secs(60);
    let bench = bench(Mode::Recursing, &keys, 300, script, wall).await;
    let asked = bench.node.ask(WWW, A, false);
    let change = async {
        tenko_core::testing::wait_until_async("the walk waits for a DS set", async || {
            arrived.load(std::sync::atomic::Ordering::SeqCst) > 0
        })
        .await;
        let generation = bench.node.forwarder.anchors().generation();
        bench.catalog.store(anchored(2, Some(&others), false));
        tenko_core::testing::wait_until_async("the anchors are read", async || {
            bench.node.forwarder.anchors().generation() > generation
        })
        .await;
        gate.add_permits(100);
    };
    let (reply, ()) = tokio::join!(asked, change);
    assert_eq!(read(&reply).0, 0, "the client's own answer");
    tenko_core::testing::wait_until("nothing is kept", || {
        matches!(bench.node.next_client(WWW, A).0, Intake::Forward)
    });
}
