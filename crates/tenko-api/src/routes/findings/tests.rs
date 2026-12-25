//! Tests of the findings routes: the counts equal the open proposals of the Discovery
//! list, a change of a source reaches the index and the live topic, the filters and paging,
//! and a principal sees only the findings whose source it may read. Then what the routes say
//! when something cannot be read (issue 152), on the bench of [`super::testkit`]: each test
//! names its row of the contract.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::Request,
};
use futures::StreamExt;
use serde_json::Value;
use tenko_core::{
    Action, AuthStrength, Authorizer, ConnectorId, Denied, DenyReason, ObjectKind, ObjectRef,
    ObservationId, Principal, RequestCtx, ScopeFilter, SessionId, SystemComponent, Timestamp,
    UserId,
    observe::{Observation, ObservationSource, Observed, ObservedHost},
    testing::wait_until_async,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::PrefixInput,
    findings::FindingsConfig,
    observe::IngestBatch,
    proposals,
    reconcile::{Reconciler, ReconcilerConfig},
};
use tenko_store::Store;
use tokio::sync::watch;
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

use crate::{API_BASE, dto::events::TopicSet, findings::FindingsService, state::AppState};

/// The findings and proposals routes over one IPAM service, one reconciler and one findings
/// service, with the network 192.0.2.0/24.
struct Lab {
    store: Arc<dyn Store>,
    state: AppState,
    service: Arc<IpamService>,
    reconciler: Arc<Reconciler>,
    findings: Arc<FindingsService>,
    connector: ConnectorId,
    _stop: watch::Sender<bool>,
}

fn person() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: AuthStrength::Passkey,
        delegation: None,
    })
}

fn device(id: &str, mac: &str, ip: &str) -> ObservedHost {
    ObservedHost {
        external_id: id.to_owned(),
        name: Some(format!("vm{id}")),
        name_placeholder: false,
        macs: vec![mac.parse().expect("mac")],
        ips: vec![ip.parse().expect("ip")],
        os: None,
        platform: None,
        parent: None,
        tags: Vec::new(),
        power: None,
    }
}

impl Lab {
    async fn new() -> Self {
        Self::with(AppState::default()).await
    }

    async fn with(state: AppState) -> Self {
        let store = Arc::clone(&state.store);
        let service = IpamService::with_direct_jobs(Arc::clone(&store)).expect("service");
        let reconciler =
            Reconciler::new(Arc::clone(&service), ReconcilerConfig::default()).expect("reconciler");
        let findings = FindingsService::new(
            Arc::clone(&store),
            FindingsConfig::default(),
            true,
            state.events().clone(),
        );
        let (stop, stopped) = watch::channel(false);
        findings.spawn(stopped);
        let lab = Self {
            store,
            state,
            service,
            reconciler,
            findings,
            connector: ConnectorId::generate(),
            _stop: stop,
        };
        lab.service
            .execute(
                &[IpamCommand::CreatePrefix(
                    serde_json::from_value::<PrefixInput>(serde_json::json!({
                        "cidr": "192.0.2.0/24",
                        "role": "network",
                    }))
                    .expect("prefix"),
                )],
                &person(),
                &PlanOptions::default(),
            )
            .await
            .expect("prefix");
        lab
    }

    fn router(&self) -> Router {
        let (router, _) = OpenApiRouter::<AppState>::new()
            .nest(
                API_BASE,
                super::routes().merge(super::super::proposals::routes()),
            )
            .split_for_parts();
        router
            .with_state(self.state.clone())
            .layer(Extension(Arc::clone(&self.service)))
            .layer(Extension(Arc::clone(&self.reconciler)))
            .layer(Extension(Arc::clone(&self.findings)))
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let response = self
            .router()
            .oneshot(
                Request::builder()
                    .uri(format!("{API_BASE}{path}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn poll(&self, hosts: Vec<ObservedHost>) {
        let when = Timestamp::now();
        let source = ObservationSource::Inventory {
            connector: self.connector,
        };
        let observations = hosts
            .into_iter()
            .map(|host| Observation {
                id: ObservationId::generate(),
                source: source.clone(),
                subject: Observed::Host(host),
                observed_at: when,
                received_at: when,
                expires_at: when.checked_add(Duration::from_secs(900)),
            })
            .collect();
        self.reconciler
            .ingest(IngestBatch {
                source,
                observations,
                complete: true,
                received_at: when,
            })
            .await
            .expect("ingest");
        self.reconciler
            .reconcile(Timestamp::now())
            .await
            .expect("reconcile");
    }

    /// Waits until the index has applied the store's newest revision.
    async fn settle(&self) {
        let newest = self.store.status().revision;
        wait_until_async(
            &format!("the findings index to reach revision {newest}"),
            async || self.findings.index().revision() >= newest,
        )
        .await;
    }
}

/// IPAM-15: the Discovery badge and the Discovery list count the same.
#[tokio::test]
async fn the_counts_equal_the_open_proposals_of_the_discovery_list() {
    let lab = Lab::new().await;
    lab.poll(vec![
        device("1", "00:00:5e:00:53:01", "192.0.2.11"),
        device("2", "00:00:5e:00:53:02", "192.0.2.12"),
        device("3", "00:00:5e:00:53:03", "192.0.2.13"),
    ])
    .await;
    lab.settle().await;
    let (status, open) = lab.get("/proposals?state=open").await;
    assert_eq!(status, 200, "{open}");
    let discovery = open["items"].as_array().expect("items").len();
    assert_eq!(discovery, 3);
    let (status, counts) = lab.get("/findings/counts").await;
    assert_eq!(status, 200, "{counts}");
    assert_eq!(counts["sources"]["proposal"], discovery);
    let area = &counts["areas"]["discovery"];
    assert_eq!(
        area["act"].as_u64().expect("act") + area["review"].as_u64().expect("review"),
        u64::try_from(discovery).expect("count"),
        "the Discovery badge counts what the Discovery list shows: {counts}"
    );
    assert_eq!(counts["problems"], discovery);

    // The list, filtered and paged; one finding by its identifier.
    let (status, page) = lab.get("/findings?source=proposal&limit=2").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 2);
    let cursor = page["next_cursor"].as_str().expect("cursor").to_owned();
    let (_, rest) = lab
        .get(&format!(
            "/findings?source=proposal&limit=2&cursor={cursor}"
        ))
        .await;
    assert_eq!(rest["items"].as_array().expect("items").len(), 1);
    let first = page["items"][0].clone();
    assert_eq!(first["kind"], "unknown_device");
    assert_eq!(first["severity"], "review");
    assert_eq!(first["action"], "adopt");
    assert_eq!(first["area"], "discovery");
    let id = first["id"].as_str().expect("id");
    let (status, one) = lab.get(&format!("/findings/{id}")).await;
    assert_eq!(status, 200);
    assert_eq!(one, first);
    let (status, missing) = lab.get("/findings/proposal:nothing").await;
    assert_eq!(status, 404);
    assert_eq!(missing["code"], "findings.not_found");
    let (status, _) = lab.get("/findings?q=192.0.2.12").await;
    assert_eq!(status, 200);
    let (_, by_text) = lab.get("/findings?q=192.0.2.12").await;
    assert_eq!(by_text["items"].as_array().expect("items").len(), 1);
    let (status, bad) = lab.get("/findings?severity=urgent").await;
    assert_eq!(status, 400, "{bad}");
    let (status, bad) = lab.get("/findings?color=red").await;
    assert_eq!(status, 400, "{bad}");
}

/// IPAM-15, API-05: a decision reaches the index and the topic `findings`.
#[tokio::test]
async fn a_decision_on_a_proposal_reaches_the_counts_and_the_findings_topic() {
    let lab = Lab::new().await;
    lab.poll(vec![
        device("1", "00:00:5e:00:53:01", "192.0.2.11"),
        device("2", "00:00:5e:00:53:02", "192.0.2.12"),
    ])
    .await;
    lab.settle().await;
    let (_, open) = lab.get("/proposals?state=open").await;
    let id: tenko_core::ProposalId =
        serde_json::from_value(open["items"][0]["id"].clone()).expect("id");
    let mut stream = Box::pin(
        crate::sse::event_stream(
            lab.state.events(),
            lab.store.as_ref(),
            None,
            TopicSet::parse("findings").expect("topics"),
            Principal::system(SystemComponent::Api),
            None,
        )
        .await
        .expect("a stream without a credential opens"),
    );
    proposals::reject(&lab.service, id, None, &person(), None)
        .await
        .expect("reject");
    let frame = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let bytes = stream.next().await.expect("open").expect("frame");
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if text.contains(&id.to_string()) {
                return text;
            }
        }
    })
    .await
    .expect("a findings event names the proposal");
    assert!(frame.starts_with("event: findings\n"), "{frame}");
    assert!(frame.contains("findings.changed"), "{frame}");
    // The event goes out after the index applied the change: a read now sees it.
    let (_, counts) = lab.get("/findings/counts").await;
    assert_eq!(counts["sources"]["proposal"], 1, "{counts}");
}

/// Allows everything except reading proposals or the system: an authorizer that
/// answers no scope for those kinds.
struct NoProposals;

impl Authorizer for NoProposals {
    fn check(
        &self,
        _principal: &Principal,
        action: Action,
        object: &ObjectRef,
    ) -> Result<(), Denied> {
        match object.kind {
            ObjectKind::Proposal | ObjectKind::System => Err(Denied {
                action,
                object: *object,
                reason: DenyReason::MissingPermission,
            }),
            _ => Ok(()),
        }
    }

    fn scope(&self, _principal: &Principal, _action: Action, kind: ObjectKind) -> ScopeFilter {
        match kind {
            ObjectKind::Proposal | ObjectKind::System => ScopeFilter::Nothing,
            _ => ScopeFilter::All,
        }
    }
}

/// IAM-01: the findings follow the read rights of their sources.
#[tokio::test]
async fn a_principal_counts_only_the_findings_whose_source_it_may_read() {
    let lab = Lab::with(AppState {
        authorizer: Some(Arc::new(NoProposals)),
        ..AppState::default()
    })
    .await;
    lab.poll(vec![device("1", "00:00:5e:00:53:01", "192.0.2.11")])
        .await;
    lab.settle().await;
    assert_eq!(lab.findings.index().counts().sources.proposal, 1);
    let (status, counts) = lab.get("/findings/counts").await;
    assert_eq!(status, 200, "{counts}");
    assert_eq!(counts["sources"]["proposal"], 0, "{counts}");
    let (_, page) = lab.get("/findings?source=proposal").await;
    assert_eq!(page["items"], Value::Array(Vec::new()));
}

#[tokio::test]
async fn without_the_service_the_routes_answer_unavailable() {
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest(API_BASE, super::routes())
        .split_for_parts();
    let response = router
        .with_state(AppState::default())
        .oneshot(
            Request::builder()
                .uri(format!("{API_BASE}/findings/counts"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status().as_u16(), 503);
}

/// Low disk space is a finding at the severity it names: `act` and `error` to act on,
/// `review` to review, with no page to open; another warning of the status stays one to
/// review, and the counts say so.
#[tokio::test]
async fn low_disk_is_a_health_finding_at_the_severity_it_names() {
    let lab = Lab::new().await;
    let warning = |code: &str, severity: &str| crate::dto::system::StatusWarning {
        code: code.to_owned(),
        detail: format!("{code} for the test"),
        params: [
            ("severity".to_owned(), severity.to_owned()),
            ("path".to_owned(), format!("/{severity}")),
        ]
        .into(),
    };
    let level = async |severity: &str| {
        lab.findings.set_health(
            &[
                warning(crate::routes::system::DISK_LOW, severity),
                warning("sys.tls.certificate_expiring", "act"),
            ],
            Timestamp::now(),
        );
        let (status, page) = lab.get("/findings?source=health").await;
        assert_eq!(status, 200);
        let items = page["items"].as_array().expect("items").clone();
        let of = |code: &str| {
            items
                .iter()
                .find(|item| item["code"] == code)
                .map(|item| (item["severity"].clone(), item["action"].clone()))
        };
        assert_eq!(
            of("sys.tls.certificate_expiring"),
            Some((Value::from("review"), Value::from("open_status")))
        );
        of("node.disk.low").map(|(level, action)| {
            assert_eq!(action, Value::from("none"), "no page frees disk space");
            level
        })
    };
    assert_eq!(level("act").await, Some(Value::from("act")));
    let (_, counts) = lab.get("/findings/counts").await;
    assert_eq!(counts["areas"]["nodes"]["act"], 1);
    assert_eq!(level("error").await, Some(Value::from("act")));
    assert_eq!(level("review").await, Some(Value::from("review")));
}

// ---------------------------------------------------------------------------------------
// What cannot be read (issue 152).

mod unread {
    use std::time::Duration;

    use serde_json::Value;
    use tenko_core::{JobId, ObjectKind, ProposalId, codec::KeyCodec as _, dhcp::tables::LEASES6};
    use tenko_ipam::{
        findings::{FindingQuery, FindingsConfig, of_proposal},
        observe::tables::FACTS,
        proposals::{
            self,
            model::{OPEN_KEYS, PROPOSALS},
        },
        tables::ALARMS,
    };
    use tenko_jobs::{
        JobState,
        tables::{BY_STATE, JOBS},
    };
    use tenko_store::Store as _;
    use tracing::Level;

    use super::{
        super::testkit::{BAD, Bench, Fault, Log, NEVER, Reads, Setup, ms, pass, secs},
        person,
    };

    /// The three routes; the last asks for one finding that nothing has.
    const ROUTES: [&str; 3] = [
        "/findings",
        "/findings/counts",
        "/findings/job:0190d1c2-0000-7000-8000-000000000001",
    ];
    /// The view's findings are refreshed at least this often, the second that a reader waits
    /// for the lease view included.
    const REFRESHED: Duration = secs(61);
    const NOTHING_IN_THE_VIEW: &str = "reconcile:00000000000000000000000000000000";

    /// `actual` is `expected`: not before it, and no more than the clock's grain after it.
    #[track_caller]
    fn assert_at(actual: Duration, expected: Duration) {
        assert!(
            actual >= expected && actual < expected + ms(50),
            "at {actual:?}, not at {expected:?}"
        );
    }

    // -----------------------------------------------------------------------------------
    // No load has been good yet.

    /// Row L1a: one of the scans of the first load fails on the disk.
    #[tokio::test(start_paused = true)]
    async fn a_first_load_that_fails_on_the_disk_answers_the_disk_s_error() {
        for table in [OPEN_KEYS.name(), ALARMS.name(), BY_STATE.name()] {
            let bench = Bench::new().await;
            bench.rig.fail(table, Fault::Disk);
            bench.start();
            for route in ROUTES {
                bench
                    .get(route)
                    .await
                    .assert_problem(500, "sys.store.storage");
            }
        }
    }

    /// Row L1b: the store is stopped before the first load.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_stopped_before_the_first_load_answers_so_an_hour_later_too() {
        let bench = Bench::new().await;
        bench.rig.stop();
        bench.start();
        for _ in 0..2 {
            for route in ROUTES {
                bench
                    .get(route)
                    .await
                    .assert_problem(503, "sys.store.stopped");
            }
            pass(secs(3_600)).await;
        }
    }

    /// Row L1c: the node is told to stop before the first load.
    #[tokio::test(start_paused = true)]
    async fn a_node_that_stops_before_the_first_load_says_so_at_once() {
        let bench = Bench::new().await;
        bench.shut_down();
        bench.start();
        let answer = bench.get("/findings").await;
        answer.assert_problem(503, "sys.store.shutting_down");
        assert!(answer.after < secs(1), "at once: {:?}", answer.after);
    }

    /// Row L2a: the first load takes 7 s; a request waits 5 s for it.
    #[tokio::test(start_paused = true)]
    async fn a_request_waits_five_seconds_for_the_first_load_and_then_says_starting() {
        let bench = Bench::new().await;
        bench.rig.opens_after(secs(7));
        bench.start();
        let answer = bench.get("/findings").await;
        answer.assert_problem(503, "sys.not_ready");
        assert_eq!(answer.body["params"]["reason"], "starting");
        assert_at(answer.after, secs(5));
    }

    /// Row L2b: the end of that load is one event, and the next request is answered.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_first_load_is_one_event() {
        let bench = Bench::new().await;
        let job = bench.job(JobState::Waiting).await;
        bench.rig.opens_after(secs(7));
        let mut events = bench.events().await;
        bench.start();
        bench.at(ms(6_950)).await;
        assert_eq!(events.new_ones(), Vec::<Value>::new(), "before the end");
        bench.at(ms(7_050)).await;
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_eq!(new[0]["kind"], "findings.changed");
        assert_eq!(bench.list().await.ids("job"), [format!("job:{job}")]);
    }

    /// Row L2c: the first load takes 3 s, and a request waits for it.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_waited_for_the_first_load_answers_the_findings() {
        let bench = Bench::new().await;
        let job = bench.job(JobState::Waiting).await;
        bench.rig.opens_after(secs(3));
        bench.start();
        let answer = bench.list().await;
        assert_eq!(answer.ids("job"), [format!("job:{job}")]);
        assert!(answer.after >= secs(3), "{:?}", answer.after);
    }

    /// Row L3a: two loads fail and the third is good.
    #[tokio::test(start_paused = true)]
    async fn a_good_load_after_failed_ones_brings_what_was_there_before_the_start() {
        let bench = Bench::new().await;
        let proposal = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.loads_reach(2).await;
        bench.rig.heal();
        bench.loads_reach(3).await;
        pass(ms(10)).await;
        assert_eq!(
            bench.list().await.ids("proposal"),
            [format!("proposal:{}", proposal.id)]
        );
    }

    /// Row L3b: every load fails at once. The time between two loads is 1 s, doubled to 60 s.
    #[tokio::test(start_paused = true)]
    async fn failed_loads_are_tried_again_after_a_time_that_doubles_to_a_minute() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.at(secs(124)).await;
        let loads = bench.loads();
        let expected = [0, 1, 3, 7, 15, 31, 63, 123].map(secs);
        assert_eq!(loads.len(), expected.len(), "{loads:?}");
        for (load, expected) in loads.into_iter().zip(expected) {
            assert_at(load, expected);
        }
    }

    /// Row L3c: a good load resets that time.
    #[tokio::test(start_paused = true)]
    async fn a_reload_that_fails_after_a_good_load_is_tried_again_after_a_second() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.loads_reach(3).await;
        bench.rig.heal();
        bench.loads_reach(4).await;
        pass(secs(10)).await;
        assert_eq!(bench.loads().len(), 4, "the fourth load was good");
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.rig.lag();
        bench.loads_reach(6).await;
        let loads = bench.loads();
        assert_at(loads[5], loads[4] + secs(1));
    }

    /// Row L3d: the journal cannot be followed after a good load.
    #[tokio::test(start_paused = true)]
    async fn a_journal_stream_that_does_not_open_is_tried_again_each_second() {
        let bench = Bench::new().await;
        bench.rig.refuse_watch();
        bench.start();
        bench.at(ms(5_500)).await;
        assert!(!bench.loads().is_empty(), "a load was good");
        let watches = bench.rig.watches();
        assert_eq!(watches.len(), 6, "{watches:?}");
        for pair in watches.windows(2) {
            assert_at(pair[1] - pair[0], secs(1));
        }
    }

    /// Row L5a: five loads fail with one code.
    #[tokio::test(start_paused = true)]
    async fn loads_that_fail_with_one_code_are_one_warning() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        let log = Log::open();
        bench.start();
        bench.loads_reach(5).await;
        pass(ms(10)).await;
        let warnings = log.at(Level::WARN);
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
    }

    /// Row L5b: as L5a.
    #[tokio::test(start_paused = true)]
    async fn loads_that_fail_with_one_code_are_one_event() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        let mut events = bench.events().await;
        bench.start();
        bench.loads_reach(5).await;
        pass(ms(10)).await;
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
    }

    /// Row L5c: the next load fails with another code.
    #[tokio::test(start_paused = true)]
    async fn the_routes_answer_the_code_of_the_last_failed_load() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.loads_reach(5).await;
        for route in ROUTES {
            bench
                .get(route)
                .await
                .assert_problem(500, "sys.store.storage");
        }
        bench.rig.fail(ALARMS.name(), Fault::Panic);
        bench.loads_reach(6).await;
        pass(ms(10)).await;
        for route in ROUTES {
            bench.get(route).await.assert_problem(500, "sys.internal");
        }
    }

    /// Row L5d: as L5c. Another code is one more event, and its repetition none.
    #[tokio::test(start_paused = true)]
    async fn another_code_of_a_failed_load_is_one_more_event() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        let mut events = bench.events().await;
        bench.start();
        bench.loads_reach(5).await;
        pass(ms(10)).await;
        events.new_ones();
        bench.rig.fail(ALARMS.name(), Fault::Panic);
        bench.loads_reach(7).await;
        pass(ms(10)).await;
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
    }

    /// Row L5e: a load is good after failed ones.
    #[tokio::test(start_paused = true)]
    async fn a_good_load_after_failed_ones_is_one_line_of_information() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        let log = Log::open();
        bench.start();
        bench.loads_reach(5).await;
        assert_eq!(log.at(Level::INFO), Vec::<String>::new());
        bench.rig.heal();
        bench.loads_reach(6).await;
        pass(REFRESHED).await;
        let lines = log.at(Level::INFO);
        assert_eq!(lines.len(), 1, "{lines:#?}");
    }

    /// Row L6a: a scan of the first load panics.
    #[tokio::test(start_paused = true)]
    async fn a_first_load_that_panics_answers_an_internal_error() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Panic);
        bench.start();
        for route in ROUTES {
            bench.get(route).await.assert_problem(500, "sys.internal");
        }
    }

    /// Row L6b: as L6a, then the scan works.
    #[tokio::test(start_paused = true)]
    async fn a_load_after_one_that_panicked_is_good_without_a_restart() {
        let bench = Bench::new().await;
        let job = bench.job(JobState::Waiting).await;
        bench.rig.fail(ALARMS.name(), Fault::Panic);
        bench.start();
        bench.loads_reach(1).await;
        bench.rig.heal();
        bench.loads_reach(2).await;
        pass(ms(10)).await;
        assert_eq!(bench.list().await.ids("job"), [format!("job:{job}")]);
    }

    /// Row L7a: a server without the index.
    #[tokio::test]
    async fn without_the_service_each_route_names_the_missing_index() {
        use tower::ServiceExt as _;

        for route in ROUTES {
            let request = axum::http::Request::get(format!("{}{route}", crate::API_BASE))
                .body(axum::body::Body::empty())
                .expect("request");
            let response = crate::router().oneshot(request).await.expect("response");
            assert_eq!(response.status().as_u16(), 503);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body");
            let problem: Value = serde_json::from_slice(&body).expect("a problem");
            assert_eq!(problem["code"], "findings.unavailable");
        }
    }

    /// Row L8d: the status is read while no load is good, then a load is good.
    #[tokio::test(start_paused = true)]
    async fn the_error_of_a_failed_load_in_the_status_never_becomes_a_finding() {
        const CODE: &str = "sys.store.storage";
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.loads_reach(2).await;
        let status = bench.get("/system/status").await;
        assert_eq!(status.with_code("warnings", CODE).len(), 1, "it is there");
        bench.rig.heal();
        bench.loads_reach(3).await;
        pass(ms(10)).await;
        let index = bench.findings.index();
        let page = index
            .list(&FindingQuery::default(), &|_| true)
            .expect("list");
        assert!(page.items.iter().all(|finding| finding.code != CODE));
        let list = bench.list().await;
        assert!(list.items().iter().all(|item| item["code"] != CODE));
    }

    // -----------------------------------------------------------------------------------
    // After a good load.

    /// Row L4a: the journal lags and the reload fails.
    #[tokio::test(start_paused = true)]
    async fn a_reload_that_fails_keeps_the_list_and_says_that_something_is_missing() {
        let bench = Bench::new().await;
        let before = bench.job(JobState::Waiting).await;
        bench.start_loaded().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.rig.lag();
        bench.job(JobState::Waiting).await;
        pass(ms(10)).await;
        let list = bench.list().await;
        assert_eq!(list.ids("job"), [format!("job:{before}")], "the last list");
        assert!(list.is_marked(), "{}", list.body);
    }

    /// Row L4b: after L4a the next load is good.
    #[tokio::test(start_paused = true)]
    async fn a_good_load_after_a_failed_reload_lists_the_gap_and_ends_the_marker() {
        let bench = Bench::new().await;
        let before = bench.job(JobState::Waiting).await;
        bench.start_loaded().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.rig.lag();
        let missed = bench.job(JobState::Waiting).await;
        pass(ms(10)).await;
        assert!(bench.is_marked());
        let mut events = bench.events().await;
        bench.rig.heal();
        bench.loads_reach(3).await;
        pass(ms(10)).await;
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
        let list = bench.list().await;
        let mut jobs = [before, missed].map(|job| format!("job:{job}"));
        jobs.sort();
        assert_eq!(list.ids("job"), jobs);
        assert!(!list.is_marked(), "{}", list.body);
    }

    /// Row L4c: five reloads fail.
    #[tokio::test(start_paused = true)]
    async fn reloads_that_fail_are_one_event() {
        let bench = Bench::new().await;
        bench.start_loaded().await;
        let mut events = bench.events().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.rig.lag();
        bench.loads_reach(6).await;
        pass(ms(10)).await;
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_without_an_object(&new[0]);
    }

    /// Row L4d: the store stops while the service follows the journal. The stream says
    /// nothing, so the next refresh of the view meets the stop: a minute after the load.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_stops_under_the_service_is_said_at_the_next_refresh() {
        let bench = Bench::new().await;
        let job = bench.job(JobState::Waiting).await;
        bench.start_loaded().await;
        bench.rig.stop();
        bench.at(ms(59_900)).await;
        let list = bench.list().await;
        assert_eq!(list.ids("job"), [format!("job:{job}")]);
        assert!(!list.is_marked(), "before the refresh: {}", list.body);
        bench.at(REFRESHED).await;
        let list = bench.list().await;
        assert_eq!(list.ids("job"), [format!("job:{job}")], "the last list");
        assert!(list.is_marked(), "{}", list.body);
    }

    /// Row L4e: the node shuts down, told so, or by the end of its store alone.
    #[tokio::test(start_paused = true)]
    async fn a_shutdown_brings_no_marker_and_no_event() {
        for told in [true, false] {
            let bench = Bench::new().await;
            bench.start_loaded().await;
            let mut events = bench.events().await;
            if told {
                bench.shut_down();
            }
            bench.store.shutdown();
            pass(2 * REFRESHED).await;
            assert!(!bench.is_marked(), "told: {told}");
            assert_eq!(events.new_ones(), Vec::<Value>::new(), "told: {told}");
        }
    }

    // -----------------------------------------------------------------------------------
    // Bad rows.

    #[track_caller]
    fn assert_without_an_object(event: &Value) {
        assert_eq!(event["kind"], "findings.changed");
        assert!(
            event.get("objects").is_none() && event.get("deleted").is_none(),
            "with an object, only those who may read it get the event: {event}"
        );
    }

    /// A bench with a bad open proposal beside a good one, a critical alarm and a job that
    /// waits, and the identifiers of the last three.
    async fn beside_a_bad_proposal() -> (Bench, [String; 3]) {
        let bench = Bench::new().await;
        let good = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        let bad = bench.propose("00:00:5e:00:53:02", "192.0.2.12").await;
        bench.spoil(PROPOSALS.name(), PROPOSALS.key(&bad.id)).await;
        bench.alarm(bench.network, "192.0.2.0/24").await;
        let job = bench.job(JobState::Waiting).await;
        let ids = [
            format!("proposal:{}", good.id),
            format!("alarm:{}", bench.network),
            format!("job:{job}"),
        ];
        (bench, ids)
    }

    /// Row D1a: at the start an open proposal does not decode.
    #[tokio::test(start_paused = true)]
    async fn a_bad_proposal_at_the_start_hides_no_other_finding() {
        let (bench, [proposal, alarm, job]) = beside_a_bad_proposal().await;
        bench.start();
        let list = bench.list().await;
        assert_eq!(list.ids("proposal"), [proposal]);
        assert_eq!(list.ids("alarm"), [alarm]);
        assert_eq!(list.ids("job"), [job]);
        assert!(list.is_marked(), "{}", list.body);
    }

    /// Row D1b: as D1a.
    #[tokio::test(start_paused = true)]
    async fn the_counts_count_the_marker_among_what_to_act_on() {
        let (bench, _) = beside_a_bad_proposal().await;
        bench.start();
        let list = bench.list().await;
        assert!(list.is_marked(), "{}", list.body);
        let act = list
            .items()
            .iter()
            .filter(|item| item["severity"] == "act")
            .count();
        assert!(act >= 3, "the alarm, the job and the marker: {}", list.body);
        let counts = bench.get("/findings/counts").await;
        assert_eq!(counts.body["total"]["act"], act, "{}", counts.body);
    }

    /// Row D3b: at the start the read of the view panics.
    #[tokio::test(start_paused = true)]
    async fn a_view_that_panics_at_the_start_leaves_the_records_listed() {
        let bench = Bench::new().await;
        bench.sight_artifact().await;
        let proposal = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench.alarm(bench.network, "192.0.2.0/24").await;
        let job = bench.job(JobState::Waiting).await;
        bench.rig.fail(FACTS.name(), Fault::Panic);
        bench.start();
        let list = bench.list().await;
        assert_eq!(list.ids("proposal"), [format!("proposal:{}", proposal.id)]);
        assert_eq!(list.ids("alarm"), [format!("alarm:{}", bench.network)]);
        assert_eq!(list.ids("job"), [format!("job:{job}")]);
        assert_eq!(list.ids("reconcile"), [""; 0]);
        assert!(list.is_marked(), "{}", list.body);
    }

    /// Row D4c: an alarm row becomes bad under the service.
    #[tokio::test(start_paused = true)]
    async fn a_row_that_becomes_bad_is_one_event_without_an_object_and_no_load() {
        let bench = Bench::new().await;
        bench.alarm(bench.network, "192.0.2.0/24").await;
        bench.start_loaded().await;
        let mut events = bench.events().await;
        bench.spoil(ALARMS.name(), ALARMS.key(&bench.network)).await;
        pass(2 * REFRESHED).await;
        assert!(bench.is_marked());
        let new = events.new_ones();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_without_an_object(&new[0]);
        assert_eq!(bench.loads().len(), 1, "no timer tries a bad row again");
    }

    /// Row D8d: the marker comes, and goes, in one change set with a proposal that leaves the
    /// list, and comes back. The event that tells of the marker does not name the proposal.
    #[tokio::test(start_paused = true)]
    async fn the_event_of_the_marker_does_not_name_a_record_that_changed_with_it() {
        let bench = Bench::new().await;
        let proposal = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench.start_loaded().await;
        let mut events = bench.events().await;
        let alarm = ALARMS.key(&bench.network);
        for comes in [true, false] {
            bench
                .write(|batch| {
                    if comes {
                        batch.put(ALARMS.name().clone(), alarm.clone(), BAD.to_vec());
                        batch.delete_typed(&PROPOSALS, &proposal.id);
                    } else {
                        batch.delete(ALARMS.name().clone(), alarm.clone());
                        batch
                            .put_typed(&PROPOSALS, &proposal.id, &proposal)
                            .expect("proposal");
                    }
                })
                .await;
            pass(ms(10)).await;
            let id = format!("proposal:{}", proposal.id);
            let listed = bench.findings.index().get(&id).is_some();
            assert_eq!((bench.is_marked(), listed), (comes, !comes));
            let mut new = events.new_ones();
            let all = format!("{new:?}");
            new.retain(|event| event.get("objects").is_none() && event.get("deleted").is_none());
            assert_eq!(new.len(), 1, "one event without an object: {all}");
            assert_without_an_object(&new[0]);
        }
    }

    /// How the view's read fails after a good load.
    #[derive(Debug, Clone, Copy)]
    enum Unread {
        Row,
        Disk,
        Panic,
    }

    /// Rows D5a, D5b and D5c: the refresh of the view fails.
    async fn a_failed_refresh_keeps_the_view(how: Unread) {
        let bench = Bench::new().await;
        bench.sight_artifact().await;
        bench.start_loaded().await;
        let before = bench.view_findings();
        assert_eq!(before.len(), 1, "the artifact");
        match how {
            Unread::Row => {
                let (key, _) = bench.observation().await;
                bench.spoil(FACTS.name(), key).await;
            }
            Unread::Disk => bench.rig.fail(FACTS.name(), Fault::Disk),
            Unread::Panic => bench.rig.fail(FACTS.name(), Fault::Panic),
        }
        pass(REFRESHED).await;
        assert_eq!(bench.view_findings(), before, "{how:?}");
        assert!(bench.is_marked(), "{how:?}");
    }

    /// Row D5a: a row that the view reads becomes bad.
    #[tokio::test(start_paused = true)]
    async fn an_observation_that_becomes_bad_keeps_the_findings_of_the_view() {
        a_failed_refresh_keeps_the_view(Unread::Row).await;
    }

    /// Row D5b: the refresh fails on the disk.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_fails_on_the_disk_keeps_the_findings_of_the_view() {
        a_failed_refresh_keeps_the_view(Unread::Disk).await;
    }

    /// Row D5c: the refresh panics.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_panics_keeps_the_findings_of_the_view() {
        a_failed_refresh_keeps_the_view(Unread::Panic).await;
    }

    /// Row D6c: the bad row of D5a is written again, good.
    #[tokio::test(start_paused = true)]
    async fn the_marker_of_the_view_ends_at_the_refresh_after_the_repair() {
        let bench = Bench::new().await;
        bench.sight_artifact().await;
        bench.start_loaded().await;
        let before = bench.view_findings();
        let (key, value) = bench.observation().await;
        bench.spoil(FACTS.name(), key.clone()).await;
        pass(REFRESHED).await;
        assert!(bench.is_marked());
        bench
            .write(|batch| {
                batch.put(FACTS.name().clone(), key, value);
            })
            .await;
        pass(REFRESHED).await;
        assert!(!bench.is_marked());
        assert_eq!(bench.view_findings(), before);
    }

    /// Row D11b: the bad row of the key table, which the service does not follow, is deleted.
    #[tokio::test(start_paused = true)]
    async fn a_bad_key_row_that_is_deleted_asks_for_a_load() {
        let bench = Bench::new().await;
        let proposal = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench
            .spoil(OPEN_KEYS.name(), OPEN_KEYS.key(&proposal.key))
            .await;
        bench.start();
        pass(secs(1)).await;
        assert!(bench.is_marked());
        assert_eq!(bench.loads().len(), 1);
        bench
            .write(|batch| {
                batch.delete_typed(&OPEN_KEYS, &proposal.key);
            })
            .await;
        pass(REFRESHED).await;
        assert_eq!(bench.loads().len(), 2);
        assert!(!bench.is_marked());
    }

    /// Whether `line` has `word` as a word of its own.
    fn has_word(line: &str, word: &str) -> bool {
        line.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|own| own == word)
    }

    /// Row D13a: three bad alarm rows, and the same three at the next load.
    #[tokio::test(start_paused = true)]
    async fn bad_rows_are_one_warning_with_their_table_count_and_keys() {
        let bench = Bench::new().await;
        let prefixes = [(); 3].map(|()| tenko_core::PrefixId::generate());
        for prefix in &prefixes {
            bench.spoil(ALARMS.name(), ALARMS.key(prefix)).await;
        }
        let log = Log::open();
        bench.start();
        pass(secs(1)).await;
        bench.rig.lag();
        bench.loads_reach(2).await;
        pass(secs(1)).await;
        assert!(bench.is_marked());
        let mut warnings = log.at(Level::WARN);
        warnings.retain(|line| line.contains("ipam.alarms"));
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        assert!(has_word(&warnings[0], "3"), "the count: {}", warnings[0]);
        for prefix in prefixes {
            assert!(
                warnings[0].contains(&prefix.to_string()),
                "the key {prefix}: {}",
                warnings[0]
            );
        }
    }

    /// Row D13b: a bad row of the proposals' key table. Its key holds a MAC address, which the
    /// redaction of the diagnostics does not see there, so no line names a part of it.
    #[tokio::test(start_paused = true)]
    async fn a_bad_proposal_key_row_is_a_warning_without_a_part_of_the_key() {
        const KEY: &str = "discovered_host/mac:00:00:5e:00:53:01";
        let bench = Bench::new().await;
        bench
            .spoil(OPEN_KEYS.name(), OPEN_KEYS.key(&KEY.to_owned()))
            .await;
        let log = Log::open();
        bench.start();
        pass(secs(1)).await;
        assert!(bench.is_marked());
        let mut warnings = log.at(Level::WARN);
        warnings.retain(|line| line.contains("ipam.proposal_keys"));
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        assert!(has_word(&warnings[0], "1"), "the count: {}", warnings[0]);
        let mut stored = Vec::new();
        KEY.to_owned().encode_key(&mut stored);
        let hex = tenko_core::serde_util::to_hex(&stored[..8]);
        for line in log.all() {
            for part in ["discovered_host", "mac:", "00:5e", "53:01", hex.as_str()] {
                assert!(!line.contains(part), "{part} in: {line}");
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // The lease view.

    const LEASED: &str = "192.0.2.77";

    async fn leased(config: FindingsConfig) -> Bench {
        let bench = Bench::with(Setup {
            config,
            leases: true,
            ..Setup::default()
        })
        .await;
        bench.sight_artifact().await;
        bench
    }

    /// Row D10a: at the start a DHCPv6 lease does not decode, so the lease view is never
    /// built. The load waits for it until 4 s after it began, inside the 5 s of a request.
    #[tokio::test(start_paused = true)]
    async fn a_lease_view_that_is_never_built_leaves_the_findings_of_the_view_out() {
        let bench = leased(FindingsConfig::default()).await;
        let address = "2001:db8::77".parse().expect("ip");
        bench
            .spoil(LEASES6.name(), LEASES6.key(&(bench.vrf, address)))
            .await;
        bench.start();
        let list = bench.list().await;
        assert!(list.is_marked(), "{}", list.body);
        assert_eq!(list.ids("reconcile"), [""; 0]);
        assert!(
            list.after >= secs(4) && list.after < secs(5),
            "{:?}",
            list.after
        );
    }

    /// Row D10b: the first build of the lease view takes 3 s. The first answer has a finding
    /// that only a lease gives.
    #[tokio::test(start_paused = true)]
    async fn the_first_load_waits_for_the_first_build_of_the_lease_view() {
        let bench = leased(FindingsConfig::default()).await;
        bench.lease(LEASED).await;
        bench.lease_rig.opens_after(secs(3));
        bench.start();
        let list = bench.list().await;
        let subjects: Vec<&Value> = list
            .items()
            .iter()
            .filter(|item| item["source"] == "reconcile")
            .map(|item| &item["subject"]["ip"])
            .collect();
        assert!(
            subjects.contains(&&Value::from("192.0.2.0"))
                && subjects.contains(&&Value::from(LEASED)),
            "{}",
            list.body
        );
        assert!(!list.is_marked(), "{}", list.body);
        assert!(list.after >= secs(3), "{:?}", list.after);
    }

    /// Changes a lease twice a second until `end`, and calls `each` after each change.
    async fn change_leases(bench: &Bench, end: Duration, mut each: impl FnMut()) {
        while bench.now() < end {
            bench.lease(LEASED).await;
            bench.at(end.min(bench.now() + ms(500))).await;
            each();
        }
    }

    /// Rows D10c and D10g: the lease view stands still from a good load on, while leases
    /// change. No marker before it is 30 s late, and the marker `limit` after the first
    /// change.
    async fn a_lease_view_that_stands_still(config: FindingsConfig, limit: Duration) {
        let bench = leased(config).await;
        bench.start_loaded().await;
        let before = bench.view_findings();
        assert!(!before.is_empty(), "the artifact");
        bench.lease_rig.behind(NEVER);
        let changed = bench.now();
        change_leases(&bench, changed + ms(29_900), || {
            assert!(!bench.is_marked(), "{changed:?}, {:?}", bench.now());
        })
        .await;
        change_leases(&bench, changed + limit, || {}).await;
        assert!(bench.is_marked(), "{changed:?}, {:?}", bench.now());
        assert_eq!(bench.view_findings(), before);
    }

    /// Row D10c: with the interval between two refreshes of the default, 30 s.
    #[tokio::test(start_paused = true)]
    async fn a_lease_view_that_stands_still_is_said_after_a_minute() {
        a_lease_view_that_stands_still(FindingsConfig::default(), secs(63)).await;
    }

    /// Row D10g: with the longest interval, an hour.
    #[tokio::test(start_paused = true)]
    async fn a_lease_view_that_stands_still_is_said_after_two_minutes_at_most() {
        let config = FindingsConfig {
            reconcile_refresh_secs: 3_600,
            ..FindingsConfig::default()
        };
        a_lease_view_that_stands_still(config, secs(123)).await;
    }

    /// The lease view has not followed the store to its newest revision.
    fn is_behind(bench: &Bench) -> bool {
        let leases = bench.findings.index().leases().expect("the lease view");
        leases.revision() < bench.store.status().revision
    }

    /// Row D10d: the lease view is 2 s behind at ten refreshes, but moves.
    #[tokio::test(start_paused = true)]
    async fn a_lease_view_that_is_always_two_seconds_late_brings_no_marker() {
        let bench = leased(FindingsConfig::default()).await;
        bench.start_loaded().await;
        bench.lease_rig.behind(secs(2));
        let refreshes = bench.rig.scans(FACTS.name()).len();
        change_leases(&bench, secs(360), || {
            assert!(is_behind(&bench) && !bench.is_marked(), "{:?}", bench.now());
        })
        .await;
        assert!(bench.rig.scans(FACTS.name()).len() >= refreshes + 10);
    }

    /// Row D10f: the lease view is 4 s behind, but moves, and a reload comes 1 s after a
    /// refresh.
    #[tokio::test(start_paused = true)]
    async fn a_reload_right_after_a_refresh_brings_no_marker_of_a_lease_view_that_moves() {
        let bench = leased(FindingsConfig::default()).await;
        bench.start_loaded().await;
        bench.lease_rig.behind(secs(4));
        let refreshes = bench.rig.scans(FACTS.name()).len();
        let mut lagged = false;
        change_leases(&bench, secs(120), || {
            assert!(is_behind(&bench) && !bench.is_marked(), "{:?}", bench.now());
            let scans = bench.rig.scans(FACTS.name());
            if !lagged && scans.len() > refreshes && scans[scans.len() - 1].elapsed() >= secs(1) {
                bench.rig.lag();
                lagged = true;
            }
        })
        .await;
        assert_eq!(bench.loads().len(), 2, "the reload came");
    }

    // -----------------------------------------------------------------------------------
    // Who sees what while the marker is up.

    /// Starts `bench` with a bad alarm row of its first network.
    async fn start_marked(bench: &Bench) {
        bench.spoil(ALARMS.name(), ALARMS.key(&bench.network)).await;
        bench.start();
        pass(ms(10)).await;
        assert!(bench.is_marked(), "the marker is up");
    }

    /// Row D7a: a reader of proposals who may not read the system.
    #[tokio::test(start_paused = true)]
    async fn a_reader_of_one_source_sees_the_marker() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::Proposal)).await;
        start_marked(&bench).await;
        assert!(bench.list().await.is_marked());
    }

    /// Row D7b: an account that reads no source of the findings and not the system.
    #[tokio::test(start_paused = true)]
    async fn an_account_that_reads_no_source_sees_an_empty_list() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::Secret)).await;
        start_marked(&bench).await;
        let list = bench.list().await;
        assert!(list.items().is_empty(), "{}", list.body);
    }

    /// Row D7c: an account that reads the system only.
    #[tokio::test(start_paused = true)]
    async fn a_reader_of_the_system_sees_the_marker() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::System)).await;
        start_marked(&bench).await;
        assert!(bench.list().await.is_marked());
    }

    /// Row D7d: the marker names nothing, so a right to something of one source is enough,
    /// also to another network than the one of the bad row. In the list and in the counts.
    #[tokio::test(start_paused = true)]
    async fn a_reader_of_one_network_or_one_source_gets_the_marker_and_its_count() {
        use ObjectKind::{Job, Observation, Prefix, Proposal};

        let mut bench = Bench::new().await;
        start_marked(&bench).await;
        let network = bench.other;
        let one_network =
            [Proposal, Prefix, Job, Observation].map(|kind| Reads::within(kind, network));
        let one_source = [Prefix, Job, Observation].map(Reads::all_of);
        for reads in one_network.into_iter().chain(one_source) {
            let rights = format!("{:?}", reads.0);
            bench.read_as(reads);
            let list = bench.list().await;
            assert!(list.is_marked(), "{rights}: {}", list.body);
            let counts = bench.get("/findings/counts").await;
            assert_eq!(
                counts.body["sources"]["health"], 1,
                "{rights}: {}",
                counts.body
            );
        }
    }

    /// Row D9a: the marker passes every filter except the severity.
    #[tokio::test(start_paused = true)]
    async fn the_marker_passes_the_filters() {
        let bench = Bench::new().await;
        start_marked(&bench).await;
        for filter in [
            format!("prefix={}", bench.network),
            format!("site={}", bench.site),
            "source=alarm".to_owned(),
            "kind=conflict".to_owned(),
            "area=dns".to_owned(),
            "subject=host".to_owned(),
            "q=no-finding-has-this-text".to_owned(),
        ] {
            let list = bench.get(&format!("/findings?{filter}")).await;
            assert!(list.is_marked(), "{filter}: {}", list.body);
        }
    }

    /// Row D9b: the filter of the severity holds for the marker too.
    #[tokio::test(start_paused = true)]
    async fn the_marker_does_not_pass_another_severity() {
        let bench = Bench::new().await;
        start_marked(&bench).await;
        assert!(!bench.get("/findings?severity=review").await.is_marked());
        assert!(bench.get("/findings?severity=act").await.is_marked());
    }

    /// Rows D12a and D12h: the job whose row is bad at the start.
    async fn bad_job(bench: &Bench) -> String {
        let job = bench.job(JobState::Waiting).await;
        bench.spoil(JOBS.name(), JOBS.key(&job)).await;
        bench.start();
        pass(ms(10)).await;
        assert!(bench.is_marked(), "the marker is up");
        format!("/findings/job:{job}")
    }

    /// Row D12a: the record of one finding cannot be read.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_bad_job_answers_that_it_cannot_be_read() {
        let bench = Bench::new().await;
        let path = bad_job(&bench).await;
        bench
            .get(&path)
            .await
            .assert_problem(500, "sys.store.codec");
    }

    /// Row D12b: a job that has ended, while another row is bad.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_an_ended_job_is_not_found_while_the_marker_is_up() {
        let bench = Bench::new().await;
        let ended = bench.job(JobState::Succeeded).await;
        bad_job(&bench).await;
        bench
            .get(&format!("/findings/job:{ended}"))
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Two open proposals, the second behind a bad row of the key table.
    async fn behind_a_bad_key(bench: &Bench) -> [ProposalId; 2] {
        let decided = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        let hidden = bench.propose("00:00:5e:00:53:02", "192.0.2.12").await;
        proposals::reject(&bench.ipam, decided.id, None, &person(), None)
            .await
            .expect("reject");
        bench
            .spoil(OPEN_KEYS.name(), OPEN_KEYS.key(&hidden.key))
            .await;
        bench.start();
        pass(ms(10)).await;
        assert!(bench.is_marked(), "the marker is up");
        [decided.id, hidden.id]
    }

    /// Row D12c: a decided proposal, while a row of the key table is bad.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_decided_proposal_is_not_found_while_the_marker_is_up() {
        let bench = Bench::new().await;
        let [decided, _] = behind_a_bad_key(&bench).await;
        bench
            .get(&format!("/findings/proposal:{decided}"))
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Row D12d: the open proposal behind that bad row.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_proposal_behind_a_bad_key_row_answers_its_finding() {
        use tenko_store::{ReadConsistency, ReadViewExt as _};

        let bench = Bench::new().await;
        let [_, hidden] = behind_a_bad_key(&bench).await;
        let answer = bench.get(&format!("/findings/proposal:{hidden}")).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        let view = bench.store.read(ReadConsistency::Local).await;
        let (record, _) = view
            .expect("view")
            .get_typed(&PROPOSALS, &hidden)
            .expect("read")
            .expect("the proposal");
        let finding = of_proposal(&record).expect("a finding");
        assert_eq!(
            answer.body,
            serde_json::to_value(finding).expect("JSON"),
            "as the list has it when it can read the key"
        );
    }

    /// Row D12e: an identifier of the view that nothing has, after a good read of the view.
    #[tokio::test(start_paused = true)]
    async fn an_unknown_id_of_the_view_is_not_found_once_the_view_was_read() {
        let bench = Bench::new().await;
        start_marked(&bench).await;
        bench
            .get(&format!("/findings/{NOTHING_IN_THE_VIEW}"))
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Row D12f: the same identifier, when no view has been read since the start.
    #[tokio::test(start_paused = true)]
    async fn an_unknown_id_of_the_view_answers_the_error_until_the_view_is_read() {
        let bench = Bench::new().await;
        bench.spoil(FACTS.name(), BAD).await;
        bench.start();
        pass(ms(10)).await;
        assert!(bench.is_marked(), "the marker is up");
        bench
            .get(&format!("/findings/{NOTHING_IN_THE_VIEW}"))
            .await
            .assert_problem(500, "sys.store.codec");
    }

    /// Row D12g: a finding of the view outside the caller's scope answers as one that nothing
    /// has. The reader of its network gets it.
    #[tokio::test(start_paused = true)]
    async fn a_view_finding_outside_the_scope_answers_as_one_that_nothing_has() {
        let mut bench = Bench::new().await;
        bench.sight_artifact().await;
        start_marked(&bench).await;
        let artifact = bench.view_findings().remove(0).id;
        let path = format!("/findings/{artifact}");
        let inside = Reads::within(ObjectKind::Observation, bench.network);
        bench.state.authorizer = Some(std::sync::Arc::new(inside));
        assert_eq!(bench.get(&path).await.status, 200);

        let outside = Reads::within(ObjectKind::Observation, bench.other);
        bench.state.authorizer = Some(std::sync::Arc::new(outside));
        let outside = bench.get(&path).await;
        outside.assert_problem(404, "findings.not_found");
        let nothing = bench.get(&format!("/findings/{NOTHING_IN_THE_VIEW}")).await;
        assert_eq!(
            outside.body.to_string().replace(&artifact, "<id>"),
            nothing
                .body
                .to_string()
                .replace(NOTHING_IN_THE_VIEW, "<id>")
        );
    }

    /// Row D12h: the identifier of D12a, from a caller who may read no job.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_bad_job_is_not_found_for_a_caller_who_reads_no_job() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::Proposal)).await;
        let path = bad_job(&bench).await;
        bench
            .get(&path)
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Row D12i: without the marker the index knows, so no record is read. The first request
    /// assembles the health conditions, which the second does not do again.
    #[tokio::test(start_paused = true)]
    async fn an_unknown_job_reads_no_record_while_everything_is_read() {
        let bench = Bench::new().await;
        bench.start_loaded().await;
        assert!(!bench.list().await.is_marked());
        let reads = bench.rig.reads(JOBS.name());
        bench
            .get(&format!("/findings/job:{}", JobId::generate()))
            .await
            .assert_problem(404, "findings.not_found");
        assert_eq!(bench.rig.reads(JOBS.name()), reads);
    }

    /// Row D12j: the identifier of a bad alarm row names its network, so a caller who may read
    /// another network only gets what an unknown one gives. The reader of the network gets the
    /// error.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_bad_alarm_outside_the_scope_is_not_found() {
        for inside in [false, true] {
            let mut bench = Bench::new().await;
            let network = if inside { bench.network } else { bench.other };
            let reads = Reads::within(ObjectKind::Prefix, network);
            bench.state.authorizer = Some(std::sync::Arc::new(reads));
            start_marked(&bench).await;
            let answer = bench
                .get(&format!("/findings/alarm:{}", bench.network))
                .await;
            if inside {
                answer.assert_problem(500, "sys.store.codec");
            } else {
                answer.assert_problem(404, "findings.not_found");
            }
        }
    }

    /// The finding `id` answers this caller as `unknown`, an identifier that nothing has: with
    /// 404 and the same body.
    async fn assert_as_unknown(bench: &Bench, id: &str, unknown: &str) {
        let answer = bench.get(&format!("/findings/{id}")).await;
        answer.assert_problem(404, "findings.not_found");
        let nothing = bench.get(&format!("/findings/{unknown}")).await;
        assert_eq!(
            answer.body.to_string().replace(id, "<id>"),
            nothing.body.to_string().replace(unknown, "<id>")
        );
    }

    /// Row D12k: the proposal of D12d, whose record names its network, from a reader of the
    /// proposals of another network and from one of this network.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_proposal_behind_a_bad_key_row_answers_in_its_network_only() {
        let mut bench = Bench::new().await;
        let [_, hidden] = behind_a_bad_key(&bench).await;
        let id = format!("proposal:{hidden}");
        bench.read_as(Reads::within(ObjectKind::Proposal, bench.other));
        let unknown = format!("proposal:{}", ProposalId::generate());
        assert_as_unknown(&bench, &id, &unknown).await;

        bench.read_as(Reads::within(ObjectKind::Proposal, bench.network));
        let answer = bench.get(&format!("/findings/{id}")).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        assert_eq!(answer.body["id"], id);
    }

    /// Row D12l: a record that cannot be read does not say its scope, and its error would say
    /// that it exists. So a caller whose right to the source is narrower than all gets what an
    /// unknown identifier gives, in the record's own network too. A reader of all gets the
    /// error.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_record_that_cannot_be_read_is_unknown_to_a_narrower_right() {
        let mut bench = Bench::new().await;
        let proposal = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench
            .spoil(PROPOSALS.name(), PROPOSALS.key(&proposal.id))
            .await;
        let job = bad_job(&bench).await.replace("/findings/", "");
        let records = [
            (ObjectKind::Job, job, format!("job:{}", JobId::generate())),
            (
                ObjectKind::Proposal,
                format!("proposal:{}", proposal.id),
                format!("proposal:{}", ProposalId::generate()),
            ),
        ];
        for code in ["sys.store.codec", "sys.store.storage"] {
            for (kind, id, unknown) in &records {
                bench.read_as(Reads::all_of(*kind));
                bench
                    .get(&format!("/findings/{id}"))
                    .await
                    .assert_problem(500, code);
                for network in [bench.network, bench.other] {
                    bench.read_as(Reads::within(*kind, network));
                    assert_as_unknown(&bench, id, unknown).await;
                }
            }
            // The second time each of the two rows is shorter than eight bytes.
            bench.rig.cut_short(JOBS.name());
            bench.rig.cut_short(PROPOSALS.name());
        }
    }

    /// Row D12m: a proposal whose row is bad, from a caller who may read no proposal.
    #[tokio::test(start_paused = true)]
    async fn the_id_of_a_bad_proposal_is_not_found_for_a_caller_who_reads_no_proposal() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::Job)).await;
        let bad = bench.propose("00:00:5e:00:53:01", "192.0.2.11").await;
        bench.spoil(PROPOSALS.name(), PROPOSALS.key(&bad.id)).await;
        start_marked(&bench).await;
        bench
            .get(&format!("/findings/proposal:{}", bad.id))
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Row D12n: the identifier of D12f, from a caller who may read no observation.
    #[tokio::test(start_paused = true)]
    async fn an_unread_view_is_not_found_for_a_caller_who_reads_no_observation() {
        let bench = Bench::read_by(Reads::all_of(ObjectKind::Proposal)).await;
        bench.spoil(FACTS.name(), BAD).await;
        start_marked(&bench).await;
        bench
            .get(&format!("/findings/{NOTHING_IN_THE_VIEW}"))
            .await
            .assert_problem(404, "findings.not_found");
    }

    /// Shape 10: the error of a decoder can quote the stored value, so the text of the answer
    /// does not come from it.
    #[tokio::test(start_paused = true)]
    async fn the_error_of_one_record_does_not_hold_the_stored_value() {
        use tenko_store::{ReadConsistency, ReadViewExt as _};

        const STORED: &str = "stored-value-of-the-test";
        let bench = Bench::new().await;
        let job = bench.job(JobState::Waiting).await;
        let value = tenko_core::codec::to_cbor(&serde_json::json!({ "state": STORED }));
        bench
            .write(|batch| {
                batch.put(JOBS.name().clone(), JOBS.key(&job), value.expect("CBOR"));
            })
            .await;
        let view = bench.store.read(ReadConsistency::Local).await;
        let error = view
            .expect("view")
            .get_typed(&JOBS, &job)
            .expect_err("no such state")
            .to_string();
        assert!(error.contains(STORED), "the decoder quotes it: {error}");
        bench.start();
        pass(ms(10)).await;
        assert!(bench.is_marked(), "the marker is up");
        let answer = bench.get(&format!("/findings/job:{job}")).await;
        answer.assert_problem(500, "sys.store.codec");
        assert!(!answer.body.to_string().contains(STORED), "{}", answer.body);
    }
}
