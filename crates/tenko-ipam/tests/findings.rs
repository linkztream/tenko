//! The findings model over a real reconciler (IPAM-21, IPAM-23): the guard rail (a sighting of a network's
//! edge address is a scan artifact, never a conflict) for IPv4 and IPv6, an open conflict on
//! such an address deleted by the next run and counted in its record, the
//! findings of the view (ghost aging), and the index kept current from change sets. Then
//! what the index does with a row that does not decode (issue 152): each test names its row
//! of the contract.

mod common;
mod reconcile_support;

use std::collections::BTreeMap;

use common::*;
use futures::StreamExt as _;
use reconcile_support::*;
use tenko_core::{
    Coded as _, JobId, MessageKey, PrefixId, Principal, ProposalId, Revision, SystemComponent,
    Timestamp, VrfId,
    audit::{AuditRecord, Digest},
    ipam::{AssignmentMode, Stamp},
};
use tenko_ipam::{
    IpamCommand,
    alarm::{AlarmEvent, AlarmLevel},
    findings::{
        Applied, Finding, FindingAction, FindingArea, FindingEvidence, FindingKind, FindingLevel,
        FindingQuery, FindingSource, FindingSubject, FindingsConfig, FindingsIndex, HealthItem,
        SubjectKind, Unread, of_health,
    },
    observe::{ObserveConfig, dhcp::LeaseFacts, tables::FACTS},
    proposals::{
        IntentProposal, IntentProposalKind, IntentProposalState, ProposalSeverity, ProposalSubject,
        model::{OPEN_KEYS, PROPOSALS},
    },
    reconcile::{RUN_ACTION, rule, view::lease_conflicts},
    tables::ALARMS,
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState, ManualTask, StepRecord, StepState,
    tables::{BY_STATE, JOBS},
};
use tenko_store::{
    Change, ChangeSet, KeyRange, ReadConsistency, ReadViewExt, WatchFilter, WriteBatch,
    tables::AUDIT,
};

/// A world with the networks `192.0.2.0/24` and `2001:db8::/64` in the default VRF.
async fn lab() -> World {
    let world = World::new();
    run(
        &world.service,
        vec![
            IpamCommand::CreatePrefix(prefix(None, "192.0.2.0/24")),
            IpamCommand::CreatePrefix(prefix(None, "2001:db8::/64")),
        ],
    )
    .await;
    world
}

/// An index loaded from the world's store at `now`, the view's findings included.
async fn index_of(world: &World, now: tenko_core::Timestamp) -> FindingsIndex {
    let index = FindingsIndex::new(FindingsConfig::default());
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let read = index.read_view(view.as_ref(), now).expect("read");
    index.load(view, now).expect("load");
    index.refresh_view(&read);
    index
}

fn all(index: &FindingsIndex) -> Vec<Finding> {
    index
        .list(
            &FindingQuery {
                limit: Some(1_000),
                ..FindingQuery::default()
            },
            &|_| true,
        )
        .expect("list")
        .items
}

/// The findings of the view are computed from what was read, after the read view is gone:
/// an open view keeps the store from reusing the pages written meanwhile.
#[tokio::test]
async fn the_view_findings_are_computed_after_the_read_view_is_dropped() {
    let world = lab().await;
    let vrf = world.default_vrf().await;
    world
        .probe(
            vrf,
            &[("192.0.2.0", Some("00:00:5e:00:53:02"))],
            at("08:00"),
        )
        .await;
    let index = FindingsIndex::new(FindingsConfig::default());
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let read = index.read_view(view.as_ref(), at("08:01")).expect("read");
    assert_eq!(
        std::sync::Arc::strong_count(&view),
        1,
        "what was read holds no view"
    );
    drop(view);
    assert!(index.refresh_view(&read), "the findings changed");
    let artifacts = all(&index)
        .into_iter()
        .filter(|finding| finding.kind == FindingKind::ScanArtifact)
        .count();
    assert_eq!(artifacts, 1);
}

#[tokio::test]
async fn a_scan_hit_on_an_ipv4_network_or_broadcast_address_is_an_artifact_not_a_conflict() {
    let world = lab().await;
    let vrf = world.default_vrf().await;
    // Two sources see two devices on each edge address: an inventory and a probe.
    world
        .poll(
            vec![
                vm("101", Some("a"), Some("00:00:5e:00:53:01"), &["192.0.2.0"]),
                vm(
                    "102",
                    Some("b"),
                    Some("00:00:5e:00:53:03"),
                    &["192.0.2.255"],
                ),
            ],
            at("08:00"),
        )
        .await;
    world
        .probe(
            vrf,
            &[
                ("192.0.2.0", Some("00:00:5e:00:53:02")),
                ("192.0.2.255", Some("00:00:5e:00:53:04")),
            ],
            at("08:00"),
        )
        .await;
    world.reconcile(at("08:01")).await;
    assert_eq!(
        world.proposals(Some(IntentProposalState::Open)).await,
        Vec::<IntentProposal>::new(),
        "no conflict and no discovered host on an edge address"
    );
    let view = world.service.view(None).await.expect("view");
    assert_eq!(
        lease_conflicts(view.as_ref(), Some(world.service.leases()), at("08:01"))
            .expect("conflicts"),
        Vec::new(),
        "the view lists no conflict row either"
    );

    let index = index_of(&world, at("08:02")).await;
    let findings = all(&index);
    let artifacts: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::ScanArtifact)
        .collect();
    assert_eq!(artifacts.len(), 2, "{findings:#?}");
    for artifact in &artifacts {
        assert_eq!(artifact.severity, FindingLevel::Info);
        assert_eq!(artifact.action, FindingAction::None);
        assert_eq!(artifact.source, FindingSource::Reconcile);
    }
    let edges: Vec<&str> = artifacts
        .iter()
        .map(|artifact| artifact.params["edge"].as_str())
        .collect();
    assert!(
        edges.contains(&"network") && edges.contains(&"broadcast"),
        "{edges:?}"
    );
    assert!(
        findings
            .iter()
            .all(|finding| finding.kind != FindingKind::Conflict),
        "{findings:#?}"
    );
    let counts = index.counts();
    assert_eq!(
        counts.problems, 0,
        "artifacts are never counted: {counts:?}"
    );
    assert_eq!(counts.total.info, 2);
}

#[tokio::test]
async fn ipv6_has_no_broadcast_but_its_subnet_router_anycast_address_is_an_artifact() {
    let world = lab().await;
    let vrf = world.default_vrf().await;
    world
        .poll(
            vec![vm(
                "201",
                Some("c"),
                Some("00:00:5e:00:53:11"),
                &["2001:db8::", "2001:db8::ffff:ffff:ffff:ffff"],
            )],
            at("08:00"),
        )
        .await;
    world
        .probe(
            vrf,
            &[
                ("2001:db8::", Some("00:00:5e:00:53:12")),
                ("2001:db8::ffff:ffff:ffff:ffff", Some("00:00:5e:00:53:13")),
            ],
            at("08:00"),
        )
        .await;
    world.reconcile(at("08:01")).await;
    let conflicts = world.open(IntentProposalKind::Conflict).await;
    assert_eq!(conflicts.len(), 1, "{conflicts:#?}");
    assert_eq!(
        conflicts[0].subject.ip,
        Some(ip("2001:db8::ffff:ffff:ffff:ffff")),
        "the last address of an IPv6 network is an ordinary address"
    );
    assert_eq!(conflicts[0].rule, rule::CONFLICT_SHARED_ADDRESS);

    let index = index_of(&world, at("08:02")).await;
    let findings = all(&index);
    let artifact = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::ScanArtifact)
        .expect("artifact");
    assert_eq!(artifact.subject.ip, Some(ip("2001:db8::")));
    assert_eq!(artifact.params["edge"], "subnet_router_anycast");
    // The conflict is listed once: as the proposal, not again as the view's row.
    let listed: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::Conflict)
        .collect();
    assert_eq!(listed.len(), 1, "{listed:#?}");
    assert_eq!(listed[0].source, FindingSource::Proposal);
    assert_eq!(listed[0].severity, FindingLevel::Act);
    assert_eq!(index.counts().total.act, 1);
}

#[tokio::test]
async fn an_open_conflict_on_a_network_address_is_deleted_by_the_next_run() {
    let world = lab().await;
    let vrf = world.default_vrf().await;
    // A conflict an earlier version opened on the network address.
    let created = at("07:00");
    let proposal = IntentProposal {
        id: ProposalId::generate(),
        kind: IntentProposalKind::Conflict,
        rule: rule::CONFLICT_SHARED_ADDRESS.to_owned(),
        key: format!("conflict/shared:{vrf}/192.0.2.0"),
        subject: ProposalSubject {
            ip: Some(ip("192.0.2.0")),
            vrf: Some(vrf),
            ..ProposalSubject::default()
        },
        severity: ProposalSeverity::Critical,
        state: IntentProposalState::Open,
        summary: "192.0.2.0 is used by 2 devices".to_owned(),
        params: BTreeMap::new(),
        evidence: Vec::new(),
        commands: Vec::new(),
        choices: Vec::new(),
        fingerprint: Digest([1; 32]),
        created,
        updated: created,
        decided: None,
        reason: None,
        adopted_by: None,
        results: Vec::new(),
        superseded_by: None,
        adoption_error: None,
        revision: Revision::ZERO,
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Reconciler), created);
    batch
        .put_typed(&PROPOSALS, &proposal.id, &proposal)
        .expect("put");
    batch
        .put_typed(&OPEN_KEYS, &proposal.key, &proposal.id)
        .expect("put");
    world.store.propose(batch).await.expect("write");
    world
        .probe(
            vrf,
            &[
                ("192.0.2.0", Some("00:00:5e:00:53:01")),
                ("192.0.2.0", Some("00:00:5e:00:53:02")),
            ],
            at("08:00"),
        )
        .await;

    world.reconcile(at("08:01")).await;
    assert_eq!(
        world.proposals(None).await,
        Vec::<IntentProposal>::new(),
        "the conflict is deleted, not kept closed"
    );
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let records: Vec<AuditRecord> = view
        .scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record)
        .filter(|record: &AuditRecord| record.draft.action.as_str() == RUN_ACTION)
        .collect();
    assert_eq!(records.len(), 1);
    let context = &records[0].draft.details.context;
    assert_eq!(
        (context.get("expired"), context.get("deleted")),
        (Some(&"1".to_owned()), Some(&"1".to_owned())),
        "the run's record counts the expiry and the deletion"
    );
    assert!(
        world.open(IntentProposalKind::Conflict).await.is_empty(),
        "and no new conflict opens"
    );
}

#[tokio::test]
async fn a_ghost_is_information_until_it_has_been_unseen_for_the_review_age() {
    let world = lab().await;
    let (input, interface) = host(
        "printer",
        AssignmentMode::Reserved,
        Some("00:00:5e:00:53:21"),
    );
    let mut assigned = address(None, "192.0.2.21");
    assigned.interface = Some(interface);
    run(
        &world.service,
        vec![
            IpamCommand::CreateHost(input),
            IpamCommand::CreateAddress(assigned),
        ],
    )
    .await;
    let vrf = world.default_vrf().await;
    // Seen once by the probe, so the address is scanned; then never again.
    world
        .probe(
            vrf,
            &[("192.0.2.21", Some("00:00:5e:00:53:21"))],
            at("08:00"),
        )
        .await;
    world.reconcile(at("08:01")).await;

    let config = FindingsConfig::default();
    let ghost = |index: &FindingsIndex| {
        all(index)
            .into_iter()
            .find(|finding| finding.kind == FindingKind::Ghost)
    };
    // Ten days later the address is a ghost: listed, not counted.
    let ten_days = days_after(at("08:00"), 10);
    let index = index_of(&world, ten_days).await;
    let young = ghost(&index).expect("a ghost after ten days");
    assert_eq!(young.severity, FindingLevel::Info);
    assert_eq!(young.action, FindingAction::None);
    assert_eq!(young.since, at("08:00"), "unseen since its last sighting");
    assert_eq!(index.counts().problems, 0);

    // Past the review age it is to review, with the action "Decommission".
    let later = days_after(at("08:00"), config.ghost_review_after_secs / 86_400 + 1);
    let index = index_of(&world, later).await;
    let old = ghost(&index).expect("still a ghost");
    assert_eq!(old.id, young.id, "the identifier is stable");
    assert_eq!(old.severity, FindingLevel::Review);
    assert_eq!(old.action, FindingAction::Decommission);
    assert_eq!(old.subject.label, "printer");
    assert_eq!(index.counts().areas.ipam.review, 1);
}

#[tokio::test]
async fn the_index_follows_the_proposals_of_change_sets() {
    let world = lab().await;
    let index = index_of(&world, at("08:00")).await;
    assert!(index.is_empty());
    world
        .poll(
            vec![vm(
                "101",
                Some("web01"),
                Some("00:00:5e:00:53:31"),
                &["192.0.2.31"],
            )],
            at("08:00"),
        )
        .await;
    world.reconcile(at("08:01")).await;
    let open = world.proposals(Some(IntentProposalState::Open)).await;
    assert_eq!(open.len(), 1);
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let changes = ChangeSet {
        revision: view.revision(),
        principal: Principal::system(SystemComponent::Reconciler),
        at: at("08:01"),
        changes: vec![Change {
            table: PROPOSALS.name().clone(),
            key: PROPOSALS.key(&open[0].id),
            deleted: false,
        }],
    };
    let applied = index.apply(view.as_ref(), &changes).expect("apply");
    assert_eq!(
        applied.changed,
        vec![tenko_core::ObjectRef::from(open[0].id)]
    );
    assert!(applied.view_inputs, "a proposal is an input of the view");
    let finding = index
        .get(&format!("proposal:{}", open[0].id))
        .expect("finding");
    assert_eq!(finding.kind, FindingKind::UnknownDevice);
    assert_eq!(finding.severity, FindingLevel::Review);
    assert_eq!(finding.action, FindingAction::Adopt);
    assert_eq!(index.counts().sources.proposal, 1);

    // Rejected: the finding goes, applied from the next change set alone.
    let rejected = world.reject(&open[0]).await;
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let changes = ChangeSet {
        revision: view.revision(),
        changes: changes.changes.clone(),
        ..changes
    };
    let applied = index.apply(view.as_ref(), &changes).expect("apply");
    assert_eq!(applied.changed.len(), 1, "{rejected:?}");
    assert!(index.get(&format!("proposal:{}", open[0].id)).is_none());
    assert_eq!(index.counts().sources.proposal, 0);
}

// ---------------------------------------------------------------------------------------
// Rows that do not decode (issue 152). "Bad" is a key or a value of the one byte `0xff`.

/// The finding that says that something could not be read: the marker.
const MARKER: &str = "health:59c82011958baea3cc0cc0b79429b271";
const MARKER_CODE: &str = "sys.store.codec";
const MARKER_TEXT: &str = "Tenko could not read everything its findings come from. Findings \
                           may be missing or out of date here. The node's log says why.";
const BAD: [u8; 1] = [0xff];

/// A world where each source has findings: two open proposals, two alarms, two jobs that
/// wait for a person, and a scan artifact of the view.
struct Sources {
    world: World,
    conflict: IntentProposal,
    device: IntentProposal,
    alarms: [AlarmEvent; 2],
    jobs: [JobId; 2],
}

fn open_proposal(kind: IntentProposalKind, key: &str, ip_text: &str, vrf: VrfId) -> IntentProposal {
    let created = at("07:00");
    let (rule, severity) = match kind {
        IntentProposalKind::Conflict => (rule::CONFLICT_SHARED_ADDRESS, ProposalSeverity::Critical),
        _ => ("ipam.reconcile.discovered_mac", ProposalSeverity::Info),
    };
    IntentProposal {
        id: ProposalId::generate(),
        kind,
        rule: rule.to_owned(),
        key: key.to_owned(),
        subject: ProposalSubject {
            ip: Some(ip(ip_text)),
            vrf: Some(vrf),
            ..ProposalSubject::default()
        },
        severity,
        state: IntentProposalState::Open,
        summary: format!("{ip_text} for the test"),
        params: BTreeMap::new(),
        evidence: Vec::new(),
        commands: Vec::new(),
        choices: Vec::new(),
        fingerprint: Digest([1; 32]),
        created,
        updated: created,
        decided: None,
        reason: None,
        adopted_by: None,
        results: Vec::new(),
        superseded_by: None,
        adoption_error: None,
        revision: Revision::ZERO,
    }
}

fn alarm(cidr: &str, level: AlarmLevel, vrf: VrfId) -> AlarmEvent {
    AlarmEvent {
        prefix: PrefixId::generate(),
        vrf,
        cidr: net(cidr),
        level,
        previous: AlarmLevel::Normal,
        permille: 950,
        used: 242,
        reserved: 0,
        capacity: 254,
        warn_pct: Some(80),
        crit_pct: Some(90),
        at: at("07:00"),
    }
}

/// A job whose one step waits for a person.
fn waiting_job() -> Job {
    let id = JobId::generate();
    let started = at("07:00");
    let kind = tenko_jobs::StepKind::from_static("jobs.test.hand_over");
    let task = ManualTask {
        instruction: MessageKey::from_static("jobs.test.hand_over"),
        args: BTreeMap::new(),
        undo: None,
    };
    Job {
        id,
        spec: JobSpec {
            kind: JobKind::from_static("jobs.test.hand_over"),
            title: MessageKey::from_static("jobs.test.title"),
            targets: Vec::new(),
            steps: vec![tenko_jobs::StepSpec {
                kind: kind.clone(),
                params: tenko_core::serde_util::HexBytes(vec![0xa0]),
                timeout: None,
            }],
            timeout: std::time::Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        },
        state: JobState::Waiting,
        steps: vec![StepRecord {
            index: 0,
            kind,
            state: StepState::WaitingForManual {
                task,
                deadline: None,
            },
            attempts: 1,
            started: Some(started),
            finished: None,
            output: None,
        }],
        created: Stamp::new(started, Principal::system(SystemComponent::Jobs)),
        started: Some(started),
        runner: None,
        revision: Revision::ZERO,
        cancel_requested: None,
        error: None,
        finished: None,
    }
}

/// The key of a waiting job in `jobs.by_state` whose job does not decode.
fn bad_state_key() -> Vec<u8> {
    let good = BY_STATE.key(&(JobState::Waiting, JobId::generate()));
    vec![good[0], 0xff]
}

/// Commits what `put` puts in a batch of the time `when`, and answers the change set of the
/// journal.
async fn write(world: &World, when: Timestamp, put: impl FnOnce(&mut WriteBatch)) -> ChangeSet {
    let before = world.store.status().revision;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Ipam), when);
    put(&mut batch);
    world.store.propose(batch).await.expect("written");
    world
        .store
        .watch(Some(before), WatchFilter::all())
        .expect("the journal")
        .next()
        .await
        .expect("a change set")
        .expect("no lag")
}

/// Loads the proposals, alarms and jobs of `index` at `now`, without the view.
async fn load_records(index: &FindingsIndex, world: &World, now: Timestamp) {
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    index
        .load(view, now)
        .expect("a row that does not decode does not fail the load");
}

/// Loads `index` at `now` as its caller does: the records, then the view, and a view that
/// cannot be read is said.
async fn load(index: &FindingsIndex, world: &World, now: Timestamp) {
    load_records(index, world, now).await;
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    match index.read_view(view.as_ref(), now) {
        Ok(read) => index.refresh_view(&read),
        Err(_) => index.set_unread(Unread::View, now),
    };
}

/// Applies `changes` to `index` as its caller does.
async fn apply(index: &FindingsIndex, world: &World, changes: &ChangeSet) -> Applied {
    let view = world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    index
        .apply(view.as_ref(), changes)
        .expect("a row that does not decode does not fail the change")
}

/// The identifiers of the findings of `source`, in order.
fn ids(index: &FindingsIndex, source: FindingSource) -> Vec<String> {
    let mut ids: Vec<String> = all(index)
        .into_iter()
        .filter(|finding| finding.source == source)
        .map(|finding| finding.id)
        .collect();
    ids.sort();
    ids
}

fn sorted<const N: usize>(mut ids: [String; N]) -> Vec<String> {
    ids.sort();
    ids.to_vec()
}

fn assert_marked(index: &FindingsIndex) -> Finding {
    let marker = index
        .get(MARKER)
        .expect("the list says that something could not be read");
    assert!(
        all(index).contains(&marker),
        "the marker is listed as every finding"
    );
    marker
}

fn assert_unmarked(index: &FindingsIndex) {
    assert_eq!(index.get(MARKER), None, "nothing is unread");
}

impl Sources {
    async fn new() -> Self {
        let world = lab().await;
        let vrf = world.default_vrf().await;
        world
            .probe(
                vrf,
                &[("192.0.2.0", Some("00:00:5e:00:53:02"))],
                at("08:00"),
            )
            .await;
        let jobs = [waiting_job(), waiting_job()];
        let sources = Self {
            conflict: open_proposal(
                IntentProposalKind::Conflict,
                "conflict/shared:192.0.2.40",
                "192.0.2.40",
                vrf,
            ),
            device: open_proposal(
                IntentProposalKind::DiscoveredHost,
                "discovered_host/mac:00:00:5e:00:53:41",
                "192.0.2.41",
                vrf,
            ),
            alarms: [
                alarm("192.0.2.0/24", AlarmLevel::Critical, vrf),
                alarm("198.51.100.0/24", AlarmLevel::Warning, vrf),
            ],
            jobs: jobs.each_ref().map(|job| job.id),
            world,
        };
        write(&sources.world, at("07:45"), |batch| {
            for proposal in [&sources.conflict, &sources.device] {
                batch
                    .put_typed(&PROPOSALS, &proposal.id, proposal)
                    .expect("proposal");
                batch
                    .put_typed(&OPEN_KEYS, &proposal.key, &proposal.id)
                    .expect("key");
            }
            for alarm in &sources.alarms {
                batch
                    .put_typed(&ALARMS, &alarm.prefix, alarm)
                    .expect("alarm");
            }
            for job in &jobs {
                batch.put_typed(&JOBS, &job.id, job).expect("job");
                batch
                    .put_typed(&BY_STATE, &(job.state, job.id), &())
                    .expect("state");
            }
        })
        .await;
        sources
    }

    /// An index loaded at 08:00.
    async fn index(&self) -> FindingsIndex {
        let index = FindingsIndex::new(FindingsConfig::default());
        load(&index, &self.world, at("08:00")).await;
        index
    }

    /// An index loaded at 08:00 from rows that all decode.
    async fn good_index(&self) -> FindingsIndex {
        let index = self.index().await;
        assert_unmarked(&index);
        self.assert_proposals(&index);
        self.assert_alarms(&index);
        self.assert_jobs(&index);
        assert_view_listed(&index);
        index
    }

    /// Commits a bad value at `key` of `table`.
    async fn spoil(&self, table: &tenko_core::TableName, key: impl AsRef<[u8]>) -> ChangeSet {
        write(&self.world, at("08:10"), |batch| {
            batch.put(table.clone(), key.as_ref().to_vec(), BAD.to_vec());
        })
        .await
    }

    async fn spoil_alarm(&self, nth: usize) -> ChangeSet {
        self.spoil(ALARMS.name(), ALARMS.key(&self.alarms[nth].prefix))
            .await
    }

    /// Makes the rows of the conflict and of the first job bad in their key tables.
    async fn spoil_keys(&self) {
        write(&self.world, at("08:10"), |batch| {
            batch.put(
                OPEN_KEYS.name().clone(),
                OPEN_KEYS.key(&self.conflict.key),
                BAD.to_vec(),
            );
            batch
                .delete_typed(&BY_STATE, &(JobState::Waiting, self.jobs[0]))
                .put(BY_STATE.name().clone(), bad_state_key(), BAD.to_vec());
        })
        .await;
    }

    fn assert_proposals(&self, index: &FindingsIndex) {
        assert_eq!(
            ids(index, FindingSource::Proposal),
            sorted([self.conflict.id, self.device.id].map(|id| format!("proposal:{id}")))
        );
    }

    fn assert_alarms(&self, index: &FindingsIndex) {
        assert_eq!(
            ids(index, FindingSource::Alarm),
            sorted([0, 1].map(|nth: usize| self.alarm_id(nth)))
        );
    }

    fn assert_jobs(&self, index: &FindingsIndex) {
        assert_eq!(
            ids(index, FindingSource::Job),
            sorted(self.jobs.map(|id| format!("job:{id}")))
        );
    }

    fn alarm_id(&self, nth: usize) -> String {
        format!("alarm:{}", self.alarms[nth].prefix)
    }
}

/// The finding of the view, the scan artifact, is listed.
fn assert_view_listed(index: &FindingsIndex) {
    assert!(
        all(index)
            .iter()
            .any(|finding| finding.kind == FindingKind::ScanArtifact),
        "the findings of the view are listed"
    );
}

/// Row D2a: at the start one alarm row is bad.
#[tokio::test]
async fn a_bad_alarm_row_at_the_start_hides_no_other_finding() {
    let sources = Sources::new().await;
    sources.spoil_alarm(0).await;
    let index = sources.index().await;
    assert_eq!(
        ids(&index, FindingSource::Alarm),
        [sources.alarm_id(1)],
        "the other alarm"
    );
    assert_view_listed(&index);
    assert_marked(&index);
}

/// Row D2b: at the start the record of one waiting job is bad.
#[tokio::test]
async fn a_bad_waiting_job_at_the_start_hides_no_other_finding() {
    let sources = Sources::new().await;
    sources.spoil(JOBS.name(), JOBS.key(&sources.jobs[0])).await;
    let index = sources.index().await;
    assert_eq!(
        ids(&index, FindingSource::Job),
        [format!("job:{}", sources.jobs[1])],
        "the other job"
    );
    assert_view_listed(&index);
    assert_marked(&index);
}

/// Row D2c: at the start a key of `jobs.by_state` names a waiting job and does not decode.
#[tokio::test]
async fn a_bad_key_of_a_waiting_job_at_the_start_hides_no_other_finding() {
    let sources = Sources::new().await;
    write(&sources.world, at("08:10"), |batch| {
        batch
            .delete_typed(&BY_STATE, &(JobState::Waiting, sources.jobs[0]))
            .put(BY_STATE.name().clone(), bad_state_key(), BAD.to_vec());
    })
    .await;
    let index = sources.index().await;
    assert_eq!(
        ids(&index, FindingSource::Job),
        [format!("job:{}", sources.jobs[1])],
        "the other job"
    );
    assert_view_listed(&index);
    assert_marked(&index);
}

/// Row D3a: at the start a row that the view reads is bad. The view is all or nothing.
#[tokio::test]
async fn a_bad_observation_at_the_start_leaves_the_findings_of_the_view_out() {
    let sources = Sources::new().await;
    sources.spoil(FACTS.name(), BAD).await;
    let index = FindingsIndex::new(FindingsConfig::default());
    let view = sources
        .world
        .store
        .read(ReadConsistency::Linearizable)
        .await
        .expect("view");
    let error = index
        .read_view(view.as_ref(), at("08:00"))
        .expect_err("the view is not read without the row");
    assert_eq!(error.code(), "sys.store.codec");
    index.load(view, at("08:00")).expect("load");
    assert!(
        index.set_unread(Unread::View, at("08:00")),
        "the marker changes the list"
    );
    sources.assert_proposals(&index);
    sources.assert_alarms(&index);
    sources.assert_jobs(&index);
    assert_eq!(ids(&index, FindingSource::Reconcile), Vec::<String>::new());
    assert_marked(&index);
}

/// Row D4a: an alarm row becomes bad.
#[tokio::test]
async fn an_alarm_whose_row_becomes_bad_keeps_its_last_finding() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let last = index.get(&sources.alarm_id(0)).expect("the alarm");
    let changes = sources.spoil_alarm(0).await;
    let applied = apply(&index, &sources.world, &changes).await;
    assert_eq!(index.get(&sources.alarm_id(0)), Some(last));
    let marker = assert_marked(&index);
    assert!(applied.marker, "the change says that the marker came");
    assert_eq!(
        marker.since, changes.at,
        "since the time of the change set, not of the reading"
    );
}

/// Row D4b: a change names a key of the proposals that does not decode.
#[tokio::test]
async fn a_changed_proposal_key_that_does_not_decode_brings_the_marker() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let changes = sources.spoil(PROPOSALS.name(), BAD).await;
    let applied = apply(&index, &sources.world, &changes).await;
    assert_marked(&index);
    assert!(applied.marker, "the change says that the marker came");
    sources.assert_proposals(&index);
}

/// Row D4d: the status sets a health reading that it took before the marker came.
#[tokio::test]
async fn a_health_reading_from_before_the_marker_leaves_the_marker() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let changes = sources.spoil_alarm(0).await;
    apply(&index, &sources.world, &changes).await;
    let marker = assert_marked(&index);
    let expiring = HealthItem {
        code: "sys.tls.certificate_expiring".to_owned(),
        detail: "the certificate expires".to_owned(),
        params: BTreeMap::new(),
        level: FindingLevel::Review,
    };
    for reading in [vec![expiring.clone()], Vec::new()] {
        index.set_health(&reading, at("08:05"));
        assert_eq!(assert_marked(&index), marker, "after {reading:?}");
    }
    assert_eq!(index.get(&expiring.id()), None, "the other condition ended");
}

/// Row D6a: the bad alarm row is written again, good.
#[tokio::test]
async fn an_alarm_row_that_is_good_again_brings_its_new_finding() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let changes = sources.spoil_alarm(0).await;
    apply(&index, &sources.world, &changes).await;
    let kept = index.get(&sources.alarm_id(0)).expect("kept");
    assert_eq!(kept.severity, FindingLevel::Act);
    assert_marked(&index);

    let eased = AlarmEvent {
        level: AlarmLevel::Warning,
        previous: AlarmLevel::Critical,
        at: at("08:20"),
        ..sources.alarms[0].clone()
    };
    let changes = write(&sources.world, at("08:20"), |batch| {
        batch
            .put_typed(&ALARMS, &eased.prefix, &eased)
            .expect("alarm");
    })
    .await;
    let applied = apply(&index, &sources.world, &changes).await;
    assert!(applied.marker, "the change says that the marker went");
    let new = index.get(&sources.alarm_id(0)).expect("the new finding");
    assert_eq!(new.severity, FindingLevel::Review);
    assert_unmarked(&index);
}

/// Row D6b: the bad alarm row is deleted.
#[tokio::test]
async fn a_bad_alarm_row_that_is_deleted_takes_its_kept_finding_along() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let changes = sources.spoil_alarm(0).await;
    apply(&index, &sources.world, &changes).await;
    assert!(index.get(&sources.alarm_id(0)).is_some(), "kept");
    assert_marked(&index);

    let changes = write(&sources.world, at("08:20"), |batch| {
        batch.delete_typed(&ALARMS, &sources.alarms[0].prefix);
    })
    .await;
    let applied = apply(&index, &sources.world, &changes).await;
    assert!(applied.marker, "the change says that the marker went");
    assert_eq!(ids(&index, FindingSource::Alarm), [sources.alarm_id(1)]);
    assert_unmarked(&index);
}

/// Row D6d: a decided proposal's row became bad. No load reads it, so a good load ends it.
#[tokio::test]
async fn a_good_load_forgets_the_bad_row_of_a_decided_proposal() {
    let sources = Sources::new().await;
    let decided = IntentProposal {
        state: IntentProposalState::Rejected,
        ..open_proposal(
            IntentProposalKind::DiscoveredHost,
            "discovered_host/mac:00:00:5e:00:53:42",
            "192.0.2.42",
            sources.world.default_vrf().await,
        )
    };
    write(&sources.world, at("07:50"), |batch| {
        batch
            .put_typed(&PROPOSALS, &decided.id, &decided)
            .expect("proposal");
    })
    .await;
    let index = sources.good_index().await;
    let changes = sources
        .spoil(PROPOSALS.name(), PROPOSALS.key(&decided.id))
        .await;
    apply(&index, &sources.world, &changes).await;
    assert_marked(&index);

    load(&index, &sources.world, at("08:20")).await;
    assert_unmarked(&index);
    sources.assert_proposals(&index);
}

/// Row D6e: a good load meets a row that was bad before it.
#[tokio::test]
async fn a_good_load_that_meets_the_bad_row_again_keeps_its_finding_and_the_time() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let last = index.get(&sources.alarm_id(0)).expect("the alarm");
    let changes = sources.spoil_alarm(0).await;
    apply(&index, &sources.world, &changes).await;
    let marker = assert_marked(&index);

    load(&index, &sources.world, at("08:20")).await;
    assert_eq!(index.get(&sources.alarm_id(0)), Some(last));
    assert_eq!(assert_marked(&index).since, marker.since);
}

/// Row D8c: every field of the marker. Its identifier is the one a health condition with its
/// code and no parameters has.
#[tokio::test]
async fn the_marker_has_every_field_of_the_contract() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    let changes = sources.spoil_alarm(0).await;
    let as_health = of_health(
        &HealthItem {
            code: MARKER_CODE.to_owned(),
            detail: MARKER_TEXT.to_owned(),
            params: BTreeMap::new(),
            level: FindingLevel::Act,
        },
        changes.at,
    );
    assert_eq!(as_health.id, MARKER, "the identifier of the contract");
    apply(&index, &sources.world, &changes).await;
    assert_eq!(
        assert_marked(&index),
        Finding {
            id: MARKER.to_owned(),
            kind: FindingKind::Health,
            severity: FindingLevel::Act,
            area: FindingArea::Nodes,
            subject: FindingSubject::new(SubjectKind::Node, MARKER_CODE),
            summary: MARKER_TEXT.to_owned(),
            code: MARKER_CODE.to_owned(),
            params: BTreeMap::new(),
            evidence: FindingEvidence {
                id: MARKER_CODE.to_owned(),
                path: as_health.evidence.path,
            },
            action: FindingAction::None,
            since: changes.at,
            source: FindingSource::Health,
        }
    );
}

/// Row D10e: a lease view without a follower (a tool, a test) is built by its reader, so it
/// is never late.
#[tokio::test]
async fn a_lease_view_without_a_follower_brings_no_marker() {
    let sources = Sources::new().await;
    let index = FindingsIndex::new(FindingsConfig::default());
    index.set_leases(LeaseFacts::new(ObserveConfig::default()));
    load(&index, &sources.world, at("08:00")).await;
    assert_view_listed(&index);
    assert_unmarked(&index);
}

/// Row D11a: at the start the row of one open proposal in the key table is bad. The view
/// reads that row too and would bring the marker by itself, so rows D11a to D11e load the
/// records alone.
#[tokio::test]
async fn a_bad_proposal_key_at_the_start_hides_no_other_finding() {
    let sources = Sources::new().await;
    sources
        .spoil(OPEN_KEYS.name(), OPEN_KEYS.key(&sources.conflict.key))
        .await;
    let index = FindingsIndex::new(FindingsConfig::default());
    load_records(&index, &sources.world, at("08:00")).await;
    assert_eq!(
        ids(&index, FindingSource::Proposal),
        [format!("proposal:{}", sources.device.id)],
        "the other proposal"
    );
    sources.assert_alarms(&index);
    sources.assert_jobs(&index);
    assert_marked(&index);
}

/// Row D11c: the rows of a listed conflict and of a listed job in their key tables become
/// bad, and a good load follows.
#[tokio::test]
async fn findings_whose_key_rows_become_bad_stay_over_a_good_load() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    sources.spoil_keys().await;
    load_records(&index, &sources.world, at("08:20")).await;
    sources.assert_proposals(&index);
    sources.assert_jobs(&index);
    assert_marked(&index);
}

/// Row D11d: as D11c, and the record of the conflict is bad too.
#[tokio::test]
async fn a_conflict_whose_key_row_and_record_become_bad_stays_over_a_good_load() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    sources.spoil_keys().await;
    sources
        .spoil(PROPOSALS.name(), PROPOSALS.key(&sources.conflict.id))
        .await;
    load_records(&index, &sources.world, at("08:20")).await;
    sources.assert_proposals(&index);
    assert_marked(&index);
}

/// Row D11e: as D11c, but the record of the conflict says decided at the load.
#[tokio::test]
async fn a_conflict_whose_key_row_is_bad_goes_when_its_record_says_decided() {
    let sources = Sources::new().await;
    let index = sources.good_index().await;
    sources.spoil_keys().await;
    let decided = IntentProposal {
        state: IntentProposalState::Rejected,
        updated: at("08:15"),
        ..sources.conflict.clone()
    };
    write(&sources.world, at("08:15"), |batch| {
        batch
            .put_typed(&PROPOSALS, &decided.id, &decided)
            .expect("proposal");
    })
    .await;
    load_records(&index, &sources.world, at("08:20")).await;
    assert_eq!(
        ids(&index, FindingSource::Proposal),
        [format!("proposal:{}", sources.device.id)],
        "the conflict is decided"
    );
    sources.assert_jobs(&index);
    assert_marked(&index);
}
