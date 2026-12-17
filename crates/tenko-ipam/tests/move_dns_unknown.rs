//! `ipam.move.dns` when a zone batch of its own is answered with an unknown outcome (the
//! store's `Timeout` after the batch applied): the step fails with the store's code, so the
//! engine runs it again or undoes it, and its compensation puts back what landed.

mod common;

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use common::{address, fetch, person, prefix, run};
use tenko_core::{
    JobId, ObjectRef, Revision,
    codec::to_cbor,
    dns::{DnsName, Origin, RecordData, Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneKind},
    ipam::{Address, Status},
    net::Fqdn,
    serde_util::HexBytes,
    testing::wait_until_async,
};
use tenko_dns::zone::{
    NewZone, RrSetFilter, ZoneConfig, ZoneService,
    records::{Change, Op},
};
use tenko_ipam::{
    IpamCommand, IpamService,
    dns::{DnsActuator, PlanOptions},
    moves::{
        MoveStepParams, codes,
        dns::{DnsStepPlan, MoveDnsStep},
    },
};
use tenko_jobs::{
    EngineConfig, JobEngine, JobState, StepContext, StepError, StepHandler as _, StepSpec,
    testing::spec,
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, MemStore, Mutation, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};

/// What [`Lying`] does with a batch that writes a DNS table.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Applies it and answers `Timeout`.
    Lie,
    /// Refuses it unapplied, as a full disk does.
    Refuse,
}

/// A store that answers the batches writing a DNS table by its script, in order; a batch
/// past the script, and every other batch, is applied and answered. Once `blind` is set
/// and the script is told, it cannot be read.
struct Lying {
    inner: MemStore,
    script: Mutex<VecDeque<Option<Answer>>>,
    blind: std::sync::atomic::AtomicBool,
}

impl Lying {
    fn script(&self, answers: impl IntoIterator<Item = Option<Answer>>) {
        *self.script.lock().expect("script") = answers.into_iter().collect();
    }

    fn told(&self) -> bool {
        self.script.lock().expect("script").is_empty()
    }
}

#[async_trait::async_trait]
impl Store for Lying {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let dns = batch.mutations.iter().any(|mutation| {
            matches!(mutation, Mutation::Put { table, .. } | Mutation::Delete { table, .. } if table.as_str().starts_with("dns."))
        });
        let answer = if dns {
            self.script.lock().expect("script").pop_front().flatten()
        } else {
            None
        };
        if let Some(Answer::Refuse) = answer {
            return Err(StoreError::DiskReserve { free: 1, needed: 2 });
        }
        let committed = self.inner.propose(batch).await?;
        match answer {
            Some(Answer::Lie) => Err(StoreError::Timeout),
            _ => Ok(committed),
        }
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        if self.blind.load(std::sync::atomic::Ordering::SeqCst) && self.told() {
            return Err(StoreError::Codec("the store cannot be read".to_owned()));
        }
        self.inner.read(consistency).await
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

/// The A and PTR record sets of a zone: owner, type, records.
type Rows = Vec<(String, Rtype, Vec<RecordData>)>;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

async fn rrsets(zones: &ZoneService, apex: &str) -> Rows {
    let view = zones.view(None).await.expect("view");
    let row = ZoneService::zone_by_name(view.as_ref(), &name(apex))
        .expect("zones")
        .expect("zone");
    ZoneService::rrsets(
        view.as_ref(),
        &row.zone,
        &RrSetFilter::scope(ScopeName::DEFAULT),
        None,
        usize::MAX,
    )
    .expect("rrsets")
    .0
    .into_iter()
    .map(|(rrset, _)| rrset)
    .filter(|rrset| matches!(rrset.rtype, Rtype::A | Rtype::PTR))
    .map(|rrset| {
        let records = rrset.records().expect("records");
        (rrset.name.to_string(), rrset.rtype, records)
    })
    .collect()
}

/// The forward zone `example.test`.
async fn forward_zone(zones: &ZoneService) {
    zones
        .create(
            &person(),
            NewZone {
                name: name("example.test"),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
                name_servers: vec![name("ns1.example.test")],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: tenko_core::dns::UpdatePolicy::default(),
                dnssec: tenko_core::dns::DnssecPolicy::default(),
                source: None,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("zone");
}

/// A move of `nas01.example.test` from 192.0.2.10 to 192.0.2.20, its old records published
/// in the forward and the reverse zone.
struct World {
    store: Arc<Lying>,
    dyn_store: Arc<dyn Store>,
    zones: Arc<ZoneService>,
    step: MoveDnsStep,
    params: bytes::Bytes,
    cx: StepContext,
    forward: Rows,
    reverse: Rows,
}

impl World {
    async fn new() -> Self {
        let store = Arc::new(Lying {
            inner: MemStore::default(),
            script: Mutex::new(VecDeque::new()),
            blind: std::sync::atomic::AtomicBool::new(false),
        });
        let dyn_store = Arc::clone(&store) as Arc<dyn Store>;
        let ipam = IpamService::with_direct_jobs(Arc::clone(&dyn_store)).expect("ipam");
        ipam.ensure_defaults(&person()).await.expect("defaults");
        let zones =
            ZoneService::with_direct_jobs(Arc::clone(&dyn_store), None, ZoneConfig::default());
        forward_zone(&zones).await;
        let network = prefix(None, "192.0.2.0/24");
        let network_id = network.id.expect("id");
        let dns_name = Fqdn::new("nas01.example.test").expect("fqdn");
        let mut old = address(None, "192.0.2.10");
        old.dns_name = Some(dns_name.clone());
        let mut new = address(None, "192.0.2.20");
        new.dns_name = Some(dns_name.clone());
        new.status = Some(Status::Planned);
        let (old_id, new_id) = (old.id.expect("id"), new.id.expect("id"));
        run(
            &ipam,
            vec![
                IpamCommand::CreatePrefix(network),
                IpamCommand::CreateAddress(old),
                IpamCommand::CreateAddress(new),
            ],
        )
        .await;
        let actuator = Arc::new(DnsActuator::new(Arc::clone(&zones)));
        let report = actuator
            .run(&person(), &PlanOptions::default(), None)
            .await
            .expect("publish the records");
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        let forward = rrsets(&zones, "example.test").await;
        let reverse = rrsets(&zones, "2.0.192.in-addr.arpa").await;
        assert_eq!(forward.len(), 1);
        assert_eq!(reverse.len(), 1);

        let moved: Address = fetch(&ipam, old_id).await;
        let params = MoveStepParams {
            group: "move".to_owned(),
            requested: ObjectRef::from(old_id),
            address: old_id,
            new_address: new_id,
            old_ip: "192.0.2.10".parse().expect("ip"),
            new_ip: "192.0.2.20".parse().expect("ip"),
            vrf: moved.vrf,
            prefix: network_id,
            cidr: "192.0.2.0/24".parse().expect("cidr"),
            vlan: None,
            vid: None,
            host: None,
            interface: None,
            dns_name: Some(dns_name),
            task: None,
            l2: None,
            dns: Some(DnsStepPlan {
                zone: "example.test".to_owned(),
            }),
            dhcp: None,
            lease: None,
            requester: None,
        };
        let params = to_cbor(&params).expect("params");
        let step = MoveDnsStep::new(Arc::clone(&actuator));
        let cx = StepContext {
            job: JobId::generate(),
            step: 2,
            attempt: 1,
            request: person(),
            store: Arc::clone(&dyn_store),
            deadline: None,
        };
        Self {
            store,
            dyn_store,
            zones,
            step,
            params,
            cx,
            forward,
            reverse,
        }
    }

    async fn records(&self) -> (Rows, Rows) {
        (
            rrsets(&self.zones, "example.test").await,
            rrsets(&self.zones, "2.0.192.in-addr.arpa").await,
        )
    }

    fn before(&self) -> (Rows, Rows) {
        (self.forward.clone(), self.reverse.clone())
    }

    async fn execute_code(&self) -> String {
        self.execute_code_at(1).await
    }

    /// The code the step fails with as attempt `attempt`.
    async fn execute_code_at(&self, attempt: u32) -> String {
        let cx = StepContext {
            attempt,
            ..self.cx.clone()
        };
        let error = self
            .step
            .execute(&self.params, &cx)
            .await
            .expect_err("the step fails");
        let StepError::Coded(coded) = &error else {
            panic!("a coded error: {error:?}");
        };
        coded.code.to_string()
    }

    /// A record written by hand at the moved name, taking the name's A record over.
    async fn hand_written(&self) {
        let view = self.zones.view(None).await.expect("view");
        let zone = ZoneService::zone_by_name(view.as_ref(), &name("example.test"))
            .expect("zones")
            .expect("zone")
            .zone
            .id;
        drop(view);
        let change = Change {
            op: Op::Set,
            scope: ScopeName::DEFAULT,
            name: name("nas01.example.test"),
            rtype: Rtype::A,
            ttl: Some(300),
            records: vec![RecordData::A {
                address: "192.0.2.99".parse().expect("ip"),
            }],
            take_over: true,
            origin: Origin::Manual,
        };
        self.zones
            .change_records(&person(), zone, &[change], false)
            .await
            .expect("a record by hand");
    }
}

#[tokio::test]
async fn a_move_whose_second_zone_batch_landed_unanswered_fails_with_the_store_code_and_is_undone()
{
    let world = World::new().await;
    // The forward and the reverse zone each take one batch; the second lands unanswered.
    world.store.script([None, Some(Answer::Lie)]);
    assert_eq!(world.execute_code().await, StoreError::TIMEOUT);
    assert!(world.store.told(), "the lie was told");
    assert_ne!(world.records().await, world.before(), "both batches landed");

    // Reruns used up: the engine compensates a step that kept no output.
    world
        .step
        .compensate(&world.params, None, &world.cx)
        .await
        .expect("compensated");
    assert_eq!(world.records().await, world.before());
}

/// The writes go on past a failure: a later batch whose outcome is unknown still names it.
#[tokio::test]
async fn an_unknown_outcome_after_a_refused_zone_batch_keeps_the_store_code() {
    let world = World::new().await;
    world
        .store
        .script([Some(Answer::Refuse), Some(Answer::Lie)]);
    assert_eq!(world.execute_code().await, StoreError::TIMEOUT);
    assert!(world.store.told(), "both answers were given");
}

/// The first zone batch lands and the second is refused: the step fails with its own error,
/// which the engine does not compensate, so the step itself puts back what landed.
#[tokio::test]
async fn a_move_whose_second_zone_batch_is_refused_puts_the_first_back() {
    let world = World::new().await;
    world.store.script([None, Some(Answer::Refuse)]);
    assert_eq!(world.execute_code().await, codes::DNS_FAILED);
    assert!(world.store.told(), "the refusal was given");
    assert_eq!(
        world.records().await,
        world.before(),
        "the record that landed is put back"
    );
}

/// The first zone batch lands, the second is refused and so is the put-back: the step fails
/// with its own error and names each record that stands and each that should, so the job
/// waits for a person instead of claiming it was rolled back.
#[tokio::test]
async fn a_move_whose_put_back_fails_names_the_records_it_left() {
    let world = World::new().await;
    world
        .store
        .script([None, Some(Answer::Refuse), Some(Answer::Refuse)]);
    let error = world
        .step
        .execute(&world.params, &world.cx)
        .await
        .expect_err("the step fails");
    assert!(world.store.told(), "the put-back was refused");
    assert_ne!(world.records().await, world.before(), "a record stands");
    let StepError::LeftBehind { error, task } = &error else {
        panic!("an undo task: {error:?}");
    };
    assert_eq!(error.code, codes::DNS_FAILED, "the step's own error");
    assert_eq!(task.instruction.as_str(), "ipam.move.undo.dns");
    assert_eq!(task.args["name"], "nas01.example.test");
    // The zone that took the first batch decides which record type is left.
    let names = |text: &str, ip: &str, ptr: &str| text.contains(ip) || text.contains(ptr);
    assert!(
        names(
            &task.args["stands"],
            "192.0.2.20",
            "20.2.0.192.in-addr.arpa"
        ),
        "{task:?}"
    );
    assert!(
        names(
            &task.args["should"],
            "192.0.2.10",
            "10.2.0.192.in-addr.arpa"
        ),
        "{task:?}"
    );
    assert!(!task.args["stands"].contains("192.0.2.10"), "{task:?}");
}

/// A name another origin holds stops the step before any write.
#[tokio::test]
async fn a_name_held_by_another_origin_stops_the_move_before_any_write() {
    let world = World::new().await;
    world.hand_written().await;
    let held = world.records().await;
    assert_eq!(world.execute_code().await, codes::DNS_COLLISION);
    assert_eq!(world.records().await, held, "no record written");
}

/// A record written by hand at the name after the move stays when the move is undone.
#[tokio::test]
async fn the_undo_leaves_a_record_another_origin_wrote_meanwhile() {
    let world = World::new().await;
    world
        .step
        .execute(&world.params, &world.cx)
        .await
        .expect("moved");
    world.hand_written().await;
    let held = world.records().await;
    world
        .step
        .compensate(&world.params, None, &world.cx)
        .await
        .expect("the undo returns Ok");
    let (forward, reverse) = world.records().await;
    assert_eq!(forward, held.0, "the hand-written record stays");
    assert_eq!(reverse, world.reverse, "the PTR of the move is put back");
}

/// The undo of a name another origin holds now, whose put-back is refused: the task names
/// the record of the move that stands, and who holds the name.
#[tokio::test]
async fn an_undo_that_leaves_a_record_names_who_holds_the_name() {
    let world = World::new().await;
    world
        .step
        .execute(&world.params, &world.cx)
        .await
        .expect("moved");
    world.hand_written().await;
    world.store.script([Some(Answer::Refuse)]);
    let undone = world.step.compensate(&world.params, None, &world.cx).await;
    let Err(StepError::LeftBehind { task, .. }) = &undone else {
        panic!("an undo task: {undone:?}");
    };
    assert_eq!(task.instruction.as_str(), "ipam.move.undo.dns");
    assert!(
        task.args["stands"].contains("20.2.0.192.in-addr.arpa"),
        "{task:?}"
    );
    assert!(
        task.args["held"].contains("nas01.example.test A"),
        "{task:?}"
    );
}

/// A later attempt: the earlier one wrote one zone and stopped before its put-back took.
/// The later attempt plans nothing for that zone and is refused in the other; it puts back
/// what the earlier one wrote before it fails with its own error.
#[tokio::test]
async fn a_later_attempt_refused_puts_back_what_an_earlier_attempt_wrote() {
    let world = World::new().await;
    world
        .store
        .script([None, Some(Answer::Refuse), Some(Answer::Refuse)]);
    let earlier = world.step.execute(&world.params, &world.cx).await;
    assert!(
        matches!(earlier, Err(StepError::LeftBehind { .. })),
        "{earlier:?}"
    );
    assert_ne!(world.records().await, world.before());

    world.store.script([Some(Answer::Refuse)]);
    assert_eq!(world.execute_code_at(2).await, codes::DNS_FAILED);
    assert!(world.store.told(), "the refusal was given");
    assert_eq!(world.records().await, world.before(), "put back");
}

/// A later attempt that finds the name held puts back what another origin does not hold
/// and fails with the collision.
#[tokio::test]
async fn a_later_attempt_that_finds_the_name_held_puts_back_the_rest() {
    let world = World::new().await;
    world
        .step
        .execute(&world.params, &world.cx)
        .await
        .expect("moved");
    world.hand_written().await;
    let held = world.records().await;
    assert_eq!(world.execute_code_at(2).await, codes::DNS_COLLISION);
    let (forward, reverse) = world.records().await;
    assert_eq!(forward, held.0, "the hand-written record stays");
    assert_eq!(reverse, world.reverse, "the PTR of the move is put back");
}

/// The records cannot be read after a failed put-back: the task names the name and says
/// so.
#[tokio::test]
async fn a_put_back_whose_records_cannot_be_read_names_the_name() {
    let world = World::new().await;
    world
        .store
        .script([None, Some(Answer::Refuse), Some(Answer::Refuse)]);
    world
        .store
        .blind
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let error = world.step.execute(&world.params, &world.cx).await;
    let Err(StepError::LeftBehind { task, .. }) = &error else {
        panic!("an undo task: {error:?}");
    };
    assert_eq!(task.instruction.as_str(), "ipam.move.undo.dns_unread");
    assert_eq!(task.args["name"], "nas01.example.test");
}

/// A first attempt that cannot read the store has called no write: a plain error, and no
/// person is asked.
#[tokio::test]
async fn a_first_attempt_that_cannot_read_the_store_fails_without_a_task() {
    let world = World::new().await;
    world
        .store
        .blind
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let error = world
        .step
        .execute(&world.params, &world.cx)
        .await
        .expect_err("the step fails");
    assert!(matches!(error, StepError::Store(_)), "{error:?}");
    assert_eq!(
        tenko_core::Coded::to_coded_error(&error).code,
        StoreError::CODEC
    );
    world
        .store
        .blind
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(world.records().await, world.before(), "nothing was written");
}

/// In the engine: the first zone batch lands unanswered, the step runs again and the job
/// succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_whose_zone_batch_landed_unanswered_succeeds_after_a_rerun() {
    let world = World::new().await;
    let mut engine = JobEngine::new(Arc::clone(&world.dyn_store), EngineConfig::default());
    let kind = world.step.kind();
    engine.register(Arc::new(world.step));
    let _runner = engine.start().expect("runner");
    world.store.script([Some(Answer::Lie)]);
    let id = engine
        .submit(
            spec(vec![StepSpec {
                kind,
                params: HexBytes(world.params.to_vec()),
                timeout: None,
            }]),
            &person(),
        )
        .await
        .expect("submit");
    let job = wait_until_async("the job ends", async || {
        let job = engine.job(id).await.expect("job");
        job.state.is_terminal().then_some(job)
    })
    .await;
    assert_eq!(job.state, JobState::Succeeded, "{job:#?}");
    assert_eq!(job.steps[0].attempts, 2, "{job:#?}");
    assert!(world.store.told(), "the lie was told");
}
