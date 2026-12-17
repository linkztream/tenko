//! What a step of a move job may say about its own write. A step answers a plain error,
//! which the engine reads as "nothing of this step stands", only when it knows that nothing
//! stands; when it does not know, it says so and the job goes on to the observation, and a
//! rollback hands a person the values.
//!
//! The controller step (`ipam.move.controller`) runs through the real job engine against the
//! in-memory network controller; a later attempt runs the step's handler with the stored
//! parameters of a submitted job at attempt 2. The DNS step (`ipam.move.dns`) runs its handler
//! against a store whose answers a test scripts. Data lives in the documentation ranges.

mod common;
mod reconcile_support;

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::{address, fetch, host, person, prefix, range, run};
use reconcile_support::{World as Reconciling, vm};
use tenko_core::{
    CodedError, ConnectorId, HostId, JobId, MacAddr, ObjectRef, PrefixId, Revision, Timestamp,
    codec::to_cbor,
    dns::{DnsName, Origin, RecordData, Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneKind},
    ipam::{Address, AssignmentMode, Host, RangeRole, Status},
    net::Fqdn,
};
use tenko_dns::zone::{
    NewZone, RrSetFilter, ZoneConfig, ZoneService,
    records::{Change, Op},
};
use tenko_ipam::{
    IpamCommand, IpamConfig, IpamService, MoveSubmitted,
    command::{RangeInput, VlanInput},
    dns::{DnsActuator, PlanOptions},
    moves::{
        self, MoveControllerStep, MoveL2Output, MoveRequest, MoveStepParams, codes,
        dns::{DnsStepPlan, MoveDnsStep},
    },
    query,
    reconcile::ReconcilerConfig,
    scope::{ScopeGuard, ScopeIndex},
    vlan::{
        Controllers, DiffEntry,
        controllers::{
            AttachmentChange, AttachmentPlan, ControllerAttachments, ControllerClient,
            ControllerDevice, ControllerDeviceKind, ControllerInfo, ControllerNetwork,
            ControllerPortState, ControllerProfile, ControllerTopology, ControllerWlan,
            NetworkControllers, NetworkPlan, NetworkReceipt, NetworkSpec, NudgeChange, NudgeReport,
            PortFuture,
        },
        memory::{Call, CallKind, MemoryController, MemoryControllers},
    },
};
use tenko_jobs::{
    EngineConfig, Job, JobEngine, JobState, ManualTask, MockClock, StepContext, StepError,
    StepHandler as _, StepOutcome, StepState,
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, MemStore, Mutation, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};

// ---------------------------------------------------------------------------------------------
// The controller step
// ---------------------------------------------------------------------------------------------

const SWITCH: &str = "sw-1";
const SWITCH_NAME: &str = "sw1.example.test";
const CONTROLLER: &str = "ipam.move.controller";
const OBSERVE: &str = "ipam.move.observe";
const UNSURE_UNDO: &str = "ipam.move.undo.controller_unsure";
const HOME: &str = "prof-home";
const IOT: &str = "prof-iot";

/// The codes that only the connector host raises, before it calls the plugin.
const HOST_ONLY: [&str; 6] = [
    "connect.writes_disabled",
    "connect.guardrail.uplink",
    "connect.instance.disabled",
    "connect.plugin.unusable",
    "connect.vault_unavailable",
    "connect.audit_unavailable",
];

/// Codes of a real write that the host does not raise before the plugin: a lost answer, a
/// read-back that disagrees, a plugin's own failure.
const AFTER_THE_CALL: [&str; 4] = [
    "connect.verify_mismatch",
    "connect.timeout",
    "connect.unreachable",
    "connect.plugin.failed",
];

fn coded(code: &'static str) -> CodedError {
    CodedError::new(code, 409, format!("the controller answered {code}"))
}

fn guard() -> ScopeGuard {
    ScopeGuard::new(
        Arc::new(tenko_core::principal::AllowAll),
        Arc::new(ScopeIndex::new()),
    )
}

fn network(id: &str, name: &str, vid: u16, cidr: &str) -> ControllerNetwork {
    ControllerNetwork {
        id: id.to_owned(),
        name: name.to_owned(),
        vlan: Some(vid),
        subnet: cidr.parse().ok(),
        management: false,
        dhcp: None,
    }
}

fn profile(id: &str, name: &str, native: &str) -> ControllerProfile {
    ControllerProfile {
        id: id.to_owned(),
        name: name.to_owned(),
        native_network: Some(native.to_owned()),
        tagged: Vec::new(),
    }
}

fn port_state(index: u16) -> ControllerPortState {
    ControllerPortState {
        device: SWITCH.to_owned(),
        index,
        name: Some(format!("Port {index}")),
        profile: (index != 1).then(|| HOME.to_owned()),
        native_vlan: Some(if index == 1 { 10 } else { 20 }),
        uplink: index == 1,
        management: false,
        up: true,
        enabled: None,
        learned_macs: None,
    }
}

/// Home (VLAN 20) and `IoT` (VLAN 30) with a port profile each, a switch with eight ports
/// (port 1 the uplink, the others on the home profile) and no clients yet.
fn home_controller() -> MemoryController {
    let mut controller = MemoryController::new("unifi.example.test");
    controller
        .networks
        .push(network("net-home", "Home", 20, "203.0.113.0/24"));
    controller
        .networks
        .push(network("net-iot", "IoT", 30, "198.51.100.0/24"));
    controller.profiles = vec![
        profile(HOME, "Home ports", "net-home"),
        profile(IOT, "IoT ports", "net-iot"),
    ];
    controller.devices = vec![ControllerDevice {
        id: SWITCH.to_owned(),
        name: SWITCH_NAME.to_owned(),
        model: None,
        mac: None,
        ip: None,
        kind: ControllerDeviceKind::Switch,
        ports: Vec::new(),
    }];
    controller.ports = (1..=8).map(port_state).collect();
    controller.wlans = vec![ControllerWlan {
        guest: false,
        ssid: "home.example.test".to_owned(),
        vlan: Some(20),
        enabled: true,
        access_points: Vec::new(),
    }];
    controller
}

fn port_mut(controller: &mut MemoryController, index: u16) -> &mut ControllerPortState {
    controller
        .ports
        .iter_mut()
        .find(|port| port.device == SWITCH && port.index == index)
        .expect("port")
}

/// Somebody already put port `index` and its clients into the `IoT` network.
fn moved_by_hand(controller: &mut MemoryController, index: u16) {
    let port = port_mut(controller, index);
    port.profile = Some(IOT.to_owned());
    port.native_vlan = Some(30);
    for client in &mut controller.clients {
        if client.port == Some(index) {
            client.vlan = Some(30);
            client.network = Some("net-iot".to_owned());
        }
    }
}

fn vlan_input(vid: u16) -> VlanInput {
    VlanInput {
        id: Some(tenko_core::VlanId::generate()),
        vid,
        vni: None,
        name: format!("vlan{vid}"),
        site: None,
        status: None,
        tags: BTreeSet::new(),
        custom: std::collections::BTreeMap::new(),
        description: None,
    }
}

fn step_index(job: &Job, kind: &str) -> u16 {
    let index = job
        .steps
        .iter()
        .position(|step| step.kind.as_str() == kind)
        .unwrap_or_else(|| panic!("the job has no step {kind}"));
    u16::try_from(index).expect("index")
}

fn step_state<'a>(job: &'a Job, kind: &str) -> &'a StepState {
    &job.steps[usize::from(step_index(job, kind))].state
}

fn waiting_task(job: &Job, kind: &str) -> ManualTask {
    match step_state(job, kind) {
        StepState::WaitingForManual { task, .. } => task.clone(),
        other => panic!("step {kind} is {other:?}, not waiting for a person"),
    }
}

/// The step that waits for a person, if any.
fn open_task(job: &Job) -> Option<ManualTask> {
    job.steps.iter().find_map(|step| match &step.state {
        StepState::WaitingForManual { task, .. } => Some(task.clone()),
        _ => None,
    })
}

/// Whether one of the task's values holds `text`.
fn holds(task: &ManualTask, text: &str) -> bool {
    task.args.values().any(|value| value.contains(text))
}

/// The controller step's output as JSON text and as [`MoveL2Output`].
fn output_of(bytes: &[u8]) -> (String, MoveL2Output) {
    let text = String::from_utf8(bytes.to_vec()).expect("JSON text");
    let output = serde_json::from_slice(bytes).expect("the output is MoveL2Output JSON");
    (text, output)
}

fn l2_output(job: &Job) -> (String, MoveL2Output) {
    let record = &job.steps[usize::from(step_index(job, CONTROLLER))];
    output_of(
        &record
            .output
            .as_ref()
            .expect("the controller step keeps its output")
            .0,
    )
}

fn writes(calls: &[Call]) -> usize {
    calls
        .iter()
        .filter(|call| matches!(call, Call::ApplyAttachment { dry_run: false, .. }))
        .count()
}

fn reverts(calls: &[Call]) -> usize {
    calls
        .iter()
        .filter(|call| matches!(call, Call::RevertAttachment { .. }))
        .count()
}

fn port_diff() -> Vec<DiffEntry> {
    vec![DiffEntry {
        path: format!("devices/{SWITCH}/ports/2/profile"),
        before: Some("Home ports".to_owned()),
        after: Some("IoT ports".to_owned()),
    }]
}

/// The answer of the controller step: done with an output that says the write is unknown,
/// with the diff and the error's code.
#[track_caller]
fn assert_unknown_write(text: &str, output: &MoveL2Output, code: &str) {
    assert!(output.unknown_write, "{code}: marked as unknown: {text}");
    assert!(output.receipt.is_none(), "{code}: no receipt: {text}");
    assert_eq!(output.diff, port_diff(), "{code}: the diff");
    assert!(
        text.contains(code),
        "{code}: the code is in the output: {text}"
    );
}

/// The undo task for a controller write that may stand: what stands perhaps, what it was.
#[track_caller]
fn assert_unsure_undo(task: &ManualTask, before: &str) {
    assert_eq!(task.instruction.as_str(), UNSURE_UNDO, "{task:?}");
    assert!(holds(task, "IoT ports"), "what stands perhaps: {task:?}");
    assert!(holds(task, before), "what it was: {task:?}");
    assert!(holds(task, SWITCH_NAME), "the device: {task:?}");
}

struct Device {
    host: HostId,
    mac: MacAddr,
    old_ip: String,
    new_ip: String,
}

/// IPAM with the real job engine on a mock clock and the in-memory controller behind the
/// move job's slot; a move takes 203.0.113.0/24 (VLAN 20) to 198.51.100.0/24 (VLAN 30),
/// whose observation timeout is the floor of 300 s.
struct Moving {
    service: Arc<IpamService>,
    store: Arc<dyn Store>,
    engine: JobEngine,
    clock: Arc<MockClock>,
    memory: MemoryControllers,
    slot: Arc<Controllers>,
    controller: ConnectorId,
    target: PrefixId,
}

impl Moving {
    async fn new() -> Self {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let clock = Arc::new(MockClock::new(Timestamp::now()));
        let controller = home_controller();
        let controller_id = controller.info.id;
        let memory = MemoryControllers::new(vec![controller]);
        let slot = Controllers::with(memory.clone());
        let engine = Self::engine(&store, &clock, &slot);
        let service = IpamService::new(
            Arc::clone(&store),
            Arc::new(engine.clone()),
            IpamConfig::default(),
        )
        .expect("service");
        let (home, iot) = (vlan_input(20), vlan_input(30));
        let mut source = prefix(None, "203.0.113.0/24");
        source.vlan = home.id;
        let mut target = prefix(None, "198.51.100.0/24");
        target.vlan = iot.id;
        let target_id = target.id.expect("id");
        let pool = RangeInput {
            lease_secs: Some(240),
            ..range(
                target_id,
                "198.51.100.100",
                "198.51.100.199",
                RangeRole::DhcpPool,
            )
        };
        run(
            &service,
            vec![
                IpamCommand::CreateVlan(home),
                IpamCommand::CreateVlan(iot),
                IpamCommand::CreatePrefix(source),
                IpamCommand::CreatePrefix(target),
                IpamCommand::CreateRange(pool),
            ],
        )
        .await;
        Self {
            service,
            store,
            engine,
            clock,
            memory,
            slot,
            controller: controller_id,
            target: target_id,
        }
    }

    /// An engine over `store` with the IPAM and move steps, the moves behind `slot`.
    fn engine(
        store: &Arc<dyn Store>,
        clock: &Arc<MockClock>,
        slot: &Arc<Controllers>,
    ) -> JobEngine {
        let mut engine = JobEngine::with_clock(
            Arc::clone(store),
            EngineConfig::default(),
            Arc::clone(clock) as Arc<dyn tenko_jobs::Clock>,
        );
        tenko_ipam::jobs::register_steps(&mut engine, &guard());
        moves::register_steps(&mut engine, slot, &guard());
        engine
    }

    /// A dynamic host `dev<n>` at 203.0.113.<n> that the controller sees on port `port`.
    async fn wired(&self, n: u8, port: u16) -> Device {
        let mac_text = format!("00:00:5e:00:53:{n:02x}");
        let old_ip = format!("203.0.113.{n}");
        let (input, interface) = host(&format!("dev{n}"), AssignmentMode::Dynamic, Some(&mac_text));
        let id = input.id.expect("id");
        let mut assigned = address(None, &old_ip);
        assigned.interface = Some(interface);
        run(
            &self.service,
            vec![
                IpamCommand::CreateHost(input),
                IpamCommand::CreateAddress(assigned),
            ],
        )
        .await;
        let mac: MacAddr = mac_text.parse().expect("mac");
        let client = ControllerClient {
            mac,
            ip: Some(old_ip.parse().expect("ip")),
            device: SWITCH.to_owned(),
            port: Some(port),
            ssid: None,
            network: Some("net-home".to_owned()),
            vlan: Some(20),
            name: Some(format!("dev{n}.example.test")),
            management: false,
        };
        self.edit(|controller| controller.clients.push(client));
        Device {
            host: id,
            mac,
            old_ip,
            new_ip: format!("198.51.100.{n}"),
        }
    }

    fn edit(&self, change: impl FnOnce(&mut MemoryController)) {
        self.memory.update(self.controller, change);
    }

    fn profile_of(&self, index: u16) -> Option<String> {
        self.memory
            .snapshot()
            .remove(0)
            .ports
            .into_iter()
            .find(|port| port.device == SWITCH && port.index == index)
            .expect("port")
            .profile
    }

    #[allow(clippy::result_large_err)] // The authorization callback answers the port's coded error.
    async fn submit(&self, device: &Device) -> MoveSubmitted {
        let request = MoveRequest {
            objects: vec![ObjectRef::from(device.host)],
            target: self.target,
            timeout_secs: None,
            move_now: false,
            nudge: true,
            acknowledge: Vec::new(),
            parallelism: None,
            expect_fingerprint: None,
        };
        moves::submit_move(
            &self.service,
            &self.slot,
            &request,
            &person(),
            &|_| Ok(()),
            None,
        )
        .await
        .expect("submit")
    }

    async fn drive(&self, job: JobId) -> Job {
        self.engine.drive_once(job).await.expect("drive")
    }

    /// The observation passes its deadline; the job rolls back.
    async fn time_out(&self, job: JobId) -> Job {
        self.clock.advance(Duration::from_secs(301));
        self.drive(job).await
    }

    /// Runs the controller step of a submitted job again, as its attempt 2.
    async fn again(&self, job: JobId) -> Result<StepOutcome, StepError> {
        let record = self.engine.job(job).await.expect("job");
        let index = step_index(&record, CONTROLLER);
        let params = bytes::Bytes::from(record.spec.steps[usize::from(index)].params.0.clone());
        let cx = self.cx(job, index, 2);
        MoveControllerStep::new(Arc::clone(&self.slot), guard())
            .execute(&params, &cx)
            .await
    }

    /// Undoes the controller step of a submitted job with `output`.
    async fn undo(&self, job: JobId, output: &bytes::Bytes) -> Result<(), StepError> {
        let record = self.engine.job(job).await.expect("job");
        let index = step_index(&record, CONTROLLER);
        let params = bytes::Bytes::from(record.spec.steps[usize::from(index)].params.0.clone());
        let cx = self.cx(job, index, 2);
        MoveControllerStep::new(Arc::clone(&self.slot), guard())
            .compensate(&params, Some(output), &cx)
            .await
    }

    fn cx(&self, job: JobId, step: u16, attempt: u32) -> StepContext {
        StepContext {
            job,
            step,
            attempt,
            request: person(),
            store: Arc::clone(&self.store),
            deadline: None,
        }
    }

    async fn address_at(&self, ip: &str) -> Option<Address> {
        let view = self.service.view(None).await.expect("view");
        query::list::<Address>(
            view.as_ref(),
            &query::ListQuery {
                q: Some(ip.to_owned()),
                deleted: query::Deleted::Include,
                ..query::ListQuery::default()
            },
        )
        .expect("list")
        .items
        .into_iter()
        .find(|a| a.ip.to_string() == ip)
    }

    /// The move was undone in IPAM: the new address removed, the old one kept, the host
    /// tagged.
    async fn assert_undone(&self, device: &Device) {
        let new = self.address_at(&device.new_ip).await.expect("new address");
        assert!(new.meta.is_deleted(), "the new address is removed");
        let old = self.address_at(&device.old_ip).await.expect("old address");
        assert!(!old.meta.is_deleted(), "the old address stays");
        let host: Host = fetch(&self.service, device.host).await;
        assert!(
            host.meta
                .tags
                .iter()
                .any(|tag| tag.as_str() == moves::MOVE_FAILED_TAG)
        );
    }

    /// Puts [`Landing`] behind the slot: the next real attachment write goes as `then` says.
    fn land_then(&self, then: Then) -> Landing {
        let landing = Landing {
            memory: self.memory.clone(),
            clock: Arc::clone(&self.clock),
            then: Arc::new(Mutex::new(Some(then))),
            late: Arc::default(),
            stalled: Arc::default(),
        };
        self.slot.set(landing.clone());
        landing
    }
}

/// What [`Landing`] does with the next real attachment write.
enum Then {
    /// Lands it, then answers this error, as a write whose answer is lost or whose read-back
    /// disagrees.
    Answer(CodedError),
    /// Does not land it and answers this error; [`Landing::land_late`] lands it later.
    Late(CodedError),
    /// Lands it and never answers, as a process that dies after the write.
    Stall,
    /// Lands it and never answers; the mock clock passes the step's timeout first.
    Hang,
}

/// The in-memory controller whose next real attachment write goes as [`Then`] says.
#[derive(Clone)]
struct Landing {
    memory: MemoryControllers,
    clock: Arc<MockClock>,
    then: Arc<Mutex<Option<Then>>>,
    late: Arc<Mutex<Option<AttachmentPlan>>>,
    stalled: Arc<AtomicBool>,
}

impl Landing {
    async fn land_late(&self) {
        let plan = self
            .late
            .lock()
            .expect("late")
            .take()
            .expect("a late write");
        self.memory
            .apply_attachment(&plan, false, None)
            .await
            .expect("the late write lands");
    }
}

impl NetworkControllers for Landing {
    fn controllers(&self) -> PortFuture<'_, Vec<ControllerInfo>> {
        self.memory.controllers()
    }

    fn plan_network<'a>(
        &'a self,
        connector: ConnectorId,
        spec: &'a NetworkSpec,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, NetworkPlan> {
        self.memory.plan_network(connector, spec, on_behalf_of)
    }

    fn apply_network<'a>(
        &'a self,
        plan: &'a NetworkPlan,
        dry_run: bool,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, NetworkReceipt> {
        self.memory.apply_network(plan, dry_run, on_behalf_of)
    }

    fn revert_network<'a>(
        &'a self,
        receipt: &'a NetworkReceipt,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, ()> {
        self.memory.revert_network(receipt, on_behalf_of)
    }

    fn topology(
        &self,
        connector: ConnectorId,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'_, ControllerTopology> {
        self.memory.topology(connector, on_behalf_of)
    }

    fn attachments(
        &self,
        connector: ConnectorId,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'_, ControllerAttachments> {
        self.memory.attachments(connector, on_behalf_of)
    }

    fn plan_attachment<'a>(
        &'a self,
        connector: ConnectorId,
        change: &'a AttachmentChange,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, AttachmentPlan> {
        self.memory.plan_attachment(connector, change, on_behalf_of)
    }

    fn apply_attachment<'a>(
        &'a self,
        plan: &'a AttachmentPlan,
        dry_run: bool,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, NetworkReceipt> {
        let then = if dry_run {
            None
        } else {
            self.then.lock().expect("then").take()
        };
        Box::pin(async move {
            if let Some(Then::Late(error)) = then {
                *self.late.lock().expect("late") = Some(plan.clone());
                return Err(error);
            }
            let landed = self
                .memory
                .apply_attachment(plan, dry_run, on_behalf_of)
                .await;
            match then {
                None | Some(Then::Late(_)) => landed,
                Some(Then::Answer(error)) => Err(error),
                Some(Then::Stall) => {
                    self.stalled.store(true, Ordering::SeqCst);
                    std::future::pending().await
                }
                Some(Then::Hang) => {
                    self.clock.advance(Duration::from_secs(
                        moves::steps::CONTROLLER_TIMEOUT_SECS + 1,
                    ));
                    std::future::pending().await
                }
            }
        })
    }

    fn nudge<'a>(
        &'a self,
        connector: ConnectorId,
        change: &'a NudgeChange,
        job: Option<JobId>,
        on_behalf_of: Option<tenko_core::UserId>,
    ) -> PortFuture<'a, NudgeReport> {
        self.memory.nudge(connector, change, job, on_behalf_of)
    }
}

/// A first attempt that finds the change already made is done and unchanged, and its
/// rollback leaves the port as it is.
#[tokio::test]
async fn a_change_already_in_place_is_done_unchanged_and_left_as_it_is_on_a_rollback() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    world.edit(|controller| moved_by_hand(controller, 2));

    let job = world.drive(job_id).await;
    assert_eq!(job.state, JobState::Waiting, "{:?}", job.error);
    assert_eq!(*step_state(&job, CONTROLLER), StepState::Done);
    let (text, output) = l2_output(&job);
    assert!(output.unchanged, "{text}");
    assert!(!output.unknown_write, "{text}");
    assert_eq!(writes(&world.memory.calls()), 0, "nothing is written");

    let job = world.time_out(job_id).await;
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(reverts(&world.memory.calls()), 0);
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT), "the port stays");
}

/// Any error before the real write is a plain error: the job rolls back and nothing was
/// written.
#[tokio::test]
async fn an_error_before_the_real_write_rolls_the_move_back() {
    for kind in [
        CallKind::Attachments,
        CallKind::PlanAttachment,
        CallKind::AttachmentDryRun,
    ] {
        let world = Moving::new().await;
        let tv = world.wired(11, 2).await;
        let submitted = world.submit(&tv).await;
        world.memory.fail_next(kind, coded("connect.unreachable"));
        let job = world.drive(submitted.jobs[0].job_id).await;
        assert_eq!(job.state, JobState::RolledBack, "{kind:?}");
        assert_eq!(
            job.error.as_ref().map(|e| e.code.as_ref()),
            Some("connect.unreachable"),
            "{kind:?}"
        );
        assert_eq!(writes(&world.memory.calls()), 0, "{kind:?}");
        assert_eq!(world.profile_of(2).as_deref(), Some(HOME), "{kind:?}");
        world.assert_undone(&tv).await;
    }
}

/// A real write that the host refuses before it calls the plugin is a plain error.
#[tokio::test]
async fn a_write_the_host_refuses_before_the_plugin_rolls_the_move_back() {
    for code in HOST_ONLY {
        let world = Moving::new().await;
        let tv = world.wired(11, 2).await;
        let submitted = world.submit(&tv).await;
        world
            .memory
            .fail_next(CallKind::AttachmentWrite, coded(code));
        let job = world.drive(submitted.jobs[0].job_id).await;
        assert_eq!(job.state, JobState::RolledBack, "{code}");
        assert_eq!(
            job.error.as_ref().map(|e| e.code.to_string()),
            Some(code.to_owned())
        );
        assert_eq!(reverts(&world.memory.calls()), 0, "{code}");
        assert_eq!(world.profile_of(2).as_deref(), Some(HOME), "{code}");
        world.assert_undone(&tv).await;
    }
}

/// Any other error of the real write, whether the write landed or not, is done as an unknown
/// write with the diff and the code; the job goes on to the observation.
#[tokio::test]
async fn any_other_error_of_the_real_write_is_done_as_an_unknown_write() {
    for landed in [false, true] {
        for code in AFTER_THE_CALL {
            let world = Moving::new().await;
            let tv = world.wired(11, 2).await;
            let submitted = world.submit(&tv).await;
            if landed {
                world.land_then(Then::Answer(coded(code)));
            } else {
                world
                    .memory
                    .fail_next(CallKind::AttachmentWrite, coded(code));
            }
            let job = world.drive(submitted.jobs[0].job_id).await;
            assert_eq!(
                job.state,
                JobState::Waiting,
                "{code} landed {landed}: {:?}",
                job.error
            );
            assert_eq!(*step_state(&job, CONTROLLER), StepState::Done, "{code}");
            let (text, output) = l2_output(&job);
            assert_unknown_write(&text, &output, code);
            assert_eq!(
                waiting_task(&job, OBSERVE).instruction.as_str(),
                "ipam.move.task.observe",
                "{code}: the job goes on to the observation"
            );
            assert_eq!(
                reverts(&world.memory.calls()),
                0,
                "{code}: nothing is put back"
            );
            let expected = if landed { IOT } else { HOME };
            assert_eq!(world.profile_of(2).as_deref(), Some(expected), "{code}");
        }
    }
}

/// An unknown write whose device is then seen at its new address completes the move.
#[tokio::test]
async fn an_unknown_write_whose_device_is_seen_at_its_new_place_completes_the_move() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let mut reconciling = Reconciling::over(
        Arc::clone(&world.store),
        Arc::clone(&world.service),
        ReconcilerConfig::default(),
    );
    reconciling.connector = world.controller;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    world.land_then(Then::Answer(coded("connect.timeout")));
    let job = world.drive(job_id).await;
    assert_eq!(job.state, JobState::Waiting, "{:?}", job.error);
    assert_eq!(
        waiting_task(&job, OBSERVE).instruction.as_str(),
        "ipam.move.task.observe"
    );

    let mac = tv.mac.to_string();
    reconciling
        .poll(
            vec![vm(
                &format!("client-{mac}"),
                None,
                Some(&mac),
                &[tv.new_ip.as_str()],
            )],
            Timestamp::now(),
        )
        .await;
    let job = world.drive(job_id).await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
    let new = world.address_at(&tv.new_ip).await.expect("new address");
    assert_eq!(new.status, Status::Active);
}

/// An unknown write whose device is not seen in time rolls back with an undo task that holds
/// the values, and nothing is written over the port.
#[tokio::test]
async fn an_unknown_write_whose_device_is_not_seen_in_time_leaves_an_undo_task() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    world.land_then(Then::Answer(coded("connect.timeout")));
    let job = world.drive(job_id).await;
    assert_eq!(
        waiting_task(&job, OBSERVE).instruction.as_str(),
        "ipam.move.task.observe"
    );

    let job = world.time_out(job_id).await;
    assert_eq!(job.state, JobState::RollingBack, "never rolled_back");
    let task = waiting_task(&job, CONTROLLER);
    assert_unsure_undo(&task, "Home ports");
    assert!(holds(&task, "connect.timeout"), "the cause: {task:?}");
    assert_eq!(reverts(&world.memory.calls()), 0);
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
    world.assert_undone(&tv).await;
}

/// A later attempt says the write is unknown on any error, before or after the write, a
/// refusal of the host included.
#[tokio::test]
async fn a_later_attempt_answers_any_error_as_an_unknown_write() {
    let before: [(CallKind, &str); 4] = [
        (CallKind::Attachments, "connect.unreachable"),
        (CallKind::PlanAttachment, "connect.unreachable"),
        (CallKind::AttachmentDryRun, "connect.unreachable"),
        (CallKind::AttachmentWrite, "connect.writes_disabled"),
    ];
    for (kind, code) in before {
        let world = Moving::new().await;
        let tv = world.wired(11, 2).await;
        let submitted = world.submit(&tv).await;
        world.memory.fail_next(kind, coded(code));
        let answer = world.again(submitted.jobs[0].job_id).await;
        let Ok(StepOutcome::Done {
            output: Some(bytes),
        }) = answer
        else {
            panic!("{kind:?} {code}: done with an output, not {answer:?}");
        };
        let (text, output) = output_of(&bytes);
        assert!(output.unknown_write, "{kind:?}: {text}");
        assert!(text.contains(code), "{kind:?}: the code: {text}");
    }

    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    world.land_then(Then::Answer(coded("connect.verify_mismatch")));
    let answer = world.again(submitted.jobs[0].job_id).await;
    let Ok(StepOutcome::Done {
        output: Some(bytes),
    }) = answer
    else {
        panic!("after the write: done with an output, not {answer:?}");
    };
    let (text, output) = output_of(&bytes);
    assert_unknown_write(&text, &output, "connect.verify_mismatch");
}

/// A later attempt that finds the change in place cannot tell its own write from anyone
/// else's: an unknown write.
#[tokio::test]
async fn a_later_attempt_that_finds_the_change_in_place_is_an_unknown_write() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    world.edit(|controller| moved_by_hand(controller, 2));
    let answer = world.again(submitted.jobs[0].job_id).await;
    let Ok(StepOutcome::Done {
        output: Some(bytes),
    }) = answer
    else {
        panic!("done with an output, not {answer:?}");
    };
    let (text, output) = output_of(&bytes);
    assert!(output.unknown_write, "{text}");
    assert!(output.receipt.is_none(), "{text}");
    assert_eq!(writes(&world.memory.calls()), 0);
}

/// A later attempt whose write succeeds keeps its receipt, and the rollback puts back what
/// the receipt holds.
#[tokio::test]
async fn a_later_attempt_whose_write_succeeds_is_undone_by_its_receipt() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    let answer = world.again(job_id).await;
    let Ok(StepOutcome::Done {
        output: Some(bytes),
    }) = answer
    else {
        panic!("done with an output, not {answer:?}");
    };
    let (text, output) = output_of(&bytes);
    assert!(!output.unknown_write, "{text}");
    assert_eq!(
        output.receipt.as_ref().map(|r| r.undo_steps),
        Some(1),
        "{text}"
    );
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));

    world.undo(job_id, &bytes).await.expect("undone");
    assert_eq!(world.profile_of(2).as_deref(), Some(HOME));
    assert_eq!(reverts(&world.memory.calls()), 1);
}

/// A rollback that cannot put the port back by a receipt hands a person the values, never
/// the generic task: a port without a profile on record.
#[tokio::test]
async fn a_rollback_without_a_profile_on_record_names_what_may_stand() {
    let world = Moving::new().await;
    let tv = world.wired(11, 8).await;
    world.edit(|controller| port_mut(controller, 8).profile = None);
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    assert_eq!(world.drive(job_id).await.state, JobState::Waiting);

    let job = world.time_out(job_id).await;
    assert_eq!(job.state, JobState::RollingBack);
    let task = waiting_task(&job, CONTROLLER);
    assert_eq!(task.instruction.as_str(), UNSURE_UNDO, "{task:?}");
    assert!(holds(&task, "IoT ports"), "{task:?}");
    assert!(holds(&task, SWITCH_NAME), "{task:?}");
    assert_eq!(world.profile_of(8).as_deref(), Some(IOT));
}

/// The same when the rollback runs where no controller port is set.
#[tokio::test]
async fn a_rollback_without_a_controller_port_names_what_may_stand() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    assert_eq!(world.drive(job_id).await.state, JobState::Waiting);

    // The node restarts without a network controller behind the slot.
    let engine = Moving::engine(&world.store, &world.clock, &Controllers::new());
    world.clock.advance(Duration::from_secs(301));
    let job = engine.drive_once(job_id).await.expect("drive");
    assert_eq!(job.state, JobState::RollingBack, "{:?}", job.error);
    assert_unsure_undo(&waiting_task(&job, CONTROLLER), "Home ports");
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
}

/// The same when the put-back fails.
#[tokio::test]
async fn a_put_back_that_fails_names_what_may_stand_and_the_cause() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    assert_eq!(world.drive(job_id).await.state, JobState::Waiting);

    world
        .memory
        .fail_next(CallKind::RevertAttachment, coded("connect.unreachable"));
    let job = world.time_out(job_id).await;
    assert_eq!(job.state, JobState::RollingBack);
    let task = waiting_task(&job, CONTROLLER);
    assert_unsure_undo(&task, "Home ports");
    assert!(holds(&task, "connect.unreachable"), "the cause: {task:?}");
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
}

/// A write cut off by the step's timeout leaves no output; its rollback hands a person the
/// values.
#[tokio::test]
async fn a_write_cut_off_by_the_timeout_names_what_may_stand() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    world.land_then(Then::Hang);
    let job = world.drive(submitted.jobs[0].job_id).await;
    assert_eq!(job.state, JobState::RollingBack, "{:?}", job.error);
    assert_unsure_undo(&waiting_task(&job, CONTROLLER), "Home ports");
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
}

/// The same when the process dies after the write and before the step's answer is stored.
#[tokio::test]
async fn a_write_interrupted_by_a_restart_names_what_may_stand() {
    let world = Moving::new().await;
    let tv = world.wired(11, 2).await;
    let submitted = world.submit(&tv).await;
    let job_id = submitted.jobs[0].job_id;
    let landing = world.land_then(Then::Stall);
    let engine = world.engine.clone();
    let drive = tokio::spawn(async move { engine.drive_once(job_id).await });
    tenko_core::testing::wait_until_async("the write landed", async || {
        landing.stalled.load(Ordering::SeqCst)
    })
    .await;
    drive.abort();
    let _ = drive.await;
    world.slot.set(world.memory.clone());
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));

    // The process died after the write; the engine finds the step running.
    let mut job = world.drive(job_id).await;
    if job.state == JobState::Waiting {
        // The step ran again and went on; the observation passes its deadline.
        job = world.time_out(job_id).await;
    }
    assert_eq!(job.state, JobState::RollingBack, "{:?}", job.error);
    assert_unsure_undo(&waiting_task(&job, CONTROLLER), "Home ports");
    assert_eq!(world.profile_of(2).as_deref(), Some(IOT));
}

/// How the real write of the rule's case goes.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// Refused before anything lands.
    Refused,
    /// Lands, and the answer is the error.
    Landed,
    /// Answers the error and lands after the step's run.
    Late,
    /// Nothing sticks and the read-back disagrees.
    Drift,
}

/// The rule: for every error the in-memory controller can give on the real write, the job
/// never ends rolled back while the port stands on the target network, and while it has not
/// ended a person has an open task.
#[tokio::test]
async fn no_move_ends_rolled_back_while_the_port_stands_moved() {
    let mut cases: Vec<(Write, &'static str)> = Vec::new();
    for code in HOST_ONLY.iter().chain(&AFTER_THE_CALL) {
        cases.push((Write::Refused, *code));
    }
    for code in AFTER_THE_CALL {
        cases.push((Write::Landed, code));
        cases.push((Write::Late, code));
    }
    cases.push((Write::Drift, "connect.verify_mismatch"));

    for (write, code) in cases {
        let world = Moving::new().await;
        let tv = world.wired(11, 2).await;
        let submitted = world.submit(&tv).await;
        let job_id = submitted.jobs[0].job_id;
        let landing = match write {
            Write::Refused => {
                world
                    .memory
                    .fail_next(CallKind::AttachmentWrite, coded(code));
                None
            }
            Write::Landed => Some(world.land_then(Then::Answer(coded(code)))),
            Write::Late => Some(world.land_then(Then::Late(coded(code)))),
            Write::Drift => {
                world.edit(|controller| controller.drift_after_write = true);
                None
            }
        };
        let mut job = world.drive(job_id).await;
        if let (Write::Late, Some(landing)) = (write, &landing) {
            landing.land_late().await;
        }
        for _ in 0..3 {
            let moved = world.profile_of(2).as_deref() == Some(IOT);
            assert!(
                !(job.state == JobState::RolledBack && moved),
                "{write:?} {code}: rolled back with the port moved: {job:#?}"
            );
            if job.state.is_terminal() {
                break;
            }
            assert!(
                open_task(&job).is_some(),
                "{write:?} {code}: {:?} without an open task",
                job.state
            );
            job = world.time_out(job_id).await;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The DNS step
// ---------------------------------------------------------------------------------------------

/// What [`Scripted`] does with a batch that writes a DNS table.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Applies it and answers `Timeout`: the outcome is unknown to the caller.
    Lie,
    /// Refuses it unapplied, as a full disk does.
    Refuse,
}

/// A store that answers the batches writing a DNS table by its script, in order, and whose
/// reads fail once `blind_after` DNS batches have been proposed, until a test clears it.
struct Scripted {
    inner: MemStore,
    script: Mutex<VecDeque<Option<Answer>>>,
    dns_batches: AtomicUsize,
    blind_after: Mutex<Option<usize>>,
    blind: AtomicBool,
}

impl Scripted {
    fn script(&self, answers: impl IntoIterator<Item = Option<Answer>>) {
        *self.script.lock().expect("script") = answers.into_iter().collect();
    }

    fn told(&self) -> bool {
        self.script.lock().expect("script").is_empty()
    }

    /// Reads fail once `batches` more DNS batches have been proposed.
    fn blind_after(&self, batches: usize) {
        *self.blind_after.lock().expect("blind") =
            Some(self.dns_batches.load(Ordering::SeqCst) + batches);
    }

    fn see_again(&self) {
        *self.blind_after.lock().expect("blind") = None;
        self.blind.store(false, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Store for Scripted {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let dns = batch.mutations.iter().any(|mutation| {
            matches!(mutation, Mutation::Put { table, .. } | Mutation::Delete { table, .. } if table.as_str().starts_with("dns."))
        });
        let answer = if dns {
            let count = self.dns_batches.fetch_add(1, Ordering::SeqCst) + 1;
            if *self.blind_after.lock().expect("blind") == Some(count) {
                self.blind.store(true, Ordering::SeqCst);
            }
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
        if self.blind.load(Ordering::SeqCst) {
            return Err(StoreError::NoQuorum);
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

/// Whether a record that the move writes stands: the A record at the new address or the
/// PTR record of the new address.
fn move_stands((forward, reverse): &(Rows, Rows)) -> bool {
    let new_a = RecordData::A {
        address: "192.0.2.20".parse().expect("ip"),
    };
    forward
        .iter()
        .any(|(_, _, records)| records.contains(&new_a))
        || reverse
            .iter()
            .any(|(owner, rtype, _)| *rtype == Rtype::PTR && owner.starts_with("20.2.0.192"))
}

/// A move of `nas01.example.test` from 192.0.2.10 to 192.0.2.20, its old records published in
/// the forward and the reverse zone.
struct Naming {
    store: Arc<Scripted>,
    zones: Arc<ZoneService>,
    step: MoveDnsStep,
    params: bytes::Bytes,
    store_dyn: Arc<dyn Store>,
    forward: Rows,
    reverse: Rows,
}

impl Naming {
    async fn new() -> Self {
        let store = Arc::new(Scripted {
            inner: MemStore::default(),
            script: Mutex::new(VecDeque::new()),
            dns_batches: AtomicUsize::new(0),
            blind_after: Mutex::new(None),
            blind: AtomicBool::new(false),
        });
        let store_dyn = Arc::clone(&store) as Arc<dyn Store>;
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store_dyn)).expect("ipam");
        ipam.ensure_defaults(&person()).await.expect("defaults");
        let zones =
            ZoneService::with_direct_jobs(Arc::clone(&store_dyn), None, ZoneConfig::default());
        zones
            .create(
                &person(),
                NewZone {
                    name: name("example.test"),
                    kind: ZoneKind::Primary,
                    tenant: None,
                    scopes: Vec::new(),
                    serial: SerialPolicy::Counter,
                    soa: SoaDefaults::new(
                        name("ns1.example.test"),
                        name("hostmaster.example.test"),
                    ),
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
        assert_eq!((forward.len(), reverse.len()), (1, 1));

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
        Self {
            store,
            zones,
            step: MoveDnsStep::new(actuator),
            params: to_cbor(&params).expect("params"),
            store_dyn,
            forward,
            reverse,
        }
    }

    fn cx(&self, attempt: u32) -> StepContext {
        StepContext {
            job: JobId::generate(),
            step: 2,
            attempt,
            request: person(),
            store: Arc::clone(&self.store_dyn),
            deadline: None,
        }
    }

    async fn execute(&self, attempt: u32) -> Result<StepOutcome, StepError> {
        self.step.execute(&self.params, &self.cx(attempt)).await
    }

    async fn compensate(&self) -> Result<(), StepError> {
        self.step.compensate(&self.params, None, &self.cx(1)).await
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

    /// The rule for an error of the step: a plain error only when no record of the move
    /// stands and the records are as before; otherwise an undo task that names the records.
    async fn assert_knows(&self, answer: &Result<StepOutcome, StepError>, before: &(Rows, Rows)) {
        let now = self.records().await;
        match answer {
            Err(StepError::Coded(error)) => {
                assert!(
                    !move_stands(&now),
                    "{}: a record of the move stands: {now:?}",
                    error.code
                );
                assert_eq!(&now, before, "{}: the records are as before", error.code);
            }
            Err(StepError::LeftBehind { task, .. }) => {
                assert!(holds(task, "nas01.example.test"), "{task:?}");
                assert!(
                    holds(task, "192.0.2.10") || holds(task, "10.2.0.192"),
                    "{task:?}"
                );
            }
            other => panic!("an error of the step, not {other:?}"),
        }
    }
}

fn code_of(answer: &Result<StepOutcome, StepError>) -> String {
    match answer {
        Err(StepError::Coded(error)) => error.code.to_string(),
        other => panic!("a plain coded error, not {other:?}"),
    }
}

/// A name another origin holds stops the first attempt with a plain error before any write.
#[tokio::test]
async fn a_name_held_by_another_origin_stops_a_first_attempt_before_any_write() {
    let world = Naming::new().await;
    world.hand_written().await;
    let held = world.records().await;
    assert_eq!(code_of(&world.execute(1).await), codes::DNS_COLLISION);
    assert_eq!(world.records().await, held, "no record written");
}

/// An error of the step's own whose put-back leaves nothing of the move is a plain error.
#[tokio::test]
async fn an_own_error_whose_put_back_leaves_nothing_is_a_plain_error() {
    let world = Naming::new().await;
    world.store.script([None, Some(Answer::Refuse)]);
    let answer = world.execute(1).await;
    assert!(world.store.told());
    assert_eq!(code_of(&answer), codes::DNS_FAILED);
    assert_eq!(world.records().await, world.before());
}

/// An error of the step's own whose put-back fails names each record that stands and each
/// that should.
#[tokio::test]
async fn an_own_error_whose_put_back_fails_names_the_records() {
    let world = Naming::new().await;
    world
        .store
        .script([None, Some(Answer::Refuse), Some(Answer::Refuse)]);
    let answer = world.execute(1).await;
    assert!(world.store.told());
    assert!(move_stands(&world.records().await));
    let Err(StepError::LeftBehind { task, .. }) = &answer else {
        panic!("an undo task: {answer:?}");
    };
    assert!(holds(task, "nas01.example.test"), "{task:?}");
    assert!(
        holds(task, "192.0.2.20") || holds(task, "20.2.0.192"),
        "stands: {task:?}"
    );
    assert!(
        holds(task, "192.0.2.10") || holds(task, "10.2.0.192"),
        "should: {task:?}"
    );
}

/// A later attempt with an own error counts nothing of its own, yet an earlier attempt may
/// have written: it puts back from the store before it answers a plain error.
#[tokio::test]
async fn a_later_attempt_with_an_own_error_puts_back_what_an_earlier_one_wrote() {
    let world = Naming::new().await;
    world
        .store
        .script([Some(Answer::Lie), Some(Answer::Refuse)]);
    let _first = world.execute(1).await;
    assert!(world.store.told());
    world.store.script([Some(Answer::Refuse)]);
    let answer = world.execute(2).await;
    world.assert_knows(&answer, &world.before()).await;
}

/// A collision on a later attempt with nothing of the move written is a plain error that
/// leaves the other origin's record alone.
#[tokio::test]
async fn a_collision_on_a_later_attempt_with_nothing_written_is_a_plain_error() {
    let world = Naming::new().await;
    world.hand_written().await;
    let held = world.records().await;
    let answer = world.execute(2).await;
    let Err(StepError::Coded(_)) = &answer else {
        panic!("a plain error: {answer:?}");
    };
    assert_eq!(world.records().await, held);
}

/// A collision on a later attempt after an earlier one wrote: never a plain error while a
/// record of the move stands.
#[tokio::test]
async fn a_collision_on_a_later_attempt_after_a_write_puts_back_or_names_the_records() {
    let world = Naming::new().await;
    world.execute(1).await.expect("moved");
    world.hand_written().await;
    let answer = world.execute(2).await;
    let now = world.records().await;
    match &answer {
        Err(StepError::Coded(error)) => {
            assert!(!move_stands(&now), "{}: {now:?}", error.code);
        }
        Err(StepError::LeftBehind { task, .. }) => {
            assert!(holds(task, "nas01.example.test"), "{task:?}");
        }
        other => panic!("an error of the step, not {other:?}"),
    }
}

/// The store's unknown outcome is the store's code, which the engine runs again or
/// compensates.
#[tokio::test]
async fn the_stores_unknown_outcome_is_left_to_the_engine() {
    let world = Naming::new().await;
    world.store.script([None, Some(Answer::Lie)]);
    assert_eq!(code_of(&world.execute(1).await), StoreError::TIMEOUT);
    world.compensate().await.expect("compensated");
    assert_eq!(world.records().await, world.before());
}

/// A rollback that cannot put the records back names them.
#[tokio::test]
async fn a_rollback_that_cannot_put_the_records_back_names_them() {
    let world = Naming::new().await;
    world.execute(1).await.expect("moved");
    world.store.script([Some(Answer::Refuse)]);
    let undone = world.compensate().await;
    assert!(world.store.told());
    assert!(move_stands(&world.records().await));
    let Err(StepError::LeftBehind { task, .. }) = &undone else {
        panic!("an undo task: {undone:?}");
    };
    assert!(holds(task, "nas01.example.test"), "{task:?}");
    assert!(
        holds(task, "192.0.2.10") || holds(task, "10.2.0.192"),
        "{task:?}"
    );
}

/// A rollback at a name another origin holds now keeps that record, and is done only when
/// nothing of the move stands; otherwise its task says who holds the name.
#[tokio::test]
async fn a_rollback_at_a_name_another_origin_holds_says_who_holds_it() {
    let world = Naming::new().await;
    world.execute(1).await.expect("moved");
    world.hand_written().await;
    let undone = world.compensate().await;
    let now = world.records().await;
    let hand = RecordData::A {
        address: "192.0.2.99".parse().expect("ip"),
    };
    assert!(
        now.0.iter().any(|(_, _, records)| records.contains(&hand)),
        "the record by hand stays: {now:?}"
    );
    match &undone {
        Ok(()) => assert!(
            !move_stands(&now),
            "done while a record of the move stands: {now:?}"
        ),
        Err(StepError::LeftBehind { task, .. }) => {
            assert!(
                task.args
                    .values()
                    .any(|v| v.to_lowercase().contains("manual")),
                "who holds the name: {task:?}"
            );
        }
        Err(other) => panic!("done or an undo task, not {other:?}"),
    }
}

/// A store that cannot be read after the put-back leaves an undo task that names the name.
#[tokio::test]
async fn an_unreadable_store_after_the_put_back_names_the_name() {
    let world = Naming::new().await;
    world.store.script([None, Some(Answer::Refuse)]);
    // Blind from the put-back on: the second batch is refused, the third puts back.
    world.store.blind_after(3);
    let answer = world.execute(1).await;
    world.store.see_again();
    assert!(
        world.store.dns_batches.load(Ordering::SeqCst) >= 3,
        "the put-back was proposed"
    );
    let Err(StepError::LeftBehind { task, .. }) = &answer else {
        panic!("an undo task: {answer:?}");
    };
    assert!(holds(task, "nas01.example.test"), "{task:?}");
}
