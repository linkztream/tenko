//! The step handlers of a move job: the automatic intent, L2 (through the network
//! controller) and cleanup steps, and the manual steps (DHCP, DNS, device, L2 by a person
//! and observation), each with its own step kind so later phases replace one handler
//! without touching the job layout.

use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_core::{
    AddressId, Coded as _, CodedError, ConnectorId, HostId, InterfaceId, MacAddr, MessageKey,
    ObjectKind, ObjectRef, PrefixId, Timestamp, VlanId, VrfId,
    codec::from_cbor,
    ipam::{Address, AssignmentMode, Host, Status},
    net::Fqdn,
};
use tenko_jobs::{
    ManualTask, StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview,
};
use tenko_store::{ReadConsistency, ReadView, ReadViewExt};

use super::{MOVE_FAILED_TAG, MoveAttachment, MoveL2Action, codes, preview::move_failed_tag};
use crate::{
    command::{AddressInput, AddressPatch, HostPatch, IpamCommand, UpdateAddress, UpdateHost},
    jobs::{check_step_plan, precheck_step, requester_principal},
    plan::{PlanOptions, plan},
    scope::{Requester, ScopeGuard},
    tables::{ADDRESSES, HOSTS},
    vlan::controllers::{
        AttachmentChange, ControllerAttachments, Controllers, DiffEntry, NetworkReceipt,
    },
};

/// Step kind: the new address as planned intent.
pub const INTENT: &str = "ipam.move.intent";
/// Step kind: the DHCP reservation (automatic when the target has a Tenko scope, see
/// [`super::dhcp`]; a task for a person otherwise).
pub const DHCP: &str = "ipam.move.dhcp";
/// Step kind: the DNS records (automatic when the name's zone is in Tenko, see
/// [`super::dns`]).
pub const DNS: &str = "ipam.move.dns";
/// Step kind: reconfiguring a static device.
pub const DEVICE: &str = "ipam.move.device";
/// Step kind: the L2 change made by a person.
pub const L2: &str = "ipam.move.l2";
/// Step kind: the L2 change through the network controller.
pub const CONTROLLER: &str = "ipam.move.controller";
/// Timeout of the controller step (each controller call has its own as well).
pub const CONTROLLER_TIMEOUT_SECS: u64 = 600;
/// Step kind: the device seen in the target network (manual until observations).
pub const OBSERVE: &str = "ipam.move.observe";
/// Step kind: removing the old address and activating the new one.
pub const CLEANUP: &str = "ipam.move.cleanup";

/// Parameters of every step of a move job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveStepParams {
    /// The job group of the move.
    pub group: String,
    /// What the request named (the address or its host); it gets the failure tag.
    pub requested: ObjectRef,
    /// The address that moves.
    pub address: AddressId,
    /// The identifier of the new address.
    pub new_address: AddressId,
    /// The address now.
    pub old_ip: IpAddr,
    /// The address after the move.
    pub new_ip: IpAddr,
    /// The target VRF.
    pub vrf: VrfId,
    /// The target prefix.
    pub prefix: PrefixId,
    /// The target network.
    pub cidr: IpNet,
    /// The target VLAN.
    #[serde(default)]
    pub vlan: Option<VlanId>,
    /// The target VLAN id.
    #[serde(default)]
    pub vid: Option<u16>,
    /// The host.
    #[serde(default)]
    pub host: Option<HostId>,
    /// The interface of the address.
    #[serde(default)]
    pub interface: Option<InterfaceId>,
    /// The DNS name.
    #[serde(default)]
    pub dns_name: Option<Fqdn>,
    /// The task of a manual step.
    #[serde(default)]
    pub task: Option<ManualTask>,
    /// The change of the controller step.
    #[serde(default)]
    pub l2: Option<L2StepPlan>,
    /// The zone of an automatic DNS step; absent, the step is a task for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<super::dns::DnsStepPlan>,
    /// The Tenko scope of an automatic DHCP step; absent, the step is a task for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<super::dhcp::DhcpStepPlan>,
    /// The DHCP timing of the item: the moving client, the short lease and the deadline's
    /// inputs (ADR 0027); absent when the job does not follow the client's DHCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<super::lease::LeasePlan>,
    /// Who started the move: every IPAM write of a step is checked with the rights this
    /// principal holds when the step runs. Absent in a move started under an earlier
    /// version, whose next write is refused so that the move rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<Requester>,
}

/// What the controller step changes, as the submit planned it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2StepPlan {
    /// The network controller.
    pub connector: ConnectorId,
    /// Its name.
    pub connector_name: String,
    /// The device.
    pub mac: MacAddr,
    /// The change.
    pub change: AttachmentChange,
    /// Where the controller saw the device at the submit; the step refuses to write when
    /// the device or its port changed since.
    pub attachment: MoveAttachment,
    /// Port profile or per-client VLAN.
    pub action: MoveL2Action,
    /// What the preview showed would change.
    pub diff: Vec<DiffEntry>,
    /// The bounce or kick after the change and after its undo (ADR 0028).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nudge: Option<super::nudge::NudgePlan>,
}

/// What the controller step did, kept as JSON in the step's output so the jobs view can
/// show it and the rollback can undo it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveL2Output {
    /// The network controller.
    pub connector: ConnectorId,
    /// The change.
    pub change: AttachmentChange,
    /// The controller's read-back diff right before the write.
    #[serde(default)]
    pub diff: Vec<DiffEntry>,
    /// The controller's warnings, in English.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// When the controller was read for the write.
    pub read_at: Timestamp,
    /// Whether the controller had the change already, so nothing was written.
    #[serde(default)]
    pub unchanged: bool,
    /// Whether an interrupted earlier attempt may have written without keeping the
    /// receipt: the rollback then asks a person.
    #[serde(default)]
    pub unknown_write: bool,
    /// The receipt of the write: its undo steps put the device back.
    #[serde(default)]
    pub receipt: Option<NetworkReceipt>,
}

impl MoveStepParams {
    pub(super) fn decode(params: &[u8]) -> Result<Self, StepError> {
        from_cbor(params).map_err(|error| StepError::InvalidParams(error.to_string()))
    }

    pub(super) fn changes(&self) -> Vec<ObjectRef> {
        let mut out = vec![
            ObjectRef::from(self.address),
            ObjectRef::from(self.new_address),
        ];
        if let Some(host) = self.host {
            out.push(host.into());
        }
        out
    }

    /// Where a lease of the moving client confirms the move (`docs/moves.md` section 5):
    /// the new address alone for a `reserved` host, any address of the target network
    /// otherwise. The host is reserved when the submit planned it so or when it is so now,
    /// because a wrong confirmation removes the old address while a missed one only waits.
    ///
    /// # Errors
    ///
    /// A store error.
    pub(crate) fn confirming_network(
        &self,
        view: &dyn ReadView,
    ) -> Result<IpNet, tenko_store::StoreError> {
        let planned = self.lease.as_ref().is_some_and(|plan| plan.reserved);
        let now = match self.host {
            Some(host) if !planned => view
                .get_typed(&HOSTS, &host)?
                .is_some_and(|(host, _): (Host, _)| host.mode == AssignmentMode::Reserved),
            _ => false,
        };
        Ok(if planned || now {
            IpNet::from(self.new_ip)
        } else {
            self.cidr
        })
    }

    pub(super) fn args(&self) -> BTreeMap<String, String> {
        let mut args = BTreeMap::from([
            ("old_ip".to_owned(), self.old_ip.to_string()),
            ("new_ip".to_owned(), self.new_ip.to_string()),
            ("cidr".to_owned(), self.cidr.to_string()),
        ]);
        if let Some(vid) = self.vid {
            args.insert("vid".to_owned(), vid.to_string());
        }
        args
    }
}

fn step_error(error: &crate::IpamError) -> StepError {
    StepError::coded(error)
}

/// Whose rights a step's write is checked with.
#[derive(Clone, Copy)]
enum WriteAs<'a> {
    /// The requester's rights now: checked before the commands are planned and on the
    /// plan, so a scope that shrank or an account that was disabled since the start
    /// refuses the write and the move rolls back.
    Requester {
        guard: &'a ScopeGuard,
        params: &'a MoveStepParams,
    },
    /// A rollback: it undoes only what the job's own steps wrote (the new address it
    /// created, the old address it removed, its failure tag), so that a requester who
    /// lost its rights never leaves half a move behind.
    Rollback,
}

/// Plans `commands` against the step's view and stages the batch with the step's state
/// (or proposes it outside the engine), checked as `write_as` says.
async fn write(
    cx: &StepContext,
    view: &dyn ReadView,
    commands: &[IpamCommand],
    write_as: WriteAs<'_>,
) -> Result<(), StepError> {
    match planned(cx, view, commands, write_as)? {
        Some(planned) => stage_planned(cx, &planned).await,
        None => Ok(()),
    }
}

/// The plan of `commands`, checked as `write_as` says; `None` when nothing changes.
fn planned(
    cx: &StepContext,
    view: &dyn ReadView,
    commands: &[IpamCommand],
    write_as: WriteAs<'_>,
) -> Result<Option<crate::plan::IpamPlan>, StepError> {
    if commands.is_empty() {
        return Ok(None);
    }
    let checked = match write_as {
        WriteAs::Requester { guard, params } => {
            let principal = requester_principal(params.requester.as_ref(), "move")?;
            precheck_step(guard, &principal, commands)?;
            Some((guard, principal))
        }
        WriteAs::Rollback => None,
    };
    let planned = plan(view, &cx.request, &PlanOptions::default(), commands)
        .map_err(|error| step_error(&error))?;
    if let Some((guard, principal)) = &checked {
        check_step_plan(guard, principal, &planned)?;
    }
    Ok((!planned.is_empty()).then_some(planned))
}

/// Stages a checked plan with the step's state (or proposes it outside the engine).
async fn stage_planned(cx: &StepContext, planned: &crate::plan::IpamPlan) -> Result<(), StepError> {
    let batch = planned.to_batch();
    match tenko_jobs::stage(cx, batch.clone()) {
        Ok(()) => Ok(()),
        Err(StepError::Coded(error)) if error.code == "jobs.stage.outside_step" => {
            cx.store.propose(batch).await?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn live_address(view: &dyn ReadView, id: AddressId) -> Result<Option<Address>, StepError> {
    Ok(view
        .get_typed(&ADDRESSES, &id)?
        .map(|(address, _)| address)
        .filter(|address| !address.meta.is_deleted()))
}

/// Sets or clears the failure tag of the requested object, if it is live.
fn tag_command(
    view: &dyn ReadView,
    object: ObjectRef,
    failed: bool,
) -> Result<Option<IpamCommand>, StepError> {
    let tag = move_failed_tag().map_err(|error| step_error(&error))?;
    let current = match object.kind {
        ObjectKind::Host => view
            .get_typed(&HOSTS, &object.id.into())?
            .map(|(host, _): (Host, _)| host.meta)
            .filter(|meta| !meta.is_deleted()),
        ObjectKind::Address => view
            .get_typed(&ADDRESSES, &object.id.into())?
            .map(|(address, _): (Address, _)| address.meta)
            .filter(|meta| !meta.is_deleted()),
        _ => None,
    };
    let Some(meta) = current else {
        return Ok(None);
    };
    if meta.tags.contains(&tag) == failed {
        return Ok(None);
    }
    let mut tags = meta.tags.clone();
    if failed {
        tags.insert(tag);
    } else {
        tags.retain(|t| t.as_str() != MOVE_FAILED_TAG);
    }
    Ok(Some(match object.kind {
        ObjectKind::Host => IpamCommand::UpdateHost(UpdateHost {
            id: object.id.into(),
            expected: None,
            patch: HostPatch {
                tags: Some(tags),
                ..HostPatch::default()
            },
        }),
        _ => IpamCommand::UpdateAddress(UpdateAddress {
            id: object.id.into(),
            expected: None,
            patch: AddressPatch {
                tags: Some(tags),
                ..AddressPatch::default()
            },
        }),
    }))
}

async fn view_of(cx: &StepContext) -> Result<std::sync::Arc<dyn ReadView>, StepError> {
    Ok(cx.store.read(ReadConsistency::Local).await?)
}

fn automatic_preview(summary: &'static str, params: &MoveStepParams) -> StepPreview {
    StepPreview {
        summary: MessageKey::from_static(summary),
        args: params.args(),
        changes: params.changes(),
        manual: None,
        warnings: Vec::new(),
    }
}

/// `ipam.move.intent`: creates the new address as planned intent on the interface and
/// keeps the old one, checked with the requester's rights when it runs. Its compensation
/// removes the new address, keeps the old one and tags the requested object
/// `move-failed`.
#[derive(Debug, Clone)]
pub struct MoveIntentStep {
    guard: ScopeGuard,
}

impl MoveIntentStep {
    /// The step, checking its write with `guard`.
    pub fn new(guard: ScopeGuard) -> Self {
        Self { guard }
    }
}

#[async_trait::async_trait]
impl StepHandler for MoveIntentStep {
    fn kind(&self) -> StepKind {
        StepKind::from_static(INTENT)
    }

    /// Running it again finds the new address and does nothing.
    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params = MoveStepParams::decode(params)?;
        Ok(automatic_preview("ipam.move.step.intent", &params))
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params = MoveStepParams::decode(params)?;
        let view = view_of(cx).await?;
        if live_address(view.as_ref(), params.new_address)?.is_some() {
            return Ok(StepOutcome::Done { output: None });
        }
        let Some(old) = live_address(view.as_ref(), params.address)? else {
            return Err(StepError::Coded(Box::new(
                CodedError::new(
                    crate::codes::REFERENCE_MISSING,
                    409,
                    format!("the address {} to move is gone", params.old_ip),
                )
                .with_param("ip", params.old_ip.to_string()),
            )));
        };
        let mut tags = old.meta.tags.clone();
        tags.retain(|tag| tag.as_str() != MOVE_FAILED_TAG);
        let command = IpamCommand::CreateAddress(AddressInput {
            id: Some(params.new_address),
            vrf: Some(params.vrf),
            ip: params.new_ip,
            status: Some(Status::Planned),
            interface: old.interface,
            dns_name: old.dns_name.clone(),
            tags,
            custom: old.meta.custom.clone(),
            description: old.meta.description.clone(),
        });
        let write_as = WriteAs::Requester {
            guard: &self.guard,
            params: &params,
        };
        write(cx, view.as_ref(), &[command], write_as).await?;
        Ok(StepOutcome::Done { output: None })
    }

    async fn compensate(
        &self,
        params: &[u8],
        _output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        let params = MoveStepParams::decode(params)?;
        // ADR 0027: the moving client goes first, before anything is undone.
        super::lease::clear(cx, None).await?;
        let view = view_of(cx).await?;
        let mut commands = Vec::new();
        if live_address(view.as_ref(), params.new_address)?.is_some() {
            commands.push(IpamCommand::Delete {
                object: params.new_address.into(),
                expected: None,
                cascade: false,
            });
        }
        // The old address is removed only by the cleanup, the last step, which nothing
        // undoes: when it is gone now, someone else removed it, and the rollback leaves it
        // so.
        if let Some(tag) = tag_command(view.as_ref(), params.requested, true)? {
            commands.push(tag);
        }
        write(cx, view.as_ref(), &commands, WriteAs::Rollback).await
    }
}

/// `ipam.move.cleanup`: removes the old address, makes the new one active and clears a
/// `move-failed` tag of the requested object. With the `dhcp` role in the process it also
/// releases the old lease, when the moved interface's MAC address still holds it, through
/// the node command `dhcp.lease.release` ([`super::dhcp::release_held`]); the old
/// reservation goes with the old address. A release that fails is logged and left to the
/// lease's expiry: the cleanup never rolls a confirmed move back.
#[derive(Debug, Clone)]
pub struct MoveCleanupStep {
    guard: ScopeGuard,
    dhcp: Option<super::dhcp::DhcpMoves>,
}

/// What the cleanup did beyond IPAM, kept as JSON in the step's output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveCleanupOutput {
    /// Whether the old lease was released.
    #[serde(default)]
    pub released_old_lease: bool,
}

impl MoveCleanupStep {
    /// The cleanup, checking its write with `guard`.
    pub fn new(guard: ScopeGuard) -> Self {
        Self { guard, dhcp: None }
    }

    /// The cleanup that also releases the old lease through the role of `slot`.
    pub fn with_dhcp(guard: ScopeGuard, slot: super::dhcp::DhcpMoves) -> Self {
        Self {
            guard,
            dhcp: Some(slot),
        }
    }

    /// Releases the old lease when the role runs and the interface's MAC holds it.
    async fn release_old(
        &self,
        view: &dyn ReadView,
        params: &MoveStepParams,
        cx: &StepContext,
    ) -> bool {
        let Some(role) = self.dhcp.as_ref().and_then(super::dhcp::DhcpMoves::get) else {
            return false;
        };
        // The old address's VRF, from its row even once deleted (a step run again).
        let old = view
            .get_typed(&ADDRESSES, &params.address)
            .map_err(StepError::from)
            .and_then(|old| Ok((old, super::dhcp::interface_mac(view, params)?)));
        let (vrf, mac) = match old {
            Ok((Some((old, _)), mac)) => (old.vrf, mac),
            Ok((None, _)) => return false,
            Err(error) => {
                tracing::warn!(job = %cx.job, %error, "the old lease of a move was not looked up");
                return false;
            }
        };
        match super::dhcp::release_held(
            role.as_ref(),
            view,
            vrf,
            params.old_ip,
            mac,
            Timestamp::now(),
            "the move to another network is confirmed",
        )
        .await
        {
            Ok(released) => released == super::dhcp::Released::Released,
            Err(error) => {
                tracing::warn!(
                    job = %cx.job,
                    old_ip = %params.old_ip,
                    %error,
                    "the old lease of a move was not released; it expires on its own"
                );
                false
            }
        }
    }
}

#[async_trait::async_trait]
impl StepHandler for MoveCleanupStep {
    fn kind(&self) -> StepKind {
        StepKind::from_static(CLEANUP)
    }

    /// Running it again finds the work done.
    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params = MoveStepParams::decode(params)?;
        Ok(automatic_preview("ipam.move.step.cleanup", &params))
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params = MoveStepParams::decode(params)?;
        let view = view_of(cx).await?;
        let mut commands = Vec::new();
        if live_address(view.as_ref(), params.address)?.is_some() {
            commands.push(IpamCommand::Delete {
                object: params.address.into(),
                expected: None,
                cascade: false,
            });
        }
        if let Some(new) = live_address(view.as_ref(), params.new_address)?
            && new.status == Status::Planned
        {
            commands.push(IpamCommand::UpdateAddress(UpdateAddress {
                id: params.new_address,
                expected: None,
                patch: AddressPatch {
                    status: Some(Status::Active),
                    ..AddressPatch::default()
                },
            }));
        }
        if let Some(tag) = tag_command(view.as_ref(), params.requested, false)? {
            commands.push(tag);
        }
        // The requester's rights are checked on the whole plan before anything happens, the
        // release of the old lease included.
        let write_as = WriteAs::Requester {
            guard: &self.guard,
            params: &params,
        };
        let checked = planned(cx, view.as_ref(), &commands, write_as)?;
        let released_old_lease = self.release_old(view.as_ref(), &params, cx).await;
        if let Some(checked) = &checked {
            stage_planned(cx, checked).await?;
        }
        // ADR 0027: the move is confirmed; the client is no longer moving.
        super::lease::stage_clear(cx, view.as_ref()).await?;
        if self.dhcp.is_none() {
            return Ok(StepOutcome::Done { output: None });
        }
        let output = MoveCleanupOutput { released_old_lease };
        let bytes = serde_json::to_vec(&output)
            .map_err(|error| StepError::InvalidParams(error.to_string()))?;
        Ok(StepOutcome::Done {
            output: Some(bytes.into()),
        })
    }

    /// The last step: nothing runs after it, so nothing undoes it.
    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        _cx: &StepContext,
    ) -> Result<(), StepError> {
        Ok(())
    }
}

/// A manual step of Slice 1: holds the job until a person completes the task (or the
/// step's deadline passes, for the observation). No undo task: a rollback never waits for
/// a person.
#[derive(Debug, Clone)]
pub struct MoveManualStep {
    kind: &'static str,
}

impl MoveManualStep {
    /// The handler of one manual step kind.
    pub const fn new(kind: &'static str) -> Self {
        Self { kind }
    }

    fn task(params: &MoveStepParams) -> ManualTask {
        params.task.clone().unwrap_or_else(|| ManualTask {
            instruction: MessageKey::from_static("ipam.move.task.generic"),
            args: params.args(),
            undo: None,
        })
    }
}

#[async_trait::async_trait]
impl StepHandler for MoveManualStep {
    fn kind(&self) -> StepKind {
        StepKind::from_static(self.kind)
    }

    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params = MoveStepParams::decode(params)?;
        let task = Self::task(&params);
        Ok(StepPreview {
            summary: task.instruction.clone(),
            args: task.args.clone(),
            changes: params.changes(),
            manual: Some(task),
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, params: &[u8], _cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params = MoveStepParams::decode(params)?;
        Ok(StepOutcome::Manual(Self::task(&params)))
    }

    /// Nothing to undo but the moving client (ADR 0027).
    async fn compensate(
        &self,
        _params: &[u8],
        _output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        super::lease::clear(cx, None).await
    }
}

/// `ipam.move.controller`: the L2 change through the network controller. It reads the
/// controller again and refuses (409 `ipam.move.l2_changed`) when the device or its port
/// is no longer as the submit found it, plans the change (read back and diff), runs a dry
/// run and writes; the connector host verifies the write by planning again (CONN-08). The
/// output keeps the diff and the receipt; the compensation undoes the write with the
/// receipt's undo steps, and asks a person when that fails or there are none.
#[derive(Debug, Clone)]
pub struct MoveControllerStep {
    controllers: Arc<Controllers>,
    guard: ScopeGuard,
}

impl MoveControllerStep {
    /// The handler over the controller slot; it writes only while the requester may still
    /// change the moved address and its host (`guard`).
    pub fn new(controllers: Arc<Controllers>, guard: ScopeGuard) -> Self {
        Self { controllers, guard }
    }
}

/// The objects whose rights a move's network steps need: the moved address and its host.
pub(super) fn moved_objects(params: &MoveStepParams) -> Vec<ObjectRef> {
    let mut objects = vec![ObjectRef::from(params.address)];
    objects.extend(params.host.map(ObjectRef::from));
    objects
}

fn changed(plan: &L2StepPlan, what: &str) -> StepError {
    StepError::Coded(Box::new(
        CodedError::new(
            codes::L2_CHANGED,
            409,
            format!(
                "the network changed since the move was submitted: {what}; nothing was written, preview the move again"
            ),
        )
        .with_title("The network changed")
        .with_param("mac", plan.mac.to_string())
        .with_param("what", what.to_owned()),
    ))
}

/// Refuses to write when the device or its port is no longer as the submit found it. A
/// port that has the target profile already, or a device that went offline, is fine.
fn still_as_submitted(plan: &L2StepPlan, state: &ControllerAttachments) -> Result<(), StepError> {
    let client = state.client(plan.mac);
    let device = &plan.attachment.device_name;
    match &plan.change {
        AttachmentChange::SetPortProfile {
            device: switch,
            port,
            profile,
        } => {
            let Some(now) = state.port(switch, *port) else {
                return Err(changed(plan, &format!("port {port} of {device} is gone")));
            };
            if now.profile != plan.attachment.profile && now.profile.as_deref() != Some(profile) {
                return Err(changed(
                    plan,
                    &format!("port {port} of {device} has another port profile"),
                ));
            }
            if let Some(client) = client
                && (client.device != *switch || client.port != Some(*port))
            {
                return Err(changed(plan, "the device is on another port"));
            }
            let others = state.others_on_port(switch, *port, plan.mac);
            if others > 0 {
                return Err(changed(
                    plan,
                    &format!("{others} other devices are on port {port} of {device}"),
                ));
            }
        }
        AttachmentChange::SetClientVlan { network, .. } => {
            if state.network(network).is_none() {
                return Err(changed(plan, "the target network is gone"));
            }
            if client.is_some_and(|c| c.port.is_some()) {
                return Err(changed(plan, "the device is wired now"));
            }
        }
        AttachmentChange::ClearClientVlan { .. } => {}
    }
    Ok(())
}

fn port_error(error: CodedError) -> StepError {
    StepError::Coded(Box::new(error))
}

/// What a controller write whose outcome is unknown left behind, read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// Nothing of the change stands: it never landed, or it was undone just now.
    Clean,
    /// Part of the change may stand, the controller could not be read, or the change
    /// cannot be undone without a receipt: a person decides.
    Unknown,
}

/// Whether a write's error tells that none of it is still underway: a refusal before the
/// write, or an answer after it. After a timeout or a lost connection (`connect.timeout`,
/// `connect.unreachable`, `connect.plugin.*`, any other code) the plugin or the controller
/// may still finish the write, and nothing bounds when: the host only stops waiting, and the
/// plugin protocol asks a plugin to stop at its deadline but cannot make it, nor reach a
/// request the controller already received. A read that shows the old state proves nothing
/// then.
fn definite(code: &str) -> bool {
    matches!(
        code,
        "connect.verify_mismatch"
            | "connect.writes_disabled"
            | "connect.rate_limited"
            | "connect.unauthorized"
            | "connect.forbidden"
            | "connect.not_found"
            | "connect.invalid_settings"
            | "connect.unsupported"
    ) || code.starts_with("connect.guardrail.")
}

/// Whether `undo` is exactly the reverse of `done`: the same paths, before and after
/// swapped.
fn reverses(undo: &[DiffEntry], done: &[DiffEntry]) -> bool {
    undo.len() == done.len()
        && undo
            .iter()
            .zip(done)
            .all(|(u, d)| u.path == d.path && u.before == d.after && u.after == d.before)
}

/// Reads the controller again after a write whose error is [`definite`]; `before` is the
/// diff of the change before the write. The change never landed when the controller shows
/// `before` again. When it shows the change in full (an empty diff) it is undone with the
/// opposite change, but only when the plan of that change is the exact reverse of
/// `before`, judged on the read it was planned from; the connector refuses a plan whose
/// state changed after that read. So a change somebody made after ours is never
/// overwritten. Anything else is [`Settled::Unknown`].
async fn settle(
    port: &dyn crate::vlan::controllers::NetworkControllers,
    plan: &L2StepPlan,
    before: &[DiffEntry],
    user: Option<tenko_core::UserId>,
) -> Settled {
    let Ok(now) = port
        .plan_attachment(plan.connector, &plan.change, user)
        .await
    else {
        return Settled::Unknown;
    };
    if !before.is_empty() && now.diff == before {
        return Settled::Clean;
    }
    let Some(back) = opposite(plan).filter(|_| now.diff.is_empty()) else {
        return Settled::Unknown;
    };
    let Ok(undo) = port.plan_attachment(plan.connector, &back, user).await else {
        return Settled::Unknown;
    };
    if !reverses(&undo.diff, before) {
        return Settled::Unknown;
    }
    match port.apply_attachment(&undo, false, user).await {
        Ok(_) => Settled::Clean,
        Err(error) => {
            tracing::warn!(code = %error.code, detail = %error.detail, "a controller change of a move whose answer was an error could not be undone; a person is asked");
            Settled::Unknown
        }
    }
}

/// The change that puts back what the submit found, when that is known.
// shortcut: a per-client VLAN is not put back without a receipt (the submit does not record
// whether the client had an override before); add the previous override to the plan to undo it.
fn opposite(plan: &L2StepPlan) -> Option<AttachmentChange> {
    match &plan.change {
        AttachmentChange::SetPortProfile { device, port, .. } => plan
            .attachment
            .profile
            .clone()
            .map(|profile| AttachmentChange::SetPortProfile {
                device: device.clone(),
                port: *port,
                profile,
            }),
        AttachmentChange::SetClientVlan { .. } | AttachmentChange::ClearClientVlan { .. } => None,
    }
}

/// The task when a controller write answered with an error and may stand: a person checks
/// the controller and the move goes on, or cancels and puts the value back (the undo task
/// names it).
fn unsure_task(
    base: &BTreeMap<String, String>,
    plan: &L2StepPlan,
    error: &CodedError,
) -> ManualTask {
    let mut args = base.clone();
    args.insert("connector".to_owned(), plan.connector_name.clone());
    args.insert("device".to_owned(), plan.attachment.device_name.clone());
    args.insert("mac".to_owned(), plan.mac.to_string());
    args.insert("code".to_owned(), error.code.to_string());
    let line = plan.diff.first();
    let value = |value: Option<&String>| value.cloned().unwrap_or_else(|| "-".to_owned());
    args.insert(
        "path".to_owned(),
        line.map_or_else(String::new, |line| line.path.clone()),
    );
    args.insert(
        "before".to_owned(),
        value(line.and_then(|line| line.before.as_ref())),
    );
    args.insert(
        "after".to_owned(),
        value(line.and_then(|line| line.after.as_ref())),
    );
    ManualTask {
        instruction: MessageKey::from_static("ipam.move.task.controller_unsure"),
        args,
        undo: Some(MessageKey::from_static("ipam.move.undo.controller_unsure")),
    }
}

#[async_trait::async_trait]
impl StepHandler for MoveControllerStep {
    fn kind(&self) -> StepKind {
        StepKind::from_static(CONTROLLER)
    }

    /// Running it again plans first: a change written before the interruption shows an
    /// empty diff and is not written twice (the rollback then asks a person, because the
    /// receipt of that write is lost).
    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params = MoveStepParams::decode(params)?;
        let mut args = params.args();
        let summary = match &params.l2 {
            Some(plan) => {
                args.insert("connector".to_owned(), plan.connector_name.clone());
                args.insert("device".to_owned(), plan.attachment.device_name.clone());
                args.insert("mac".to_owned(), plan.mac.to_string());
                if let Some(port) = plan.attachment.port {
                    args.insert("port".to_owned(), port.to_string());
                }
                if let Some(ssid) = &plan.attachment.ssid {
                    args.insert("ssid".to_owned(), ssid.clone());
                }
                if let Some(line) = plan.diff.first() {
                    args.insert("path".to_owned(), line.path.clone());
                    if let Some(before) = &line.before {
                        args.insert("before".to_owned(), before.clone());
                    }
                    if let Some(after) = &line.after {
                        args.insert("after".to_owned(), after.clone());
                    }
                }
                match plan.action {
                    MoveL2Action::PortProfile => "ipam.move.step.controller_port",
                    _ => "ipam.move.step.controller_client",
                }
            }
            None => "ipam.move.step.controller_client",
        };
        let mut changes = params.changes();
        if let Some(plan) = &params.l2 {
            changes.push(plan.connector.into());
        }
        Ok(StepPreview {
            summary: MessageKey::from_static(summary),
            args,
            changes,
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params = MoveStepParams::decode(params)?;
        crate::jobs::still_allowed(
            &self.guard,
            params.requester.as_ref(),
            "move",
            &moved_objects(&params),
        )?;
        let params_args = params.args();
        let Some(plan) = params.l2 else {
            return Err(StepError::InvalidParams(
                "the controller step carries no change".to_owned(),
            ));
        };
        let Some(port) = self.controllers.get() else {
            return Err(port_error(CodedError::new(
                crate::vlan::codes::CONTROLLERS_UNAVAILABLE,
                503,
                "the network controllers are not available on this server",
            )));
        };
        let user = cx.request.principal.user();
        let state = port
            .attachments(plan.connector, user)
            .await
            .map_err(port_error)?;
        still_as_submitted(&plan, &state)?;
        let planned = port
            .plan_attachment(plan.connector, &plan.change, user)
            .await
            .map_err(port_error)?;
        let mut output = MoveL2Output {
            connector: plan.connector,
            change: plan.change.clone(),
            diff: planned.diff.clone(),
            warnings: planned.warnings.clone(),
            read_at: planned.read_at,
            unchanged: false,
            unknown_write: false,
            receipt: None,
        };
        if planned.diff.is_empty() {
            // The controller has the change: a person made it, or an earlier attempt of
            // this step wrote it before it was interrupted (its receipt is lost).
            output.unchanged = cx.attempt <= 1;
            output.unknown_write = cx.attempt > 1;
        } else {
            port.apply_attachment(&planned, true, user)
                .await
                .map_err(port_error)?;
            match port.apply_attachment(&planned, false, user).await {
                Ok(receipt) => output.receipt = Some(receipt),
                // The write may have landed although its answer is an error, and the engine
                // does not undo a step that failed with its own error: after a definite
                // answer the step reads the controller again and fails only when nothing of
                // the change stands; after a timeout or a lost connection it cannot know.
                Err(error) => {
                    let settled = if definite(&error.code) {
                        settle(port.as_ref().as_ref(), &plan, &planned.diff, user).await
                    } else {
                        Settled::Unknown
                    };
                    return match settled {
                        Settled::Clean => Err(port_error(error)),
                        Settled::Unknown => Ok(StepOutcome::Manual(unsure_task(
                            &params_args,
                            &plan,
                            &error,
                        ))),
                    };
                }
            }
        }
        let bytes = serde_json::to_vec(&output)
            .map_err(|error| StepError::InvalidParams(error.to_string()))?;
        Ok(StepOutcome::Done {
            output: Some(bytes.into()),
        })
    }

    async fn compensate(
        &self,
        params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        // ADR 0027: the moving client goes before the L2 change is undone, so that the
        // client renews with its normal lease when it is back on its old network.
        super::lease::clear(cx, None).await?;
        let params = MoveStepParams::decode(params)?;
        let args = params.args();
        let plan = params.l2;
        let Some(output) = output else {
            // Cut off while it ran (the step timeout, an interruption): a write may have
            // started and may still land, so no read tells that nothing stands. A person
            // gets the values to put back.
            return match plan {
                Some(plan) => {
                    let mut error = StepError::NotCompensable.to_coded_error();
                    error.detail = "the step was cut off while it wrote to the controller; \
                                    the write may still land"
                        .to_owned();
                    let task = ManualTask {
                        instruction: MessageKey::from_static("ipam.move.undo.controller_unsure"),
                        undo: None,
                        ..unsure_task(&args, &plan, &error)
                    };
                    Err(StepError::LeftBehind {
                        error: Box::new(error),
                        task: Box::new(task),
                    })
                }
                None => Ok(()),
            };
        };
        let output: MoveL2Output = serde_json::from_slice(output)
            .map_err(|error| StepError::InvalidParams(error.to_string()))?;
        if output.unknown_write {
            return Err(StepError::NotCompensable);
        }
        let Some(receipt) = output.receipt.filter(|r| !r.dry_run) else {
            return Ok(());
        };
        if receipt.undo_steps == 0 {
            // The port had no profile on record: nothing tells what to put back.
            return Err(StepError::NotCompensable);
        }
        let Some(port) = self.controllers.get() else {
            return Err(StepError::NotCompensable);
        };
        port.revert_network(&receipt, cx.request.principal.user())
            .await
            .map_err(|error| {
                tracing::warn!(
                    job = %cx.job,
                    code = %error.code,
                    detail = %error.detail,
                    "the L2 change of a move could not be undone; a person is asked"
                );
                StepError::NotCompensable
            })?;
        // ADR 0028: the same bounce or kick after the undo, so that the client takes its old
        // address at once.
        if let Some(plan) = &plan {
            super::nudge::on_rollback(&self.controllers, plan, cx).await;
        }
        Ok(())
    }
}

/// Every step handler of a move job.
pub fn move_step_handlers(guard: &ScopeGuard) -> Vec<Arc<dyn StepHandler>> {
    vec![
        // ADR 0027: the moving client and the wait for the short lease.
        Arc::new(super::lease::MovePrepareStep::default()),
        Arc::new(super::lease::MoveLeaseStep),
        Arc::new(MoveIntentStep::new(guard.clone())),
        Arc::new(MoveCleanupStep::new(guard.clone())),
        Arc::new(super::dhcp::MoveDhcpStep::default()),
        Arc::new(super::dns::MoveDnsStep::manual()),
        Arc::new(MoveManualStep::new(DEVICE)),
        Arc::new(MoveManualStep::new(L2)),
        Arc::new(super::lease::MoveObserveStep::default()),
    ]
}
