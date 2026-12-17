//! Previewing and submitting moves: the plan from the store and the network controllers,
//! one background job per item in one job group, and an idempotency receipt per request
//! key.

// The controllers' port reports `CodedError`s, so the connector authorization returns it too.
#![allow(clippy::result_large_err)]

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tenko_core::{
    AddressId, CodedError, IdempotencyKey, MessageKey, ObjectRef, RequestCtx, Revision,
    audit::Digest,
    codec::{canonical_sha256, to_cbor},
    serde_util::{HexBytes, to_hex},
};
use tenko_jobs::{GroupKey, JobError, JobKind, JobSpec, StepKind, StepSpec};
use tenko_store::{ReadConsistency, ReadViewExt, StoreError, WriteBatch};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    JOB_TIMEOUT_SECS, MOVE_JOB, MoveItem, MoveJob, MovePreview, MoveRequest, MoveStepParams,
    MoveSubmitted, codes as move_codes, l2,
    preview::{Computed, StepPlan, compute, finish},
};
use crate::{
    command::{AddressInput, IpamCommand},
    error::{IpamError, IpamResult, codes},
    scope::ScopeGuard,
    service::IpamService,
    tables::{ADDRESSES, INTERFACES, MOVE_RECEIPTS},
    vlan::controllers::{ControllerInfo, Controllers},
};

/// Authorizes a submit to write through a network controller (the route checks
/// `Execute` on the connector).
pub type AuthorizeController<'a> = &'a (dyn Fn(&ControllerInfo) -> Result<(), CodedError> + Sync);

/// The preview of a move (the dry run, API-09) with the L2 step of every device from the
/// network controllers, at least at `at_least` when given. Writes nothing; the controllers
/// are read once each.
///
/// # Errors
///
/// See [`super::preview()`]. A controller that cannot be read is a warning, not an error.
/// 409 `ipam.move.in_progress` names the open job and the address it moves: a caller that
/// answers someone who may not read that job passes it through [`redact_in_progress`](super::redact_in_progress).
pub async fn preview_move(
    ipam: &IpamService,
    controllers: &Controllers,
    request: &MoveRequest,
    cx: &RequestCtx,
    at_least: Option<Revision>,
    guard: Option<&ScopeGuard>,
) -> IpamResult<MovePreview> {
    let view = ipam.view(at_least).await?;
    let base = compute(view.as_ref(), cx, &ipam.config(), request)?;
    drop(view);
    check_items(guard, cx, &base.target, &base.items)?;
    let plans = l2::plan(
        controllers,
        &base.items,
        &base.target,
        cx,
        nudge_options(&ipam.config(), request),
    )
    .await;
    Ok(finish(base, plans, request)?.preview)
}

/// What the steps of a move will write, checked for the requester before anything is
/// shown or started: each moved address gets a new address in the target, bound to the
/// same interface (so the requester must be allowed to change its host), and the old one
/// is removed. The steps check their writes again with the requester's rights when they
/// run.
fn check_items(
    guard: Option<&ScopeGuard>,
    cx: &RequestCtx,
    target: &super::MoveTarget,
    items: &[MoveItem],
) -> IpamResult<()> {
    let Some(guard) = guard else {
        return Ok(());
    };
    let mut commands = Vec::with_capacity(items.len() * 2);
    for item in items {
        commands.push(IpamCommand::CreateAddress(AddressInput {
            id: None,
            vrf: Some(target.vrf),
            ip: item.new_ip,
            status: None,
            interface: item.interface,
            dns_name: None,
            tags: std::collections::BTreeSet::new(),
            custom: std::collections::BTreeMap::new(),
            description: None,
        }));
        commands.push(IpamCommand::Delete {
            object: item.object,
            expected: None,
            cascade: false,
        });
    }
    Ok(guard.precheck(&cx.principal, &commands)?)
}

/// Submits a move: computes the plan again from a fresh view and fresh controller reads,
/// refuses a plan other than the confirmed preview (`expect_fingerprint`, 409
/// `ipam.move.plan_changed`) and unacknowledged warnings, asks `authorize` for every
/// controller an automatic L2 step writes through, and starts one job per item in one job
/// group. A repeated idempotency key returns the first answer with `replayed: true`;
/// another request under the same key is 422 `ipam.idempotency_mismatch`.
///
/// # Errors
///
/// The errors of the preview, 409 `ipam.move.plan_changed`, 409
/// `ipam.plan.unacknowledged`, the refusal of `authorize`, 503 `ipam.move.no_engine`
/// without the job engine, and the engine's errors; 409 `ipam.move.in_progress` as for
/// [`preview_move`].
#[allow(clippy::too_many_lines)] // One pass from the request to the jobs and the receipt.
pub async fn submit_move(
    ipam: &IpamService,
    controllers: &Controllers,
    request: &MoveRequest,
    cx: &RequestCtx,
    authorize: AuthorizeController<'_>,
    guard: Option<&ScopeGuard>,
) -> IpamResult<MoveSubmitted> {
    let fingerprint = Digest(canonical_sha256(request)?);
    let key = cx
        .idempotency
        .as_ref()
        .map(|key| (cx.principal.subject(), key.as_str().to_owned()));
    if let Some(key) = &key
        && let Some(receipt) = ipam.move_receipt(key).await?
    {
        return replay(receipt, fingerprint);
    }
    let view = ipam.store().read(ReadConsistency::Linearizable).await?;
    let base = compute(view.as_ref(), cx, &ipam.config(), request)?;
    let mut fences = fences(view.as_ref(), cx, &base.items)?;
    drop(view);
    check_items(guard, cx, &base.target, &base.items)?;
    let plans = l2::plan(
        controllers,
        &base.items,
        &base.target,
        cx,
        nudge_options(&ipam.config(), request),
    )
    .await;
    let Computed {
        preview,
        steps,
        leases,
    } = finish(base, plans, request)?;
    if let Some(expected) = &request.expect_fingerprint
        && *expected != preview.fingerprint
    {
        return Err(IpamError::new(
            move_codes::PLAN_CHANGED,
            409,
            "the move would now do something else than the confirmed preview; preview it again",
        )
        .titled("The move changed")
        .param("fingerprint", &preview.fingerprint));
    }
    if !preview.unacknowledged.is_empty() {
        return Err(IpamError::new(
            codes::PLAN_UNACKNOWLEDGED,
            409,
            format!(
                "the move needs an acknowledgment of: {}",
                preview.unacknowledged.join(", ")
            ),
        )
        .titled("Warnings need an acknowledgment")
        .param("codes", preview.unacknowledged.join(",")));
    }
    let mut checked = std::collections::BTreeSet::new();
    for item in &preview.items {
        if item.l2.automatic()
            && let Some(connector) = &item.l2.connector
            && checked.insert(connector.id)
        {
            authorize(connector).map_err(IpamError::from_coded_error)?;
        }
    }
    let group = group_name(cx);
    let group_key = GroupKey::new(group.clone())?;
    let mut jobs = Vec::with_capacity(preview.items.len());
    for (index, ((item, plans), lease)) in preview.items.iter().zip(&steps).zip(&leases).enumerate()
    {
        let spec = job_spec(
            &preview,
            item,
            plans,
            lease.as_ref(),
            &group,
            &group_key,
            cx,
            index,
        )?;
        let fence = std::mem::replace(&mut fences[index], WriteBatch::for_request(cx));
        let job_id = match ipam.jobs().submit_with(spec, cx, fence.into()).await {
            Ok(id) => id,
            Err(JobError::Store(StoreError::PreconditionFailed(_))) => {
                return Err(lost_race(ipam, item, &group_key).await);
            }
            Err(error) => return Err(error.into()),
        };
        jobs.push(MoveJob {
            object: item.object,
            job_id,
        });
    }
    let submitted = MoveSubmitted {
        group,
        jobs,
        items: preview.items,
        timeout_secs: preview.timeout_secs,
        parallelism: preview.parallelism,
        warnings: preview.warnings,
        replayed: false,
    };
    if let Some(key) = key {
        let receipt = MoveReceipt {
            fingerprint,
            submitted: submitted.clone(),
        };
        let mut batch = WriteBatch::for_request(cx);
        batch.idempotency = None;
        batch.expect_typed(&MOVE_RECEIPTS, &key, None);
        batch.put_typed(&MOVE_RECEIPTS, &key, &receipt)?;
        match ipam.store().propose(batch).await {
            Ok(_) => {}
            Err(StoreError::PreconditionFailed(_)) => {
                // A concurrent request with the same key finished first; its jobs are
                // the same ones (the engine deduplicates by the derived keys).
                if let Some(receipt) = ipam.move_receipt(&key).await? {
                    return replay(receipt, fingerprint);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(submitted)
}

/// The fence of each item's job: its address row, and its interface row unless an earlier
/// item of the move has it, expected at the revision `view` read and written again
/// unchanged in the batch of the job. Every move job writes them, so of two submits that
/// both found no open move of the address or the interface only the first job commits.
fn fences(
    view: &dyn tenko_store::ReadView,
    cx: &RequestCtx,
    items: &[MoveItem],
) -> IpamResult<Vec<WriteBatch>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let mut batch = WriteBatch::for_request(cx);
        let address = AddressId::from(item.object.id);
        if let Some((row, revision)) = view.get_typed(&ADDRESSES, &address)? {
            batch.expect_typed(&ADDRESSES, &address, Some(revision));
            batch.put_typed(&ADDRESSES, &address, &row)?;
        }
        if let Some(interface) = item.interface
            && seen.insert(interface)
            && let Some((row, revision)) = view.get_typed(&INTERFACES, &interface)?
        {
            batch.expect_typed(&INTERFACES, &interface, Some(revision));
            batch.put_typed(&INTERFACES, &interface, &row)?;
        }
        out.push(batch);
    }
    Ok(out)
}

/// Why the job of `item` lost on its fence: a move submitted meanwhile (409
/// `ipam.move.in_progress` naming it; never a job of the request's own group `own`), else a
/// change of the address or the interface since the plan (409 `ipam.move.plan_changed`).
async fn lost_race(ipam: &IpamService, item: &MoveItem, own: &GroupKey) -> IpamError {
    let changed = || {
        IpamError::new(
            move_codes::PLAN_CHANGED,
            409,
            "the address or its interface changed while the move was submitted; preview it again",
        )
        .titled("The move changed")
    };
    let Ok(view) = ipam.store().read(ReadConsistency::Linearizable).await else {
        return changed();
    };
    let Ok(open) = super::preview::open_moves(view.as_ref(), Some(own)) else {
        return changed();
    };
    match super::preview::open_move(&open, AddressId::from(item.object.id), item.interface) {
        Some((job, ip)) => {
            super::preview::in_progress(item.requested, ip.unwrap_or(item.old_ip), job)
        }
        None => changed(),
    }
}

/// The nudges of a move: the request's switch and `[dhcp.moves]` (ADR 0028).
fn nudge_options(config: &crate::service::IpamConfig, request: &MoveRequest) -> l2::NudgeOptions {
    l2::NudgeOptions {
        enabled: request.nudge,
        down_secs: config.moves.bounce_down_secs,
        reappear_secs: config.moves.reappear_secs,
    }
}

/// The stored answer of a move submitted with an idempotency key (API-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MoveReceipt {
    /// SHA-256 over the canonical CBOR of the request.
    pub fingerprint: Digest,
    /// The first answer.
    pub submitted: MoveSubmitted,
}

impl IpamService {
    /// The preview of a move (the dry run, API-09), at least at `at_least` when given,
    /// without network controllers: every L2 step is left to a person. The routes use
    /// [`preview_move`].
    ///
    /// # Errors
    ///
    /// See [`super::preview()`].
    pub async fn move_preview(
        &self,
        request: &MoveRequest,
        cx: &RequestCtx,
        at_least: Option<Revision>,
    ) -> IpamResult<MovePreview> {
        preview_move(self, &Controllers::default(), request, cx, at_least, None).await
    }

    /// Submits a move without network controllers, like [`submit_move`]: every L2 step
    /// is left to a person.
    ///
    /// # Errors
    ///
    /// See [`submit_move`].
    pub async fn move_submit(
        &self,
        request: &MoveRequest,
        cx: &RequestCtx,
    ) -> IpamResult<MoveSubmitted> {
        submit_move(
            self,
            &Controllers::default(),
            request,
            cx,
            &|_| Ok(()),
            None,
        )
        .await
    }

    async fn move_receipt(&self, key: &(String, String)) -> IpamResult<Option<MoveReceipt>> {
        let view = self.store().read(ReadConsistency::Local).await?;
        Ok(view
            .get_typed(&MOVE_RECEIPTS, key)?
            .map(|(receipt, _)| receipt))
    }
}

fn replay(receipt: MoveReceipt, fingerprint: Digest) -> IpamResult<MoveSubmitted> {
    if receipt.fingerprint != fingerprint {
        return Err(IpamError::new(
            codes::IDEMPOTENCY_MISMATCH,
            422,
            "the idempotency key was used before for a different move",
        )
        .titled("Idempotency key reused"));
    }
    let mut submitted = receipt.submitted;
    submitted.replayed = true;
    Ok(submitted)
}

/// The group of a move: derived from the idempotency key when there is one, so a retried
/// request lands in the same group.
pub(super) fn group_name(cx: &RequestCtx) -> String {
    let id = match &cx.idempotency {
        Some(key) => {
            let mut hasher = Sha256::new();
            hasher.update(cx.principal.subject().as_bytes());
            hasher.update([0]);
            hasher.update(key.as_str().as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&digest[..16]);
            Uuid::from_bytes(bytes)
        }
        None => Uuid::now_v7(),
    };
    format!("{MOVE_JOB}.{}", id.simple())
}

/// The job of one item.
#[allow(clippy::too_many_arguments)] // The item, its plans and the move's context.
fn job_spec(
    preview: &MovePreview,
    item: &MoveItem,
    plans: &[StepPlan],
    lease: Option<&super::lease::LeasePlan>,
    group: &str,
    group_key: &GroupKey,
    cx: &RequestCtx,
    index: usize,
) -> IpamResult<JobSpec> {
    let base = MoveStepParams {
        group: group.to_owned(),
        requested: item.requested,
        address: item.object.id.into(),
        new_address: item.new_address,
        old_ip: item.old_ip,
        new_ip: item.new_ip,
        vrf: preview.target.vrf,
        prefix: preview.target.prefix,
        cidr: preview.target.cidr,
        vlan: preview.target.vlan,
        vid: preview.target.vid,
        host: item.host,
        interface: item.interface,
        dns_name: item.dns.as_ref().map(|dns| dns.name.clone()),
        task: None,
        l2: None,
        dns: None,
        dhcp: None,
        lease: lease.cloned(),
        requester: crate::scope::Requester::of(&cx.principal),
    };
    let mut steps = Vec::with_capacity(plans.len());
    for plan in plans {
        let params = MoveStepParams {
            task: plan.task.clone(),
            l2: plan.l2.clone(),
            dns: plan.dns.clone(),
            dhcp: plan.dhcp.clone(),
            ..base.clone()
        };
        steps.push(StepSpec {
            kind: StepKind::new(plan.step_kind)?,
            params: HexBytes(to_cbor(&params)?.to_vec()),
            timeout: plan.timeout,
        });
    }
    let mut targets = vec![item.object, ObjectRef::from(item.new_address)];
    if let Some(host) = item.host {
        targets.push(host.into());
    }
    targets.push(preview.target.prefix.into());
    if item.l2.automatic()
        && let Some(connector) = item.l2.connector_id()
    {
        targets.push(connector.into());
    }
    let idempotency = match &cx.idempotency {
        Some(key) => {
            let mut hasher = Sha256::new();
            hasher.update(key.as_str().as_bytes());
            let digest = hasher.finalize();
            Some(IdempotencyKey::new(format!(
                "{MOVE_JOB}.{}.{index}",
                to_hex(&digest[..16])
            ))?)
        }
        None => None,
    };
    Ok(JobSpec {
        kind: JobKind::from_static(MOVE_JOB),
        title: MessageKey::from_static("ipam.move.title"),
        targets,
        steps,
        timeout: Duration::from_secs(JOB_TIMEOUT_SECS),
        group: Some(group_key.clone()),
        group_limit: Some(preview.parallelism),
        idempotency,
        node: None,
    })
}
