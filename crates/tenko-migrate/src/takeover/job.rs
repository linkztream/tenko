//! The takeover job, one per scope (WP14.2 design note section 2.3): its spec and its step
//! handlers.
//!
//! | Step | Kind | Does | Compensation |
//! |---|---|---|---|
//! | 1 | [`CHECK`] | the check ([`CheckFn`]), returns [`Checked`] | restores every image of the job and marks its takeover record `rolled_back` |
//! | 2 | [`PUSH`] | waits for a push of each window mirror after the start, with the bound configuration | none |
//! | 3 | [`ADOPT`] | waits as step 2 for the pushes with the bound configuration, then [`images::adopt_pass`] from them; returns [`Adopted`] | none: step 1's restores |
//! | 4 | [`TAKEOVER_SILENCE`] | waits; only the silence call ([`super::silence`]) completes it | none |
//!
//! The restore is step 1's compensation, not step 3's: the engine compensates a finished
//! step on every rollback, but not a step that failed with its own error, and step 3 writes
//! its chunks itself. Each chunk of step 3 expects the job record's revision read when the
//! step started, so a chunk proposed after a cancel or a timeout fails instead of landing
//! after the restore read the images; a chunk refused so after a cancel ends the step as
//! canceled.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_core::{
    ApiTokenId, Coded, CodedError, DelegationId, MessageKey, MirrorId, NodeId, ObjectRef, PrefixId,
    Timestamp,
    codec::{from_cbor, to_cbor},
    dns::{DnsName, tables::ZONES},
    migrate::{
        SkippedItem, Snapshot, TakeoverCounts, WAIT_SECS, codes,
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS},
    },
    serde_util::HexBytes,
};
use tenko_jobs::{
    JobKind, JobSpec, ManualTask, StepContext, StepError, StepHandler, StepKind, StepOutcome,
    StepPreview, StepSpec, TAKEOVER_SILENCE, tables::JOBS,
};
use tenko_net::reverse::ptr_name;
use tenko_store::{ReadConsistency, ReadView, ReadViewExt as _, Store};

use super::{
    check::{self, CheckInput, Checked},
    images::{self, Writer},
};
use crate::mirror::{MirrorService, service::NewestLeases};

/// The job kind of a scope's takeover.
pub use tenko_core::migrate::jobs::TAKEOVER as TAKEOVER_JOB;

/// Step 1: the check.
pub const CHECK: StepKind = StepKind::from_static("migrate.takeover.check");
/// Step 2: the push after the start.
pub const PUSH: StepKind = StepKind::from_static("migrate.takeover.push");
/// Step 3: the adoption.
pub const ADOPT: StepKind = StepKind::from_static("migrate.takeover.adopt");

/// The timeout of step 3. A first value; package M measures a /16.
pub const ADOPT_SECS: u64 = 600;

/// The label of the job and of its steps (`jobs.title.<kind>`).
const TITLE: &str = "jobs.title.migrate.takeover";

/// The parameters of every step of a scope's takeover job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// The takeover run.
    pub run: DelegationId,
    /// The mirror whose scope is taken over.
    pub mirror: MirrorId,
    /// The scope, by network.
    pub scope: IpNet,
    /// The sequence of each window mirror's newest push at the start: step 2 waits for a
    /// later one.
    pub starts: BTreeMap<MirrorId, u64>,
}

/// The newest push of a mirror held on this node, by the mirror's token
/// ([`MirrorService::newest`](crate::mirror::MirrorService::newest)).
pub type NewestFn = Arc<dyn Fn(MirrorId, ApiTokenId) -> Option<Arc<NewestLeases>> + Send + Sync>;

/// Step 1's check of a scope's takeover ([`check_with`] in the server).
pub type CheckFn = Arc<
    dyn Fn(Params) -> Pin<Box<dyn Future<Output = Result<Checked, StepError>> + Send>>
        + Send
        + Sync,
>;

/// When the DHCP role last dropped a trusted relayed packet for a switched-off scope, by
/// relay entry and link ([`CheckInput::relay_seen`]).
pub type RelaySeen = Arc<dyn Fn(IpNet, IpNet) -> Option<Timestamp> + Send + Sync>;

/// [`check::check`] as step 1 runs it: under the node's one read of a stored snapshot, in a
/// view read after it, off the runtime's threads (a /16's PTR placement is CPU work).
pub fn check_with(
    service: Arc<MirrorService>,
    store: Arc<dyn Store>,
    relay_seen: RelaySeen,
    decline_hold_secs: u32,
    node: NodeId,
) -> CheckFn {
    Arc::new(move |params: Params| {
        let (service, store, relay_seen) = (
            Arc::clone(&service),
            Arc::clone(&store),
            Arc::clone(&relay_seen),
        );
        Box::pin(async move {
            let reading = service
                .reading()
                .await
                .map_err(|error| StepError::coded(&error))?;
            let view = store.read(ReadConsistency::Linearizable).await?;
            images::off(move || {
                // The permit goes with the decode: a dropped step does not end the read early.
                let _reading = reading;
                let gone = || invalid(&format!("run {} or its plan is gone", params.run));
                let (run, _) = view.get_typed(&RUNS, &params.run)?.ok_or_else(gone)?;
                let (plan, _) = view.get_typed(&RUN_PLANS, &params.run)?.ok_or_else(gone)?;
                let input = CheckInput {
                    service: &service,
                    run: &run,
                    plan: &plan,
                    mirror: params.mirror,
                    scope: params.scope,
                    relay_seen: relay_seen.as_ref(),
                    decline_hold_secs,
                    node,
                };
                check::check(view.as_ref(), &input)
                    .map_err(|error| StepError::Coded(Box::new(error)))
            })
            .await
        })
    })
}

fn invalid(error: &dyn std::fmt::Display) -> StepError {
    StepError::InvalidParams(error.to_string())
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StepError> {
    from_cbor(bytes).map_err(|error| invalid(&error))
}

/// The spec of the takeover job of `params.scope`, Tenko's scope `prefix`, with the silence
/// step's budget `silence`. Its targets are the scope and every zone it can write: the
/// run's domain zone and each reverse zone at, above or below the scope's reverse name, so
/// step 1 can refuse a zone it needs outside them.
///
/// # Errors
///
/// `migrate.run.not_found` for a run without its plan; the store's error.
#[allow(
    clippy::result_large_err,
    reason = "the start route answers the coded error as it is"
)]
pub fn spec(
    view: &dyn ReadView,
    params: &Params,
    prefix: PrefixId,
    silence: Duration,
) -> Result<JobSpec, CodedError> {
    let store = |error: tenko_store::StoreError| error.to_coded_error();
    let (plan, _) = view
        .get_typed(&RUN_PLANS, &params.run)
        .map_err(store)?
        .ok_or_else(|| {
            CodedError::new(
                codes::RUN_NOT_FOUND,
                404,
                format!("run {} has no plan", params.run),
            )
        })?;
    let reverse = reverse_zone(params.scope);
    let mut targets = vec![ObjectRef::from(prefix)];
    for (id, zone, _) in view
        .scan_typed(&ZONES, tenko_store::KeyRange::all(), usize::MAX, false)
        .map_err(store)?
    {
        let near = reverse.as_ref().is_some_and(|reverse| {
            reverse.is_subdomain_of(&zone.name) || zone.name.is_subdomain_of(reverse)
        });
        if (zone.name == plan.domain && !zone.name.is_root()) || near {
            targets.push(ObjectRef::from(id));
        }
    }
    let encoded = HexBytes(
        to_cbor(params)
            .map_err(|error| error.to_coded_error())?
            .to_vec(),
    );
    let step = |kind: StepKind, secs: Option<u64>| StepSpec {
        kind,
        params: encoded.clone(),
        timeout: secs.map(Duration::from_secs),
    };
    Ok(JobSpec {
        kind: JobKind::from_static(TAKEOVER_JOB),
        title: MessageKey::from_static(TITLE),
        targets,
        steps: vec![
            step(CHECK, None),
            step(PUSH, Some(u64::from(WAIT_SECS))),
            step(ADOPT, Some(ADOPT_SECS)),
            step(TAKEOVER_SILENCE, None),
        ],
        timeout: Duration::from_secs(u64::from(WAIT_SECS) + ADOPT_SECS) + silence,
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    })
}

/// The reverse zone name of the whole octets of `scope` (`2.0.192.in-addr.arpa` for a /24 or
/// a /26 in it): its network's PTR name without the labels of the host octets; none for IPv6
/// (no IPv6 scope is taken over).
fn reverse_zone(scope: IpNet) -> Option<DnsName> {
    let IpNet::V4(net) = scope else {
        return None;
    };
    let hosts = 4 - usize::from(net.prefix_len() / 8);
    let name = ptr_name(net.network().into());
    DnsName::new(name.splitn(hosts + 1, '.').last()?).ok()
}

/// The newest push held on this node of each of `mirrors`, in their order, when each carries the
/// configuration `run`'s window bound for its mirror and is newer than the job's start
/// (`starts`); none while one is missing (the one source of a takeover's leases, design
/// note section 2.2.2).
fn bound(
    view: &dyn ReadView,
    newest: &NewestFn,
    (run, starts): (DelegationId, &BTreeMap<MirrorId, u64>),
    mirrors: &[MirrorId],
) -> Result<Option<Vec<Arc<NewestLeases>>>, StepError> {
    let (run, _) = view
        .get_typed(&RUNS, &run)?
        .ok_or_else(|| invalid(&format!("run {run} is gone")))?;
    let window = run.window.map(|window| window.mirrors).unwrap_or_default();
    let mut held = Vec::new();
    for mirror in mirrors {
        let (row, _) = view
            .get_typed(&MIRRORS, mirror)?
            .ok_or_else(|| invalid(&format!("mirror {mirror} is gone")))?;
        let hash = window.iter().find(|bound| bound.mirror == *mirror);
        match newest(*mirror, row.token) {
            Some(push)
                if hash.is_some_and(|bound| bound.hash.0 == push.hash)
                    && push.sequence > starts.get(mirror).copied().unwrap_or(0) =>
            {
                held.push(push);
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(held))
}

/// The pushes step 3 adopts from: [`bound`]'s, each in its mirror's stored snapshot, whose
/// leases are never read; none while a push is missing.
///
/// # Errors
///
/// A run, mirror or snapshot that is gone; the store's error.
pub fn final_pushes(
    view: &dyn ReadView,
    newest: &NewestFn,
    run: (DelegationId, &BTreeMap<MirrorId, u64>),
    mirrors: &[MirrorId],
) -> Result<Option<Vec<Snapshot>>, StepError> {
    let Some(held) = bound(view, newest, run, mirrors)? else {
        return Ok(None);
    };
    snapshots(view, mirrors, held).map(Some)
}

/// `held`, the pushes of `mirrors` in their order, each in its mirror's stored snapshot,
/// whose leases are never read.
///
/// # Errors
///
/// A snapshot that is gone; the store's error.
pub fn snapshots(
    view: &dyn ReadView,
    mirrors: &[MirrorId],
    held: Vec<Arc<NewestLeases>>,
) -> Result<Vec<Snapshot>, StepError> {
    let mut pushes = Vec::with_capacity(held.len());
    for (mirror, newest) in mirrors.iter().zip(held) {
        let (mut push, _) = view
            .get_typed(&SNAPSHOTS, mirror)?
            .ok_or_else(|| invalid(&format!("the snapshot of mirror {mirror} is gone")))?;
        push.sequence = newest.sequence;
        push.received = newest.received;
        push.envelope.sequence = newest.sequence;
        push.envelope.taken_at = newest.taken_at;
        push.envelope.dhcp.leases.clone_from(&newest.leases);
        pushes.push(push);
    }
    Ok(pushes)
}

/// What step 3 adopted, its output: the notice keeps the counts and sequences in the
/// takeover row; the commit's delta refuses a skipped item step 3 did not skip, but for the one
/// that the silence call's table excepts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adopted {
    /// The counts of the pass.
    pub counts: TakeoverCounts,
    /// The sequence of each window mirror's push it adopted from.
    pub sequences: BTreeMap<MirrorId, u64>,
    /// The items step 3 skipped (a lease's address, a name, a PTR owner): bounded by the
    /// leases of the window mirrors' snapshots ([`tenko_core::ir::mirror::MAX_LEASES`] each).
    pub skipped: BTreeSet<String>,
    /// Per skip code, the ascending positions in `skipped` of the items skipped with it; none
    /// in an output written before the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causes: Option<BTreeMap<String, Vec<u32>>>,
}

/// `items` as step 3's output keeps them: each item once, in order, and per code the
/// positions in that order of the items skipped with it (an item of two codes under both).
pub fn skipped_with_causes(
    items: &[SkippedItem],
) -> (BTreeSet<String>, BTreeMap<String, Vec<u32>>) {
    let skipped: BTreeSet<String> = items.iter().map(|item| item.item.clone()).collect();
    let order: Vec<&String> = skipped.iter().collect();
    let mut causes: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for item in items {
        if let Ok(at) = order.binary_search(&&item.item) {
            // At most twice `MAX_LEASES` items: far below `u32::MAX`.
            let at = u32::try_from(at).unwrap_or(u32::MAX);
            causes.entry(item.code.clone()).or_default().push(at);
        }
    }
    for positions in causes.values_mut() {
        positions.sort_unstable();
        positions.dedup();
    }
    (skipped, causes)
}

/// What the takeover job's steps share.
pub struct TakeoverSteps {
    /// What writes the chunks.
    pub writer: Writer,
    /// The pushes held on this node.
    pub newest: NewestFn,
    /// Step 1's check.
    pub check: CheckFn,
    /// How often steps 2 and 3 look for the pushes.
    pub poll: Duration,
}

impl TakeoverSteps {
    /// The handlers of the four steps, to register with the engine.
    pub fn handlers(self: &Arc<Self>) -> Vec<Arc<dyn StepHandler>> {
        [CHECK, PUSH, ADOPT, TAKEOVER_SILENCE]
            .into_iter()
            .map(|kind| {
                Arc::new(Step {
                    steps: Arc::clone(self),
                    kind,
                }) as Arc<dyn StepHandler>
            })
            .collect()
    }
}

/// [`Checked`] as step 1 of `job` returned it; the engine's cancel once the job is
/// canceled, so a wait ends at once and no chunk is fenced by a canceled record.
fn checked(view: &dyn ReadView, cx: &StepContext) -> Result<Checked, StepError> {
    let (job, _) = view
        .get_typed(&JOBS, &cx.job)?
        .ok_or_else(|| invalid(&format!("job {} is gone", cx.job)))?;
    if job.cancel_requested.is_some() {
        return Err(StepError::Coded(Box::new(tenko_jobs::machine::canceled())));
    }
    let output = job.steps.first().and_then(|step| step.output.as_ref());
    decode(&output.ok_or_else(|| invalid(&"step 1 returned nothing"))?.0)
}

struct Step {
    steps: Arc<TakeoverSteps>,
    kind: StepKind,
}

impl Step {
    async fn check(&self, params: Params, cx: &StepContext) -> Result<StepOutcome, StepError> {
        let checked = (self.steps.check)(params).await?;
        let view = cx.store.read(ReadConsistency::Local).await?;
        let (job, _) = view
            .get_typed(&JOBS, &cx.job)?
            .ok_or_else(|| invalid(&format!("job {} is gone", cx.job)))?;
        let zones = (checked.forward.iter().map(|(zone, ..)| zone)).chain(checked.reverse.keys());
        for zone in zones {
            if !job.spec.targets.contains(&ObjectRef::from(*zone)) {
                return Err(StepError::Coded(Box::new(
                    CodedError::new(
                        codes::TAKEOVER_ZONE,
                        409,
                        format!("zone {zone} is not a target of the job"),
                    )
                    .with_param("zone", zone.to_string())
                    .with_param("reason", "target"),
                )));
            }
        }
        let output = to_cbor(&checked).map_err(|error| invalid(&error))?;
        Ok(StepOutcome::Done {
            output: Some(output),
        })
    }

    async fn push(&self, params: &Params, cx: &StepContext) -> Result<StepOutcome, StepError> {
        loop {
            let view = cx.store.read(ReadConsistency::Linearizable).await?;
            let checked = checked(view.as_ref(), cx)?;
            let run = (params.run, &params.starts);
            if bound(view.as_ref(), &self.steps.newest, run, &checked.mirrors)?.is_some() {
                return Ok(StepOutcome::Done { output: None });
            }
            // The step's timeout (`WAIT_SECS`) bounds the wait.
            tokio::time::sleep(self.steps.poll).await;
        }
    }

    async fn adopt(&self, params: &Params, cx: &StepContext) -> Result<StepOutcome, StepError> {
        let (view, checked, pushes) = loop {
            let view = cx.store.read(ReadConsistency::Linearizable).await?;
            let checked = checked(view.as_ref(), cx)?;
            let newest = &self.steps.newest;
            let run = (params.run, &params.starts);
            if let Some(pushes) = final_pushes(view.as_ref(), newest, run, &checked.mirrors)? {
                break (view, checked, pushes);
            }
            // As step 2: after a restart this node holds no push until the next one; the
            // step's timeout (`ADOPT_SECS`) bounds the wait.
            tokio::time::sleep(self.steps.poll).await;
        };
        let fence = [(cx.job, images::job_revision(view.as_ref(), cx.job)?)];
        drop(view);
        let writer = &self.steps.writer;
        let request = cx.request.clone().at(writer.clock.now());
        let deadline = cx.deadline.unwrap_or(request.now);
        let sequences = (pushes.iter())
            .map(|push| (push.mirror, push.sequence))
            .collect();
        let pass = images::adopt_pass(
            writer,
            (&request, Some(cx)),
            (cx.job, params.run),
            &checked,
            pushes,
            (&fence, deadline),
        )
        .await;
        let error = match pass {
            Ok(pass) => {
                let (skipped, causes) = skipped_with_causes(&pass.skipped);
                let output = Adopted {
                    counts: pass.counts,
                    sequences,
                    skipped,
                    causes: Some(causes),
                };
                let output = to_cbor(&output).map_err(|error| invalid(&error))?;
                return Ok(StepOutcome::Done {
                    output: Some(output),
                });
            }
            Err(error) => error,
        };
        // A cancel writes the job record, so the chunk after it fails on the record's
        // version: the step then ends as the engine's cancel, and the job as canceled.
        let view = cx.store.read(ReadConsistency::Linearizable).await?;
        let (job, _) = view
            .get_typed(&JOBS, &cx.job)?
            .ok_or_else(|| invalid(&format!("job {} is gone", cx.job)))?;
        Err(match job.cancel_requested {
            Some(_) => StepError::Coded(Box::new(tenko_jobs::machine::canceled())),
            None => error,
        })
    }
}

#[async_trait::async_trait]
impl StepHandler for Step {
    fn kind(&self) -> StepKind {
        self.kind.clone()
    }

    fn idempotent(&self) -> bool {
        // The check only reads, the wait waits again, the adoption plans again from the
        // newest push and finds its own rows by their images.
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params: Params = decode(params)?;
        Ok(StepPreview {
            summary: MessageKey::from_static(TITLE),
            args: BTreeMap::from([("scope".to_owned(), params.scope.to_string())]),
            changes: Vec::new(),
            manual: None,
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params: Params = decode(params)?;
        if self.kind == CHECK {
            self.check(params, cx).await
        } else if self.kind == PUSH {
            self.push(&params, cx).await
        } else if self.kind == ADOPT {
            self.adopt(&params, cx).await
        } else {
            Ok(StepOutcome::Manual(ManualTask {
                instruction: MessageKey::from_static(TITLE),
                args: BTreeMap::from([("scope".to_owned(), params.scope.to_string())]),
                undo: None,
            }))
        }
    }

    async fn compensate(
        &self,
        params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        // Without an output step 1 did not finish, and no step after it wrote anything.
        let (true, Some(output)) = (self.kind == CHECK, output) else {
            return Ok(());
        };
        let (checked, params): (Checked, Params) = (decode(output)?, decode(params)?);
        let writer = &self.steps.writer;
        let request = cx.request.clone().at(writer.clock.now());
        let deadline = cx.deadline.unwrap_or(request.now);
        let (scope, mirrors) = (checked.scope, &checked.mirrors);
        let job = (cx.job, Some(params.run));
        images::restore_job(writer, &request, job, scope, mirrors, deadline).await
    }
}
