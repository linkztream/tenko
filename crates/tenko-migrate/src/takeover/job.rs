//! The takeover job, one per scope (WP14.2 design note section 2.3): its spec and its step
//! handlers.
//!
//! | Step | Kind | Does | Compensation |
//! |---|---|---|---|
//! | 1 | [`CHECK`] | the check ([`CheckFn`]), returns [`Checked`] | restores every image of the job and marks its takeover record `rolled_back` |
//! | 2 | [`PUSH`] | waits for a push of each window mirror after the start, with the bound configuration | none |
//! | 3 | [`ADOPT`] | [`images::adopt_pass`] from the newest pushes | none: step 1's restores |
//! | 4 | [`TAKEOVER_SILENCE`] | waits; only the silence route completes it | none |
//!
//! The restore is step 1's compensation, not step 3's: the engine compensates a finished
//! step on every rollback, but not a step that failed with its own error, and step 3 writes
//! its chunks itself. Each chunk of step 3 expects the job record's revision read when the
//! step started, so a chunk proposed after a cancel or a timeout fails instead of landing
//! after the restore read the images.

use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc, time::Duration};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_core::{
    ApiTokenId, Coded, CodedError, DelegationId, MessageKey, MirrorId, NodeId, ObjectRef, PrefixId,
    Timestamp,
    codec::{from_cbor, to_cbor},
    dns::{DnsName, tables::ZONES},
    migrate::{
        Snapshot, WAIT_SECS, codes,
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS},
    },
    serde_util::HexBytes,
};
use tenko_jobs::{
    Clock, JobKind, JobSpec, ManualTask, StepContext, StepError, StepHandler, StepKind,
    StepOutcome, StepPreview, StepSpec, TAKEOVER_SILENCE, tables::JOBS,
};
use tenko_store::{ReadConsistency, ReadView, ReadViewExt as _, Store};

use super::{
    check::{self, CheckInput, Checked},
    images::{self, Writer},
};
use crate::mirror::{MirrorService, service::NewestLeases};

/// The job kind of a scope's takeover.
pub const TAKEOVER_JOB: &str = "migrate.takeover";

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
            // The permit borrows the service, so it stays here while the blocking check runs.
            let _reading = service
                .reading()
                .await
                .map_err(|error| StepError::Coded(Box::new(error.to_coded_error())))?;
            let view = store.read(ReadConsistency::Linearizable).await?;
            let blocking = Arc::clone(&service);
            tokio::task::spawn_blocking(move || {
                let gone = || invalid(&format!("run {} or its plan is gone", params.run));
                let (run, _) = view.get_typed(&RUNS, &params.run)?.ok_or_else(gone)?;
                let (plan, _) = view.get_typed(&RUN_PLANS, &params.run)?.ok_or_else(gone)?;
                let input = CheckInput {
                    service: &blocking,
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
            .map_err(|error| invalid(&format!("the check stopped: {error}")))?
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
    let reverse = reverse_name(params.scope);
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

/// The reverse name of the whole octets of `scope` (`2.0.192.in-addr.arpa` for a /24 or a
/// /26 in it); none for IPv6 (no IPv6 scope is taken over).
fn reverse_name(scope: IpNet) -> Option<DnsName> {
    let IpNet::V4(net) = scope else {
        return None;
    };
    let octets = usize::from(net.prefix_len() / 8);
    let labels: Vec<String> = net.network().octets()[..octets]
        .iter()
        .rev()
        .map(ToString::to_string)
        .chain(["in-addr".to_owned(), "arpa".to_owned()])
        .collect();
    DnsName::new(&labels.join(".")).ok()
}

/// The push step 3 adopts from for `mirror`: the stored snapshot, with the leases of the
/// newest push this node holds when that push carries the same configuration and is newer
/// (the one source of a takeover's push, design note section 2.2.2).
///
/// # Errors
///
/// A mirror or snapshot that is gone; the store's error.
pub fn final_push(
    view: &dyn ReadView,
    newest: &NewestFn,
    mirror: MirrorId,
) -> Result<Snapshot, StepError> {
    let gone = || invalid(&format!("mirror {mirror} or its snapshot is gone"));
    let (row, _) = view.get_typed(&MIRRORS, &mirror)?.ok_or_else(gone)?;
    let (mut push, _) = view.get_typed(&SNAPSHOTS, &mirror)?.ok_or_else(gone)?;
    if let Some(newest) = newest(mirror, row.token)
        && newest.hash == push.hash.0
        && newest.sequence > push.sequence
    {
        push.sequence = newest.sequence;
        push.received = newest.received;
        push.envelope.sequence = newest.sequence;
        push.envelope.taken_at = newest.taken_at;
        push.envelope.dhcp.leases.clone_from(&newest.leases);
    }
    Ok(push)
}

/// What the takeover job's steps share.
pub struct TakeoverSteps {
    /// What writes the chunks.
    pub writer: Writer,
    /// The pushes held on this node.
    pub newest: NewestFn,
    /// Step 1's check.
    pub check: CheckFn,
    /// The engine's clock: the time each step writes with.
    pub clock: Arc<dyn Clock>,
    /// How often step 2 looks for the push.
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

/// [`Checked`] as step 1 of `job` returned it.
fn checked(view: &dyn ReadView, cx: &StepContext) -> Result<Checked, StepError> {
    let (job, _) = view
        .get_typed(&JOBS, &cx.job)?
        .ok_or_else(|| invalid(&format!("job {} is gone", cx.job)))?;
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
            let (run, _) = view
                .get_typed(&RUNS, &params.run)?
                .ok_or_else(|| invalid(&format!("run {} is gone", params.run)))?;
            let window = run.window.map(|window| window.mirrors).unwrap_or_default();
            let mut pushed = true;
            for mirror in &checked.mirrors {
                let (row, _) = view
                    .get_typed(&MIRRORS, mirror)?
                    .ok_or_else(|| invalid(&format!("mirror {mirror} is gone")))?;
                let bound = window.iter().find(|bound| bound.mirror == *mirror);
                let start = params.starts.get(mirror).copied().unwrap_or(0);
                pushed &= (self.steps.newest)(*mirror, row.token).is_some_and(|newest| {
                    newest.sequence > start
                        && bound.is_some_and(|bound| bound.hash.0 == newest.hash)
                });
            }
            if pushed {
                return Ok(StepOutcome::Done { output: None });
            }
            // The step's timeout (`WAIT_SECS`) bounds the wait.
            tokio::time::sleep(self.steps.poll).await;
        }
    }

    async fn adopt(&self, cx: &StepContext) -> Result<StepOutcome, StepError> {
        let view = cx.store.read(ReadConsistency::Linearizable).await?;
        let checked = checked(view.as_ref(), cx)?;
        let fence = [(cx.job, images::job_revision(view.as_ref(), cx.job)?)];
        let pushes = (checked.mirrors.iter())
            .map(|mirror| final_push(view.as_ref(), &self.steps.newest, *mirror))
            .collect::<Result<Vec<_>, _>>()?;
        drop(view);
        let request = cx.request.clone().at(self.steps.clock.now());
        let writer = &self.steps.writer;
        images::adopt_pass(
            writer,
            (&request, Some(cx)),
            cx.job,
            &checked,
            &pushes,
            &fence,
        )
        .await?;
        Ok(StepOutcome::Done { output: None })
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
            self.adopt(cx).await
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
        _params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        if self.kind != CHECK {
            return Ok(());
        }
        let checked: Checked = decode(output.ok_or_else(|| invalid(&"step 1 returned nothing"))?)?;
        let request = cx.request.clone().at(self.steps.clock.now());
        images::restore_job(&self.steps.writer, &request, cx.job, &checked).await
    }
}
