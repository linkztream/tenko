//! `ipam.move.dns` (IPAM-19 step 3): the DNS records of a moved address.
//!
//! The step is automatic when the submit found the name under a zone Tenko serves
//! ([`DnsStepPlan`] in its parameters) and the server runs the DNS actuator: it removes the
//! A or AAAA record and the PTR of the old address and writes those of the new one,
//! through the actuator with the move treated as in flight, and keeps the changed records
//! as its output (JSON of [`MoveDnsOutput`]). A name whose RRset another origin holds stops
//! it with 409 `ipam.move.dns_collision`, and the job rolls back. A write the store answered
//! with an unknown outcome fails the step with the store's code, so the engine runs it again
//! or undoes it. A batch refused after another landed fails the step with its own error,
//! which the engine does not undo, so the step puts the old records back itself before it
//! fails. Its compensation plans again without the move, from the store whether or not the
//! step kept an output, and writes the old records back; a name another origin holds by then
//! is left to it.
//!
//! Otherwise it is the manual task of Slice 1: point the name to the new address.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tenko_core::{CodedError, JobId, MessageKey, dns::DnsName};
use tenko_jobs::{
    ManualTask, StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview,
};
use tenko_store::{ReadConsistency, ReadView, StoreError};

use super::{codes, steps::MoveStepParams};
use crate::dns::{
    DnsActuation, DnsActuator, OrphanRule, PlanOptions,
    moves::{batches_for, held_for, texts},
    plan::{self, MoveOverride},
};

/// What the submit found for the DNS step: the zone Tenko serves for the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStepPlan {
    /// The zone apex.
    pub zone: String,
}

/// What the automatic DNS step changed, kept as JSON in the step's output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDnsOutput {
    /// The records removed, in presentation form.
    #[serde(default)]
    pub removed: Vec<String>,
    /// The records added.
    #[serde(default)]
    pub added: Vec<String>,
}

/// The handler of `ipam.move.dns`; without an actuator every step is the manual task.
#[derive(Debug, Clone, Default)]
pub struct MoveDnsStep {
    actuator: Option<Arc<DnsActuator>>,
}

impl MoveDnsStep {
    /// The handler without DNS: the manual task.
    pub fn manual() -> Self {
        Self { actuator: None }
    }

    /// The handler over the actuator.
    pub fn new(actuator: Arc<DnsActuator>) -> Self {
        Self {
            actuator: Some(actuator),
        }
    }

    fn task(params: &MoveStepParams) -> ManualTask {
        params.task.clone().unwrap_or_else(|| ManualTask {
            instruction: MessageKey::from_static("ipam.move.task.dns"),
            args: params.args(),
            undo: None,
        })
    }

    fn automatic<'a>(&'a self, params: &MoveStepParams) -> Option<(&'a DnsActuator, DnsName)> {
        let actuator = self.actuator.as_deref()?;
        params.dns.as_ref()?;
        let name = params.dns_name.as_ref().map(DnsName::from)?;
        Some((actuator, name))
    }
}

fn collision(name: &DnsName, held: &[String]) -> StepError {
    StepError::Coded(Box::new(
        CodedError::new(
            codes::DNS_COLLISION,
            409,
            format!(
                "the DNS records of {name} cannot move: {}; nothing was written",
                held.join("; ")
            ),
        )
        .with_title("The DNS name is held by another origin")
        .with_param("name", name.to_string())
        .with_param("held", held.join("; ")),
    ))
}

/// The error of a write with failures: the first failure, or one whose batch may have landed
/// (the writes go on past a failure), which keeps the store's code so that the engine runs
/// the step again or undoes it.
fn failed(name: &DnsName, report: &DnsActuation) -> Option<StepError> {
    let failure = report
        .failures
        .iter()
        .find(|failure| StoreError::outcome_unknown_code(&failure.code))
        .or(report.failures.first())?;
    let code = if failure.code == tenko_core::dns::codes::RECORD_ORIGIN {
        codes::DNS_COLLISION
    } else {
        codes::DNS_FAILED
    };
    let mut error = CodedError::new(
        code,
        409,
        format!(
            "the DNS records of {name} could not be written in {}: {}",
            failure.zone, failure.detail
        ),
    )
    .with_param("name", name.to_string())
    .with_param("zone", failure.zone.clone())
    .with_param("cause", failure.code.clone());
    if StoreError::outcome_unknown_code(&failure.code) {
        error.code = failure.code.clone().into();
        error.status = 503;
    }
    Some(StepError::Coded(Box::new(error)))
}

/// Plans the records of `name` with the options and writes them; the changed records. A
/// name another origin holds stops the forward step before any write; the undo leaves it.
/// An error says whether a batch landed before it.
async fn apply(
    actuator: &DnsActuator,
    cx: &StepContext,
    name: &DnsName,
    options: &PlanOptions,
    undo: bool,
) -> Result<MoveDnsOutput, (StepError, bool)> {
    let view = cx
        .store
        .read(ReadConsistency::Local)
        .await
        .map_err(|error| (error.into(), false))?;
    let planned =
        plan::plan(view.as_ref(), options).map_err(|error| (StepError::coded(&error), false))?;
    drop(view);
    let held = held_for(&planned, name);
    if !held.is_empty() && undo {
        tracing::warn!(job = %cx.job, %name, held = %held.join("; "), "the DNS records of a move are not put back: another origin holds the name");
        return Ok(MoveDnsOutput::default());
    }
    if !held.is_empty() {
        return Err((collision(name, &held), false));
    }
    let batches = batches_for(&planned, name);
    let (removed, added) = texts(&batches);
    let mut report = DnsActuation::default();
    // Not fenced: a step's context carries no leader epoch, so a runner that lost its office
    // during the step can still write; the next reconciler run corrects that write.
    actuator
        .write(&cx.request, &batches, None, &mut report)
        .await;
    if let Some(error) = failed(name, &report) {
        return Err((error, report.batches > 0));
    }
    Ok(MoveDnsOutput { removed, added })
}

/// Puts the old records of `name` back: plans again without the move, from the store.
async fn put_back(
    actuator: &DnsActuator,
    cx: &StepContext,
    name: &DnsName,
    params: &MoveStepParams,
) -> Result<(), StepError> {
    apply(actuator, cx, name, &options(params, cx.job, false), true)
        .await
        .map(drop)
        .map_err(|(error, _)| error)
        .inspect_err(|_| {
            tracing::warn!(job = %cx.job, %name, "the DNS records of a move could not be put back; the reconciler restores them");
        })
}

fn options(params: &MoveStepParams, job: JobId, moved: bool) -> PlanOptions {
    PlanOptions {
        orphans: OrphanRule::Remove,
        moves: if moved {
            vec![MoveOverride {
                old: params.address,
                new: params.new_address,
            }]
        } else {
            Vec::new()
        },
        ignore_jobs: if moved { Vec::new() } else { vec![job] },
    }
}

#[async_trait::async_trait]
impl StepHandler for MoveDnsStep {
    fn kind(&self) -> StepKind {
        StepKind::from_static(super::steps::DNS)
    }

    /// Running it again plans again and finds the records written.
    fn idempotent(&self) -> bool {
        true
    }

    async fn preview(&self, params: &[u8], _view: &dyn ReadView) -> Result<StepPreview, StepError> {
        let params = MoveStepParams::decode(params)?;
        if let Some((_, name)) = self.automatic(&params) {
            let mut args = params.args();
            args.insert("name".to_owned(), name.to_string());
            if let Some(plan) = &params.dns {
                args.insert("zone".to_owned(), plan.zone.clone());
            }
            return Ok(StepPreview {
                summary: MessageKey::from_static("ipam.move.step.dns"),
                args,
                changes: params.changes(),
                manual: None,
                warnings: Vec::new(),
            });
        }
        let task = Self::task(&params);
        Ok(StepPreview {
            summary: task.instruction.clone(),
            args: task.args.clone(),
            changes: params.changes(),
            manual: Some(task),
            warnings: Vec::new(),
        })
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        let params = MoveStepParams::decode(params)?;
        let Some((actuator, name)) = self.automatic(&params) else {
            return Ok(StepOutcome::Manual(Self::task(&params)));
        };
        let output = match apply(actuator, cx, &name, &options(&params, cx.job, true), false).await
        {
            Ok(output) => output,
            // A batch landed before a refusal: the engine does not undo a step that failed
            // with its own error, so the step does. An unknown outcome is the engine's.
            Err((error, true)) if !matches!(&error, StepError::Coded(c) if StoreError::outcome_unknown_code(&c.code)) =>
            {
                // A failed put-back is logged by `put_back`; the step's own error stays.
                let _ = put_back(actuator, cx, &name, &params).await;
                return Err(error);
            }
            Err((error, _)) => return Err(error),
        };
        let bytes = serde_json::to_vec(&output)
            .map_err(|error| StepError::InvalidParams(error.to_string()))?;
        Ok(StepOutcome::Done {
            output: Some(bytes.into()),
        })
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
        let Some((actuator, name)) = self.automatic(&params) else {
            return Ok(());
        };
        // Planned from the store, not from the output: a write of a failed attempt that landed
        // is put back too, and nothing is written when nothing landed.
        put_back(actuator, cx, &name, &params).await
    }
}
