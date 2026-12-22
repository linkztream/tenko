//! The pure part of the engine: how a job moves from one effect boundary to the next.
//!
//! The runner's driver and inline jobs repeat one cycle: load the job, apply the
//! [`ResultOp`]s of the handler calls since the last commit, let [`Machine::advance`]
//! take every decision that needs no handler (start, complete, roll back, cancel, deadline,
//! next step, next compensation), commit the result with its transition rows, and then
//! make the handler call the returned [`Boundary`] asks for. Because results are re-applied
//! to the freshly loaded job, a concurrent change (a cancel request) merges instead of
//! being overwritten, and a lost write never loses a decision: it is taken again.
//!
//! Rules that the tests pin down:
//!
//! - Steps run in order; the current step is the first one not `done` or `skipped`.
//! - A job past its deadline (first step start plus `JobSpec::timeout`) rolls back with
//!   `jobs.timeout`. A waiting step past its deadline rolls back with
//!   `jobs.step.deadline_passed`: the observation deadline of the step, or for a manual
//!   task the deadline set on the waiting task (`JobEngine::set_manual_deadline`), else the
//!   step timeout from the step's first start, whichever of these and the job deadline is
//!   earlier. While the clock guard holds destruction (`tenko_core::clock`) no deadline
//!   passes: a waiting step looks again a minute later, and an `execute` call is not
//!   cut short by the job deadline.
//! - A cancel request takes effect at the next boundary: the current step is aborted with
//!   `jobs.canceled` and the job rolls back, ending in `canceled` (`FinishCancel`).
//! - A step found `running` with no result to apply was interrupted by a crash: an
//!   idempotent step runs again, any other step fails with `jobs.step.interrupted` and the
//!   job rolls back.
//! - Rollback walks the steps in reverse. A step whose `execute` ran (done, or aborted
//!   while running or waiting) is compensated; a step that failed with its own error had no
//!   effect and is left alone, unless that error is the store's unknown outcome
//!   (`StoreError::outcome_unknown_code`): its write may have landed, so it is compensated,
//!   or becomes a manual undo task when a step below it is compensated already. A step completed as a manual task whose task names an `undo`
//!   message becomes a manual undo task with that message; a handler that answers
//!   `NotCompensable` turns its step into a generic manual undo task (`jobs.undo.step`).
//!   A step that names what it left (`StepError::LeftBehind`) gets that task as its undo
//!   task instead: from `execute` the step fails, the job rolls back with the step's error,
//!   and the undo task waits, even when the error is an unknown outcome; from `compensate`
//!   the task replaces the generic one and the error goes to the step's row in the log.
//!   Undo tasks do not block the compensation of earlier steps; the rollback ends when the
//!   last undo task is completed. A failed compensation ends the job in `failed`.

use std::{collections::BTreeMap, time::Duration};

use tenko_core::{
    Coded, CodedError, MessageKey, NodeId, Principal, RequestId, Timestamp, serde_util::HexBytes,
};
use tenko_store::StoreError;

use crate::{
    engine::MAX_NOTE_BYTES,
    model::{Job, JobAction, JobError, JobState, ManualTask, StepKind, StepOutcome, StepState},
    tables::{Transition, TransitionEvent},
};

/// How long a waiting step whose deadline a held clock did not let pass parks before it
/// looks again.
const HELD_RETRY: Duration = Duration::from_secs(60);

/// Error code of a step or job aborted by a cancel.
pub const CANCELED: &str = "jobs.canceled";
/// Error code of a step that was running when its runner stopped and cannot run again.
pub const INTERRUPTED: &str = "jobs.step.interrupted";
/// Error code of a waiting step whose deadline passed.
pub const DEADLINE_PASSED: &str = "jobs.step.deadline_passed";
/// Error code of a step that exceeded its timeout.
pub const STEP_TIMEOUT: &str = "jobs.step.timeout";
/// Error code of a job that exceeded its timeout.
pub const JOB_TIMEOUT: &str = "jobs.timeout";
/// Message key of the generic manual undo task.
pub const UNDO_STEP: MessageKey = MessageKey::from_static("jobs.undo.step");

/// Codes of errors the engine imposes on a step whose `execute` may have had effects;
/// such steps are compensated.
const ABORT_CODES: [&str; 5] = [
    CANCELED,
    INTERRUPTED,
    DEADLINE_PASSED,
    STEP_TIMEOUT,
    JOB_TIMEOUT,
];

/// The error stored when a cancel aborts a job.
pub fn canceled() -> CodedError {
    CodedError::new(CANCELED, 409, "the job was canceled")
}

/// The error stored when a crash interrupted a step that cannot run again.
pub fn interrupted(step: u16) -> CodedError {
    CodedError::new(
        INTERRUPTED,
        500,
        format!("step {step} was interrupted and is not idempotent"),
    )
    .with_param("step", step.to_string())
}

/// The error stored when a waiting step's deadline passed.
pub fn deadline_passed(step: u16) -> CodedError {
    CodedError::new(
        DEADLINE_PASSED,
        504,
        format!("step {step} was still waiting at its deadline"),
    )
    .with_param("step", step.to_string())
}

/// The error stored when a step exceeded its timeout.
pub fn step_timeout(step: u16) -> CodedError {
    CodedError::new(STEP_TIMEOUT, 504, format!("step {step} timed out"))
        .with_param("step", step.to_string())
}

/// What a handler call produced, applied to the job before the next decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultOp {
    /// `execute` returned an outcome.
    Executed {
        /// The step.
        step: u16,
        /// The outcome.
        outcome: StepOutcome,
    },
    /// `execute` failed with the handler's own error: no effect, no compensation; with the
    /// store's unknown outcome, compensated.
    ExecFailed {
        /// The step.
        step: u16,
        /// The error.
        error: CodedError,
    },
    /// `execute` exceeded the step timeout: effects unknown, compensated.
    TimedOut {
        /// The step.
        step: u16,
    },
    /// The staged writes of an idempotent step conflicted: run it again.
    Retry {
        /// The step.
        step: u16,
    },
    /// An observation satisfied a waiting step.
    Observed {
        /// The step.
        step: u16,
        /// The observation id as CBOR, kept as the step output.
        output: Vec<u8>,
    },
    /// A person completed a manual task or a manual undo task.
    ManualDone {
        /// The step.
        step: u16,
    },
    /// The deadline of a step that waits for a person was set
    /// ([`JobEngine::set_manual_deadline`](crate::JobEngine::set_manual_deadline)).
    Deadline {
        /// The step.
        step: u16,
        /// The new deadline.
        deadline: Timestamp,
    },
    /// The step left something in place and named it ([`StepError::LeftBehind`](crate::StepError::LeftBehind)):
    /// from `execute` (the step is running) it fails and the job rolls back; from
    /// `compensate` (the step is compensating) the undo stops. Either way the task becomes
    /// the step's undo task.
    LeftBehind {
        /// The step.
        step: u16,
        /// The handler's error.
        error: CodedError,
        /// What a person must put back.
        task: ManualTask,
    },
    /// `compensate` succeeded.
    Compensated {
        /// The step.
        step: u16,
    },
    /// The step cannot be undone automatically: a person must.
    NotCompensable {
        /// The step.
        step: u16,
    },
    /// `compensate` failed.
    CompensationFailed {
        /// The step.
        step: u16,
        /// The error.
        error: CodedError,
    },
}

/// Where [`Machine::advance`] stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    /// Run `execute` of the step (already marked `running`).
    Execute {
        /// The step.
        step: u16,
    },
    /// Run `compensate` of the step (already marked `compensating`).
    Compensate {
        /// The step.
        step: u16,
    },
    /// Nothing to do until an observation, a person, a cancel or the deadline.
    Park {
        /// When to look again; `None` waits for a person.
        deadline: Option<Timestamp>,
    },
    /// The job is final.
    Terminal,
}

/// What a handler declares, for decisions that depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandlerInfo {
    /// [`StepHandler::idempotent`](crate::StepHandler::idempotent).
    pub idempotent: bool,
    /// [`StepHandler::all_or_nothing`](crate::StepHandler::all_or_nothing).
    pub all_or_nothing: bool,
}

/// One cycle's view of a job: the job being changed and the transition rows produced.
pub struct Machine<'a> {
    /// The job, changed in place.
    pub job: Job,
    /// Rows for the transition log, without sequence numbers yet.
    pub rows: Vec<Transition>,
    now: Timestamp,
    /// Whether a deadline may pass: the clock guard's answer when the cycle started.
    trusted: bool,
    runner: Option<NodeId>,
    by: Principal,
    request: Option<RequestId>,
    handlers: &'a (dyn Fn(&StepKind) -> Option<HandlerInfo> + Sync),
    manual_tasks: &'a BTreeMap<u16, ManualTask>,
    /// The runner stops after this cycle: [`stop`](Self::stop).
    stopping: bool,
}

impl<'a> Machine<'a> {
    /// Starts a cycle on a loaded job.
    pub fn new(
        job: Job,
        now: Timestamp,
        runner: Option<NodeId>,
        by: Principal,
        request: Option<RequestId>,
        handlers: &'a (dyn Fn(&StepKind) -> Option<HandlerInfo> + Sync),
        manual_tasks: &'a BTreeMap<u16, ManualTask>,
    ) -> Self {
        Self {
            job,
            rows: Vec::new(),
            now,
            trusted: tenko_core::clock::trusted_now()
                .inspect_err(|held| {
                    tracing::debug!(?held, "no job deadline passes until the clock is trusted");
                })
                .is_ok(),
            runner,
            by,
            request,
            handlers,
            manual_tasks,
            stopping: false,
        }
    }

    /// Marks this cycle as the runner's last: it commits without a next decision, so the job
    /// stays open behind any result it applies.
    pub(crate) fn stop(&mut self) {
        self.stopping = true;
    }

    /// Whether `step` is all or nothing and its result can no longer be committed with the
    /// step's end: a cancel was stored, the job's deadline passed, or the runner stops. Such
    /// a result is dropped and the step counts as not finished.
    pub(crate) fn too_late(&self, step: u16) -> bool {
        (self.job.cancel_requested.is_some() || self.deadline_passed() || self.stopping)
            && (self.job.steps.get(usize::from(step)))
                .and_then(|record| (self.handlers)(&record.kind))
                .is_some_and(|info| info.all_or_nothing)
    }

    fn row(&self, event: TransitionEvent) -> Transition {
        Transition {
            seq: 0,
            at: self.now,
            by: self.by.clone(),
            request: self.request,
            event,
            action: None,
            from: None,
            state: self.job.state,
            step: None,
            step_state: None,
            runner: None,
            note: None,
        }
    }

    /// Applies a job action and records it.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::InvalidTransition`] if the table refuses the action.
    pub fn job_action(&mut self, action: JobAction) -> Result<(), JobError> {
        let from = self.job.state;
        let to = from.apply(action)?;
        self.job.state = to;
        if to.is_terminal() {
            self.job.finished = Some(self.now);
        }
        let mut row = self.row(TransitionEvent::Job);
        row.action = Some(action);
        row.from = Some(from);
        if action == JobAction::Start {
            row.runner = self.job.runner;
        }
        self.rows.push(row);
        Ok(())
    }

    /// Sets a step state and records it.
    pub fn set_step(&mut self, step: u16, state: StepState) {
        let record = &mut self.job.steps[usize::from(step)];
        if matches!(
            state,
            StepState::Done
                | StepState::Skipped
                | StepState::Failed { .. }
                | StepState::Compensated
                | StepState::CompensationFailed { .. }
        ) {
            record.finished = Some(self.now);
        }
        record.state = state.clone();
        let mut row = self.row(TransitionEvent::Step);
        row.step = Some(step);
        row.step_state = Some(state);
        self.rows.push(row);
    }

    /// Attaches a note to the last row of a step.
    pub fn note_step(&mut self, step: u16, note: Option<String>) {
        if let Some(row) = self
            .rows
            .iter_mut()
            .rev()
            .find(|row| row.event == TransitionEvent::Step && row.step == Some(step))
        {
            row.note = note;
        }
    }

    /// Records a takeover by this cycle's runner.
    pub fn claim(&mut self) {
        self.job.runner = self.runner;
        let mut row = self.row(TransitionEvent::Claimed);
        row.runner = self.runner;
        self.rows.push(row);
    }

    /// Records a cancel request.
    pub fn request_cancel(&mut self, stamp: tenko_core::ipam::Stamp) {
        self.job.cancel_requested = Some(stamp);
        self.rows.push(self.row(TransitionEvent::CancelRequested));
    }

    fn state_of(&self, step: u16) -> Option<&StepState> {
        self.job
            .steps
            .get(usize::from(step))
            .map(|record| &record.state)
    }

    /// Applies a handler result. Returns `false` when the result no longer fits the job
    /// (another runner moved it on), in which case nothing changed.
    pub fn apply(&mut self, op: &ResultOp) -> bool {
        use StepState as S;
        match op {
            ResultOp::Executed { step, outcome } => self.executed(*step, outcome),
            ResultOp::ExecFailed { step, error } => self.fail_running(*step, error.clone()),
            ResultOp::TimedOut { step } => self.fail_running(*step, step_timeout(*step)),
            ResultOp::LeftBehind { step, error, task } => self.left_behind(*step, error, task),
            ResultOp::Retry { step } => {
                if !matches!(self.state_of(*step), Some(S::Running)) {
                    return false;
                }
                self.set_step(*step, S::Pending);
                true
            }
            ResultOp::Observed { step, output } => {
                if !matches!(self.state_of(*step), Some(S::WaitingForObservation { .. }))
                    || self.job.state != JobState::Waiting
                {
                    return false;
                }
                self.job.steps[usize::from(*step)].output = Some(HexBytes(output.clone()));
                self.set_step(*step, S::Done);
                self.resume();
                true
            }
            ResultOp::ManualDone { step } => {
                if !matches!(self.state_of(*step), Some(S::WaitingForManual { .. })) {
                    return false;
                }
                match self.job.state {
                    JobState::Waiting => {
                        self.set_step(*step, S::Done);
                        self.resume();
                        true
                    }
                    JobState::RollingBack => {
                        self.set_step(*step, S::Compensated);
                        true
                    }
                    _ => false,
                }
            }
            ResultOp::Deadline { step, deadline } => {
                let Some(S::WaitingForManual {
                    task,
                    deadline: current,
                }) = self.state_of(*step).cloned()
                else {
                    return false;
                };
                if self.job.state != JobState::Waiting || current == Some(*deadline) {
                    return false;
                }
                self.set_step(
                    *step,
                    S::WaitingForManual {
                        task,
                        deadline: Some(*deadline),
                    },
                );
                true
            }
            ResultOp::Compensated { step } => {
                if !matches!(self.state_of(*step), Some(S::Compensating)) {
                    return false;
                }
                self.set_step(*step, S::Compensated);
                true
            }
            ResultOp::NotCompensable { step } => {
                if !matches!(self.state_of(*step), Some(S::Compensating)) {
                    return false;
                }
                let task = self.undo_task(*step, None);
                self.set_step(
                    *step,
                    S::WaitingForManual {
                        task,
                        deadline: None,
                    },
                );
                true
            }
            ResultOp::CompensationFailed { step, error } => {
                if !matches!(self.state_of(*step), Some(S::Compensating))
                    || self.job.state != JobState::RollingBack
                {
                    return false;
                }
                self.set_step(
                    *step,
                    S::CompensationFailed {
                        error: error.clone(),
                    },
                );
                self.job.error = Some(error.clone());
                // RollingBack accepts Fail.
                let _ = self.job_action(JobAction::Fail);
                true
            }
        }
    }

    fn executed(&mut self, step: u16, outcome: &StepOutcome) -> bool {
        if !matches!(self.state_of(step), Some(StepState::Running))
            || self.job.state != JobState::Running
        {
            return false;
        }
        if self.too_late(step) {
            return false;
        }
        match outcome {
            StepOutcome::Done { output } => {
                self.job.steps[usize::from(step)].output =
                    output.as_ref().map(|bytes| HexBytes(bytes.to_vec()));
                self.set_step(step, StepState::Done);
            }
            StepOutcome::Skip => self.set_step(step, StepState::Skipped),
            StepOutcome::Manual(task) => {
                self.set_step(
                    step,
                    StepState::WaitingForManual {
                        task: task.clone(),
                        deadline: None,
                    },
                );
                self.wait();
            }
            StepOutcome::Wait {
                condition,
                deadline,
            } => {
                self.set_step(
                    step,
                    StepState::WaitingForObservation {
                        condition: condition.clone(),
                        deadline: *deadline,
                    },
                );
                self.wait();
            }
        }
        true
    }

    fn wait(&mut self) {
        if self.job.state == JobState::Running {
            let _ = self.job_action(JobAction::Wait);
        }
    }

    fn resume(&mut self) {
        if self.job.state == JobState::Waiting {
            let _ = self.job_action(JobAction::Resume);
        }
    }

    fn fail_running(&mut self, step: u16, error: CodedError) -> bool {
        if !matches!(self.state_of(step), Some(StepState::Running))
            || self.job.state != JobState::Running
        {
            return false;
        }
        self.set_step(
            step,
            StepState::Failed {
                error: error.clone(),
            },
        );
        self.roll_back(error, JobAction::RollBack);
        true
    }

    /// A step that named what it left: its task becomes its undo task, also over the
    /// compensation an unknown outcome would get.
    fn left_behind(&mut self, step: u16, error: &CodedError, task: &ManualTask) -> bool {
        let compensating = match self.state_of(step) {
            Some(StepState::Running) => false,
            Some(StepState::Compensating) => true,
            _ => return false,
        };
        // The undo task's row follows the rollback's: a row stored while the job still runs
        // would read as a forward task.
        if !compensating && !self.fail_running(step, error.clone()) {
            return false;
        }
        let task = ManualTask {
            undo: None,
            ..task.clone()
        };
        self.set_step(
            step,
            StepState::WaitingForManual {
                task,
                deadline: None,
            },
        );
        if compensating {
            // Capped as a person's note is: it goes to the log, the job's page and the audit.
            let mut note = format!("{}: {}", error.code, error.detail);
            let mut ends = (0..=MAX_NOTE_BYTES.min(note.len())).rev();
            note.truncate(ends.find(|i| note.is_char_boundary(*i)).unwrap_or(0));
            self.note_step(step, Some(note));
        }
        true
    }

    fn roll_back(&mut self, error: CodedError, action: JobAction) {
        if self.job.error.is_none() || action == JobAction::Cancel {
            self.job.error = Some(error);
        }
        // Running and Waiting accept RollBack and Cancel.
        let _ = self.job_action(action);
    }

    /// The first step that is neither done nor skipped.
    pub fn current_step(&self) -> Option<u16> {
        self.job
            .steps
            .iter()
            .position(|record| !matches!(record.state, StepState::Done | StepState::Skipped))
            .and_then(|index| u16::try_from(index).ok())
    }

    /// When the job times out: the first step's start plus the job timeout.
    pub fn job_deadline(&self) -> Option<Timestamp> {
        self.job.deadline()
    }

    /// Whether the job's deadline has passed, on a trusted clock.
    fn deadline_passed(&self) -> bool {
        self.trusted
            && self
                .job_deadline()
                .is_some_and(|deadline| self.now >= deadline)
    }

    /// Whether a deadline may pass in this cycle: the clock guard's answer.
    pub(crate) fn trusted(&self) -> bool {
        self.trusted
    }

    /// The error a manual task past its deadline ends the job with; `None` while it is open.
    /// Read it only on a [trusted](Self::trusted) clock.
    pub(crate) fn manual_passed(&self, step: u16) -> Option<CodedError> {
        self.manual_deadline(step)
            .filter(|deadline| self.now >= *deadline)
            .map(|deadline| self.passed_error(step, deadline))
    }

    /// The error a waiting step ends with at `deadline`: the job timeout when the job
    /// deadline is the cap, else the step's own deadline.
    fn passed_error(&self, step: u16, deadline: Timestamp) -> CodedError {
        if self.job_deadline().is_some_and(|job| job <= deadline) {
            JobError::Timeout.to_coded_error()
        } else {
            deadline_passed(step)
        }
    }

    /// The deadline of a manual task: the deadline set on the waiting task, else its step
    /// timeout from the first start; capped by the job deadline.
    fn manual_deadline(&self, step: u16) -> Option<Timestamp> {
        let index = usize::from(step);
        let own = match &self.job.steps[index].state {
            StepState::WaitingForManual {
                deadline: Some(deadline),
                ..
            } => Some(*deadline),
            _ => self.job.spec.steps[index]
                .timeout
                .zip(self.job.steps[index].started)
                .and_then(|(timeout, started)| started.checked_add(timeout)),
        };
        earliest(own, self.job_deadline())
    }

    /// The deadline of an `execute` call starting now.
    pub fn execute_deadline(&self, step: u16) -> Option<Timestamp> {
        let timeout = self.job.spec.steps[usize::from(step)]
            .timeout
            .unwrap_or(self.job.spec.timeout);
        let job = self.job_deadline().filter(|_| self.trusted);
        earliest(self.now.checked_add(timeout), job)
    }

    /// Aborts the current step if it was running or waiting, or waits to run again: a step
    /// that already ran may have had effects, a write whose outcome was unknown among them.
    fn abort_current(&mut self, error: &CodedError) {
        if let Some(step) = self.current_step()
            && match self.state_of(step) {
                Some(
                    StepState::Running
                    | StepState::WaitingForObservation { .. }
                    | StepState::WaitingForManual { .. },
                ) => true,
                Some(StepState::Pending) => self.job.steps[usize::from(step)].attempts > 0,
                _ => false,
            }
        {
            self.set_step(
                step,
                StepState::Failed {
                    error: error.clone(),
                },
            );
        }
    }

    fn undo_task(&self, step: u16, instruction: Option<&ManualTask>) -> ManualTask {
        let index = usize::from(step);
        match instruction {
            Some(task) => ManualTask {
                instruction: task.undo.clone().unwrap_or(UNDO_STEP),
                args: task.args.clone(),
                undo: None,
            },
            None => ManualTask {
                instruction: UNDO_STEP,
                args: BTreeMap::from([
                    ("step".to_owned(), step.to_string()),
                    ("kind".to_owned(), self.job.steps[index].kind.to_string()),
                ]),
                undo: None,
            },
        }
    }

    /// Takes every decision that needs no handler and stops at the next boundary.
    pub fn advance(&mut self) -> Boundary {
        loop {
            match self.job.state {
                JobState::Queued => {
                    self.job.runner = self.runner;
                    let _ = self.job_action(JobAction::Start);
                }
                JobState::Running => {
                    if let Some(boundary) = self.advance_running() {
                        return boundary;
                    }
                }
                JobState::Waiting => {
                    if let Some(boundary) = self.advance_waiting() {
                        return boundary;
                    }
                }
                JobState::RollingBack => return self.advance_rollback(),
                JobState::Succeeded
                | JobState::Failed
                | JobState::RolledBack
                | JobState::Canceled => {
                    return Boundary::Terminal;
                }
            }
        }
    }

    fn advance_running(&mut self) -> Option<Boundary> {
        if self.job.cancel_requested.is_some() {
            self.abort_current(&canceled());
            self.roll_back(canceled(), JobAction::Cancel);
            return None;
        }
        if self.deadline_passed() {
            let error = JobError::Timeout.to_coded_error();
            self.abort_current(&error);
            self.roll_back(error, JobAction::RollBack);
            return None;
        }
        let Some(step) = self.current_step() else {
            let _ = self.job_action(JobAction::Complete);
            return Some(Boundary::Terminal);
        };
        let index = usize::from(step);
        match self.job.steps[index].state.clone() {
            StepState::Pending => {
                let record = &mut self.job.steps[index];
                record.attempts = record.attempts.saturating_add(1);
                record.started.get_or_insert(self.now);
                self.set_step(step, StepState::Running);
                Some(Boundary::Execute { step })
            }
            StepState::Running => {
                let kind = self.job.steps[index].kind.clone();
                match (self.handlers)(&kind) {
                    Some(HandlerInfo {
                        idempotent: true, ..
                    }) => {
                        let record = &mut self.job.steps[index];
                        record.attempts = record.attempts.saturating_add(1);
                        self.set_step(step, StepState::Running);
                        Some(Boundary::Execute { step })
                    }
                    Some(HandlerInfo {
                        idempotent: false, ..
                    }) => {
                        let error = interrupted(step);
                        self.set_step(
                            step,
                            StepState::Failed {
                                error: error.clone(),
                            },
                        );
                        self.roll_back(error, JobAction::RollBack);
                        None
                    }
                    None => {
                        let error = JobError::UnknownStepKind(kind).to_coded_error();
                        self.set_step(
                            step,
                            StepState::Failed {
                                error: error.clone(),
                            },
                        );
                        self.roll_back(error, JobAction::RollBack);
                        None
                    }
                }
            }
            StepState::Failed { error } => {
                self.roll_back(error, JobAction::RollBack);
                None
            }
            StepState::WaitingForObservation { .. } | StepState::WaitingForManual { .. } => {
                let _ = self.job_action(JobAction::Wait);
                None
            }
            StepState::Compensating
            | StepState::Compensated
            | StepState::CompensationFailed { .. }
            | StepState::Done
            | StepState::Skipped => {
                let error = CodedError::internal(format!(
                    "step {step} is in a rollback state while the job runs"
                ));
                self.roll_back(error, JobAction::RollBack);
                None
            }
        }
    }

    fn advance_waiting(&mut self) -> Option<Boundary> {
        if self.job.cancel_requested.is_some() {
            self.abort_current(&canceled());
            self.roll_back(canceled(), JobAction::Cancel);
            return None;
        }
        let Some(step) = self.current_step() else {
            // Every step finished: carry on to completion.
            let _ = self.job_action(JobAction::Resume);
            return None;
        };
        let deadline = match self.state_of(step) {
            Some(StepState::WaitingForObservation { deadline, .. }) => {
                earliest(Some(*deadline), self.job_deadline())
            }
            Some(StepState::WaitingForManual { .. }) => self.manual_deadline(step),
            _ => {
                // The waiting step finished: carry on.
                let _ = self.job_action(JobAction::Resume);
                return None;
            }
        };
        match deadline {
            Some(deadline) if self.now >= deadline && !self.trusted => Some(Boundary::Park {
                deadline: self.now.checked_add(HELD_RETRY),
            }),
            Some(deadline) if self.now >= deadline => {
                let error = self.passed_error(step, deadline);
                self.abort_current(&error);
                self.roll_back(error, JobAction::RollBack);
                None
            }
            deadline => Some(Boundary::Park { deadline }),
        }
    }

    fn advance_rollback(&mut self) -> Boundary {
        let mut undo_pending = false;
        for step in (0..self.job.steps.len()).rev() {
            let Ok(step) = u16::try_from(step) else {
                continue;
            };
            let manual = self.manual_tasks.get(&step);
            let effects = match self.state_of(step) {
                Some(
                    StepState::Done | StepState::Running | StepState::WaitingForObservation { .. },
                ) => true,
                // Passed over by a rollback stored before unknown outcomes were compensated:
                // undoing it now would undo it after the steps below it.
                Some(StepState::Failed { error })
                    if StoreError::outcome_unknown_code(&error.code)
                        && self.job.steps[..usize::from(step)]
                            .iter()
                            .any(|record| record.state == StepState::Compensated) =>
                {
                    let task = self.undo_task(step, None);
                    self.set_step(
                        step,
                        StepState::WaitingForManual {
                            task,
                            deadline: None,
                        },
                    );
                    undo_pending = true;
                    false
                }
                // A write of the step itself may have landed: compensated like an abort.
                Some(StepState::Failed { error }) => {
                    ABORT_CODES.contains(&error.code.as_ref())
                        || StoreError::outcome_unknown_code(&error.code)
                }
                Some(StepState::Compensating) => {
                    // Interrupted while compensating: compensations run again.
                    return Boundary::Compensate { step };
                }
                Some(StepState::WaitingForManual { .. }) => {
                    undo_pending = true;
                    false
                }
                _ => false,
            };
            if !effects {
                continue;
            }
            match manual {
                Some(task) if task.undo.is_some() => {
                    let task = self.undo_task(step, Some(task));
                    self.set_step(
                        step,
                        StepState::WaitingForManual {
                            task,
                            deadline: None,
                        },
                    );
                    undo_pending = true;
                }
                _ => {
                    self.set_step(step, StepState::Compensating);
                    return Boundary::Compensate { step };
                }
            }
        }
        if undo_pending {
            return Boundary::Park { deadline: None };
        }
        let failed = self
            .job
            .steps
            .iter()
            .any(|record| matches!(record.state, StepState::CompensationFailed { .. }));
        let action = if failed {
            JobAction::Fail
        } else if self
            .job
            .error
            .as_ref()
            .is_some_and(|error| error.code == CANCELED)
        {
            JobAction::FinishCancel
        } else {
            JobAction::FinishRollback
        };
        let _ = self.job_action(action);
        Boundary::Terminal
    }
}

/// The earlier of two optional times.
pub fn earliest(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::{
        JobId, Revision, SystemComponent,
        clock::{Held, Reason, Release, testing},
        ipam::Stamp,
        serde_util::HexBytes,
    };

    use super::*;
    use crate::model::{JobKind, JobSpec, StepRecord, StepSpec};

    const START: &str = "2026-10-09T12:00:00Z";

    fn at(secs: u64) -> Timestamp {
        START
            .parse::<Timestamp>()
            .expect("time")
            .checked_add(Duration::from_secs(secs))
            .expect("time")
    }

    /// A job of one step started at [`START`], with a job timeout of an hour.
    fn job_in(state: JobState, step: StepState) -> Job {
        Job {
            id: JobId::generate(),
            spec: JobSpec {
                kind: JobKind::from_static("jobs.test"),
                title: MessageKey::from_static("jobs.test.title"),
                targets: Vec::new(),
                steps: vec![StepSpec {
                    kind: StepKind::from_static("jobs.test.step"),
                    params: HexBytes(vec![0xA0]),
                    timeout: None,
                }],
                timeout: Duration::from_secs(3600),
                group: None,
                group_limit: None,
                idempotency: None,
                node: None,
            },
            state,
            steps: vec![StepRecord {
                index: 0,
                kind: StepKind::from_static("jobs.test.step"),
                state: step,
                attempts: 1,
                started: Some(at(0)),
                finished: None,
                output: None,
            }],
            created: Stamp::new(at(0), Principal::system(SystemComponent::Jobs)),
            started: Some(at(0)),
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        }
    }

    /// Advances `job` at `now`: the boundary, the deadline of an `execute` there, the job.
    fn advance(job: Job, now: Timestamp) -> (Boundary, Option<Timestamp>, Job) {
        let handlers = |_: &StepKind| {
            Some(HandlerInfo {
                idempotent: true,
                all_or_nothing: false,
            })
        };
        let tasks = BTreeMap::new();
        let mut machine = Machine::new(
            job,
            now,
            None,
            Principal::system(SystemComponent::Jobs),
            None,
            &handlers,
            &tasks,
        );
        let boundary = machine.advance();
        (boundary, machine.execute_deadline(0), machine.job)
    }

    fn code(job: &Job) -> Option<&str> {
        job.error.as_ref().map(|error| error.code.as_ref())
    }

    fn hold() -> testing::Override {
        testing::hold(Held {
            reason: Reason::Jump,
            jump_ms: 7_200_000,
            since: at(7200),
            release: Release::Wait,
            until: None,
        })
    }

    fn timed_out() -> StepState {
        StepState::Failed {
            error: CodedError::new("sys.store.timeout", 503, "store operation timed out"),
        }
    }

    /// A task for what a failed step left, with an `undo` the engine must drop.
    fn put_back() -> ManualTask {
        ManualTask {
            instruction: MessageKey::from_static("jobs.test.put_back"),
            args: BTreeMap::from([("record".to_owned(), "www".to_owned())]),
            undo: Some(MessageKey::from_static("jobs.test.never")),
        }
    }

    fn left_behind(code: &'static str) -> ResultOp {
        ResultOp::LeftBehind {
            step: 0,
            error: CodedError::new(code, 502, "the put-back failed"),
            task: put_back(),
        }
    }

    /// Applies `op` to `job` and advances: whether it applied, the boundary, the job, the rows.
    fn cycle(job: Job, op: &ResultOp) -> (bool, Boundary, Job, Vec<Transition>) {
        let handlers = |_: &StepKind| {
            Some(HandlerInfo {
                idempotent: true,
                all_or_nothing: false,
            })
        };
        let tasks = BTreeMap::new();
        let mut machine = Machine::new(
            job,
            at(1),
            None,
            Principal::system(SystemComponent::Jobs),
            None,
            &handlers,
            &tasks,
        );
        let applied = machine.apply(op);
        let boundary = machine.advance();
        (applied, boundary, machine.job, machine.rows)
    }

    fn undo_task_of(job: &Job) -> Option<&ManualTask> {
        match &job.steps[0].state {
            StepState::WaitingForManual {
                task,
                deadline: None,
            } => Some(task),
            _ => None,
        }
    }

    #[test]
    fn a_failed_step_that_names_what_it_left_waits_for_its_undo_task() {
        let job = job_in(JobState::Running, StepState::Running);
        let (applied, boundary, job, rows) = cycle(job, &left_behind("jobs.test.broken"));
        assert!(applied);
        assert_eq!(boundary, Boundary::Park { deadline: None });
        assert_eq!(job.state, JobState::RollingBack);
        assert_eq!(code(&job), Some("jobs.test.broken"));
        let task = undo_task_of(&job).expect("undo task");
        assert_eq!(task.instruction.as_str(), "jobs.test.put_back");
        assert_eq!(task.args["record"], "www");
        assert_eq!(task.undo, None, "the task is the undo task");
        // The failure is in the log; the undo task comes after the rollback.
        let failed = rows
            .iter()
            .position(|row| matches!(row.step_state, Some(StepState::Failed { .. })));
        let rollback = rows
            .iter()
            .position(|row| row.action == Some(JobAction::RollBack));
        let undo = rows
            .iter()
            .position(|row| matches!(row.step_state, Some(StepState::WaitingForManual { .. })));
        assert!(
            failed.is_some() && failed < rollback && rollback < undo,
            "{rows:?}"
        );
        assert!(crate::persist::forward_manual_tasks(&rows).is_empty());
        // Completing the task ends the rollback.
        let (applied, boundary, job, _) = cycle(job, &ResultOp::ManualDone { step: 0 });
        assert!(applied);
        assert_eq!(boundary, Boundary::Terminal);
        assert_eq!(job.state, JobState::RolledBack);
        assert_eq!(job.steps[0].state, StepState::Compensated);
        assert_eq!(code(&job), Some("jobs.test.broken"));
    }

    #[test]
    fn a_named_task_wins_over_compensating_an_unknown_outcome() {
        let job = job_in(JobState::Running, StepState::Running);
        let (applied, boundary, job, _) = cycle(job, &left_behind("sys.store.timeout"));
        assert!(applied);
        assert_eq!(boundary, Boundary::Park { deadline: None });
        assert_eq!(code(&job), Some("sys.store.timeout"));
        assert!(undo_task_of(&job).is_some(), "{:?}", job.steps[0].state);
    }

    #[test]
    fn a_compensation_that_names_what_it_left_makes_that_the_undo_task() {
        let mut job = job_in(JobState::RollingBack, StepState::Compensating);
        job.error = Some(CodedError::new(
            "jobs.test.later",
            500,
            "a later step failed",
        ));
        let (applied, boundary, job, rows) = cycle(job, &left_behind("jobs.test.undo_broken"));
        assert!(applied);
        assert_eq!(boundary, Boundary::Park { deadline: None });
        assert_eq!(code(&job), Some("jobs.test.later"), "not the job's error");
        let task = undo_task_of(&job).expect("undo task");
        assert_eq!(task.instruction.as_str(), "jobs.test.put_back");
        assert_eq!(task.undo, None);
        let note = rows.iter().find_map(|row| row.note.as_deref());
        assert!(
            note.is_some_and(|note| note.contains("jobs.test.undo_broken")),
            "{rows:?}"
        );
    }

    #[test]
    fn a_left_behind_answer_that_no_longer_fits_is_dropped() {
        let job = job_in(JobState::Running, StepState::Pending);
        let (applied, _, _, _) = cycle(job, &left_behind("jobs.test.broken"));
        assert!(!applied);
    }

    #[test]
    fn a_step_failed_with_an_unknown_outcome_is_compensated() {
        let (boundary, _, job) = advance(job_in(JobState::RollingBack, timed_out()), at(1));
        assert_eq!(boundary, Boundary::Compensate { step: 0 });
        assert_eq!(job.steps[0].state, StepState::Compensating);
    }

    #[test]
    fn an_unknown_outcome_above_a_compensated_step_becomes_a_manual_undo() {
        // A rollback stored before the walk knew unknown outcomes had passed step 1 by.
        let mut job = job_in(JobState::RollingBack, StepState::Compensated);
        let mut second = job.steps[0].clone();
        second.index = 1;
        second.state = timed_out();
        job.steps.push(second);
        job.spec.steps.push(job.spec.steps[0].clone());
        let (boundary, _, job) = advance(job, at(1));
        assert_eq!(boundary, Boundary::Park { deadline: None });
        assert!(
            matches!(&job.steps[1].state, StepState::WaitingForManual { task, .. } if task.instruction == UNDO_STEP),
            "{:?}",
            job.steps[1].state
        );
        assert_eq!(job.steps[0].state, StepState::Compensated);
    }

    #[test]
    fn a_cancel_or_the_job_deadline_compensates_a_step_waiting_to_run_again() {
        // A rerun after an unknown outcome leaves the step pending with its attempts kept.
        let mut job = job_in(JobState::Running, StepState::Pending);
        job.cancel_requested = Some(Stamp::new(at(1), Principal::system(SystemComponent::Jobs)));
        let (boundary, _, job) = advance(job, at(1));
        assert_eq!(boundary, Boundary::Compensate { step: 0 });
        assert_eq!(code(&job), Some(CANCELED));
        let (boundary, _, job) = advance(job_in(JobState::Running, StepState::Pending), at(3600));
        assert_eq!(boundary, Boundary::Compensate { step: 0 });
        assert_eq!(code(&job), Some(JOB_TIMEOUT));
    }

    #[test]
    fn a_result_after_a_cancel_or_the_job_deadline_is_dropped_only_for_an_all_or_nothing_step() {
        let done = ResultOp::Executed {
            step: 0,
            outcome: StepOutcome::Done { output: None },
        };
        let mut canceled = job_in(JobState::Running, StepState::Running);
        canceled.cancel_requested =
            Some(Stamp::new(at(1), Principal::system(SystemComponent::Jobs)));
        let cases = [
            (canceled, at(1), CANCELED),
            (
                job_in(JobState::Running, StepState::Running),
                at(3600),
                JOB_TIMEOUT,
            ),
        ];
        for (job, now, error) in cases {
            for all_or_nothing in [true, false] {
                let handlers = move |_: &StepKind| {
                    Some(HandlerInfo {
                        idempotent: true,
                        all_or_nothing,
                    })
                };
                let tasks = BTreeMap::new();
                let by = Principal::system(SystemComponent::Jobs);
                let mut machine = Machine::new(job.clone(), now, None, by, None, &handlers, &tasks);
                assert_eq!(machine.apply(&done), !all_or_nothing, "{error}");
                let expected = if all_or_nothing {
                    StepState::Running
                } else {
                    StepState::Done
                };
                assert_eq!(machine.job.steps[0].state, expected, "{error}");
                assert_eq!(machine.advance(), Boundary::Compensate { step: 0 });
                assert_eq!(code(&machine.job), Some(error));
            }
        }
        // In time, the result counts.
        let handlers = |_: &StepKind| {
            Some(HandlerInfo {
                idempotent: true,
                all_or_nothing: true,
            })
        };
        let tasks = BTreeMap::new();
        let by = Principal::system(SystemComponent::Jobs);
        let job = job_in(JobState::Running, StepState::Running);
        // A stopping runner drops it: the step stays running, to run again at the next start.
        let mut machine = Machine::new(
            job.clone(),
            at(1),
            None,
            by.clone(),
            None,
            &handlers,
            &tasks,
        );
        machine.stop();
        assert!(!machine.apply(&done));
        assert_eq!(machine.job.steps[0].state, StepState::Running);
        assert_eq!(machine.job.state, JobState::Running);
        let mut machine = Machine::new(job, at(1), None, by, None, &handlers, &tasks);
        assert!(machine.apply(&done));
        assert_eq!(machine.advance(), Boundary::Terminal);
        assert_eq!(machine.job.state, JobState::Succeeded);
    }

    #[test]
    fn a_cancel_does_not_compensate_a_step_that_never_ran() {
        let mut job = job_in(JobState::Running, StepState::Pending);
        job.steps[0].attempts = 0;
        job.cancel_requested = Some(Stamp::new(at(1), Principal::system(SystemComponent::Jobs)));
        let (boundary, _, job) = advance(job, at(1));
        assert_eq!(boundary, Boundary::Terminal);
        assert_eq!(job.state, JobState::Canceled);
        assert_eq!(job.steps[0].state, StepState::Pending);
    }

    #[test]
    fn a_held_clock_passes_no_job_deadline() {
        let held = hold();
        let (boundary, deadline, job) =
            advance(job_in(JobState::Running, StepState::Pending), at(7200));
        assert_eq!(boundary, Boundary::Execute { step: 0 });
        assert_eq!(job.state, JobState::Running);
        assert_eq!(deadline, Some(at(7200 + 3600)), "the step timeout alone");
        drop(held);
        let (_, _, job) = advance(job_in(JobState::Running, StepState::Pending), at(7200));
        assert_eq!(code(&job), Some("jobs.timeout"));
    }

    #[test]
    fn a_held_clock_passes_no_step_deadline() {
        let waiting = StepState::WaitingForManual {
            task: ManualTask {
                instruction: MessageKey::from_static("jobs.test.reserve"),
                args: BTreeMap::new(),
                undo: None,
            },
            deadline: Some(at(60)),
        };
        let held = hold();
        let (boundary, _, job) = advance(job_in(JobState::Waiting, waiting.clone()), at(120));
        assert_eq!(
            boundary,
            Boundary::Park {
                deadline: Some(at(180))
            }
        );
        assert_eq!(job.state, JobState::Waiting);
        drop(held);
        let (_, _, job) = advance(job_in(JobState::Waiting, waiting), at(120));
        assert_eq!(code(&job), Some(DEADLINE_PASSED));
    }
}
