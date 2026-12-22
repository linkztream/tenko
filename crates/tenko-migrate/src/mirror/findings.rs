//! The takeover findings (WP14.2, T4f-a): `migrate.takeover.both_silent`,
//! `migrate.mirror.scope_active` and `migrate.takeover.not_stopped`, judged per scope from the
//! stored takeover rows, this controller's push memory and the DHCP role's status.
//!
//! Only the newest row of a scope is judged. `both_silent` rests on Tenko's side alone (the row,
//! its job, the scope row and the role): it says Tenko does not serve the scope and that it is
//! not proven that Windows answers it, never that Windows is silent, since a missing push proves
//! nothing. A push clears it only when it shows the scope's interfaces bound again, after a quiet
//! push for an open window, and only while it is no older than the mirror's freshness limit.
//! `scope_active` and `not_stopped` rest on a push this controller accepted after the row's
//! anchor; they never age, and a restart forgets them until the next push. A store error fails
//! the whole call; only a record that is absent or does not decode is judged.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    time::Duration,
};

use ipnet::IpNet;
use tenko_core::{
    MirrorId, ObjectRef, PrefixId, TakeoverId, Timestamp,
    clock::stands_before,
    codec::{encode_key, from_cbor},
    dhcp::tables::SCOPES,
    ir::dhcp::IrBinding,
    migrate::{
        BOTH_SILENT_AFTER_SECS, Mirror, NOT_STOPPED_AFTER_SECS, Takeover, TakeoverState,
        findings::{MIRROR_SCOPE_ACTIVE, TAKEOVER_BOTH_SILENT, TAKEOVER_NOT_STOPPED},
        tables,
    },
};
use tenko_dhcp::role::DhcpStatus;
use tenko_ipam::tables::PREFIX_CIDRS;
use tenko_jobs::{
    Job, JobKind, JobState, StepState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt, StoreError};

use super::{
    MirrorError,
    service::{Evidence, Finding, PushFact},
};
use crate::takeover::{check::Checked, revert::REVERT_JOB, silence::SILENCE_BUDGET_MAX};

/// The case of a finding: one text per (code, case).
pub mod cases {
    /// `both_silent` (the window is open) and `scope_active` (Windows answers again while the
    /// window is open).
    pub const WINDOW: &str = "window";
    /// `both_silent`: the window's job rolls back.
    pub const ROLLING_BACK: &str = "rolling_back";
    /// `both_silent`: the row stays `silencing` while its job is final or elsewhere.
    pub const STUCK: &str = "stuck";
    /// `both_silent`: the window rolled back.
    pub const ROLLED_BACK: &str = "rolled_back";
    /// `both_silent`: after the commit, Tenko's scope is absent or disabled.
    pub const SCOPE_OFF: &str = "scope_off";
    /// `both_silent`: after the commit, the DHCP role does not serve the scope: it reports
    /// nothing, or it has no DHCPv4 listener that leases.
    pub const NOT_SERVING: &str = "not_serving";
    /// `both_silent`: the takeover's job record cannot be read.
    pub const UNKNOWN: &str = "unknown";
    /// `both_silent`: Tenko's DHCP role has not loaded the scope's latest change.
    pub const BEHIND: &str = "behind";
    /// `both_silent`: after the commit, Tenko's own scope is off and another Tenko scope, in
    /// some VRF, answers addresses of the scope.
    pub const OVERLAP: &str = "overlap";
    /// `both_silent`: a revert of the scope runs.
    pub const REVERTING: &str = "reverting";
    /// `both_silent`: the scope was reverted.
    pub const REVERTED: &str = "reverted";
    /// `both_silent`: a revert of the scope failed, rolled back or was canceled after the
    /// commit, while Tenko does not serve the scope or cannot read whether it does.
    pub const REVERT_FAILED: &str = "revert_failed";
    /// `scope_active`: Tenko serves and a Windows server has an interface of the scope bound.
    pub const TWO_ANSWER: &str = "two_answer";
    /// `scope_active`: Tenko serves and a Windows server runs whose bindings were not read.
    pub const UNREAD: &str = "unread";
}

/// How long the DHCP role may take after its start before it is judged (the mechanism's
/// number; the measured start to serving is under 2 s).
const ROLE_GRACE_SECS: u64 = 120;

/// What this controller holds of one mirror's pushes, kept across a token change and a
/// disable, dropped by the mirror's delete and by a restart.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pushes {
    /// The latest accepted push.
    pub(crate) evidence: Option<PushFact>,
    /// When the latest accepted push with every binding off was received.
    pub(crate) last_quiet: Option<Timestamp>,
}

/// The class of a push: its bindings unread (or none listed), every one off, or some bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Unread,
    Quiet,
    Bound,
}

pub(crate) fn class(bindings: Option<&[IrBinding]>) -> Class {
    match bindings {
        None | Some([]) => Class::Unread,
        Some(list) if list.iter().all(|binding| !binding.bound) => Class::Quiet,
        Some(_) => Class::Bound,
    }
}

/// Tenko's side of a scope (T): all but the last two are "off".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tenko {
    Unknown,
    ScopeOff,
    NotServing,
    /// The role's image is older than the scope row's change of 120 s ago or more.
    Behind,
    NotJudged,
    Serves,
}

/// R's job (J).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobSide {
    Final,
    RollingBack,
    Waiting,
    Other,
}

/// One row's contribution to the finding of its (code, case).
struct Raise {
    code: &'static str,
    case: Option<&'static str>,
    /// `both_silent` only: an error rather than a review.
    error: bool,
    mirrors: Vec<MirrorId>,
    silent_since: Option<Timestamp>,
    deadline: Option<Timestamp>,
}

/// The DHCP role as the findings read it, once per call.
pub(crate) enum Role {
    /// The node does not run the role.
    Absent,
    /// The role's report; none while it reports nothing.
    Status(Option<Box<DhcpStatus>>),
}

/// Each finding's rows, scopes and takeover rows.
type Collected = (Vec<Raise>, BTreeSet<IpNet>, BTreeSet<TakeoverId>);

/// What the findings read, all from one store view and one look at memory and the role.
pub(crate) struct Inputs<'a> {
    pub(crate) view: &'a dyn ReadView,
    pub(crate) mirrors: &'a [Mirror],
    pub(crate) pushes: &'a HashMap<MirrorId, Pushes>,
    pub(crate) role: Role,
    pub(crate) started: Timestamp,
    pub(crate) now: Timestamp,
    /// Whether the clock guard holds issuing (`plausible_now` is an error), looked at once.
    pub(crate) held: bool,
}

/// Whether a mirror's latest push restores a row (`restored(m, R)`), and if all but its age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Restore {
    Proven,
    /// Every condition but `fresh` holds: the push received then.
    Stale(Timestamp),
    Not,
}

/// What the delete gate reads of a row (contract rows G1, G2), from the same judgment as the
/// findings.
pub(crate) struct Gate {
    /// T is `serves`.
    pub(crate) serves: bool,
    /// T is `not_judged`.
    pub(crate) not_judged: bool,
    /// Each mirror of M*(R) with its restore.
    pub(crate) restores: Vec<(MirrorId, Restore)>,
    /// Tenko's scope row, when the job's step-1 output names it.
    pub(crate) scope: Option<PrefixId>,
}

impl Gate {
    /// cleared(R): every mirror of M*(R), and at least one, restores the row.
    pub(crate) fn cleared(&self) -> bool {
        !self.restores.is_empty()
            && (self.restores.iter()).all(|(_, restore)| *restore == Restore::Proven)
    }
}

/// R per scope: a `silencing` row first, else the greatest (`silencing_at`, job).
pub(crate) fn newest<T>(rows: impl IntoIterator<Item = (Takeover, T)>) -> Vec<(Takeover, T)> {
    let mut newest: BTreeMap<IpNet, (Takeover, T)> = BTreeMap::new();
    let key = |row: &Takeover| {
        (
            row.state == TakeoverState::Silencing,
            row.silencing_at,
            row.job,
        )
    };
    for (row, extra) in rows {
        match newest.get(&row.scope) {
            Some((held, _)) if key(held) >= key(&row) => {}
            _ => {
                newest.insert(row.scope, (row, extra));
            }
        }
    }
    newest.into_values().collect()
}

/// The gate's reading of one newest row.
///
/// # Errors
///
/// Any store error.
pub(crate) fn gate(inputs: &Inputs<'_>, row: &Takeover) -> Result<Gate, MirrorError> {
    // The gate reads no other scope: `others_serve` changes findings only.
    judge(inputs, row, &[]).map(|(_, gate)| gate)
}

/// The takeover findings of every scope's newest row.
///
/// # Errors
///
/// Any store error; a record that does not decode is judged (the case `unknown`).
pub(crate) fn takeover_findings(
    inputs: &Inputs<'_>,
    takeovers: Vec<Takeover>,
) -> Result<Vec<Finding>, MirrorError> {
    let mut found: BTreeMap<(&'static str, Option<&'static str>), Collected> = BTreeMap::new();
    // Read only when a row is judged, so an installation without takeovers reads as before.
    let served = if takeovers.is_empty() {
        Vec::new()
    } else {
        // One undecodable scope row empties the whole list, so it sets no flag for any row.
        decoded(tenko_ipam::takeover::served(inputs.view))?.unwrap_or_default()
    };
    for (row, ()) in newest(takeovers.into_iter().map(|row| (row, ()))) {
        for raise in judge(inputs, &row, &served)?.0 {
            let entry = found.entry((raise.code, raise.case)).or_default();
            entry.1.insert(row.scope);
            entry.2.insert(row.id);
            entry.0.push(raise);
        }
    }
    Ok(found
        .into_iter()
        .map(|((code, case), (raises, scopes, takeovers))| {
            let ids: BTreeSet<MirrorId> = raises
                .iter()
                .flat_map(|raise| raise.mirrors.clone())
                .collect();
            let named: Vec<&Mirror> = ids
                .iter()
                .filter_map(|id| inputs.mirrors.iter().find(|mirror| mirror.id == *id))
                .collect();
            let severity = (code == TAKEOVER_BOTH_SILENT).then(|| {
                if raises.iter().any(|raise| raise.error) {
                    "error"
                } else {
                    "review"
                }
            });
            Finding {
                code,
                case,
                severity,
                mirrors: named
                    .iter()
                    .map(|mirror| (mirror.id, mirror.name.clone()))
                    .collect(),
                scopes: scopes.into_iter().collect(),
                takeovers: takeovers.into_iter().collect(),
                evidence: named
                    .iter()
                    .map(|mirror| Evidence {
                        mirror: mirror.id,
                        name: mirror.name.clone(),
                        push: inputs
                            .pushes
                            .get(&mirror.id)
                            .and_then(|pushes| pushes.evidence.clone()),
                        since: inputs.started,
                    })
                    .collect(),
                silent_since: raises.iter().filter_map(|raise| raise.silent_since).min(),
                deadline: raises.iter().filter_map(|raise| raise.deadline).min(),
            }
        })
        .collect())
}

fn after(at: Timestamp, secs: u64) -> Timestamp {
    at.checked_add(Duration::from_secs(secs)).unwrap_or(at)
}

/// M*(R): the row's mirror, its partner by the row and by the mirror row, that still exist.
pub(crate) fn members(row: &Takeover, mirrors: &[Mirror]) -> Vec<MirrorId> {
    let own = mirrors.iter().find(|mirror| mirror.id == row.mirror);
    let mut members: Vec<MirrorId> = Vec::new();
    for id in [
        Some(row.mirror),
        row.partner.as_ref().map(|partner| partner.mirror),
        own.and_then(|mirror| mirror.partner),
    ]
    .into_iter()
    .flatten()
    {
        if !members.contains(&id) && mirrors.iter().any(|mirror| mirror.id == id) {
            members.push(id);
        }
    }
    members
}

/// The run's own scope: the checked one, else the default VRF's prefix of the row's network,
/// where every takeover row lies; none when neither can be read.
fn own_scope(
    view: &dyn ReadView,
    row: &Takeover,
    checked: Option<&Checked>,
) -> Result<Option<PrefixId>, StoreError> {
    if let Some(checked) = checked {
        return Ok(Some(checked.scope));
    }
    let Some(vrf) = decoded(tenko_ipam::takeover::default_vrf(view))?.flatten() else {
        return Ok(None);
    };
    Ok(decoded(view.get_typed(&PREFIX_CIDRS, &(vrf, row.scope)))?
        .flatten()
        .map(|(prefix, _)| prefix))
}

/// A read whose record does not decode as none inside `Ok`; every other store error stays.
fn decoded<T>(read: Result<T, StoreError>) -> Result<Option<T>, StoreError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(StoreError::Codec(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether the role answers a takeover's scope, which is DHCPv4: `listeners` holds its relay
/// and direct DHCPv4 listeners, none once it stopped. Not `serving`, which DHCPv6 listeners
/// alone make true; a proxy DHCP listener (`proxies`) gives boot information and no address.
fn leases_v4(status: &DhcpStatus) -> bool {
    !status.listeners.is_empty()
}

/// The findings one newest row raises, and the delete gate's reading of it.
#[allow(
    clippy::too_many_lines,
    reason = "the rows of the contract, read top to bottom"
)]
fn judge(
    inputs: &Inputs<'_>,
    row: &Takeover,
    served: &[(PrefixId, IpNet)],
) -> Result<(Vec<Raise>, Gate), MirrorError> {
    let (view, now, held) = (inputs.view, inputs.now, inputs.held);
    // `clock::passed`, with the clock guard looked at once per call.
    let passed = |since: Timestamp, secs: u64| {
        held || stands_before(now, since) || now.saturating_since(since).as_secs() >= secs
    };
    // An absent record and one that does not decode are both `None`.
    let record: Option<Job> = decoded(view.get_typed(&JOBS, &row.job))?
        .flatten()
        .map(|(job, _)| job);
    let checked: Option<Checked> = record
        .as_ref()
        .and_then(|job| job.steps.first())
        .and_then(|step| step.output.as_ref())
        .and_then(|output| from_cbor(&output.0).ok());
    let job = match &record {
        None => JobSide::Final,
        Some(job) if job.state.is_terminal() => JobSide::Final,
        Some(job) if job.state == JobState::RollingBack || job.cancel_requested.is_some() => {
            JobSide::RollingBack
        }
        Some(job) if job.state == JobState::Waiting && silence_step(job).is_some() => {
            JobSide::Waiting
        }
        Some(_) => JobSide::Other,
    };
    // V: an open revert of the scope. Until T4d names its disable step, S stays the commit.
    let reverting = row.state == TakeoverState::Done
        && match &checked {
            Some(checked) => open_revert(view, ObjectRef::from(checked.scope))?,
            None => false,
        };
    let silence = match row.state {
        TakeoverState::Silencing | TakeoverState::RolledBack => row.silencing_at.unwrap_or(row.at),
        TakeoverState::Done => row.committed_at.unwrap_or(row.at),
        TakeoverState::Reverted => row.at,
    };
    let grace = u64::from(BOTH_SILENT_AFTER_SECS);
    let scope_row = match &checked {
        None => None,
        Some(checked) => Some(decoded(view.get_typed(&SCOPES, &checked.scope))?),
    };
    // A person deleted Tenko's scope: Tenko cannot answer it.
    let absent = matches!(scope_row, Some(Some(None)));
    let tenko = match scope_row {
        None => Tenko::Unknown,
        Some(scope_row) => match scope_row {
            None => Tenko::Unknown,
            Some(None) => Tenko::ScopeOff,
            Some(Some((scope, _))) if !scope.enabled => Tenko::ScopeOff,
            Some(Some((scope, revision))) => match &inputs.role {
                Role::Absent => Tenko::NotJudged,
                Role::Status(None) if !passed(inputs.started, ROLE_GRACE_SECS) => Tenko::NotJudged,
                Role::Status(Some(status)) if !passed(status.started, ROLE_GRACE_SECS) => {
                    Tenko::NotJudged
                }
                Role::Status(Some(status)) if leases_v4(status) => {
                    // An edit is loaded within milliseconds; behind only once it is 120 s old.
                    if status.revision < revision && passed(scope.updated.at, ROLE_GRACE_SECS) {
                        Tenko::Behind
                    } else {
                        Tenko::Serves
                    }
                }
                Role::Status(_) => Tenko::NotServing,
            },
        },
    };
    let off = !matches!(tenko, Tenko::Serves | Tenko::NotJudged);
    // Another Tenko scope, in any VRF, answers addresses of the scope while the role serves.
    let others_serve = matches!(&inputs.role, Role::Status(Some(status)) if leases_v4(status))
        && !tenko_ipam::takeover::answering(
            served,
            row.scope,
            own_scope(view, row, checked.as_ref())?,
            true,
        )
        .is_empty();
    let long = passed(silence, grace);
    // A failed revert of a committed row with Tenko off: shown at once, also after the run
    // closed and with no mirror left, since nothing else shows it; with no mirror left, the
    // scope's deletion ends it (below).
    let failed = off
        && row.state == TakeoverState::Done
        && !reverting
        && match &checked {
            Some(checked) => revert_failed(view, checked.scope, row)?,
            None => false,
        };

    let members = members(row, inputs.mirrors);
    let none = Pushes::default();
    let pushes = |id: &MirrorId| inputs.pushes.get(id).unwrap_or(&none);
    let quiet_after_silence = |id: &MirrorId| pushes(id).last_quiet.is_some_and(|at| at > silence);
    // counted(m, R): m's latest push came after the anchor E.
    let counted = |id: &MirrorId| -> Option<&PushFact> {
        let anchor = if row.state == TakeoverState::RolledBack && !quiet_after_silence(id) {
            row.at
        } else {
            silence
        };
        pushes(id)
            .evidence
            .as_ref()
            .filter(|push| push.received > anchor)
    };
    // fresh(p, m): the comparison of `Mirror::is_stale`, not `clock::passed`, so a held clock
    // does not end a restore while the pushes keep coming.
    let fresh = |id: &MirrorId, push: &PushFact| {
        inputs
            .mirrors
            .iter()
            .find(|mirror| mirror.id == *id)
            .is_some_and(|mirror| {
                !stands_before(now, push.received)
                    && now.saturating_since(push.received).as_secs() <= mirror.stale_after_secs()
            })
    };
    // restored(m, R), and for the gate whether only `fresh` fails.
    let restore = |id: &MirrorId| match counted(id) {
        Some(push)
            if bound_for(push, row.restore.get(id), row.scope, true)
                && (row.state != TakeoverState::Silencing || quiet_after_silence(id)) =>
        {
            if fresh(id, push) {
                Restore::Proven
            } else {
                Restore::Stale(push.received)
            }
        }
        _ => Restore::Not,
    };
    let gate = Gate {
        serves: tenko == Tenko::Serves,
        not_judged: tenko == Tenko::NotJudged,
        restores: members.iter().map(|id| (*id, restore(id))).collect(),
        scope: checked.as_ref().map(|checked| checked.scope),
    };
    let cleared = gate.cleared();
    let raise = |code, case, mirrors: Vec<MirrorId>| Raise {
        code,
        case,
        error: false,
        mirrors,
        silent_since: None,
        deadline: None,
    };
    let mut raises = Vec::new();

    if off && (long || failed) && !cleared {
        let window = row.state == TakeoverState::Silencing && job == JobSide::Waiting;
        let case = match (row.state, job) {
            (TakeoverState::Silencing, JobSide::Waiting) => Some(cases::WINDOW),
            (TakeoverState::Silencing, JobSide::RollingBack) => Some(cases::ROLLING_BACK),
            (TakeoverState::Silencing, _) => Some(cases::STUCK),
            (TakeoverState::RolledBack, _) => Some(cases::ROLLED_BACK),
            (TakeoverState::Reverted, _) => Some(cases::REVERTED),
            (TakeoverState::Done, _) if reverting => Some(cases::REVERTING),
            // While another scope answers, a new revert is refused and switching the own
            // scope on would add a second one: the other scope comes first, also after the run
            // closed and with no mirror left.
            (TakeoverState::Done, _) if failed && tenko == Tenko::ScopeOff && others_serve => {
                Some(cases::OVERLAP)
            }
            // With no mirror left a new revert is refused: a person who deleted the scope
            // chose Windows, and Tenko cannot answer it.
            (TakeoverState::Done, _) if failed && absent && members.is_empty() => None,
            (TakeoverState::Done, _) if failed => Some(cases::REVERT_FAILED),
            // K2: after the run closed, a scope off is the person's own.
            (TakeoverState::Done, _) if run_closed(view, row)? => None,
            (TakeoverState::Done, _) => Some(match tenko {
                Tenko::ScopeOff if others_serve => cases::OVERLAP,
                Tenko::ScopeOff => cases::SCOPE_OFF,
                Tenko::NotServing => cases::NOT_SERVING,
                _ => cases::UNKNOWN,
            }),
        }
        // G8: with no mirror left, only the delete gate's proof or an audited override took
        // the last one away; B1, B2 and B5 rest on Tenko's side alone and stay (B10).
        .filter(|case| {
            !members.is_empty()
                || ![
                    cases::STUCK,
                    cases::ROLLED_BACK,
                    cases::REVERTING,
                    cases::REVERTED,
                ]
                .contains(case)
        });
        if let Some(case) = case {
            let deadline = window.then(|| {
                record
                    .as_ref()
                    .and_then(silence_step)
                    .and_then(|deadline| *deadline)
                    .unwrap_or_else(|| after(silence, SILENCE_BUDGET_MAX))
            });
            raises.push(Raise {
                // The role may still serve its older image: `behind` in place of the row's case.
                case: Some(if tenko == Tenko::Behind {
                    cases::BEHIND
                } else {
                    case
                }),
                // `clock::passed` reads a time ahead of now as a clock set back, so the deadline
                // is compared as it stands; a held clock still makes it an error.
                error: deadline.is_none_or(|deadline| now >= deadline || held),
                silent_since: Some(silence),
                deadline,
                ..raise(TAKEOVER_BOTH_SILENT, None, members.clone())
            });
        }
    }
    if off && cleared && row.state == TakeoverState::Silencing && job == JobSide::Waiting {
        raises.push(raise(
            MIRROR_SCOPE_ACTIVE,
            Some(cases::WINDOW),
            members.clone(),
        ));
    }
    if tenko == Tenko::Serves || others_serve {
        // answers(m, R): "some" restore address on a relayed scope.
        let answer: Vec<MirrorId> = members
            .iter()
            .filter(|id| {
                counted(id)
                    .is_some_and(|push| bound_for(push, row.restore.get(id), row.scope, false))
            })
            .copied()
            .collect();
        let unread: Vec<MirrorId> = members
            .iter()
            .filter(|id| {
                counted(id).is_some_and(|push| class(push.bindings.as_deref()) == Class::Unread)
            })
            .copied()
            .collect();
        if !answer.is_empty() {
            raises.push(raise(MIRROR_SCOPE_ACTIVE, Some(cases::TWO_ANSWER), answer));
        }
        if !unread.is_empty() && tenko == Tenko::Serves {
            raises.push(raise(MIRROR_SCOPE_ACTIVE, Some(cases::UNREAD), unread));
        }
    }
    if row.state == TakeoverState::Done && !reverting {
        let late = after(silence, u64::from(NOT_STOPPED_AFTER_SECS));
        let running: Vec<MirrorId> = members
            .iter()
            .filter(|id| counted(id).is_some_and(|push| push.received > late))
            .copied()
            .collect();
        if !running.is_empty() {
            raises.push(raise(TAKEOVER_NOT_STOPPED, None, running));
        }
    }
    Ok((raises, gate))
}

/// While the job's silence step (step 4) waits for its task: its deadline field, set by the
/// notice.
fn silence_step(job: &Job) -> Option<&Option<Timestamp>> {
    match &job.steps.get(3)?.state {
        StepState::WaitingForManual { deadline, .. } => Some(deadline),
        _ => None,
    }
}

/// Whether a non-final revert job names `target`. As `tenko_ipam::takeover::open_job_on`, it
/// goes over the jobs not final, so its reads follow the node's open jobs and not the
/// object's history, and decodes only the record of a job that names `target`.
fn open_revert(view: &dyn ReadView, target: ObjectRef) -> Result<bool, MirrorError> {
    let kind = JobKind::from_static(REVERT_JOB);
    for state in JobState::ALL
        .into_iter()
        .filter(|state| !state.is_terminal())
    {
        let range = KeyRange::prefix(encode_key(&state));
        for ((_, id), (), _) in view.scan_typed(&BY_STATE, range, usize::MAX, false)? {
            if view
                .get(BY_TARGET.name(), &BY_TARGET.key(&(target, id)))?
                .is_some()
                && let Some(Some((job, _))) = decoded(view.get_typed(&JOBS, &id))?
                && job.spec.kind == kind
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether a revert job holding `scope` rolled back, was canceled or failed after `row` was
/// committed, while no takeover, revert or restore job holds the scope. Any such job answers
/// as the newest would: a revert that succeeded after the commit left the row `Reverted`, not
/// `Done`. An open job on the scope whose record does not decode counts as holding it. It
/// reads the scope's whole job history, so it is asked only for a committed row whose scope
/// Tenko does not serve.
fn revert_failed(
    view: &dyn ReadView,
    scope: PrefixId,
    row: &Takeover,
) -> Result<bool, MirrorError> {
    let Some(None) = decoded(tenko_ipam::takeover::open_job_on(view, scope))? else {
        return Ok(false);
    };
    let kind = JobKind::from_static(REVERT_JOB);
    let committed = row.committed_at.unwrap_or(row.at);
    for ((_, id), (), _) in view.scan_typed(
        &BY_TARGET,
        KeyRange::prefix(encode_key(&ObjectRef::from(scope))),
        usize::MAX,
        false,
    )? {
        if let Some(Some((job, _))) = decoded(view.get_typed(&JOBS, &id))?
            && job.spec.kind == kind
            && matches!(
                job.state,
                JobState::RolledBack | JobState::Canceled | JobState::Failed
            )
            && job.finished.is_some_and(|at| at > committed)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the row's run is closed: it names one and its `migrate.runs` row is gone.
fn run_closed(view: &dyn ReadView, row: &Takeover) -> Result<bool, MirrorError> {
    Ok(match row.run {
        Some(run) => view
            .get(tables::RUNS.name(), &tables::RUNS.key(&run))?
            .is_none(),
        None => false,
    })
}

/// `bound_for(p, m, R)`: the push shows m answering the scope. `restore` is m's bindings at the
/// notice; on a relayed scope `every` interface bound then must be bound again, or some.
fn bound_for(push: &PushFact, restore: Option<&Vec<IrBinding>>, scope: IpNet, every: bool) -> bool {
    let Some(bindings) = push
        .bindings
        .as_deref()
        .filter(|_| class(push.bindings.as_deref()) == Class::Bound)
    else {
        return false;
    };
    let bound = |address: &IpAddr| {
        bindings
            .iter()
            .any(|binding| binding.address == *address && binding.bound)
    };
    let restore: Vec<&IpAddr> = restore
        .into_iter()
        .flatten()
        .filter(|binding| binding.bound)
        .map(|binding| &binding.address)
        .collect();
    let inside: Vec<&IpAddr> = restore
        .iter()
        .copied()
        .filter(|address| scope.contains(*address))
        .collect();
    if !inside.is_empty() {
        // One interface on the network answers it.
        inside.into_iter().any(bound)
    } else if restore.is_empty() {
        bindings.iter().any(|binding| binding.bound)
    } else if every {
        // A relayed scope (K4).
        restore.into_iter().all(bound)
    } else {
        restore.into_iter().any(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(bindings: Option<Vec<IrBinding>>) -> PushFact {
        PushFact {
            sequence: 1,
            received: Timestamp::UNIX_EPOCH,
            bindings,
        }
    }

    fn on(address: [u8; 4], bound: bool) -> IrBinding {
        IrBinding {
            address: IpAddr::from(address),
            bound,
        }
    }

    #[test]
    fn a_push_is_unread_quiet_or_bound() {
        assert_eq!(class(None), Class::Unread);
        assert_eq!(class(Some(&[])), Class::Unread);
        assert_eq!(class(Some(&[on([192, 0, 2, 1], false)])), Class::Quiet);
        assert_eq!(
            class(Some(&[on([192, 0, 2, 1], false), on([192, 0, 2, 2], true)])),
            Class::Bound
        );
    }

    #[test]
    fn bound_for_takes_the_interface_inside_the_scope_then_every_one_then_any() {
        let scope: IpNet = "198.51.100.0/24".parse().expect("net");
        let inside = on([198, 51, 100, 1], true);
        let outside = on([192, 0, 2, 1], true);
        let both = vec![inside, outside];
        // Line 2: the in-scope interface decides.
        let only_out = push(Some(vec![on([198, 51, 100, 1], false), outside]));
        assert!(!bound_for(&only_out, Some(&both), scope, true));
        let only_in = push(Some(vec![inside, on([192, 0, 2, 1], false)]));
        assert!(bound_for(&only_in, Some(&both), scope, true));
        // Line 3: no restore address in the scope: every one bound, or some for `answers`.
        let relayed = vec![outside, on([192, 0, 2, 2], true)];
        let one = push(Some(vec![outside, on([192, 0, 2, 2], false)]));
        assert!(!bound_for(&one, Some(&relayed), scope, true));
        assert!(bound_for(&one, Some(&relayed), scope, false));
        let all = push(Some(vec![outside, on([192, 0, 2, 2], true)]));
        assert!(bound_for(&all, Some(&relayed), scope, true));
        // Line 4: no restore entry: any binding bound.
        assert!(bound_for(&one, None, scope, true));
        // Line 1: an unread or quiet push is never bound for.
        assert!(!bound_for(&push(None), None, scope, false));
        assert!(!bound_for(
            &push(Some(vec![on([192, 0, 2, 1], false)])),
            None,
            scope,
            false
        ));
    }
}
