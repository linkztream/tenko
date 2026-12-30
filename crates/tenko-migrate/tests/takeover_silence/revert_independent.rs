//! The revert of a committed window when its mirrors are gone, and the finding a failed revert
//! leaves, judged from the contract alone by a writer who did not read the revert's code. A
//! window of one scope (or of one scope served by a pair) is noticed and committed through the
//! product's calls; the revert is submitted as the route submits it and driven by the real
//! engine with the revert's own steps. Mirrors are deleted by the audited override; the
//! findings are read from a mirror service over the same store with a test role.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | the one mirror deleted; a pair with one deleted; a pair with both deleted | submit | 409 `migrate.takeover.state` `reason=no_mirror`, `params.scope`, nothing written; the pair with one left is accepted and succeeds |
//! | no mirror left, and the record reverted, a revert open, or the record without a run | submit | the other refusal (`reverted`, `running`, `window`), not `no_mirror` |
//! | the mirror deleted after the answer; between step 1's read and its commit; between steps 1 and 3 | drive | rolled back with step error `no_mirror`; Tenko serves on (steps 1) or the scope off and `both_silent` `revert_failed` (step 3); records `done` |
//! | a push of the mirror between step 1's read and its commit, and between step 3's read and its commit | drive | succeeded, records `reverted` |
//! | a revert ended rolled back, canceled or failed after the commit, and each state of Tenko's side, the run, the mirrors and the scope | findings | `both_silent` `revert_failed` `error`, or none, as the table in the test says |
//! | a revert job ended before the commit | findings | not `revert_failed` |
//! | two failed reverts; a failed one then one that succeeds; a failed one then an open one | findings | one `revert_failed`; none; none |

use std::net::SocketAddrV4;

use tenko_core::{dhcp::BindingState, migrate::findings::TAKEOVER_BOTH_SILENT};
use tenko_dhcp::{role::DhcpStatus, server::ListenerInfo, v4::engine::ListenMode};
use tenko_jobs::{StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview};
use tenko_migrate::{
    mirror::{Finding, RoleStatus, findings::cases},
    takeover::revert::{self, RevertSteps},
};

use super::*;

/// The refusal reason of a revert with no mirror left.
const NO_MIRROR: &str = "no_mirror";

/// A committed window of one scope, served by one server or by a pair.
async fn committed(paired: bool) -> Lab {
    let mut lab = Lab::prepare(Setup {
        paired,
        ..Setup::default()
    })
    .await;
    lab.start(Odd::None).await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
    lab
}

/// A role that serves every revision on a direct DHCPv4 listener, or none, and started long ago.
fn role(serving: bool) -> DhcpStatus {
    let none = [
        (BindingState::Free, 0),
        (BindingState::Active, 0),
        (BindingState::Expired, 0),
        (BindingState::Released, 0),
        (BindingState::Abandoned, 0),
        (BindingState::Reset, 0),
        (BindingState::Backup, 0),
    ];
    DhcpStatus {
        node: NodeId(1),
        serving,
        accepting: true,
        refusal: None,
        derived: None,
        probe: false,
        probe_expected: false,
        listeners: if serving {
            vec![ListenerInfo {
                address: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 67),
                mode: ListenMode::Direct,
                interface: None,
                workers: 1,
                link_layer: false,
            }]
        } else {
            Vec::new()
        },
        scopes: 1,
        leases: none,
        last_commit: None,
        revision: Revision(u64::MAX),
        lag: 0,
        started: Timestamp::UNIX_EPOCH,
        installs: 0,
        proxies: Vec::new(),
        listeners6: Vec::new(),
        scopes6: 0,
        leases6: none,
        ra: tenko_dhcp::ra::RaReport::default(),
        server_duid: None,
        relays: tenko_dhcp::relay::RelayReport::default(),
        limits: tenko_dhcp::limits::LimitReport::default(),
        lagging: None,
        heard: Vec::new(),
    }
}

/// A hook run before a step's call, given the lab's store parts.
type Before = Arc<dyn Fn() -> Option<Hook> + Send + Sync>;

/// A revert step that arms `before` on the probe at each of its calls: the hook then runs
/// between the step's read and its commit.
struct Armed {
    inner: Arc<dyn StepHandler>,
    probe: Arc<Probe>,
    before: Before,
    /// A hook run at the step's call itself, before its read.
    first: Option<Before>,
}

#[async_trait::async_trait]
impl StepHandler for Armed {
    fn kind(&self) -> StepKind {
        self.inner.kind()
    }

    fn idempotent(&self) -> bool {
        self.inner.idempotent()
    }

    fn all_or_nothing(&self) -> bool {
        self.inner.all_or_nothing()
    }

    async fn preview(&self, params: &[u8], view: &dyn ReadView) -> Result<StepPreview, StepError> {
        self.inner.preview(params, view).await
    }

    async fn execute(&self, params: &[u8], cx: &StepContext) -> Result<StepOutcome, StepError> {
        if let Some(hook) = self.first.as_ref().and_then(|first| first()) {
            hook.await;
        }
        if let Some(hook) = (self.before)() {
            self.probe.before_next(hook);
        }
        self.inner.execute(params, cx).await
    }

    async fn compensate(
        &self,
        params: &[u8],
        output: Option<&[u8]>,
        cx: &StepContext,
    ) -> Result<(), StepError> {
        self.inner.compensate(params, output, cx).await
    }
}

/// Where a hook runs in the revert job.
#[derive(Clone, Copy, Debug)]
enum At {
    /// At the call of step `0`, before its read.
    Call(usize),
    /// Between the read of step `0` and its commit.
    Commit(usize),
}

impl Lab {
    async fn submit(&self) -> Result<JobId, CodedError> {
        let id = TakeoverId::for_job(self.jobs[0]);
        revert::submit(&self.engine, &self.cx(), id, &|_| Ok(())).await
    }

    /// An engine on the probe with the revert's steps, no role closure, `hook` run once at
    /// `at` (or at every call when `every`).
    fn armed(&self, at: Option<At>, hook: Before, every: bool) -> JobEngine {
        let mut engine = JobEngine::with_clock(
            Arc::clone(&self.probe) as Arc<dyn Store>,
            EngineConfig::default(),
            Arc::new(self.clock.clone()),
        );
        let steps = Arc::new(RevertSteps {
            writer: self.writer.clone(),
            role: None,
            poll: Duration::from_millis(1),
        });
        let left = Arc::new(AtomicBool::new(true));
        let once: Before = Arc::new(move || {
            if every || left.swap(false, Ordering::SeqCst) {
                hook()
            } else {
                None
            }
        });
        let nothing: Before = Arc::new(|| None);
        for (k, handler) in steps.handlers().into_iter().enumerate() {
            engine.register(match at {
                Some(At::Call(step)) if step == k => Arc::new(Armed {
                    inner: handler,
                    probe: Arc::clone(&self.probe),
                    before: Arc::clone(&nothing),
                    first: Some(Arc::clone(&once)),
                }),
                Some(At::Commit(step)) if step == k => Arc::new(Armed {
                    inner: handler,
                    probe: Arc::clone(&self.probe),
                    before: Arc::clone(&once),
                    first: None,
                }),
                _ => handler,
            });
        }
        engine
    }

    /// A hook: mirror `m` deleted by a person's audited override.
    fn override_hook(&self, m: usize) -> Before {
        let (service, admin, id) = (
            Arc::clone(&self.service),
            self.admin.clone(),
            self.mirrors[m].0,
        );
        Arc::new(move || {
            let (service, admin) = (Arc::clone(&service), admin.clone());
            Some(Box::pin(async move {
                service
                    .delete_overriding(&admin, id, "gone by hand")
                    .await
                    .expect("deleted by the override");
            }) as Hook)
        })
    }

    async fn delete_mirror(&self, m: usize) {
        if let Some(hook) = self.override_hook(m)() {
            hook.await;
        }
    }

    /// A hook: a quiet push of mirror `m`, an ordinary push while the scope is Tenko's.
    fn push_hook(&self, m: usize) -> Before {
        let (service, id, pusher) = (
            Arc::clone(&self.service),
            self.mirrors[m].0,
            self.mirrors[m].1.clone(),
        );
        let decoded = Arc::new(Mutex::new(Some(self.snapshot(
            m,
            Some(vec![binding(m, false)]),
            self.clock.now(),
            |_| {},
        ))));
        Arc::new(move || {
            let decoded = decoded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()?;
            let (service, pusher) = (Arc::clone(&service), pusher.clone());
            Some(Box::pin(async move {
                service
                    .push(&pusher, id, decoded, ())
                    .await
                    .expect("the push accepted");
            }) as Hook)
        })
    }

    /// A hook: Tenko's takeover row of scope 0 written as it is, so every later commit that
    /// expects its revision is refused.
    fn touch_hook(&self) -> Before {
        let (store, id) = (self.store.clone(), TakeoverId::for_job(self.jobs[0]));
        Arc::new(move || {
            let store = store.clone();
            Some(Box::pin(async move {
                let view = store.read(ReadConsistency::Local).await.expect("view");
                let (row, _) = (view.get_typed(&TAKEOVERS, &id))
                    .expect("read")
                    .expect("row");
                let mut batch =
                    WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
                batch.put_typed(&TAKEOVERS, &id, &row).expect("encode");
                store.propose(batch).await.expect("another write");
            }) as Hook)
        })
    }

    /// A hook: Tenko's scope row written as it is, so a commit that expects its revision is
    /// refused.
    fn scope_hook(&self) -> Before {
        let (store, prefix) = (self.store.clone(), self.prefixes[0]);
        Arc::new(move || {
            let store = store.clone();
            Some(Box::pin(async move {
                let view = store.read(ReadConsistency::Local).await.expect("view");
                let (scope, _) = (view.get_typed(&SCOPES, &prefix))
                    .expect("read")
                    .expect("scope");
                let mut batch =
                    WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
                batch.put_typed(&SCOPES, &prefix, &scope).expect("encode");
                store.propose(batch).await.expect("another write");
            }) as Hook)
        })
    }

    /// A revert submitted and driven to its end with `engine`.
    async fn revert_with(&self, engine: &JobEngine) -> Job {
        let id = self.submit().await.expect("submitted");
        engine.drive_once(id).await.expect("driven")
    }

    /// A revert whose step 3 is refused at every commit: rolled back with the scope off.
    async fn failed_revert(&self) -> Job {
        let engine = self.armed(Some(At::Commit(2)), self.touch_hook(), true);
        let job = self.revert_with(&engine).await;
        assert_eq!(job.state, JobState::RolledBack, "setup: {:?}", job.error);
        assert!(!self.scopes().await[0].0, "setup: the scope off");
        job
    }

    /// The takeover row of scope 0 as the store holds it.
    async fn row(&self) -> Takeover {
        let id = TakeoverId::for_job(self.jobs[0]);
        (self.view().await.get_typed(&TAKEOVERS, &id))
            .expect("read")
            .expect("a row")
            .0
    }

    async fn put_job(&self, job: &Job) {
        self.write(|batch| {
            batch.put_typed(&JOBS, &job.id, job).expect("encode");
        })
        .await;
    }

    /// Fabricated: Tenko's scope switched on or off by a person's write.
    async fn set_scope(&self, on: bool) {
        let (mut scope, _) = (self.view().await.get_typed(&SCOPES, &self.prefixes[0]))
            .expect("read")
            .expect("scope");
        scope.enabled = on;
        let prefix = self.prefixes[0];
        self.write(|batch| {
            batch.put_typed(&SCOPES, &prefix, &scope).expect("encode");
        })
        .await;
    }

    /// The `both_silent` findings read by a mirror service over the lab's store with `role`.
    async fn silent(&self, role: Option<DhcpStatus>) -> Vec<Finding> {
        let read: RoleStatus = Arc::new(move || role.clone());
        let service = MirrorService::new(self.store.clone(), Arc::clone(&self.env.service))
            .with_clock(Arc::new(Shared(self.clock.clone())))
            .with_role(read);
        (service.findings().await.expect("findings"))
            .into_iter()
            .filter(|finding| finding.code == TAKEOVER_BOTH_SILENT)
            .collect()
    }
}

fn step_reason(job: &Job) -> Option<String> {
    (job.error.as_ref()).and_then(|error| error.params.get("reason").cloned())
}

fn failed_cases(findings: &[Finding]) -> usize {
    (findings.iter())
        .filter(|finding| finding.case == Some(cases::REVERT_FAILED))
        .count()
}

// ---------------------------------------------------------------------------------------
// The route: no mirror left.

/// A window whose record has no mirror left is refused with `no_mirror` naming the scope, and
/// nothing is written; a pair that lost one of its mirrors is accepted and reverts.
#[tokio::test]
async fn a_record_with_no_mirror_left_is_refused_and_one_mirror_of_a_pair_is_enough() {
    for (paired, deleted, refused) in [
        (false, &[0][..], true),
        (true, &[0][..], false),
        (true, &[1][..], false),
        (true, &[0, 1][..], true),
    ] {
        let what = format!("paired {paired}, deleted {deleted:?}");
        let lab = committed(paired).await;
        for m in deleted {
            lab.delete_mirror(*m).await;
        }
        let before = lab.revision().await;
        let answer = lab.submit().await;
        if refused {
            let error = answer.expect_err(&what);
            assert_eq!(error.code, STATE, "{what}");
            assert_eq!(
                error.params.get("reason").map(String::as_str),
                Some(NO_MIRROR),
                "{what}"
            );
            assert_eq!(
                error.params.get("scope").cloned(),
                Some(IpNet::from(net(0)).to_string()),
                "{what}"
            );
            assert_eq!(lab.revision().await, before, "{what}: nothing written");
        } else {
            let id = answer.expect(&what);
            let job = lab.engine.drive_once(id).await.expect("driven");
            assert_eq!(job.state, JobState::Succeeded, "{what}: {:?}", job.error);
            assert_eq!(
                lab.row_states().await,
                [Some(TakeoverState::Reverted)],
                "{what}"
            );
        }
    }
}

/// `no_mirror` is judged after the record's state, an open revert and the window: with no
/// mirror left those refusals answer, and nothing is written.
#[tokio::test]
async fn no_mirror_is_judged_after_the_other_refusals() {
    for case in ["reverted", "running", "window"] {
        let lab = committed(false).await;
        let open = if case == "running" {
            Some(lab.submit().await.expect("the first revert"))
        } else {
            None
        };
        if case == "reverted" {
            let job = lab
                .engine
                .drive_once(lab.submit().await.expect("submitted"))
                .await;
            assert_eq!(job.expect("driven").state, JobState::Succeeded, "setup");
        }
        lab.delete_mirror(0).await;
        if case == "window" {
            let mut row = lab.row().await;
            row.run = None;
            lab.write(|batch| {
                batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
            })
            .await;
        }
        let before = lab.revision().await;
        let error = lab.submit().await.expect_err(case);
        let reason = error.params.get("reason").cloned();
        assert_ne!(reason.as_deref(), Some(NO_MIRROR), "{case}: {error:?}");
        if case == "running" {
            assert_eq!(error.code, codes::TAKEOVER_RUNNING, "{case}");
            assert_eq!(
                error.params.get("job").cloned(),
                open.map(|id| id.to_string()),
                "{case}"
            );
        } else {
            assert_eq!(error.code, STATE, "{case}");
            assert_eq!(reason.as_deref(), Some(case), "{case}");
        }
        assert_eq!(lab.revision().await, before, "{case}: nothing written");
    }
}

// ---------------------------------------------------------------------------------------
// The steps: the last mirror deleted after the answer.

/// The last mirror deleted after the route answered: before step 1, between step 1's read and
/// its commit, or between steps 1 and 3. Step 1 refused leaves Tenko serving; step 3 refused
/// leaves the scope off with a finding. The job rolls back, the records stay `done`.
#[tokio::test]
async fn the_last_mirror_deleted_during_the_job_rolls_it_back() {
    for (at, scope_on) in [
        (At::Call(0), true),
        (At::Commit(0), true),
        (At::Call(2), false),
        (At::Commit(2), false),
    ] {
        let what = format!("{at:?}");
        let lab = committed(false).await;
        lab.later(121);
        let engine = lab.armed(Some(at), lab.override_hook(0), false);
        let job = lab.revert_with(&engine).await;
        assert_eq!(job.state, JobState::RolledBack, "{what}: {:?}", job.error);
        assert_eq!(step_reason(&job).as_deref(), Some(NO_MIRROR), "{what}");
        assert_eq!(lab.scopes().await[0].0, scope_on, "{what}: the scope");
        assert_eq!(
            lab.row_states().await,
            [Some(TakeoverState::Done)],
            "{what}"
        );
        let silent = lab.silent(Some(role(true))).await;
        if scope_on {
            assert!(silent.is_empty(), "{what}: Tenko serves: {silent:?}");
        } else {
            assert_eq!(failed_cases(&silent), 1, "{what}: {silent:?}");
            assert_eq!(silent.len(), 1, "{what}: {silent:?}");
            assert_eq!(silent[0].severity, Some("error"), "{what}");
        }
    }
}

/// An ordinary push of the mirror between a step's read and its commit refuses nothing: the
/// revert succeeds and the record is `reverted`.
#[tokio::test]
async fn a_push_between_a_steps_read_and_its_commit_refuses_nothing() {
    for step in [0, 2] {
        let lab = committed(false).await;
        let engine = lab.armed(Some(At::Commit(step)), lab.push_hook(0), false);
        let job = lab.revert_with(&engine).await;
        assert_eq!(
            job.state,
            JobState::Succeeded,
            "step {step}: {:?}",
            job.error
        );
        assert_eq!(
            lab.row_states().await,
            [Some(TakeoverState::Reverted)],
            "step {step}"
        );
        assert!(!lab.scopes().await[0].0, "step {step}");
    }
}

// ---------------------------------------------------------------------------------------
// The finding of a failed revert.

/// What happens to the window after its revert failed, before the findings are read.
#[derive(Clone, Copy, Debug)]
enum After {
    /// Nothing: the scope off, the run open, the mirror left.
    Nothing,
    RunClosed,
    /// The job record ends `Failed` in place of `RolledBack` (fabricated).
    Failed,
    /// The scope switched on again by a person.
    ScopeOn,
    MirrorGone,
    ScopeDeleted,
    MirrorGoneScopeDeleted,
    /// No mirror left; the scope deleted, then created again switched off.
    MirrorGoneScopeAgain,
    /// No mirror left, the run closed.
    MirrorGoneRunClosed,
}

/// A revert rolled back after the commit leaves `both_silent` case `revert_failed`, level
/// error, at once, run open or closed, mirrors or none, in place of the scope's own case. It
/// ends when Tenko serves, and with no mirror left when the scope is deleted; not when the
/// scope is only off, nor when it is deleted while a mirror is left.
#[tokio::test]
async fn a_failed_revert_is_raised_until_its_ends() {
    for (after, serving, raised) in [
        (After::Nothing, true, true),
        (After::Nothing, false, true),
        (After::RunClosed, true, true),
        (After::Failed, true, true),
        (After::ScopeOn, true, false),
        (After::ScopeOn, false, true),
        (After::MirrorGone, true, true),
        (After::MirrorGoneRunClosed, true, true),
        (After::ScopeDeleted, true, true),
        (After::MirrorGoneScopeDeleted, true, false),
        (After::MirrorGoneScopeAgain, true, true),
    ] {
        let what = format!("{after:?}, role serving {serving}");
        let lab = committed(false).await;
        // Long past the commit: the alarm of a committed window has no grace left.
        lab.later(121);
        let mut job = lab.failed_revert().await;
        let saved = (lab.view().await.get_typed(&SCOPES, &lab.prefixes[0]))
            .expect("read")
            .expect("scope")
            .0;
        let prefix = lab.prefixes[0];
        let run = lab.run;
        let gone = matches!(
            after,
            After::MirrorGone
                | After::MirrorGoneScopeDeleted
                | After::MirrorGoneScopeAgain
                | After::MirrorGoneRunClosed
        );
        if gone {
            lab.delete_mirror(0).await;
        }
        match after {
            After::RunClosed | After::MirrorGoneRunClosed => {
                lab.write(|batch| {
                    batch.delete_typed(&RUNS, &run);
                })
                .await;
            }
            After::Failed => {
                job.state = JobState::Failed;
                lab.put_job(&job).await;
            }
            After::ScopeOn => lab.set_scope(true).await,
            After::ScopeDeleted | After::MirrorGoneScopeDeleted | After::MirrorGoneScopeAgain => {
                lab.write(|batch| {
                    batch.delete_typed(&SCOPES, &prefix);
                })
                .await;
            }
            After::Nothing | After::MirrorGone => {}
        }
        if matches!(after, After::MirrorGoneScopeAgain) {
            let mut again = saved.clone();
            again.enabled = false;
            lab.write(|batch| {
                batch.put_typed(&SCOPES, &prefix, &again).expect("encode");
            })
            .await;
        }
        let silent = lab.silent(Some(role(serving))).await;
        if raised {
            assert_eq!(silent.len(), 1, "{what}: {silent:?}");
            assert_eq!(silent[0].case, Some(cases::REVERT_FAILED), "{what}");
            assert_eq!(silent[0].severity, Some("error"), "{what}");
            assert_eq!(silent[0].scopes, [IpNet::from(net(0))], "{what}");
        } else {
            assert_eq!(failed_cases(&silent), 0, "{what}: {silent:?}");
        }
    }
}

/// A revert canceled after the commit counts as a failed one while the scope is off.
#[tokio::test]
async fn a_canceled_revert_is_raised_while_the_scope_is_off() {
    let lab = committed(false).await;
    lab.later(121);
    let id = lab.submit().await.expect("submitted");
    lab.engine.cancel(id, &lab.cx()).await.expect("canceled");
    let job = lab.engine.drive_once(id).await.expect("driven");
    assert_eq!(job.state, JobState::Canceled, "setup");
    lab.set_scope(false).await;
    let silent = lab.silent(Some(role(true))).await;
    assert_eq!(failed_cases(&silent), 1, "{silent:?}");
    assert_eq!(silent.len(), 1, "{silent:?}");
}

/// A revert whose step 1 was refused leaves Tenko serving: no finding.
#[tokio::test]
async fn a_refused_first_step_leaves_tenko_serving_and_no_finding() {
    let lab = committed(false).await;
    lab.later(121);
    let engine = lab.armed(Some(At::Commit(0)), lab.scope_hook(), true);
    let job = lab.revert_with(&engine).await;
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    assert!(lab.scopes().await[0].0, "Tenko serves");
    let silent = lab.silent(Some(role(true))).await;
    assert!(silent.is_empty(), "{silent:?}");
}

/// A revert job that ended before the record was committed is not a failed revert of it.
#[tokio::test]
async fn a_revert_ended_before_the_commit_is_not_counted() {
    let lab = committed(false).await;
    lab.later(121);
    let mut job = lab.failed_revert().await;
    let committed_at = lab.row().await.committed_at.expect("the commit's time");
    job.finished = committed_at.checked_sub(Duration::from_secs(1));
    lab.put_job(&job).await;
    let silent = lab.silent(Some(role(true))).await;
    assert_eq!(failed_cases(&silent), 0, "{silent:?}");
    assert_eq!(silent.len(), 1, "the scope is off: {silent:?}");
}

/// Several reverts in one history: two failed ones raise one finding; a failed one followed
/// by one that succeeds, or by one still open, raises none.
#[tokio::test]
async fn several_reverts_answer_as_the_newest() {
    for then in ["failed", "succeeded", "open"] {
        let lab = committed(false).await;
        lab.later(121);
        lab.failed_revert().await;
        lab.later(1);
        match then {
            "failed" => {
                lab.failed_revert().await;
            }
            "succeeded" => {
                let job = lab.revert_with(&lab.engine).await;
                assert_eq!(job.state, JobState::Succeeded, "setup: {:?}", job.error);
            }
            _ => {
                lab.submit().await.expect("an open revert");
            }
        }
        let silent = lab.silent(Some(role(true))).await;
        let expected = usize::from(then == "failed");
        assert_eq!(failed_cases(&silent), expected, "{then}: {silent:?}");
        if then == "failed" {
            assert_eq!(silent.len(), 1, "{then}: {silent:?}");
        }
    }
}

#[path = "revert_answering.rs"]
mod answering;
