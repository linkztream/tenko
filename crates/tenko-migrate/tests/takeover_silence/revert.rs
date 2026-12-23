//! The revert of a committed window: a window of two scopes (one lease with its name in scope
//! 0) is noticed and committed through the product's calls; the revert is then submitted as
//! the revert route submits it and driven by the real engine. Another Tenko scope that answers
//! the network is `revert_answering.rs`'s.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | the committed window | submit, drive | one job, no parameters, the union of the window jobs' targets; scopes off, one revert audit per scope; records `reverted` at step 1's end; leases and records untouched |
//! | the window reverted, or rolled back | submit | 409 `migrate.takeover.state`, `reverted` or `rolled_back` |
//! | a revert job open | submit again | 409 `migrate.takeover.running`, `reason=job`, the job; the scope held |
//! | a record of the window not done, the record without a run, a newer record of another window governing a scope (fabricated) | submit | 409 `window`, nothing written |
//! | a record of the same run with another notice (fabricated) | submit, drive | that scope left out |
//! | a scope's prefix renumbered (fabricated) | submit; drive a job submitted before | 409 `renumbered`, `params.scope`; the job rolled back, the scope on |
//! | a scope switched on after step 1 (fabricated) | drive | step 2 fails `window`; rolled back, records `done` |
//! | the window's scope absent or off, created or switched on before step 3's read or its commit (fabricated) | drive | step 3 fails `window`; rolled back, records `done` |
//! | the window's scope absent, created between step 1's read and its commit (fabricated) | drive | step 1 runs again and switches it off; succeeded |
//! | a scope switched off by a person, then a person's enable decided before the revert | the enable lands after the revert | refused on its precondition; the scope off, the record `reverted` |
//! | step 1's commit lands but answers `Timeout` | drive | settled by the engine's reload; succeeded |
//! | step 1's commit, or step 3's, refused every time by another write | drive; submit again | rolled back after the engine's reruns, records `done`; the second job reverts |
//! | the role: none, then behind, then at the image; not serving; never at the image | drive | waits, then succeeded; succeeded; rolled back at the timeout with the scopes off |
//! | a cancel while step 2 waits | drive | canceled, the scopes off, the records `done` |
//! | step 1's commit, or step 3's, refused once by another write | drive | the step runs again: the same values; succeeded |
//! | a cancel stored after step 3 answered, before its commit; a process ended there, then a cancel; step 3's commit held past its timeout | drive | the job and the records agree: canceled or rolled back with records `done`, or succeeded with them `reverted` |
//! | every mirror of the window deleted | submit | 409 `migrate.takeover.state`, `no_mirror`, `params.scope`; nothing written |
//! | a pair with one of its mirrors deleted | submit, drive | succeeded |
//! | the mirror deleted after the route answered | drive | step 1 fails `no_mirror`; rolled back, the scope on |
//! | the mirror deleted between step 1's read and its commit; a push there | drive | the batch refused, the rerun fails `no_mirror`, the scope on; the push refuses nothing |
//! | a cancel stored after step 1 answered, before its commit | drive | canceled, the scopes off: step 1's write is kept |
//! | the record written, rolled back or reverted between the submit's read and its batch | submit | 409 `migrate.takeover.state`, `moved` with `params.row_state`, `rolled_back` or `reverted`; no job |
//! | the mirror deleted by the override between steps 1 and 3 | drive | step 3 fails `no_mirror`; rolled back, the scope off, the record `done`, `both_silent` `revert_failed` |

use tenko_core::{
    Coded as _, Revision,
    dhcp::{BindingState, audit::SCOPE_REVERT},
};
use tenko_dhcp::role::DhcpStatus;
use tenko_jobs::{StepContext, StepError, StepHandler, StepKind, StepOutcome, StepPreview};
use tenko_migrate::{
    mirror::RoleStatus,
    takeover::revert::{self, REVERT_APPLY_SECS, RevertSteps},
};

use super::*;

/// The committed window of `scopes` scopes, scope 0 with Windows' lease and names.
async fn committed(scopes: u16) -> Lab {
    committed_with(Setup {
        scopes,
        leases: named_lease,
        ..Setup::default()
    })
    .await
}

/// The committed window of `setup`.
async fn committed_with(setup: Setup) -> Lab {
    let mut lab = Lab::prepare(setup).await;
    lab.windows(120, 1, "pc1").await;
    lab.start(Odd::None).await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
    lab
}

/// What a revert keeps: the leases and the names.
fn kept() -> [TableName; 3] {
    [
        LEASES.name().clone(),
        RRSETS.name().clone(),
        NAME_OWNERS.name().clone(),
    ]
}

/// The status of a role that serves the image at `revision`.
fn role_at(revision: u64, serving: bool) -> DhcpStatus {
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
        listeners: Vec::new(),
        scopes: 1,
        leases: none,
        last_commit: None,
        revision: Revision(revision),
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
    }
}

impl Lab {
    async fn submit_revert(&self, k: usize) -> Result<JobId, CodedError> {
        let id = TakeoverId::for_job(self.jobs[k]);
        revert::submit(&self.engine, &self.cx(), id, &|_| Ok(())).await
    }

    /// The revert's steps over the lab's writer with `role`.
    fn revert_steps(&self, role: Option<RoleStatus>) -> Arc<RevertSteps> {
        Arc::new(RevertSteps {
            writer: self.writer.clone(),
            role,
            poll: Duration::from_millis(1),
        })
    }

    /// An engine on the lab's probe and clock with only the revert's handlers, over `role`.
    fn revert_engine(&self, role: Option<RoleStatus>) -> JobEngine {
        self.revert_engine_around(role, 0, None, None)
    }

    /// [`Lab::revert_engine`] with `before` and `after` run around each call of step `step`.
    fn revert_engine_around(
        &self,
        role: Option<RoleStatus>,
        step: usize,
        mut before: Option<Around>,
        mut after: Option<Around>,
    ) -> JobEngine {
        let mut engine = JobEngine::with_clock(
            Arc::clone(&self.probe) as Arc<dyn Store>,
            EngineConfig::default(),
            Arc::new(self.clock.clone()),
        );
        for (k, handler) in self.revert_steps(role).handlers().into_iter().enumerate() {
            engine.register(if k == step {
                Arc::new(Wrapped {
                    inner: handler,
                    before: before.take(),
                    after: after.take(),
                })
            } else {
                handler
            });
        }
        engine
    }

    async fn takeover(&self, k: usize) -> (Takeover, Revision) {
        let id = TakeoverId::for_job(self.jobs[k]);
        (self.view().await.get_typed(&TAKEOVERS, &id))
            .expect("read")
            .expect("the row")
    }

    /// Fabricated: the row of scope `k` changed by `edit`.
    async fn edit_row(&self, k: usize, edit: impl FnOnce(&mut Takeover)) {
        let (mut row, _) = self.takeover(k).await;
        edit(&mut row);
        self.write(|batch| {
            batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
        })
        .await;
    }

    /// Fabricated: scope `k`'s `enabled` set by a person's write.
    async fn switch(&self, k: usize, on: bool) {
        let (mut scope, _) = (self.view().await.get_typed(&SCOPES, &self.prefixes[k]))
            .expect("read")
            .expect("scope");
        scope.enabled = on;
        self.write(|batch| {
            batch
                .put_typed(&SCOPES, &self.prefixes[k], &scope)
                .expect("encode");
        })
        .await;
    }

    fn states(&self, end: TakeoverState) -> Vec<Option<TakeoverState>> {
        vec![Some(end); self.jobs.len()]
    }
}

/// A hook run around a step's call, given its job.
type Around = Arc<dyn Fn(JobId) -> Hook + Send + Sync>;

/// A revert step with a hook before and after its own call.
struct Wrapped {
    inner: Arc<dyn StepHandler>,
    before: Option<Around>,
    after: Option<Around>,
}

#[async_trait::async_trait]
impl StepHandler for Wrapped {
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
        if let Some(before) = &self.before {
            before(cx.job).await;
        }
        let outcome = self.inner.execute(params, cx).await;
        if let Some(after) = &self.after {
            after(cx.job).await;
        }
        outcome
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

/// The job and the records agree: every record `reverted` if and only if the job succeeded,
/// else every record `done`; the scopes off either way.
async fn assert_agree(lab: &Lab, job: &Job) {
    let end = if job.state == JobState::Succeeded {
        TakeoverState::Reverted
    } else {
        TakeoverState::Done
    };
    let states = lab.row_states().await;
    assert_eq!(states, lab.states(end), "{:?}: {:?}", job.state, job.error);
    assert!(on(lab).await.iter().all(|on| !on), "the scopes off");
}

/// The scopes' `enabled`.
async fn on(lab: &Lab) -> Vec<bool> {
    lab.scopes().await.into_iter().map(|(on, ..)| on).collect()
}

fn params(error: &CodedError, key: &str) -> Option<String> {
    error.params.get(key).cloned()
}

#[tokio::test]
async fn a_revert_switches_the_window_off_and_marks_it_reverted() {
    let lab = committed(2).await;
    let before = lab.scan(&kept()).await;
    let job = lab.submit_revert(1).await.expect("submitted");
    let record = lab.job(job).await;
    assert_eq!(record.spec.kind.as_str(), "migrate.takeover.revert");
    let mut union = Vec::new();
    for id in &lab.jobs {
        for target in lab.job(*id).await.spec.targets {
            if !union.contains(&target) {
                union.push(target);
            }
        }
    }
    assert_eq!(record.spec.targets, union);
    let none = HexBytes(
        to_cbor(&BTreeMap::<String, u8>::new())
            .expect("cbor")
            .to_vec(),
    );
    assert!(record.spec.steps.iter().all(|step| step.params == none));
    let done = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(on(&lab).await, [false, false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
    let disabled = done.steps[0].finished.expect("step 1 ended");
    for k in 0..2 {
        assert_eq!(lab.takeover(k).await.0.at, disabled, "scope {k}");
    }
    assert_eq!(lab.audits(SCOPE_REVERT.as_str()).await, 2);
    assert_eq!(
        lab.scan(&kept()).await,
        before,
        "leases and names untouched"
    );
    assert_eq!(
        revert::run_of(lab.view().await.as_ref(), &done).expect("read"),
        Some(lab.run)
    );
}

#[tokio::test]
async fn a_reverted_or_rolled_back_window_is_not_reverted_again() {
    let lab = committed(1).await;
    let job = lab.submit_revert(0).await.expect("submitted");
    lab.engine.drive_once(job).await.expect("driven");
    let before = lab.written().await;
    assert_eq!(
        reason(lab.submit_revert(0).await),
        (STATE.to_owned(), Some("reverted".to_owned()))
    );
    assert_eq!(lab.written().await, before);

    let (lab, _) = adopted().await;
    let notice = lab.notice().await.expect("noticed");
    lab.clock.set(secs(notice.deadline, 1));
    lab.drive().await;
    lab.assert_rolled_back(JobState::RolledBack).await;
    assert_eq!(
        reason(lab.submit_revert(0).await),
        (STATE.to_owned(), Some("rolled_back".to_owned()))
    );
}

#[tokio::test]
async fn an_open_revert_job_refuses_a_second_and_holds_the_scope() {
    let lab = committed(1).await;
    let first = lab.submit_revert(0).await.expect("submitted");
    let error = lab.submit_revert(0).await.expect_err("refused");
    assert_eq!(error.code, codes::TAKEOVER_RUNNING);
    assert_eq!(params(&error, "reason").as_deref(), Some("job"));
    assert_eq!(params(&error, "job"), Some(first.to_string()));
    let view = lab.view().await;
    let held = tenko_ipam::takeover::scope_held(view.as_ref(), lab.prefixes[0], net(0).into());
    assert_eq!(held.expect("read"), Some("job"));
}

/// A record of the window not `done`, the `{id}` record without a run, or a newer record
/// of another window that governs a scope of it (each fabricated): 409 `window`.
#[tokio::test]
async fn records_that_are_not_one_committed_window_are_refused() {
    type Edit = fn(&mut Takeover);
    let cases: [(&str, usize, Edit); 3] = [
        ("silencing", 1, |row| row.state = TakeoverState::Silencing),
        ("no run", 0, |row| row.run = None),
        ("a newer record governs", 1, |row| {
            // Of another run and of a job whose record is gone: it governs the network, yet
            // is no member of the window and names no prefix.
            row.job = JobId::generate();
            row.id = TakeoverId::for_job(row.job);
            row.run = Some(DelegationId::generate());
        }),
    ];
    for (what, k, edit) in cases {
        let lab = committed(2).await;
        if what == "a newer record governs" {
            let (mut row, _) = lab.takeover(k).await;
            edit(&mut row);
            lab.write(|batch| {
                batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
            })
            .await;
        } else {
            lab.edit_row(k, edit).await;
        }
        let before = lab.written().await;
        assert_eq!(
            reason(lab.submit_revert(0).await),
            (STATE.to_owned(), Some("window".to_owned())),
            "{what}"
        );
        assert_eq!(lab.written().await, before, "{what}");
    }
}

/// A record of the same run with another notice is of another window: the revert of scope
/// 0's window leaves it out.
#[tokio::test]
async fn a_record_of_another_notice_is_not_reverted_with_the_window() {
    let lab = committed(2).await;
    lab.edit_row(1, |row| {
        row.silencing_at = row.silencing_at.map(|at| secs(at, 1));
    })
    .await;
    let job = lab.submit_revert(0).await.expect("submitted");
    let targets = lab.job(job).await.spec.targets;
    assert!(targets.contains(&ObjectRef::from(lab.prefixes[0])));
    assert!(!targets.contains(&ObjectRef::from(lab.prefixes[1])));
    let done = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(on(&lab).await, [false, true]);
    let states = lab.row_states().await;
    assert_eq!(
        states,
        [Some(TakeoverState::Reverted), Some(TakeoverState::Done)]
    );
}

#[tokio::test]
async fn a_renumbered_prefix_refuses_the_revert_and_its_steps() {
    let renumber = |lab: &Lab| {
        let (store, prefix) = (lab.store.clone(), lab.prefixes[0]);
        async move {
            let view = store.read(ReadConsistency::Local).await.expect("view");
            let (mut row, _) = (view.get_typed(&PREFIXES, &prefix))
                .expect("read")
                .expect("prefix");
            row.cidr = net(9).into();
            // Fabricated: the prefix renumbered while its takeover is done.
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
            batch.put_typed(&PREFIXES, &prefix, &row).expect("encode");
            store.propose(batch).await.expect("commit");
        }
    };
    let lab = committed(1).await;
    renumber(&lab).await;
    let error = lab.submit_revert(0).await.expect_err("refused");
    assert_eq!(
        (
            &*error.code,
            params(&error, "reason"),
            params(&error, "scope")
        ),
        (
            STATE,
            Some("renumbered".to_owned()),
            Some(net(0).to_string())
        )
    );

    let lab = committed(1).await;
    let job = lab.submit_revert(0).await.expect("submitted");
    renumber(&lab).await;
    let done = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(done.error.map(|error| error.code), Some(STATE.into()));
    assert_eq!(on(&lab).await, [true], "nothing written");
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
}

/// A record of the window that is no longer `done` when step 1 runs (fabricated): the step
/// fails with `window` and switches nothing off.
#[tokio::test]
async fn a_record_not_done_at_step_1_fails_it_and_writes_nothing() {
    let lab = committed(2).await;
    let job = lab.submit_revert(0).await.expect("submitted");
    lab.edit_row(1, |row| row.state = TakeoverState::Silencing)
        .await;
    let done = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(done.error.map(|error| error.code), Some(STATE.into()));
    assert_eq!(on(&lab).await, [true, true], "nothing written");
}

#[tokio::test]
async fn a_scope_switched_on_after_step_1_fails_step_2() {
    let lab = committed(1).await;
    let engine = lab.revert_engine_around(None, 1, Some(put_scope(&lab, Some(true))), None);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    let error = done.error.expect("the error");
    let refused = (&*error.code, params(&error, "reason"));
    assert_eq!(refused, (STATE, Some("window".to_owned())));
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
}

/// A person switched scope 0 off before the revert, then decided to switch it on in a view
/// read before it (fabricated: the batch the scope's update would write, expecting the
/// revision read); the enable lands after the revert and is refused.
#[tokio::test]
async fn an_enable_decided_before_the_revert_is_refused_after_it() {
    let lab = committed(1).await;
    lab.switch(0, false).await;
    let (mut scope, read) = (lab.view().await.get_typed(&SCOPES, &lab.prefixes[0]))
        .expect("read")
        .expect("scope");
    scope.enabled = true;
    let mut enable = WriteBatch::for_request(&lab.cx());
    enable.expect_typed(&SCOPES, &lab.prefixes[0], Some(read));
    enable
        .put_typed(&SCOPES, &lab.prefixes[0], &scope)
        .expect("encode");
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    let refused = lab.store.propose(enable).await;
    assert!(
        matches!(refused, Err(StoreError::PreconditionFailed(_))),
        "{refused:?}"
    );
    assert_eq!(on(&lab).await, [false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
}

/// A write of `lab`'s scope 0, switched `on` or as it is, run as a hook (fabricated): a batch
/// that expects its revision read before is refused.
fn put_scope(lab: &Lab, on: Option<bool>) -> Around {
    let (store, prefix) = (lab.store.clone(), lab.prefixes[0]);
    Arc::new(move |_| {
        let store = Arc::clone(&store);
        Box::pin(async move {
            let view = store.read(ReadConsistency::Local).await.expect("view");
            let (mut scope, _) = (view.get_typed(&SCOPES, &prefix))
                .expect("read")
                .expect("scope");
            scope.enabled = on.unwrap_or(scope.enabled);
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
            batch.put_typed(&SCOPES, &prefix, &scope).expect("encode");
            store.propose(batch).await.expect("another write");
        })
    })
}

/// `lab`'s scope 0 without its row, and a person's create of it switched on, decided before
/// the revert, run as a hook (both fabricated).
async fn created_again(lab: &Lab) -> Around {
    let (store, prefix) = (lab.store.clone(), lab.prefixes[0]);
    let (scope, _) = (lab.view().await.get_typed(&SCOPES, &prefix))
        .expect("read")
        .expect("scope");
    assert!(scope.enabled, "setup");
    lab.write(|batch| {
        batch.delete_typed(&SCOPES, &prefix);
    })
    .await;
    let mut create = WriteBatch::for_request(&lab.cx());
    create.expect_typed(&SCOPES, &prefix, None);
    create.put_typed(&SCOPES, &prefix, &scope).expect("encode");
    Arc::new(move |_| {
        let (store, create) = (Arc::clone(&store), create.clone());
        Box::pin(async move {
            store.propose(create).await.expect("the create");
        })
    })
}

/// The window's own scope, absent or off at step 1, is created or switched on up to step 3's
/// commit: before the step's read it refuses the step; between the read and the commit it
/// refuses the batch, and the rerun refuses the step. The record stays `done`: never
/// `reverted` while Tenko serves the scope. The scope stays on, and a new revert switches it off.
#[tokio::test]
async fn a_scope_of_the_window_on_again_before_the_close_leaves_the_record_done() {
    for (absent, commit) in [(true, false), (true, true), (false, false), (false, true)] {
        let what = format!("absent {absent}, after the read {commit}");
        let lab = committed(1).await;
        let on_again = if absent {
            created_again(&lab).await
        } else {
            put_scope(&lab, Some(true))
        };
        let hook = if commit {
            before_commit(&lab, on_again, 1)
        } else {
            on_again
        };
        let engine = lab.revert_engine_around(None, 2, Some(hook), None);
        let job = lab.submit_revert(0).await.expect("submitted");
        let done = engine.drive_once(job).await.expect("driven");
        assert_eq!(done.state, JobState::RolledBack, "{what}");
        let error = done.error.expect("the step's error");
        let refused = (&*error.code, params(&error, "reason"));
        assert_eq!(refused, (STATE, Some("window".to_owned())), "{what}");
        let cause = "switched on while the revert ran: go back by hand as the takeover \
                     script's README says (\"Going back by hand\"), and send the revert again \
                     only when Windows serves every scope of the window";
        assert!(error.detail.ends_with(cause), "{what}: {}", error.detail);
        assert_eq!(done.steps[2].attempts, 1 + u32::from(commit), "{what}");
        let states = lab.row_states().await;
        assert_eq!(states, lab.states(TakeoverState::Done), "{what}");
        assert_eq!(on(&lab).await, [true], "{what}: the scope stays on");
        let again = lab.submit_revert(0).await.expect("submitted again");
        let done = lab.revert_engine(None).drive_once(again).await;
        assert_eq!(done.expect("driven").state, JobState::Succeeded, "{what}");
        assert_eq!(on(&lab).await, [false], "{what}");
    }
}

/// The window's own scope, absent at step 1's read, is created before the step's commit: the
/// batch is refused, and the rerun switches the scope off.
#[tokio::test]
async fn a_scope_created_between_step_1s_read_and_its_commit_is_switched_off() {
    let lab = committed(1).await;
    let create = created_again(&lab).await;
    let engine = lab.revert_engine_around(None, 0, Some(before_commit(&lab, create, 1)), None);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(done.steps[0].attempts, 2, "the refused batch ran again");
    assert_eq!(on(&lab).await, [false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
}

/// A write of `lab`'s record 0, in `state` or as it is, run as a hook (fabricated).
fn put_row(lab: &Lab, state: Option<TakeoverState>) -> Around {
    let (store, id) = (lab.store.clone(), TakeoverId::for_job(lab.jobs[0]));
    Arc::new(move |_| {
        let store = Arc::clone(&store);
        Box::pin(async move {
            let view = store.read(ReadConsistency::Local).await.expect("view");
            let (mut row, _) = (view.get_typed(&TAKEOVERS, &id))
                .expect("read")
                .expect("row");
            row.state = state.unwrap_or(row.state);
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
            batch.put_typed(&TAKEOVERS, &id, &row).expect("encode");
            store.propose(batch).await.expect("another write");
        })
    })
}

/// Runs `hook` just before the probe's next proposal: from inside a step, its commit.
fn before_commit(lab: &Lab, hook: Around, times: usize) -> Around {
    let (probe, left) = (Arc::clone(&lab.probe), Arc::new(AtomicUsize::new(times)));
    Arc::new(move |job| {
        if left.fetch_sub(1, Ordering::SeqCst) > 0 {
            probe.before_next(hook(job));
        }
        Box::pin(async {})
    })
}

#[tokio::test]
async fn a_commit_that_lands_but_answers_timeout_is_settled_by_the_engine() {
    let lab = committed(1).await;
    let probe = Arc::clone(&lab.probe);
    let landed: Around = Arc::new(move |_| {
        probe.land_then(|| StoreError::Timeout);
        Box::pin(async {})
    });
    let engine = lab.revert_engine_around(None, 0, Some(landed), None);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(on(&lab).await, [false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
}

/// Step 1's commit (0), or step 3's (2), refused every time by another write: the job rolls
/// back after the engine's reruns, what landed stays, the records stay `done`; a new revert
/// goes on.
#[tokio::test]
async fn a_step_refused_every_time_rolls_back_and_a_new_revert_goes_on() {
    for (step, still_on) in [(0, true), (2, false)] {
        let lab = committed(1).await;
        let touch = if step == 0 {
            put_scope(&lab, None)
        } else {
            put_row(&lab, None)
        };
        let always = before_commit(&lab, touch, usize::MAX);
        let engine = lab.revert_engine_around(None, step, Some(always), None);
        let first = lab.submit_revert(0).await.expect("submitted");
        let done = engine.drive_once(first).await.expect("driven");
        assert_eq!(done.state, JobState::RolledBack, "step {step}");
        assert_eq!(
            done.error.map(|error| error.code),
            Some(
                StoreError::PreconditionFailed(Vec::new())
                    .to_coded_error()
                    .code
            )
        );
        assert_eq!(on(&lab).await, [still_on], "step {step}");
        assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
        let second = lab.submit_revert(0).await.expect("submitted again");
        let done = lab.revert_engine(None).drive_once(second).await;
        let done = done.expect("driven");
        assert_eq!(
            done.state,
            JobState::Succeeded,
            "step {step}: {:?}",
            done.error
        );
        assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
    }
}

#[tokio::test]
async fn step_2_waits_for_the_role_to_serve_the_image_without_the_scopes() {
    let lab = committed(1).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let role: RoleStatus = Arc::new(move || match seen.fetch_add(1, Ordering::SeqCst) {
        0..=2 => None,
        3..=5 => Some(role_at(0, true)),
        _ => Some(role_at(u64::MAX, true)),
    });
    let engine = lab.revert_engine(Some(role));
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(calls.load(Ordering::SeqCst), 7, "waited until the image");

    let lab = committed(1).await;
    let engine = lab.revert_engine(Some(Arc::new(|| Some(role_at(0, false)))));
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(
        done.state,
        JobState::Succeeded,
        "a role that serves nothing"
    );
}

#[tokio::test]
async fn a_role_that_never_serves_the_image_times_step_2_out_with_the_scopes_off() {
    let lab = committed(1).await;
    let clock = lab.clock.clone();
    let role: RoleStatus = Arc::new(move || {
        clock.advance(Duration::from_secs(REVERT_APPLY_SECS / 4));
        Some(role_at(0, true))
    });
    let engine = lab.revert_engine(Some(role));
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(
        done.error.map(|error| error.code),
        Some("jobs.step.timeout".into())
    );
    assert_eq!(on(&lab).await, [false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
}

#[tokio::test]
async fn a_cancel_while_step_2_waits_ends_the_job_with_the_scopes_off() {
    let lab = committed(1).await;
    let waiting = Arc::new(tokio::sync::Notify::new());
    let told = Arc::clone(&waiting);
    // Step 2 asks the role only after step 1 switched the scope off.
    let engine = lab.revert_engine(Some(Arc::new(move || {
        told.notify_one();
        None
    })));
    let job = lab.submit_revert(0).await.expect("submitted");
    let driven = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drive_once(job).await }
    });
    waiting.notified().await;
    assert_eq!(on(&lab).await, [false]);
    engine.cancel(job, &lab.cx()).await.expect("canceled");
    let done = driven.await.expect("joined").expect("driven");
    assert_eq!(done.state, JobState::Canceled, "{:?}", done.error);
    assert_eq!(on(&lab).await, [false]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
}

/// Step 1's commit, or step 3's, refused once by another write: the engine runs the step
/// again from a new view, which writes the same values.
#[tokio::test]
async fn steps_1_and_3_run_again_after_a_refused_commit_write_the_same_values() {
    for step in [0, 2] {
        let lab = committed(1).await;
        let touch = if step == 0 {
            put_scope(&lab, None)
        } else {
            put_row(&lab, None)
        };
        let once = before_commit(&lab, touch, 1);
        let engine = lab.revert_engine_around(None, step, Some(once), None);
        let job = lab.submit_revert(0).await.expect("submitted");
        let done = engine.drive_once(job).await.expect("driven");
        assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
        assert_eq!(done.steps[step].attempts, 2, "step {step} ran again");
        assert_eq!(on(&lab).await, [false]);
        assert_eq!(lab.row_states().await, lab.states(TakeoverState::Reverted));
        let at = done.steps[0].finished.expect("step 1 ended");
        assert_eq!(lab.takeover(0).await.0.at, at);
    }
}

/// A cancel stored after step 3 answered and before the engine commits its result: the job
/// ends canceled and the records stay `done`.
#[tokio::test]
async fn a_cancel_after_the_close_answered_and_before_its_commit_leaves_the_records_done() {
    let lab = committed(1).await;
    let engine: Arc<OnceLock<JobEngine>> = Arc::default();
    let cancel: Around = {
        let (engine, cx) = (Arc::clone(&engine), lab.cx());
        Arc::new(move |job| {
            let (engine, cx) = (Arc::clone(&engine), cx.clone());
            Box::pin(async move {
                let engine = engine.get().expect("engine");
                engine.cancel(job, &cx).await.expect("cancel");
            })
        })
    };
    let _ = engine.set(lab.revert_engine_around(None, 2, None, Some(cancel)));
    let id = lab.submit_revert(0).await.expect("submitted");
    let done = engine.get().expect("engine").drive_once(id).await;
    let done = done.expect("driven");
    assert_eq!(done.state, JobState::Canceled, "{:?}", done.error);
    assert_agree(&lab, &done).await;
}

/// A process that ends after step 3 answered and before the engine committed its result, and
/// a cancel stored before the next run: the job ends canceled and the records stay `done`.
#[tokio::test]
async fn a_process_ending_before_the_close_is_committed_then_a_cancel_leaves_the_records_done() {
    let lab = committed(1).await;
    let ended = Arc::new(tokio::sync::Notify::new());
    let die: Around = {
        let ended = Arc::clone(&ended);
        Arc::new(move |_| {
            let ended = Arc::clone(&ended);
            Box::pin(async move {
                ended.notify_one();
                std::future::pending::<()>().await;
            })
        })
    };
    let dying = lab.revert_engine_around(None, 2, None, Some(die));
    let id = lab.submit_revert(0).await.expect("submitted");
    tokio::select! {
        driven = dying.drive_once(id) => panic!("the step ended before the cut: {driven:?}"),
        () = ended.notified() => {}
    }
    drop(dying);
    let restarted = lab.revert_engine(None);
    restarted.cancel(id, &lab.cx()).await.expect("cancel");
    let done = restarted.drive_once(id).await.expect("driven");
    assert_eq!(done.state, JobState::Canceled, "{:?}", done.error);
    assert_agree(&lab, &done).await;
}

/// Step 3's write held in the store past step 3's timeout, then applied: the job and the
/// records agree.
#[tokio::test]
async fn step_3s_timeout_while_its_write_is_held_leaves_the_job_and_the_records_in_agreement() {
    let lab = committed(1).await;
    let late: Arc<Mutex<Option<Late>>> = Arc::default();
    let hold: Around = {
        let (probe, late) = (Arc::clone(&lab.probe), Arc::clone(&late));
        Arc::new(move |_| {
            let held = probe.hold_next();
            *late.lock().unwrap_or_else(PoisonError::into_inner) = Some(held);
            Box::pin(async {})
        })
    };
    let engine = lab.revert_engine_around(None, 2, Some(hold), None);
    let id = lab.submit_revert(0).await.expect("submitted");
    let mut driver = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drive_once(id).await }
    });
    tenko_core::testing::wait_until_async("step 3 started", async || {
        late.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    })
    .await;
    let late = late.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let late = late.expect("held");
    late.held.notified().await;
    lab.clock
        .advance(Duration::from_secs(revert::WRITE_SECS + 1));
    // A step cut by its timeout ends the job here; a write committed with it waits.
    // test-lint: allow deadline a drive that keeps waiting is what this grace checks
    let early = (tokio::time::timeout(Duration::from_millis(500), &mut driver).await).ok();
    late.release.notify_one();
    late.landed.notified().await;
    let done = match early {
        Some(joined) => joined,
        None => driver.await,
    };
    let done = done.expect("joined").expect("driven");
    assert_agree(&lab, &done).await;
}

/// A cancel stored after step 1 answered and before the engine commits its result: step 1 is
/// not all or nothing, so its write lands and the scopes are off.
#[tokio::test]
async fn a_cancel_after_step_1_answered_keeps_its_write_and_leaves_the_scopes_off() {
    let lab = committed(1).await;
    let engine: Arc<OnceLock<JobEngine>> = Arc::default();
    let cancel: Around = {
        let (engine, cx) = (Arc::clone(&engine), lab.cx());
        Arc::new(move |job| {
            let (engine, cx) = (Arc::clone(&engine), cx.clone());
            Box::pin(async move {
                let engine = engine.get().expect("engine");
                engine.cancel(job, &cx).await.expect("cancel");
            })
        })
    };
    let _ = engine.set(lab.revert_engine_around(None, 0, None, Some(cancel)));
    let id = lab.submit_revert(0).await.expect("submitted");
    let done = engine.get().expect("engine").drive_once(id).await;
    let done = done.expect("driven");
    assert_eq!(done.state, JobState::Canceled, "{:?}", done.error);
    assert_agree(&lab, &done).await;
}

/// The record written between the submit's read and the job's batch: the batch is refused, and
/// the answer is from the record as it is then.
#[tokio::test]
async fn a_record_changed_before_the_jobs_batch_starts_no_revert() {
    for (state, reason, row_state) in [
        (None, "moved", Some("done")),
        (Some(TakeoverState::Reverted), "reverted", None),
        (Some(TakeoverState::RolledBack), "rolled_back", None),
    ] {
        let lab = committed(1).await;
        let engine = lab.revert_engine(None);
        let id = TakeoverId::for_job(lab.jobs[0]);
        let jobs = lab.scan(std::slice::from_ref(JOBS.name())).await;
        (lab.probe).before_next(put_row(&lab, state)(lab.jobs[0]));
        let refused = (revert::submit(&engine, &lab.cx(), id, &|_| Ok(())).await)
            .expect_err("the record changed");
        assert_eq!((&*refused.code, refused.status), (STATE, 409), "{state:?}");
        assert_eq!(params(&refused, "reason").as_deref(), Some(reason));
        assert_eq!(params(&refused, "row_state").as_deref(), row_state);
        assert_eq!(
            lab.scan(std::slice::from_ref(JOBS.name())).await,
            jobs,
            "no job"
        );
        assert_eq!(on(&lab).await, [true]);
    }
}

/// The mirror `m` deleted by a person's override, run as a hook.
fn delete_mirror(lab: &Lab, m: usize) -> Around {
    let (service, admin, id) = (
        Arc::clone(&lab.service),
        lab.admin.clone(),
        lab.mirrors[m].0,
    );
    Arc::new(move |_| {
        let (service, admin) = (Arc::clone(&service), admin.clone());
        Box::pin(async move {
            (service.delete_overriding(&admin, id, "gone").await).expect("deleted");
        })
    })
}

/// The reason of a step's error.
fn step_reason(error: Option<&CodedError>) -> Option<String> {
    error.and_then(|error| params(error, "reason"))
}

#[tokio::test]
async fn a_window_with_no_mirror_left_is_refused_and_one_mirror_of_a_pair_is_enough() {
    let lab = committed(1).await;
    (lab.service
        .delete_overriding(&lab.admin, lab.mirrors[0].0, "gone")
        .await)
        .expect("deleted");
    let before = lab.data().await;
    let refused = lab.submit_revert(0).await.expect_err("refused");
    assert_eq!(refused.code, codes::TAKEOVER_STATE);
    assert_eq!(params(&refused, "reason").as_deref(), Some("no_mirror"));
    assert_eq!(
        params(&refused, "scope"),
        Some(lab.takeover(0).await.0.scope.to_string())
    );
    let order = "Go back by hand as the takeover script's README says (\"Going back by hand\"): \
                 prepare every Windows server while Tenko serves, then make Tenko silent, then \
                 turn Windows on";
    assert!(refused.detail.contains(order), "{}", refused.detail);
    assert_eq!(lab.data().await, before, "nothing written");

    let lab = committed_with(Setup {
        paired: true,
        ..Setup::default()
    })
    .await;
    (lab.service
        .delete_overriding(&lab.admin, lab.mirrors[1].0, "gone")
        .await)
        .expect("deleted");
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = lab
        .revert_engine(None)
        .drive_once(job)
        .await
        .expect("driven");
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
}

#[tokio::test]
async fn a_mirror_deleted_after_the_answer_fails_step_1_and_tenko_serves_on() {
    let lab = committed(1).await;
    let job = lab.submit_revert(0).await.expect("submitted");
    (lab.service
        .delete_overriding(&lab.admin, lab.mirrors[0].0, "gone")
        .await)
        .expect("deleted");
    let done = lab
        .revert_engine(None)
        .drive_once(job)
        .await
        .expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(
        step_reason(done.error.as_ref()).as_deref(),
        Some("no_mirror")
    );
    assert_eq!(on(&lab).await, [true]);
    assert_eq!(lab.row_states().await, lab.states(TakeoverState::Done));
}

/// A delete between step 1's read and its commit refuses the batch, and the step's rerun
/// refuses the window; a push there changes the mirror's row and refuses nothing.
#[tokio::test]
async fn a_mirror_deleted_between_step_1s_read_and_its_commit_refuses_the_batch() {
    let lab = committed(1).await;
    let delete = before_commit(&lab, delete_mirror(&lab, 0), 1);
    let engine = lab.revert_engine_around(None, 0, Some(delete), None);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(
        step_reason(done.error.as_ref()).as_deref(),
        Some("no_mirror")
    );
    assert_eq!(done.steps[0].attempts, 2, "the refused batch ran again");
    assert_eq!(on(&lab).await, [true]);

    let lab = committed(1).await;
    // Past the mirror's freshness write, so the push writes its row.
    lab.later(3600);
    let decoded = Arc::new(Mutex::new(Some(lab.snapshot(
        0,
        Some(vec![binding(0, true)]),
        lab.clock.now(),
        |_| {},
    ))));
    let (service, (id, pusher)) = (Arc::clone(&lab.service), lab.mirrors[0].clone());
    let row = |view: Arc<dyn ReadView>| {
        (view.get_typed(&MIRRORS, &id))
            .expect("read")
            .map(|(_, at)| at)
    };
    let before = row(lab.view().await);
    let push: Around = Arc::new(move |_| {
        let (service, pusher) = (Arc::clone(&service), pusher.clone());
        let decoded = decoded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let decoded = decoded.expect("one push");
            (service.push(&pusher, id, decoded, ()).await).expect("accepted");
        })
    });
    let engine = lab.revert_engine_around(None, 0, Some(before_commit(&lab, push, 1)), None);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_ne!(
        row(lab.view().await),
        before,
        "the push wrote the mirror's row"
    );
    assert_eq!(done.state, JobState::Succeeded, "{:?}", done.error);
    assert_eq!(done.steps[0].attempts, 1, "the push refused nothing");
}

#[tokio::test]
async fn the_override_between_step_1_and_step_3_rolls_the_revert_back_with_the_records_done() {
    let lab = committed(1).await;
    let engine = lab.revert_engine_around(None, 2, Some(delete_mirror(&lab, 0)), None);
    lab.later(1);
    let job = lab.submit_revert(0).await.expect("submitted");
    let done = engine.drive_once(job).await.expect("driven");
    assert_eq!(done.state, JobState::RolledBack);
    assert_eq!(
        step_reason(done.error.as_ref()).as_deref(),
        Some("no_mirror")
    );
    assert_agree(&lab, &done).await;
    let found = lab.service.findings().await.expect("findings");
    let cases: Vec<_> = found
        .iter()
        .map(|finding| (finding.code, finding.case))
        .collect();
    assert_eq!(
        cases,
        [(
            tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT,
            Some(tenko_migrate::mirror::findings::cases::REVERT_FAILED)
        )],
        "the scope off with no mirror is shown"
    );
}
