//! The set commit (`complete_final_manual_set`), `submit_with`, the reserved step kind, the
//! run in step audits and `job_in_run`: the contract the DHCP takeover's commit builds on.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tenko_core::{
    Coded, DelegationId, JobId, MessageKey, ObjectRef, Principal, RequestCtx, Revision, TableName,
    audit::{AuditAction, AuditDraft},
    clock::testing::hold_jump,
};
use tenko_jobs::{
    Clock, JobError, JobKind, JobQuery, JobState, ManualTask, StagedWrite, StepOutcome, StepSpec,
    job_in_run,
    testing::{Scripted, TestEngine, manual, spec, step},
};
use tenko_store::{ReadConsistency, Store, StoreError, WriteBatch};

const ROWS: TableName = TableName::from_static("migrate.test_rows");
const SILENCE: &str = "migrate.takeover.silence";

/// A write of `key`, expected at `expect` (`None`: absent), with an audit draft, as a caller
/// stages it.
fn row_write(t: &TestEngine, key: &[u8], expect: Option<Revision>) -> StagedWrite {
    let mut batch = WriteBatch::new(t.ctx().principal, t.clock.now());
    batch.expect_version(ROWS, key.to_vec(), expect);
    batch
        .put(ROWS, key.to_vec(), vec![0xF6])
        .audit(AuditDraft::success(
            AuditAction::from_static("migrate.test.write"),
            vec![],
        ));
    batch.into()
}

async fn row(t: &TestEngine, key: &[u8]) -> Option<Revision> {
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    view.get(&ROWS, key)
        .expect("read")
        .map(|value| value.revision)
}

fn code(error: &JobError) -> String {
    error.to_coded_error().code.to_string()
}

/// A job whose last step (of `steps`) waits for a person, driven until it does.
async fn waiting(t: &TestEngine, steps: Vec<StepSpec>, cx: &RequestCtx) -> JobId {
    let id = t.engine.submit(spec(steps), cx).await.expect("submit");
    let job = t.engine.drive_once(id).await.expect("drive");
    assert_eq!(job.state, JobState::Waiting);
    id
}

fn final_manual(timeout: Option<Duration>) -> Vec<StepSpec> {
    vec![manual("jobs.test.silence", None, timeout)]
}

fn delegated(t: &TestEngine, run: DelegationId) -> RequestCtx {
    let mut cx = t.ctx();
    if let Principal::User { delegation, .. } = &mut cx.principal {
        *delegation = Some(run);
    }
    cx
}

#[tokio::test]
async fn the_set_commits_every_job_and_the_writes_in_one_batch() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let b = waiting(&t, final_manual(None), &t.ctx()).await;
    let before = t.revision();
    let jobs = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            Some("silent".to_owned()),
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .expect("set");
    assert_eq!(
        t.revision(),
        Revision(before.0 + 1),
        "one batch: no crash point between jobs"
    );
    assert_eq!(row(&t, b"scope").await, Some(t.revision()));
    for id in [a, b] {
        let job = t.engine.job(id).await.expect("job");
        assert_eq!(job.state, JobState::Succeeded);
        assert_eq!(job.revision, t.revision());
    }
    assert!(jobs.iter().all(|job| job.state == JobState::Succeeded));
    let completes = t
        .audit()
        .await
        .into_iter()
        .filter(|record| record.revision == t.revision())
        .filter(|record| record.draft.action.as_str() == "jobs.job.complete")
        .count();
    assert_eq!(completes, 2, "one audit record per job in the batch");
    let notes: Vec<_> = t
        .transitions(a)
        .await
        .into_iter()
        .filter_map(|row| row.note)
        .collect();
    assert_eq!(notes, ["silent"]);
}

#[tokio::test]
async fn a_repeated_set_answers_the_jobs_and_writes_nothing() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let set = [(a, 0)];
    let write = || row_write(&t, b"scope", None);
    t.engine
        .complete_final_manual_set(&set, None, &t.ctx(), write())
        .await
        .expect("first");
    let after = t.revision();
    let jobs = t
        .engine
        .complete_final_manual_set(&set, None, &t.ctx(), write())
        .await
        .expect("again");
    assert_eq!(jobs[0].state, JobState::Succeeded);
    assert_eq!(t.revision(), after, "nothing written the second time");
}

#[tokio::test]
async fn one_job_not_waiting_at_its_last_step_refuses_the_whole_set() {
    let first = Scripted::new("jobs.test.first");
    let mut t = TestEngine::new();
    t.register(Arc::new(first.clone()));
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let not_last = waiting(
        &t,
        vec![manual("jobs.test.first", None, None), step(&first.kind())],
        &t.ctx(),
    )
    .await;
    let queued = t
        .engine
        .submit(spec(final_manual(None)), &t.ctx())
        .await
        .expect("submit");
    let before = t.revision();
    for other in [not_last, queued] {
        let error = t
            .engine
            .complete_final_manual_set(
                &[(a, 0), (other, 0)],
                None,
                &t.ctx(),
                row_write(&t, b"scope", None),
            )
            .await
            .expect_err("refused");
        assert_eq!(code(&error), "jobs.step.not_waiting");
        assert_eq!(error.http_status(), 409);
    }
    assert_eq!(t.revision(), before, "no partial write");
    assert_eq!(row(&t, b"scope").await, None);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn a_committed_cancel_request_refuses_the_set() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let b = waiting(&t, final_manual(None), &t.ctx()).await;
    t.engine.cancel(b, &t.ctx()).await.expect("cancel");
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (b, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", None),
        )
        .await
        .expect_err("refused");
    assert_eq!(code(&error), "jobs.canceled");
    assert_eq!(t.revision(), before);
    assert_eq!(row(&t, b"scope").await, None, "nothing staged is written");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn after_the_set_commits_a_cancel_finds_the_jobs_final_and_nothing_rolls_back() {
    let adopt = Scripted::new("jobs.test.adopt");
    let mut t = TestEngine::new();
    t.register(Arc::new(adopt.clone()));
    let mut steps = vec![step(&adopt.kind())];
    steps.extend(final_manual(None));
    let a = waiting(&t, steps, &t.ctx()).await;
    t.engine
        .complete_final_manual_set(&[(a, 1)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("set");
    let error = t.engine.cancel(a, &t.ctx()).await.expect_err("final");
    assert_eq!(code(&error), "jobs.invalid_transition");
    let job = t.engine.drive_once(a).await.expect("drive");
    assert_eq!(job.state, JobState::Succeeded);
    assert_eq!(adopt.compensated(), 0, "nothing left to roll back");
}

#[tokio::test]
async fn the_set_closes_at_the_manual_deadline_not_the_job_deadline() {
    let t = TestEngine::new();
    let timeout = Some(Duration::from_secs(300));
    let early = waiting(&t, final_manual(timeout), &t.ctx()).await;
    let late = waiting(&t, final_manual(timeout), &t.ctx()).await;
    t.clock.advance(Duration::from_secs(299));
    t.engine
        .complete_final_manual_set(&[(early, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("before the step deadline");
    t.clock.advance(Duration::from_secs(1));
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(&[(late, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("at the step deadline, long before the job deadline");
    assert_eq!(code(&error), "jobs.step.deadline_passed");
    assert_eq!(t.revision(), before);
}

#[tokio::test]
async fn the_set_is_refused_while_the_clock_is_not_trusted() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let held = hold_jump(7_200_000, t.clock.now());
    let error = t
        .engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect_err("untrusted");
    assert_eq!(code(&error), "jobs.step.deadline_passed");
    drop(held);
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("trusted again");
}

#[tokio::test]
async fn a_failed_precondition_of_the_writes_commits_nothing() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    let before = t.revision();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0)],
            None,
            &t.ctx(),
            row_write(&t, b"scope", Some(Revision(999))),
        )
        .await
        .expect_err("precondition");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
    assert_eq!(t.revision(), before);
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
}

#[tokio::test]
async fn an_empty_or_repeated_list_and_a_missing_job_are_refused() {
    let t = TestEngine::new();
    let a = waiting(&t, final_manual(None), &t.ctx()).await;
    for items in [vec![], vec![(a, 0), (a, 0)]] {
        let error = t
            .engine
            .complete_final_manual_set(&items, None, &t.ctx(), StagedWrite::default())
            .await
            .expect_err("invalid");
        assert_eq!(code(&error), "jobs.set.invalid");
    }
    let missing = JobId::generate();
    let error = t
        .engine
        .complete_final_manual_set(
            &[(a, 0), (missing, 0)],
            None,
            &t.ctx(),
            StagedWrite::default(),
        )
        .await
        .expect_err("missing");
    assert_eq!(code(&error), "jobs.not_found");
}

#[tokio::test]
async fn a_reserved_step_is_refused_by_the_generic_completion_only() {
    let task = ManualTask {
        instruction: MessageKey::from_static("jobs.test.silence"),
        args: BTreeMap::new(),
        undo: None,
    };
    let silence = Scripted::new(SILENCE).outcomes(vec![Ok(StepOutcome::Manual(task))]);
    let mut t = TestEngine::new();
    t.register(Arc::new(silence.clone()));
    let a = waiting(&t, vec![step(&silence.kind())], &t.ctx()).await;
    let error = t
        .engine
        .complete_manual(a, 0, None, &t.ctx())
        .await
        .expect_err("reserved");
    assert_eq!(code(&error), "jobs.step.reserved");
    assert_eq!(t.engine.job(a).await.expect("job").state, JobState::Waiting);
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &t.ctx(), StagedWrite::default())
        .await
        .expect("the dedicated route");
}

#[tokio::test]
async fn every_audit_record_of_a_delegated_job_carries_its_run() {
    let t = TestEngine::new();
    let run = DelegationId::generate();
    let a = waiting(&t, final_manual(None), &delegated(&t, run)).await;
    t.engine
        .complete_final_manual_set(&[(a, 0)], None, &delegated(&t, run), StagedWrite::default())
        .await
        .expect("set");
    let mine: Vec<_> = t
        .audit()
        .await
        .into_iter()
        .filter(|record| record.draft.objects.contains(&ObjectRef::from(a)))
        .collect();
    assert!(mine.len() >= 3, "submit, wait, complete: {mine:?}");
    for record in &mine {
        assert_eq!(
            record.draft.details.context.get("run"),
            Some(&run.to_string()),
            "{}",
            record.draft.action.as_str()
        );
    }
    let other = waiting(&t, final_manual(None), &t.ctx()).await;
    assert!(t.audit().await.iter().all(|record| {
        !record.draft.objects.contains(&ObjectRef::from(other))
            || !record.draft.details.context.contains_key("run")
    }));
}

#[tokio::test]
async fn job_in_run_holds_only_for_the_runs_jobs_of_the_given_kinds() {
    // The kinds the takeover's crate will pass.
    let kinds = [
        JobKind::from_static("migrate.takeover"),
        JobKind::from_static("migrate.takeover.revert"),
    ];
    let t = TestEngine::new();
    let run = DelegationId::generate();
    let cx = delegated(&t, run);
    let with_kind = |kind: &JobKind| {
        let mut job = spec(final_manual(None));
        job.kind = kind.clone();
        job
    };
    let takeover = t
        .engine
        .submit(with_kind(&kinds[0]), &cx)
        .await
        .expect("submit");
    let revert = t
        .engine
        .submit(with_kind(&kinds[1]), &cx)
        .await
        .expect("submit");
    let test_kind = t
        .engine
        .submit(spec(final_manual(None)), &cx)
        .await
        .expect("submit");
    let by_person = t
        .engine
        .submit(with_kind(&kinds[0]), &t.ctx())
        .await
        .expect("submit");
    let view = t.store.read(ReadConsistency::Local).await.expect("view");
    let in_run = |job, run| job_in_run(view.as_ref(), job, run, &kinds).expect("read");
    assert!(in_run(takeover, run));
    assert!(in_run(revert, run));
    assert!(!in_run(takeover, DelegationId::generate()), "another run");
    assert!(!in_run(test_kind, run), "another kind");
    assert!(!in_run(by_person, run), "not created by the run");
    assert!(!in_run(JobId::generate(), run), "no such job");
}

#[tokio::test]
async fn submit_with_commits_the_job_and_the_writes_or_neither() {
    let t = TestEngine::new();
    let before = t.revision();
    let error = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(Revision(999))),
        )
        .await
        .expect_err("precondition");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
    assert_eq!(t.revision(), before);
    let page = t.engine.list(&JobQuery::default()).await.expect("list");
    assert!(page.items.is_empty(), "no job without its writes");

    // The run row: the start expects it and bumps it, so a close that read it before fails.
    let mut seed = WriteBatch::new(t.ctx().principal, t.clock.now());
    seed.put(ROWS, b"run".to_vec(), vec![0xF6]);
    let seeded = t.store.propose(seed).await.expect("seed").revision;
    let id = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(seeded)),
        )
        .await
        .expect("start");
    let started = row(&t, b"run").await.expect("row");
    assert_eq!(started, t.revision(), "job and row in one batch");
    assert_eq!(t.engine.job(id).await.expect("job").revision, started);
    let mut close = WriteBatch::new(t.ctx().principal, t.clock.now());
    close.expect_version(ROWS, b"run".to_vec(), Some(seeded));
    close.put(ROWS, b"run".to_vec(), vec![0xF5]);
    assert!(matches!(
        t.store.propose(close).await,
        Err(StoreError::PreconditionFailed(_))
    ));

    // And the other way: a close that commits first makes the start fail.
    let mut close = WriteBatch::new(t.ctx().principal, t.clock.now());
    close.put(ROWS, b"run".to_vec(), vec![0xF5]);
    t.store.propose(close).await.expect("close");
    let error = t
        .engine
        .submit_with(
            spec(final_manual(None)),
            &t.ctx(),
            row_write(&t, b"run", Some(started)),
        )
        .await
        .expect_err("closed");
    assert!(matches!(
        error,
        JobError::Store(StoreError::PreconditionFailed(_))
    ));
}
