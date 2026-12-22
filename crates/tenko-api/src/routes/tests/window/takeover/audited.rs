//! What a takeover run leaves in the audit log, and who may move it (E145): every record of a
//! run names the run, and a personal token starts, announces and silences nothing.
//!
//! The windows are those of [`Lab`], with one lease of Windows in the pushes, so that an
//! adoption and a restore have rows to write. What is written directly, not by the product, is
//! named fabricated where it is written. Documentation addresses only.

use std::collections::BTreeSet;

use tenko_core::{
    DelegationId,
    audit::{AuditAction, AuditDraft, AuditRecord},
    dhcp::audit::SCOPE_REVERT,
    migrate::{
        audit,
        jobs::{RESTORE, TAKEOVER},
    },
};

use super::{
    restore::{Failed, failed, revert},
    revert::{submitted, wire},
    *,
};

/// The mirror's next push, as [`Lab::push`] makes it, with a lease of Windows in the plan's
/// first scope. Its end is the same time in every push: Windows renews nothing.
async fn push_lease(lab: &Lab, bound: bool) {
    lab.clock.advance(Duration::from_secs(30));
    let sequence = 1 + (lab.sequence).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let at = lab.clock.now();
    let left = Duration::from_secs(691_200 - 30 * sequence);
    let mut body: Value = serde_json::from_str(&push_body(sequence, at, bound)).expect("JSON");
    body["dhcp"]["leases"] = json!([{
        "ip": "192.0.2.110", "scope": SCOPES[0], "client": { "mac": "00:00:5e:00:53:40" },
        "hostname": "pc-01", "state": "active",
        "expires": at.checked_add(left).expect("a time"),
        "origin": { "sheet": "Get-DhcpServerv4Lease", "column": "IPAddress=192.0.2.110" }
    }]);
    lab.run.push(0, &body.to_string()).await;
}

/// The window's jobs, started by the session and driven to the silence, the lease adopted.
async fn adopted(lab: &Lab) -> Vec<JobId> {
    lab.started().await;
    push_lease(lab, true).await;
    let jobs = lab.run.window_jobs().await;
    for id in &jobs {
        let job = lab.engine.drive_once(*id).await.expect("driven");
        assert_eq!(job.state, JobState::Waiting, "setup: {:?}", job.error);
    }
    jobs
}

/// A run to its commit. A person starts the revert of its window and cancels it before its
/// first step, then reverts the window.
async fn reverted() -> Lab {
    let lab = lab().await;
    let jobs = adopted(&lab).await;
    lab.script_op("notice", None).await.assert_status(200);
    push_lease(&lab, false).await;
    push_lease(&lab, false).await;
    let silence = lab.script_op("silence", Some("{}")).await;
    silence.assert_status(200);

    wire(&lab);
    for end in [JobState::Canceled, JobState::Succeeded] {
        let reply = revert(&lab, jobs[0]).await;
        let id = submitted(&lab, &reply).await;
        if end == JobState::Canceled {
            let cancel = format!("/jobs/{id}/cancel");
            let cancel = lab.run.person("POST", &cancel, None).await;
            cancel.assert_status(202);
        }
        let job = lab.engine.drive_once(id).await.expect("driven");
        assert_eq!(job.state, end, "{:?}", job.error);
    }
    lab
}

/// A run whose window rolled back after its notice. The person then revokes its sitting, a
/// second sitting deletes the mirror, and the person closes the run.
async fn rolled_back() -> Lab {
    let lab = lab().await;
    let jobs = adopted(&lab).await;
    lab.script_op("notice", None).await.assert_status(200);
    for id in jobs {
        let path = format!("/jobs/{id}/cancel");
        let cancel = lab.run.script("POST", &path, None).await;
        cancel.assert_status(202);
        let job = lab.engine.drive_once(id).await.expect("driven");
        assert_eq!(job.state, JobState::Canceled, "{:?}", job.error);
    }
    let rows = lab.rows().await;
    let ended = |row: &Takeover| row.state == TakeoverState::RolledBack;
    assert!(rows.len() == 2 && rows.iter().all(ended), "{rows:?}");
    // The mirror shows the source bound again, so that it may be deleted.
    push_lease(&lab, true).await;
    push_lease(&lab, true).await;

    let run = lab.read(Cookie(&lab.run.admin)).await.body;
    let sitting = run["sittings"][0]["session"].as_str().expect("a session");
    let path = format!("/auth/sessions/{sitting}");
    let revoked = lab.run.person("DELETE", &path, None).await;
    revoked.assert_status(204);

    // Approved after the mirror was made: a sitting deletes only what an earlier one made.
    lab.run.env.clock.set(Timestamp::now());
    let source = "192.0.2.11";
    let (person, script) = (lab.person_ctx().await, Script::default());
    let address = source.parse().expect("an address");
    let second = (lab.run.env)
        .delegate_for(&person, &script, address, &run["plan"])
        .await
        .expect("a second sitting");
    let path = format!("/migrate/mirrors/{}", lab.run.mirrors[0].0);
    let bearer = Bearer(second.secret.expose());
    let deleted = send(&lab.run.app, from(source, "DELETE", &path, bearer, None)).await;
    deleted.assert_status(204);
    lab.person_op("close", None).await.assert_status(204);
    lab
}

/// A run whose rollback failed, restored by a person's revert.
async fn restored() -> Lab {
    let Failed { lab, jobs, .. } = failed(&[0, 1]).await;
    let reply = revert(&lab, jobs[0]).await;
    reply.assert_status(202);
    let restore = reply.body["job"].as_str().expect("the job");
    let restore = restore.parse().expect("an id");
    let job = lab.engine.drive_once(restore).await.expect("driven");
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);
    lab
}

/// The audit records after the run's create, in their order.
async fn trail(lab: &Lab) -> Vec<AuditRecord> {
    let view = lab.run.view().await;
    let table = &tenko_store::tables::AUDIT;
    let records = view.scan_typed(table, KeyRange::all(), usize::MAX, false);
    (records.expect("the audit").into_iter())
        .map(|(_, record, _)| record)
        .skip_while(|record| record.draft.action != audit::RUN_CREATE)
        .skip(1)
        .collect()
}

/// Whether `record` names `run`: in its principal, or in its context as `run` or, for a
/// person's approval of a sitting only, as `delegation`.
fn names(record: &AuditRecord, run: DelegationId) -> bool {
    let AuditDraft {
        action, details, ..
    } = &record.draft;
    let key = match action.as_str() {
        "auth.approval.approve" => "delegation",
        _ => "run",
    };
    record.principal.delegation() == Some(run) || details.context.get(key) == Some(&run.to_string())
}

/// Whether `record` may leave the run out: by its action, and by its writer, its object or
/// its job's kind, as each exception says. Everything else names the run, so a new record is
/// judged and never passed over.
fn excepted(lab: &Lab, record: &AuditRecord) -> bool {
    let AuditDraft {
        action,
        objects,
        details,
        ..
    } = &record.draft;
    let of_mirror = || {
        let id: tenko_core::MirrorId = lab.run.mirrors[0].0.parse().expect("an id");
        objects.contains(&ObjectRef::from(id))
    };
    let kind = details.context.get("kind").map(String::as_str);
    match action.as_str() {
        // The mirror's own token: they name the mirror, whose create record names the run.
        "migrate.mirror.push" | "migrate.mirror.update" | "migrate.mirror.refuse" => {
            matches!(record.principal, Principal::Token { .. }) && of_mirror()
        }
        // A person's acknowledgment names the mirror too.
        "migrate.mirror.losses_ack" => of_mirror(),
        // The job engine's own records of a restore or revert job, which a person submits
        // outside the run's session: they name that job and its targets, and no record ties it
        // to the run (`migrate.takeover.restore` names the run and the window's job,
        // `dhcp.scope.revert` the run and the scope).
        engine if engine.starts_with("jobs.job.") || engine.starts_with("jobs.step.") => {
            matches!(kind, Some(RESTORE | REVERT))
        }
        // A script's request for a sitting, before a person ties it to the run: nobody's yet.
        "auth.approval.request" => record.principal.user().is_none(),
        _ => false,
    }
}

/// The actions of the records of `lab`'s run that leave the run out and may not.
async fn unnamed(lab: &Lab) -> BTreeSet<String> {
    (trail(lab).await.iter())
        .filter(|record| !names(record, lab.run.run) && !excepted(lab, record))
        .map(|record| record.draft.action.to_string())
        .collect()
}

/// C23: a personal token of an administrator starts, announces and silences nothing, each at
/// the moment the run's own session would: no job, no takeover row, no record of either.
#[tokio::test]
async fn a_personal_token_starts_no_takeover_notice_or_silence() {
    let lab = lab().await;
    let body = json!({ "name": "takeover", "expires_in_days": 30 }).to_string();
    let created = lab.run.person("POST", "/auth/tokens", Some(&body)).await;
    created.assert_status(201);
    let token = created.body["token"].as_str().expect("a token").to_owned();
    let refused = async |op: &str, body: Option<&str>| {
        let state = async || (lab.jobs().await, lab.rows().await, trail(&lab).await);
        let before = state().await;
        let call = from(SCRIPT, "POST", &lab.runs(op), Bearer(&token), body);
        let reply = send(&lab.run.app, call).await;
        reply.assert_problem(403, "auth.forbidden");
        assert_eq!(state().await, before, "{op}: nothing written");
    };
    let revision = lab.run.revision().await;
    refused("takeover", None).await;
    lab.assert_nothing_started(revision).await;
    lab.at_the_silence().await;
    refused("notice", None).await;
    assert_eq!(lab.rows().await, []);
    lab.script_op("notice", None).await.assert_status(200);
    lab.quiet().await;
    refused("silence", Some("{}")).await;
    // The session's own call, with the same body, commits.
    let silence = lab.script_op("silence", Some("{}")).await;
    silence.assert_status(200);
}

/// C24: every record after a run's create names the run, over a run committed and then
/// reverted, after a first revert was canceled, one that rolled back, lost its sitting and was
/// closed, and one restored after a failed rollback.
#[tokio::test]
async fn every_audited_action_of_a_run_names_the_run() {
    // Each run with the records it is there for, written by another than the run's session.
    let runs = [
        (
            reverted().await,
            &[
                "migrate.run.window",
                "migrate.takeover.adopt",
                "dhcp.scope.revert",
                "jobs.job.cancel",
            ][..],
        ),
        (
            rolled_back().await,
            &[
                "auth.session.revoke",
                "migrate.run.close",
                "migrate.takeover.restore",
            ],
        ),
        (restored().await, &["migrate.takeover.restore"]),
    ];
    let mut left_out = BTreeSet::new();
    for (lab, actions) in &runs {
        let trail = trail(lab).await;
        let others = trail.iter().filter(|r| r.principal.delegation().is_none());
        let others: BTreeSet<&str> = others.map(|r| r.draft.action.as_str()).collect();
        for action in *actions {
            assert!(others.contains(action), "setup: {action} in {others:?}");
        }
        left_out.extend(unnamed(lab).await);
    }
    assert_eq!(left_out, BTreeSet::new(), "records without the run");

    // The walk judges a record that leaves the run out. Fabricated: a scope's revert by a job,
    // a record of the revert job that is not one of the engine's own, and an engine record of
    // the window's own job.
    let unknown = AuditAction::from_static("jobs.other.start");
    let engine = AuditAction::from_static("jobs.job.fail");
    let lab = &runs[0].0;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Jobs), Timestamp::now());
    let scope = ObjectRef::from(lab.prefixes[0]);
    batch.audit(AuditDraft::success(SCOPE_REVERT, vec![scope]));
    batch.audit(AuditDraft::success(unknown.clone(), vec![scope]).with_context("kind", REVERT));
    let window = AuditDraft::success(engine.clone(), vec![scope]);
    batch.audit(window.with_context("kind", TAKEOVER));
    lab.run.env.store.propose(batch).await.expect("commit");
    assert_eq!(
        unnamed(lab).await,
        BTreeSet::from([
            SCOPE_REVERT.to_string(),
            engine.to_string(),
            unknown.to_string()
        ])
    );
}
