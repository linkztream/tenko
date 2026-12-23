//! A revert while another Tenko scope, in any VRF, answers addresses of a network of its
//! window: once the window's own scope is off, the server picks the longest enabled network
//! that holds the address, so a scope around, at or inside the network would answer beside
//! Windows. Written from the contract alone by a writer who did not read the revert's code; the
//! walk over the refusals' words came later, with those words. The other network is written
//! directly, in a VRF of its own; it is switched on during a job by a raw batch, past the guard
//! that refuses a person's change while a revert job is open.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | another VRF's enabled scope around, at, inside the network | submit; again with it off | 409 `migrate.takeover.scope_enabled`, `scope` the network, the act of `THEN`, nothing of the other named, nothing written; accepted, `reverted` |
//! | the other scope off, its network deleted or a supernet, a DHCPv6 network, one beside | submit, drive | `reverted` |
//! | a window of two networks, the second answered | submit; without the right on the second | names the second; the right's refusal, nothing of the second |
//! | an answering scope and no mirror left, an open revert, a record `reverted`, `rolled_back` or without a run, renumbered | submit | the other refusal |
//! | each refusal of `submit` | its detail | one that asks for the revert again ends with `AGAIN`, the others do not ask |
//! | the other scope switched on before step 1's read | drive | step 1 fails `scope_enabled`: nothing written, Tenko serves, no finding |
//! | switched on between step 1's read and its commit, before step 2, before step 3 | drive; submit; the other off, submit | step 3 fails `scope_enabled`: the record `done`, the scope off, `both_silent` `overlap` at once; refused; `revert_failed`, `reverted` |
//! | the other scope created, switched on, before step 1 or step 3 | drive | the step fails `scope_enabled`; Tenko's scope on, or off; the record `done` |
//! | a window of two networks, the second answered before step 3 | drive | no record `reverted` |
//! | a failed revert and an answering scope, over the run, the mirror, the scope and the role | findings; the other off, findings | `overlap`, `revert_failed` or none, as the test's table says |
//! | a canceled and a failed revert job; one ended before the commit; no failed revert, the run closed | findings | `overlap`; not `overlap` |

use tenko_core::dhcp::audit::SCOPE_REVERT;

use super::*;
use crate::answer_set::other_vrf::{Other, Seed, V6, assert_refusal, disjoint, overlapping, stage};

/// How every refusal ends that asks for the revert again: a revert sent before Windows serves
/// leaves the scopes of the window without a server.
const AGAIN: &str = "go back by hand as the takeover script's README says (\"Going back by \
                     hand\"), and send the revert again only when Windows serves every scope of \
                     the window";

/// The act that ends the refusal, before [`AGAIN`].
const THEN: &str = "switch that scope off, then ";

/// A committed window of two scopes.
async fn committed_of_two() -> Lab {
    let mut lab = Lab::prepare(Setup {
        scopes: 2,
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

/// Fabricated: the scope of `prefix` switched on or off by a raw batch.
async fn switch(store: &MemStore, prefix: PrefixId, on: bool) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (mut scope, _) = (view.get_typed(&SCOPES, &prefix))
        .expect("read")
        .expect("scope");
    scope.enabled = on;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&SCOPES, &prefix, &scope).expect("encode");
    store.propose(batch).await.expect("switched");
}

impl Lab {
    /// A hook: the other network's scope switched on.
    fn switch_on_hook(&self, other: &Other) -> Before {
        let (store, prefix) = (Arc::clone(&self.store), other.prefix);
        Arc::new(move || {
            let store = Arc::clone(&store);
            Some(Box::pin(async move { switch(&store, prefix, true).await }) as Hook)
        })
    }

    /// A hook: a network of another VRF at `cidr` created with its scope switched on.
    fn create_hook(&self, cidr: IpNet) -> (Before, Other) {
        let stamp = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let mut batch = WriteBatch::for_request(&self.admin);
        let other = stage(&mut batch, cidr, Seed::On, &stamp);
        let store = Arc::clone(&self.store);
        let hook: Before = Arc::new(move || {
            let (store, batch) = (Arc::clone(&store), batch.clone());
            Some(Box::pin(async move {
                store.propose(batch).await.expect("the other network");
            }) as Hook)
        });
        (hook, other)
    }

    /// Fabricated: the prefix of scope 0 moved to another network while its record is `done`.
    async fn renumber(&self) {
        let id = self.prefixes[0];
        let (mut prefix, _) = (self.view().await.get_typed(&PREFIXES, &id))
            .expect("read")
            .expect("prefix");
        let old = prefix.cidr;
        prefix.cidr = disjoint();
        self.write(|batch| {
            batch.put_typed(&PREFIXES, &id, &prefix).expect("prefix");
            batch.delete_typed(&PREFIX_CIDRS, &(prefix.vrf, old));
            (batch.put_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr), &id)).expect("index");
        })
        .await;
    }

    /// Fabricated: the run's row deleted, as its close leaves the store.
    async fn close_run(&self) {
        let run = self.run;
        self.write(|batch| {
            batch.delete_typed(&RUNS, &run);
        })
        .await;
    }

    /// A revert submitted and driven to `reverted` by the lab's own engine.
    async fn assert_reverts(&self, what: &str) {
        let job = self.revert_with(&self.engine).await;
        assert_eq!(job.state, JobState::Succeeded, "{what}: {:?}", job.error);
        let reverted = Some(TakeoverState::Reverted);
        assert!(
            self.row_states().await.iter().all(|row| *row == reverted),
            "{what}"
        );
    }

    /// The cases of the `both_silent` findings with a role that serves or not.
    async fn silent_cases(&self, serving: bool) -> Vec<Option<&'static str>> {
        (self.silent(Some(role(serving))).await.iter())
            .map(|finding| finding.case)
            .collect()
    }
}

/// The refusal of a revert of the window whose scope `k` the `other` scope answers.
#[track_caller]
fn assert_answered(error: &CodedError, k: u16, other: &Other) {
    let own = net(k).to_string();
    assert_refusal(error, codes::TAKEOVER_SCOPE_ENABLED, "scope", &own, other);
    let end = format!("{THEN}{AGAIN}");
    assert!(error.detail.ends_with(&end), "{}", error.detail);
}

/// `job` rolled back because its step `step` found `other` answering scope `k`; the steps
/// before it had answered done.
#[track_caller]
fn assert_refused_at(job: &Job, step: usize, k: u16, other: &Other) {
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    assert_answered(job.error.as_ref().expect("the job's error"), k, other);
    for (at, record) in job.steps.iter().enumerate() {
        assert_eq!(
            matches!(record.state, StepState::Failed { .. }),
            at == step,
            "step {at}: {:?}",
            record.state
        );
    }
}

// ---------------------------------------------------------------------------------------
// The request.

/// Another VRF's enabled scope around, at or inside the network refuses the revert with
/// `scope_enabled`: the network named, nothing of the other one, nothing written. The around
/// case is a refusal here and not at the commit. With that scope off, the revert goes on.
#[tokio::test]
async fn a_revert_is_refused_while_another_vrf_s_enabled_scope_answers_the_network() {
    for cidr in overlapping(net(0)) {
        let lab = committed(false).await;
        let other = lab.put_other(cidr, Seed::On).await;
        let before = lab.revision().await;
        let error = lab.submit().await.expect_err("refused");
        assert_answered(&error, 0, &other);
        assert_eq!(lab.revision().await, before, "{cidr}: nothing written");
        switch(&lab.store, other.prefix, false).await;
        lab.assert_reverts(&cidr.to_string()).await;
    }
}

/// A scope that answers no address of the network refuses nothing, neither the request nor a
/// step: one switched off, one of a deleted network or of a supernet (fabricated: a supernet
/// has no image), a DHCPv6 network, one beside the network.
#[tokio::test]
async fn a_revert_goes_on_beside_a_scope_that_does_not_answer_the_network() {
    let mut cases = vec![
        (disjoint(), Seed::On, PrefixRole::Network),
        (V6.parse().expect("cidr"), Seed::On, PrefixRole::Network),
    ];
    for cidr in overlapping(net(0)) {
        cases.push((cidr, Seed::Off, PrefixRole::Network));
        cases.push((cidr, Seed::Deleted, PrefixRole::Network));
        cases.push((cidr, Seed::On, PrefixRole::Supernet));
    }
    for (cidr, seed, prefix_role) in cases {
        let lab = committed(false).await;
        let other = lab.put_other(cidr, seed).await;
        let (mut row, _) = (lab.view().await.get_typed(&PREFIXES, &other.prefix))
            .expect("read")
            .expect("prefix");
        row.role = prefix_role;
        lab.write(|batch| {
            batch.put_typed(&PREFIXES, &row.id, &row).expect("prefix");
        })
        .await;
        lab.assert_reverts(&format!("{cidr} {seed:?} {prefix_role:?}"))
            .await;
    }
}

/// In a window of two networks the refusal names the one answered, whichever record the
/// request names; without the right on that network the right's refusal answers, and says
/// nothing of the network.
#[tokio::test]
async fn the_refusal_names_the_answered_network_after_the_rights_on_the_window() {
    let lab = committed_of_two().await;
    let [.., inside] = overlapping(net(1));
    let other = lab.put_other(inside, Seed::On).await;
    let before = lab.revision().await;
    let second = lab.prefixes[1];
    let no_right = move |prefix: Option<PrefixId>| {
        if prefix == Some(second) {
            Err(CodedError::new("auth.out_of_scope", 403, "no right"))
        } else {
            Ok(())
        }
    };
    for job in &lab.jobs {
        let id = TakeoverId::for_job(*job);
        let error = revert::submit(&lab.engine, &lab.cx(), id, &|_| Ok(())).await;
        assert_answered(&error.expect_err("refused"), 1, &other);
        let error = revert::submit(&lab.engine, &lab.cx(), id, &no_right).await;
        let error = error.expect_err("refused");
        assert_eq!(
            (error.code.as_ref(), error.detail.as_ref()),
            ("auth.out_of_scope", "no right"),
            "{error:?}"
        );
        assert!(error.params.is_empty(), "{error:?}");
    }
    assert_eq!(lab.revision().await, before, "nothing written");
}

/// The refusals judged before the answering scope, by their `reason`.
const OTHERS: [&str; 6] = [
    "no_mirror",
    "job",
    "reverted",
    "rolled_back",
    "window",
    "renumbered",
];

/// A committed window whose revert is refused with the `reason` `case`, one of [`OTHERS`].
async fn refused_as(case: &str) -> Lab {
    let lab = committed(false).await;
    match case {
        "no_mirror" => lab.delete_mirror(0).await,
        "job" => {
            lab.submit().await.expect("an open revert");
        }
        "reverted" => lab.assert_reverts("setup").await,
        // Fabricated: the record without a run, or rolled back.
        "window" | "rolled_back" => {
            let mut row = lab.row().await;
            if case == "window" {
                row.run = None;
            } else {
                row.state = TakeoverState::RolledBack;
            }
            lab.write(|batch| {
                batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
            })
            .await;
        }
        "renumbered" => lab.renumber().await,
        _ => panic!("no such case: {case}"),
    }
    lab
}

/// The answering scope is judged last: no mirror left, an open revert, a record `reverted` or
/// `rolled_back`, a record without a run and a renumbered network answer as they do without it.
#[tokio::test]
async fn the_other_refusals_answer_before_the_answering_scope() {
    for case in OTHERS {
        let lab = refused_as(case).await;
        lab.put_other(net(0).into(), Seed::On).await;
        let before = lab.revision().await;
        let code = if case == "job" {
            codes::TAKEOVER_RUNNING
        } else {
            STATE
        };
        assert_eq!(
            reason(lab.submit().await),
            (code.to_owned(), Some(case.to_owned())),
            "{case}"
        );
        assert_eq!(lab.revision().await, before, "{case}: nothing written");
    }
}

/// Every refusal of `submit` that asks for the revert again says in the same words when to send
/// it: an open job, a window whose records are not one, a renumbered network, an answering
/// scope. The others ask for no new revert. The list is written by hand; the test `words.rs` of
/// the revert's route reads the texts from the code, the route's own among them.
#[tokio::test]
async fn a_refusal_that_asks_for_the_revert_again_says_when_to_send_it() {
    let mut refusals = Vec::new();
    for case in OTHERS {
        let error = refused_as(case).await.submit().await;
        refusals.push((case, error.expect_err("refused")));
    }
    let lab = committed(false).await;
    lab.put_other(net(0).into(), Seed::On).await;
    refusals.push(("answered", lab.submit().await.expect_err("refused")));
    for now in [TakeoverState::Silencing, TakeoverState::Done] {
        refusals.push(("moved", revert::moved(now)));
    }
    let mut asking = Vec::new();
    for (case, error) in &refusals {
        if error.detail.contains("revert again") {
            assert!(error.detail.ends_with(AGAIN), "{case}: {}", error.detail);
            asking.push(*case);
        }
    }
    assert_eq!(asking, ["job", "window", "renumbered", "answered"]);
}

// ---------------------------------------------------------------------------------------
// The steps: the other scope switched on after the request was accepted.

/// The other scope switched on before step 1 reads: the step writes nothing, the job rolls
/// back with the request's refusal, Tenko's own scope serves on and no finding is raised.
#[tokio::test]
async fn a_scope_switched_on_before_the_disable_refuses_it_and_tenko_serves_on() {
    for cidr in overlapping(net(0)) {
        let lab = committed(false).await;
        // Past the commit's grace, so that a scope left off would be reported.
        lab.later(121);
        let other = lab.put_other(cidr, Seed::Off).await;
        let scopes = lab.scopes().await;
        let engine = lab.armed(Some(At::Call(0)), lab.switch_on_hook(&other), false);
        let job = lab.revert_with(&engine).await;
        assert_refused_at(&job, 0, 0, &other);
        assert_eq!(
            lab.scopes().await,
            scopes,
            "{cidr}: the scope row as it was"
        );
        assert_eq!(lab.audits(SCOPE_REVERT.as_str()).await, 0, "{cidr}");
        assert_eq!(lab.row_states().await, [Some(TakeoverState::Done)]);
        assert_eq!(lab.silent_cases(true).await, [], "{cidr}");
    }
}

/// The other scope switched on after step 1 read, up to step 3's read: step 1's commit
/// expects no row of it and lands, step 2 does not judge it, step 3 refuses. The record stays
/// `done` with the scope off, and `both_silent` `overlap` says so at once. A new revert is
/// refused while the other scope is on; with it off `revert_failed` is back and the revert
/// ends `reverted`.
#[tokio::test]
async fn a_scope_switched_on_after_the_disable_s_read_is_refused_at_the_close() {
    for at in [At::Commit(0), At::Call(1), At::Call(2)] {
        for cidr in overlapping(net(0)) {
            let what = format!("{at:?} {cidr}");
            let lab = committed(false).await;
            lab.later(AFTER_COMMIT);
            let other = lab.put_other(cidr, Seed::Off).await;
            let engine = lab.armed(Some(at), lab.switch_on_hook(&other), false);
            let job = lab.revert_with(&engine).await;
            assert_refused_at(&job, 2, 0, &other);
            assert!(!lab.scopes().await[0].0, "{what}: the disable stays");
            assert_eq!(
                lab.row_states().await,
                [Some(TakeoverState::Done)],
                "{what}"
            );
            let silent = lab.silent(Some(role(true))).await;
            assert_eq!(silent.len(), 1, "{what}: {silent:?}");
            assert_eq!(
                (silent[0].case, silent[0].severity),
                (Some(cases::OVERLAP), Some("error")),
                "{what}"
            );
            assert_eq!(silent[0].scopes, [IpNet::from(net(0))], "{what}");

            let error = lab.submit().await.expect_err("refused");
            assert_answered(&error, 0, &other);
            switch(&lab.store, other.prefix, false).await;
            assert_eq!(
                lab.silent_cases(true).await,
                [Some(cases::REVERT_FAILED)],
                "{what}"
            );
            lab.assert_reverts(&what).await;
        }
    }
}

/// The other scope created, switched on, while the job runs: a row no earlier read holds
/// refuses step 1, with nothing written, and step 3, with Tenko's scope off, as one switched
/// on does.
#[tokio::test]
async fn a_scope_created_on_while_the_job_runs_refuses_step_1_and_step_3() {
    for (step, stays_on) in [(0, true), (2, false)] {
        for cidr in overlapping(net(0)) {
            let what = format!("{cidr} before step {}", step + 1);
            let lab = committed(false).await;
            let (create, other) = lab.create_hook(cidr);
            let engine = lab.armed(Some(At::Call(step)), create, false);
            let job = lab.revert_with(&engine).await;
            assert_refused_at(&job, step, 0, &other);
            assert_eq!(lab.scopes().await[0].0, stays_on, "{what}");
            let audits = lab.audits(SCOPE_REVERT.as_str()).await;
            assert_eq!(audits, usize::from(!stays_on), "{what}");
            let states = lab.row_states().await;
            assert_eq!(states, [Some(TakeoverState::Done)], "{what}");
        }
    }
}

/// One network of a window of two answered before step 3: neither record is `reverted`.
#[tokio::test]
async fn a_close_refused_for_one_network_leaves_every_record_done() {
    let lab = committed_of_two().await;
    let [.., inside] = overlapping(net(1));
    let other = lab.put_other(inside, Seed::Off).await;
    let engine = lab.armed(Some(At::Call(2)), lab.switch_on_hook(&other), false);
    let job = lab.revert_with(&engine).await;
    assert_refused_at(&job, 2, 1, &other);
    assert_eq!(lab.row_states().await, [Some(TakeoverState::Done); 2]);
    assert!(lab.scopes().await.iter().all(|(on, ..)| !on));
}

// ---------------------------------------------------------------------------------------
// The finding of a failed revert while another scope answers.

/// Seconds from the commit to the revert: a failed revert counts once it ended after the
/// commit, and inside the commit's grace only the failed revert shows a finding at once.
const AFTER_COMMIT: u64 = 1;

/// Tenko's own scope of the network when the findings are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Own {
    Off,
    On,
    Absent,
}

/// A failed revert with the scope off and another scope answering the network is
/// `both_silent` `overlap`, with the run open or closed, mirrors or none, the scope row there
/// or not; not while the role does not serve, nor when Tenko's own scope is on. The other
/// scope switched off, the finding is the failed revert's again.
#[tokio::test]
async fn a_failed_revert_beside_an_answering_scope_is_case_overlap() {
    const OVERLAP: Option<&str> = Some(cases::OVERLAP);
    const FAILED: Option<&str> = Some(cases::REVERT_FAILED);
    for (run_closed, mirror_gone, own, serving, beside, alone) in [
        (false, false, Own::Off, true, OVERLAP, FAILED),
        (true, false, Own::Off, true, OVERLAP, FAILED),
        (false, true, Own::Off, true, OVERLAP, FAILED),
        (true, true, Own::Off, true, OVERLAP, FAILED),
        (false, false, Own::Absent, true, OVERLAP, FAILED),
        // With no mirror and no scope left the failed revert's own finding has ended.
        (false, true, Own::Absent, true, OVERLAP, None),
        (true, true, Own::Absent, true, OVERLAP, None),
        // A role that does not serve answers through no scope.
        (false, false, Own::Off, false, FAILED, FAILED),
        (true, true, Own::Off, false, FAILED, FAILED),
        (false, false, Own::On, true, None, None),
    ] {
        for cidr in overlapping(net(0)) {
            let what = format!(
                "run closed {run_closed}, mirror gone {mirror_gone}, own {own:?}, serving {serving}, {cidr}"
            );
            let lab = committed(false).await;
            lab.later(AFTER_COMMIT);
            lab.failed_revert().await;
            let other = lab.put_other(cidr, Seed::On).await;
            if mirror_gone {
                lab.delete_mirror(0).await;
            }
            if run_closed {
                lab.close_run().await;
            }
            match own {
                Own::Off => {}
                Own::On => lab.set_scope(true).await,
                Own::Absent => {
                    let prefix = lab.prefixes[0];
                    lab.write(|batch| {
                        batch.delete_typed(&SCOPES, &prefix);
                    })
                    .await;
                }
            }
            assert_eq!(
                lab.silent_cases(serving).await,
                Vec::from_iter(beside.map(Some)),
                "{what}"
            );
            switch(&lab.store, other.prefix, false).await;
            assert_eq!(
                lab.silent_cases(serving).await,
                Vec::from_iter(alone.map(Some)),
                "{what}: the other scope off"
            );
        }
    }
}

/// Which revert counts as failed is the failed revert's own rule: one canceled and one
/// `failed` after the commit do, one that ended before the commit does not. The run is
/// closed, so that nothing but a failed revert keeps the finding.
#[tokio::test]
async fn overlap_follows_every_failed_revert_after_the_commit_and_no_other() {
    for (end, raised) in [("canceled", true), ("failed", true), ("before", false)] {
        let lab = committed(false).await;
        lab.later(AFTER_COMMIT);
        if end == "canceled" {
            let id = lab.submit().await.expect("submitted");
            lab.engine.cancel(id, &lab.cx()).await.expect("canceled");
            let job = lab.engine.drive_once(id).await.expect("driven");
            assert_eq!(job.state, JobState::Canceled, "setup");
            lab.set_scope(false).await;
        } else {
            let mut job = lab.failed_revert().await;
            // Fabricated: the job's record.
            if end == "failed" {
                job.state = JobState::Failed;
            } else {
                let committed_at = lab.row().await.committed_at.expect("the commit's time");
                job.finished = committed_at.checked_sub(Duration::from_secs(1));
            }
            lab.put_job(&job).await;
        }
        lab.put_other(net(0).into(), Seed::On).await;
        lab.close_run().await;
        let found = lab.silent_cases(true).await;
        assert_eq!(
            found.contains(&Some(cases::OVERLAP)),
            raised,
            "{end}: {found:?}"
        );
        assert!(
            !found.contains(&Some(cases::REVERT_FAILED)),
            "{end}: {found:?}"
        );
    }
}

/// A committed window with the run closed, its scope switched off by a person and no failed
/// revert: another answering scope raises no `overlap`.
#[tokio::test]
async fn without_a_failed_revert_a_closed_run_gets_no_overlap() {
    for cidr in overlapping(net(0)) {
        let lab = committed(false).await;
        lab.later(121);
        lab.set_scope(false).await;
        lab.put_other(cidr, Seed::On).await;
        lab.close_run().await;
        let found = lab.silent_cases(true).await;
        assert!(!found.contains(&Some(cases::OVERLAP)), "{cidr}: {found:?}");
    }
}
