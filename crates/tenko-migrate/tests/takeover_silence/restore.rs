//! The way out of a takeover whose rollback failed: the restore job. A window of two scopes
//! (one lease with its name, one lease without) is noticed; at its deadline the rollback is
//! refused by the store (507) and both jobs end `failed` with their records `silencing`. The
//! restore is then submitted as the revert route submits it and driven by the real engine.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | the failed window | submit, drive | one job, targets the union of the window jobs' targets; data as before the window, no image left, both records `rolled_back`, one restore audit per batch (5) |
//! | a window job's record gone, undecodable, or its step-1 output undecodable (fabricated) | submit, drive | that job's prefix alone as its target; the store as in the row above |
//! | the store refuses (507, storage) the restore's write k, k = 0..4 | drive, then submit again and drive | the job rolled back with the store's code, a record not reached still `silencing`; the second job restores the rest |
//! | the process dies just before write k (= just after write k-1), and after the last | restart, drive | the step runs again; every batch once, each record `rolled_back` once, data as before |
//! | two submits at once | both | one job; the other 409 `migrate.takeover.running`, `reason=job`, the job |
//! | the record written between the submit's read and its batch | submit; submit again | no job; one job |
//! | a restore that succeeded | submit again; the step again | none; nothing written |
//! | every batch refused with `NoQuorum` | drive, clock past the step's timeout | rolled back, records `silencing`; a new submit restores |
//! | a person deleted the forward or the reverse zone | drive | succeeded; the zone's images dropped, its names listed as left and the zone named in the audit, the rest restored |
//! | a person deletes the forward zone between the read and the write | drive | the batch refused and planned again; as the row above |
//! | pc1's record sets removed (fabricated), so only its owner row would be written; the forward zone deleted between the read and the write | drive | as the row above: no owner row under the deleted zone |
//! | the forward zone deleted and created again under its name | drive | the old zone's images dropped and named; nothing written into the new zone |
//! | the scope row deleted (fabricated) | drive | rolled back with `dhcp.scope.not_found`, the record `silencing` |

use tenko_core::Coded as _;
use tenko_jobs::{StepContext, StepHandler as _};
use tenko_migrate::takeover::restore::{self, RESTORE_SECS, RestoreStep};

use super::*;

fn disk_full() -> StoreError {
    StoreError::DiskReserve { free: 0, needed: 1 }
}

fn storage() -> StoreError {
    StoreError::Storage("the disk failed".to_owned())
}

fn no_quorum() -> StoreError {
    StoreError::NoQuorum
}

/// The restore's writes in the failed window: records, leases and the record of scope 0's
/// job, then leases and the record of scope 1's.
const WRITES: usize = 5;

/// The window of two scopes whose rollback the store refused (507); the data before it.
async fn failed() -> (Lab, Vec<(String, Vec<u8>, Vec<u8>)>) {
    failed_with(false).await
}

/// As [`failed`]; with `owner`, pc1's name has an owner row whose hold has passed before the
/// window, which the takeover deletes and keeps the image of.
async fn failed_with(owner: bool) -> (Lab, Vec<(String, Vec<u8>, Vec<u8>)>) {
    let mut lab = Lab::prepare(Setup {
        scopes: 2,
        leases: |t0| {
            vec![
                lease(0, 140, 2, Some("pc1"), secs(t0, 3_600)),
                lease(1, 120, 1, None, secs(t0, 3_600)),
            ]
        },
        ..Setup::default()
    })
    .await;
    lab.windows(140, 2, "pc1").await;
    if owner {
        lab.owner_with_passed_hold("pc1").await;
    }
    let before = lab.data().await;
    lab.start(Odd::None).await;
    let notice = lab.notice().await.expect("noticed");
    assert!(lab.data().await != before, "setup: step 3 adopted");
    lab.probe.stop_after(0, Some(disk_full));
    lab.clock.set(secs(notice.deadline, 1));
    lab.drive().await;
    lab.probe.go_on();
    assert_eq!(lab.job_states().await, [JobState::Failed; 2], "setup");
    let silencing = Some(TakeoverState::Silencing);
    assert_eq!(lab.row_states().await, [silencing; 2], "setup");
    (lab, before)
}

impl Lab {
    /// Fabricated: an owner row of `label`'s name in the forward zone whose hold has passed.
    async fn owner_with_passed_hold(&self, label: &str) {
        let key = tenko_core::dns::NameOwnerKey {
            zone: self.forward,
            scope: ScopeName::DEFAULT,
            name: name(&format!("{label}.{DOMAIN}")),
        };
        let since = secs(self.clock.now(), 0);
        let owner = tenko_core::dns::NameOwner {
            sid: None,
            principal: tenko_core::dns::PrincipalName::parse("pc1$@CORP.EXAMPLE.TEST")
                .expect("a principal"),
            since,
            hold_until: Some(since),
            how: tenko_core::dns::OwnerSource::Created,
        };
        self.write(|batch| {
            batch.put_typed(&NAME_OWNERS, &key, &owner).expect("owner");
        })
        .await;
    }

    async fn submit_restore(&self, k: usize) -> Result<Option<JobId>, CodedError> {
        let id = TakeoverId::for_job(self.jobs[k]);
        restore::submit(&self.engine, &self.cx(), id, &|_| Ok(())).await
    }

    /// The restore job submitted for scope 1's record.
    async fn restore_job(&self) -> JobId {
        (self.submit_restore(1).await)
            .expect("submitted")
            .expect("a job")
    }

    /// The restore step run outside the engine, as a process runs it before it dies.
    fn step_cx(&self, job: JobId) -> StepContext {
        StepContext {
            job,
            step: 0,
            attempt: 1,
            request: self.cx(),
            store: self.store.clone(),
            deadline: self
                .clock
                .now()
                .checked_add(Duration::from_secs(RESTORE_SECS)),
        }
    }

    fn step(&self) -> RestoreStep {
        RestoreStep {
            writer: self.writer.clone(),
        }
    }

    /// The restore audits, and those that ended a record.
    async fn restore_audits(&self) -> (usize, usize) {
        let view = self.view().await;
        let audits = (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.action.as_str() == "migrate.takeover.restore")
            .map(|(_, record, _)| record.draft.details.context.get("state").cloned())
            .collect::<Vec<_>>();
        let ended = audits.iter().filter(|state| state.is_some()).count();
        (audits.len(), ended)
    }

    /// Everything restored: data as before, both records `rolled_back`, `job` succeeded.
    async fn assert_restored(&self, job: JobId, before: &[(String, Vec<u8>, Vec<u8>)], what: &str) {
        let done = self.job(job).await;
        assert_eq!(done.state, JobState::Succeeded, "{what}: {:?}", done.error);
        assert_eq!(self.data().await, before, "{what}");
        let rolled_back = Some(TakeoverState::RolledBack);
        assert_eq!(self.row_states().await, [rolled_back; 2], "{what}");
    }

    /// Fabricated: deletes a row of `table`.
    async fn delete_row(&self, table: &TableName, key: Vec<u8>) {
        self.write(|batch| {
            batch.delete(table.clone(), key);
        })
        .await;
    }
}

fn code(job: &Job) -> Option<String> {
    job.error.as_ref().map(|error| error.code.to_string())
}

#[tokio::test]
async fn a_failed_rollback_is_restored_by_one_job_for_the_window() {
    let (lab, before) = failed().await;
    let restore = lab.restore_job().await;
    let spec = lab.job(restore).await.spec;
    assert_eq!(spec.kind.as_str(), "migrate.takeover.restore");
    let mut union = Vec::new();
    for id in &lab.jobs {
        for target in lab.job(*id).await.spec.targets {
            if !union.contains(&target) {
                union.push(target);
            }
        }
    }
    assert_eq!(spec.targets, union);
    lab.engine.drive_once(restore).await.expect("driven");
    lab.assert_restored(restore, &before, "restored").await;
    assert_eq!(lab.scan(&[TAKEOVER_IMAGES.name().clone()]).await, []);
    assert_eq!(lab.restore_audits().await, (WRITES, 2));
}

/// The record of scope 0's job gone, not decodable, or with a step-1 output that does not
/// decode (each fabricated): its prefix alone is its target, and the store after the restore
/// is the same.
#[tokio::test]
async fn a_job_record_gone_or_unreadable_restores_by_the_prefix_of_its_network() {
    for case in ["gone", "undecodable", "output"] {
        let (lab, before) = failed().await;
        let id = lab.jobs[0];
        let key = JOBS.key(&id);
        match case {
            "gone" => lab.delete_row(JOBS.name(), key.to_vec()).await,
            "undecodable" => {
                lab.write(|batch| {
                    batch.put(JOBS.name().clone(), key.clone(), vec![0xff]);
                })
                .await;
            }
            _ => {
                let mut job = lab.job(id).await;
                job.steps[0].output = Some(HexBytes(vec![0xff]));
                lab.write(|batch| {
                    batch.put_typed(&JOBS, &id, &job).expect("encode");
                })
                .await;
            }
        }
        let restore = lab.restore_job().await;
        let targets = lab.job(restore).await.spec.targets;
        if case != "output" {
            assert_eq!(targets[0], ObjectRef::from(lab.prefixes[0]), "{case}");
            assert!(!targets[1..].contains(&ObjectRef::from(lab.prefixes[0])));
        }
        lab.engine.drive_once(restore).await.expect("driven");
        lab.assert_restored(restore, &before, case).await;
    }
}

#[tokio::test]
async fn a_refused_write_rolls_the_job_back_and_a_new_one_restores_the_rest() {
    for refuse in [disk_full as fn() -> StoreError, storage] {
        for k in 0..WRITES {
            let (lab, before) = failed().await;
            let first = lab.restore_job().await;
            lab.probe.stop_after(k, Some(refuse));
            let job = lab.engine.drive_once(first).await.expect("driven");
            lab.probe.go_on();
            let what = format!("{} at {k}", refuse());
            assert_eq!(job.state, JobState::RolledBack, "{what}");
            assert_eq!(code(&job), Some(refuse().to_coded_error().code.to_string()));
            // Scope 0's record ends with write 2, scope 1's with write 4.
            let ended = |at: usize| (k > at).then_some(TakeoverState::RolledBack);
            let states = lab.row_states().await;
            assert_eq!(
                states,
                [
                    ended(2).or(Some(TakeoverState::Silencing)),
                    Some(TakeoverState::Silencing)
                ],
                "{what}"
            );
            let second = lab.restore_job().await;
            lab.engine.drive_once(second).await.expect("driven");
            lab.assert_restored(second, &before, &what).await;
            assert_eq!(lab.restore_audits().await, (WRITES, 2), "{what}");
        }
    }
}

/// A process that dies just before write k (just after write k - 1), or just after the last
/// write before the engine recorded the step: the engine of the next process runs it again.
#[tokio::test]
async fn a_restore_cut_by_a_dead_process_runs_again_and_restores_each_image_once() {
    for k in 0..=WRITES {
        let (mut lab, before) = failed().await;
        let restore = lab.restore_job().await;
        let (step, cx) = (lab.step(), lab.step_cx(restore));
        if k < WRITES {
            let held = lab.probe.stop_after(k, None);
            let run = tokio::spawn(async move { step.execute(&[], &cx).await });
            held.notified().await;
            run.abort();
            let _ = run.await;
            lab.probe.go_on();
        } else {
            step.execute(&[], &cx).await.expect("the last write lands");
        }
        lab.restart();
        lab.engine.drive_once(restore).await.expect("driven");
        let what = format!("dies before write {k}");
        lab.assert_restored(restore, &before, &what).await;
        assert_eq!(lab.restore_audits().await, (WRITES, 2), "{what}");
    }
}

#[tokio::test]
async fn of_two_submits_at_once_one_starts_the_job_and_the_other_is_refused() {
    let (lab, _) = failed().await;
    let (a, b) = tokio::join!(lab.submit_restore(0), lab.submit_restore(1));
    let (job, refused) = match (a, b) {
        (Ok(Some(job)), Err(refused)) | (Err(refused), Ok(Some(job))) => (job, refused),
        other => panic!("one job and one refusal: {other:?}"),
    };
    assert_eq!(refused.code, codes::TAKEOVER_RUNNING);
    assert_eq!(refused.status, 409);
    assert_eq!(
        refused.params.get("reason").map(String::as_str),
        Some("job")
    );
    assert_eq!(refused.params.get("job"), Some(&job.to_string()));
}

/// The record written (fabricated: as it is) between the submit's read and the job's batch: the
/// batch is refused and no job starts; the next submit starts one.
#[tokio::test]
async fn a_record_written_before_the_jobs_batch_starts_no_restore() {
    let (lab, _) = failed().await;
    let engine = lab.engine_over(Arc::clone(&lab.probe) as Arc<dyn Store>, &lab.service);
    let id = TakeoverId::for_job(lab.jobs[1]);
    let (row, _) = (lab.view().await.get_typed(&TAKEOVERS, &id))
        .expect("read")
        .expect("the record");
    let jobs = lab.scan(std::slice::from_ref(JOBS.name())).await;
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch.put_typed(&TAKEOVERS, &id, &row).expect("encode");
    let store = lab.store.clone();
    lab.probe.before_next(Box::pin(async move {
        store.propose(batch).await.expect("another write");
    }));
    let refused = restore::submit(&engine, &lab.cx(), id, &|_| Ok(())).await;
    assert_eq!(refused.expect("answered"), None);
    assert_eq!(
        lab.scan(std::slice::from_ref(JOBS.name())).await,
        jobs,
        "no job"
    );
    let started = restore::submit(&engine, &lab.cx(), id, &|_| Ok(())).await;
    assert!(started.expect("submitted").is_some());
}

#[tokio::test]
async fn after_a_restore_a_new_submit_and_the_step_again_write_nothing() {
    let (lab, _) = failed().await;
    let restore = lab.restore_job().await;
    lab.engine.drive_once(restore).await.expect("driven");
    let revision = lab.revision().await;
    assert_eq!(lab.submit_restore(1).await.expect("read"), None);
    let again = lab.step().execute(&[], &lab.step_cx(restore)).await;
    assert!(matches!(again, Ok(tenko_jobs::StepOutcome::Done { .. })));
    assert_eq!(lab.revision().await, revision);
}

/// Every batch refused with `NoQuorum` until the step's timeout on the test clock; a batch
/// is retried, so the step ends at its deadline. The images stay; a new job restores them.
#[tokio::test]
async fn a_store_without_quorum_ends_the_step_at_its_timeout_and_a_new_job_goes_on() {
    let (lab, before) = failed().await;
    let first = lab.restore_job().await;
    lab.probe.stop_after(0, Some(no_quorum));
    let engine = lab.engine.clone();
    let run = tokio::spawn(async move { engine.drive_once(first).await });
    // test-lint: allow sleep the retries run on the tokio clock; the deadline on the test clock
    tokio::time::sleep(Duration::from_millis(300)).await;
    lab.later(RESTORE_SECS + 1);
    let job = run.await.expect("joined").expect("driven");
    lab.probe.go_on();
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    let silencing = Some(TakeoverState::Silencing);
    assert_eq!(lab.row_states().await, [silencing; 2]);
    let second = lab.restore_job().await;
    lab.engine.drive_once(second).await.expect("driven");
    lab.assert_restored(second, &before, "after the timeout")
        .await;
}

/// `rows` without the record sets and name owners of `zone`.
fn without_zone(
    rows: Vec<(String, Vec<u8>, Vec<u8>)>,
    zone: ZoneId,
) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let of_zone = |table: &str, key: &[u8]| {
        if table == RRSETS.name().as_str() {
            RRSETS.decode_key(key).is_ok_and(|key| key.zone == zone)
        } else if table == NAME_OWNERS.name().as_str() {
            NAME_OWNERS
                .decode_key(key)
                .is_ok_and(|key| key.zone == zone)
        } else {
            false
        }
    };
    (rows.into_iter())
        .filter(|(table, key, _)| !of_zone(table, key))
        .collect()
}

impl Lab {
    /// The values of `context` in the restore audits.
    async fn restore_context(&self, context: &str) -> Vec<String> {
        let view = self.view().await;
        (view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false))
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.action.as_str() == "migrate.takeover.restore")
            .filter_map(|(_, record, _)| record.draft.details.context.get(context).cloned())
            .collect()
    }

    /// A person's delete of `zone` through the zone service, with its records and owners.
    fn delete_zone(&self, zone: ZoneId) -> Hook {
        let (zones, admin) = (Arc::clone(&self.writer.zones), self.admin.clone());
        Box::pin(async move {
            zones.delete(&admin, zone, None).await.expect("deleted");
        })
    }

    /// After a restore that met the deleted `zone` (`what`): the job succeeded, both records
    /// `rolled_back`, no image left, the data as before but the zone's records and owners,
    /// none of which is left in the store; `name` listed as left and the zone named in the
    /// audit.
    async fn assert_restored_without(
        &self,
        job: JobId,
        before: &[(String, Vec<u8>, Vec<u8>)],
        (zone, name): (ZoneId, &str),
        what: &str,
    ) {
        let done = self.job(job).await;
        assert_eq!(done.state, JobState::Succeeded, "{what}: {:?}", done.error);
        let rolled_back = Some(TakeoverState::RolledBack);
        assert_eq!(self.row_states().await, [rolled_back; 2], "{what}");
        assert_eq!(
            self.scan(&[TAKEOVER_IMAGES.name().clone()]).await,
            [],
            "{what}"
        );
        let after = self.data().await;
        assert_eq!(
            without_zone(after.clone(), zone),
            after,
            "{what}: nothing of the zone"
        );
        assert_eq!(after, without_zone(before.to_vec(), zone), "{what}");
        let left = self.restore_context("left").await;
        assert!(
            left.iter().any(|left| left.contains(name)),
            "{what}: {left:?}"
        );
        let gone = self.restore_context("zones_gone").await;
        assert!(gone.contains(&zone.to_string()), "{what}: {gone:?}");
    }
}

/// A person deleted the forward or the reverse zone after the rollback failed: the images
/// of its records are dropped and their names listed as left, the audit names the zone, the
/// other zone's records and every lease are restored, and the job succeeds.
#[tokio::test]
async fn a_deleted_zone_drops_its_images_and_the_rest_is_restored() {
    for which in ["forward", "reverse"] {
        let (lab, before) = failed().await;
        let (zone, name) = match which {
            "forward" => (lab.forward, format!("pc1.{DOMAIN}")),
            _ => (lab.reverse, format!("140.0.{REVERSE}")),
        };
        lab.delete_zone(zone).await;
        let job = lab.restore_job().await;
        lab.engine.drive_once(job).await.expect("driven");
        lab.assert_restored_without(job, &before, (zone, &name), which)
            .await;
    }
}

/// A person deletes the forward zone between the restore's read and its write: the batch
/// planned with the zone is refused, planned again without it, and no record or owner is
/// written into the deleted zone.
#[tokio::test]
async fn a_zone_deleted_between_the_read_and_the_write_is_planned_again() {
    let (lab, before) = failed().await;
    let job = lab.restore_job().await;
    lab.probe.before_next(lab.delete_zone(lab.forward));
    lab.engine.drive_once(job).await.expect("driven");
    let name = format!("pc1.{DOMAIN}");
    lab.assert_restored_without(job, &before, (lab.forward, &name), "between")
        .await;
}

/// Every record set of pc1's name removed after the rollback failed (fabricated), so they are
/// left and only the name's owner row would be written; the forward zone is deleted between
/// the read and the write: the batch is planned again and no owner row is written under the
/// deleted zone.
#[tokio::test]
async fn a_zone_deleted_while_only_its_owner_row_is_restored_is_planned_again() {
    let (lab, before) = failed_with(true).await;
    let images = lab.scan(&[TAKEOVER_IMAGES.name().clone()]).await;
    let owner_image = |(_, key, _): &(String, Vec<u8>, Vec<u8>)| {
        TAKEOVER_IMAGES
            .decode_key(key)
            .is_ok_and(|(_, kind, _)| kind == tenko_core::migrate::ImageKind::Owner)
    };
    assert!(images.iter().any(owner_image), "setup: the owner's image");
    let owner = name(&format!("pc1.{DOMAIN}"));
    for rtype in [Rtype::A, DHCID] {
        let row = RRSETS.key(&key(lab.forward, &owner, rtype)).to_vec();
        lab.delete_row(RRSETS.name(), row).await;
    }
    let job = lab.restore_job().await;
    lab.probe.before_next(lab.delete_zone(lab.forward));
    lab.engine.drive_once(job).await.expect("driven");
    lab.assert_restored_without(job, &before, (lab.forward, &owner.to_string()), "owner")
        .await;
}

/// A person deleted the forward zone and created a zone of the same name again before the
/// restore: the old zone's images are dropped and their names listed, the old zone named in
/// the audit, and nothing is written into the new zone.
#[tokio::test]
async fn a_zone_created_again_under_the_same_name_gets_nothing_of_the_old_one() {
    let (lab, before) = failed().await;
    lab.delete_zone(lab.forward).await;
    let new = zone(&lab.writer.zones, &lab.admin, DOMAIN).await;
    let of_new = |rows: Vec<(String, Vec<u8>, Vec<u8>)>| {
        let rest = without_zone(rows.clone(), new);
        (rows.into_iter())
            .filter(|row| !rest.contains(row))
            .collect::<Vec<_>>()
    };
    let created = of_new(lab.data().await);
    let job = lab.restore_job().await;
    lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(of_new(lab.data().await), created, "nothing in the new zone");
    let rest = without_zone(lab.data().await, new);
    assert_eq!(
        rest,
        without_zone(before.clone(), lab.forward),
        "the rest as before"
    );
    let left = lab.restore_context("left").await;
    let pc1 = format!("pc1.{DOMAIN}");
    assert!(left.iter().any(|left| left.contains(&pc1)), "{left:?}");
    let gone = lab.restore_context("zones_gone").await;
    assert!(gone.contains(&lab.forward.to_string()), "{gone:?}");
    assert_eq!(lab.job(job).await.state, JobState::Succeeded);
}

/// Scope 0's row deleted (fabricated): the step fails with the code the scope's read gives.
#[tokio::test]
async fn a_deleted_scope_row_fails_the_restore() {
    let (lab, _) = failed().await;
    lab.delete_row(SCOPES.name(), SCOPES.key(&lab.prefixes[0]).to_vec())
        .await;
    let job = lab.restore_job().await;
    let job = lab.engine.drive_once(job).await.expect("driven");
    assert_eq!(job.state, JobState::RolledBack);
    assert_eq!(code(&job).as_deref(), Some("dhcp.scope.not_found"));
    let silencing = Some(TakeoverState::Silencing);
    assert_eq!(lab.row_states().await, [silencing; 2]);
}

/// An earlier window's `done` record of scope 0 whose job's images are still kept (fabricated:
/// a copy of scope 0's images under that job): the restore leaves that record and its images.
#[tokio::test]
async fn a_record_not_silencing_on_the_same_network_is_not_restored() {
    let (lab, before) = failed().await;
    let earlier = JobId::generate();
    let view = lab.view().await;
    let images = (view.scan_typed(&TAKEOVER_IMAGES, KeyRange::all(), usize::MAX, false))
        .expect("images")
        .into_iter()
        .filter(|((job, ..), ..)| *job == lab.jobs[0])
        .collect::<Vec<_>>();
    assert!(!images.is_empty(), "setup");
    let (mut done, _) = (view.get_typed(&TAKEOVERS, &TakeoverId::for_job(lab.jobs[0])))
        .expect("read")
        .expect("a record");
    done.id = TakeoverId::for_job(earlier);
    done.job = earlier;
    done.state = TakeoverState::Done;
    lab.write(|batch| {
        for ((_, kind, key), image, _) in &images {
            let key = (earlier, *kind, key.clone());
            batch
                .put_typed(&TAKEOVER_IMAGES, &key, image)
                .expect("image");
        }
        batch
            .put_typed(&TAKEOVERS, &done.id, &done)
            .expect("record");
    })
    .await;
    let kept = |view: &Arc<dyn ReadView>| {
        (view.scan_typed(&TAKEOVER_IMAGES, KeyRange::all(), usize::MAX, false))
            .expect("images")
            .into_iter()
            .filter(|((job, ..), ..)| *job == earlier)
            .count()
    };
    let restore = lab.restore_job().await;
    lab.engine.drive_once(restore).await.expect("driven");
    let after = lab.view().await;
    assert_eq!(kept(&after), images.len());
    let state = after
        .get_typed(&TAKEOVERS, &done.id)
        .expect("read")
        .map(|(row, _)| row.state);
    assert_eq!(state, Some(TakeoverState::Done));
    let restored = lab.data().await;
    let ours: Vec<_> = (restored.into_iter())
        .filter(|(table, key, _)| {
            *table != TAKEOVER_IMAGES.name().to_string()
                || !key.starts_with(&tenko_core::codec::encode_key(&earlier))
        })
        .collect();
    assert_eq!(ours, before);
}
