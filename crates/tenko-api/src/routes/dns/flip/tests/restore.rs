//! An open restore job (the job a person's revert of a failed takeover submits) holds the
//! zones it targets as a takeover or revert job does: no flip to secondary, no change and no
//! deletion of the zone while it runs; a record write is not refused.

use super::*;

/// The kind of the job a person's revert of a failed takeover submits.
const RESTORE: &str = "migrate.takeover.restore";

/// While an open restore job targets the zone, its flip to secondary, its change and its
/// deletion are refused with `migrate.takeover.running` (`reason=job`, `zone` the zone's name),
/// nothing is written, and the zone stays as it was.
#[tokio::test]
async fn a_zone_of_an_open_restore_job_is_not_flipped_changed_or_deleted() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    let path = format!("/dns/zones/{id}");
    let read = h.call("GET", &path, Cookie(&admin), None).await;
    read.assert_status(200);
    let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
    let targets = vec![
        tenko_core::ObjectRef::from(tenko_core::PrefixId::generate()),
        tenko_core::ObjectRef::from(zone_id),
    ];
    put_job(&h, RESTORE, targets, tenko_jobs::JobState::Running).await;
    let before = h.env.store.status().revision;
    let secondary = to_secondary(&json!({"address": "192.0.2.5"}));
    for (method, uri, body) in [
        ("POST", format!("{path}/flip"), Some(secondary)),
        (
            "PATCH",
            path.clone(),
            Some(json!({"description": "changed"})),
        ),
        ("DELETE", path.clone(), None),
    ] {
        let refused = h.call(method, &uri, Cookie(&operator), body.as_ref()).await;
        assert_zone_refused(&h, &refused, before);
    }
    let after = h.call("GET", &path, Cookie(&admin), None).await;
    assert_eq!(after.body, read.body, "the zone is unchanged");
}

/// Once the restore job is final, the zone is free again: the flip to secondary is accepted.
#[tokio::test]
async fn a_zone_of_a_final_restore_job_is_flipped_to_secondary() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
    for state in [
        tenko_jobs::JobState::Succeeded,
        tenko_jobs::JobState::RolledBack,
    ] {
        let targets = vec![tenko_core::ObjectRef::from(zone_id)];
        put_job(&h, RESTORE, targets, state).await;
    }
    let flipped = h
        .call(
            "POST",
            &format!("/dns/zones/{id}/flip"),
            Cookie(&operator),
            Some(&to_secondary(&json!({"address": "192.0.2.5"}))),
        )
        .await;
    flipped.assert_status(200);
    assert_eq!(flipped.body["kind"], "secondary");
}
