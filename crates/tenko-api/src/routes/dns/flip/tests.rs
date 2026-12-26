//! The flip and the release of a zone through the router with the real authenticator and
//! authorizer: a viewer is refused both, a key named in a flip to secondary needs the key
//! right, a personal token is refused the flip, a primary on a refused address names its
//! field, a sign-in older than five minutes needs a step-up for the flip and the release (a
//! dry run apart), and a zone goes to secondary and back. What the zone service does behind them is
//! `tenko-dns/tests/flip.rs`. Zones are kinds no scoped grant reaches, so a principal with
//! the DNS rights reaches every tenant's zones and none without them. While a takeover or
//! revert job targets a zone, its flip to secondary (row H14), its change, its deletion and an
//! import that would change its own row (row H18) are refused; a record write is not.
//! The act that makes open names static: who may ask for it, its answers and its refusals.

use std::{sync::Arc, time::Duration};

use axum::Extension;
use serde_json::{Value, json};
use tenko_core::Timestamp;
use tenko_dns::zone::{ZoneConfig, ZoneService};
use tenko_store::{ReadConsistency, ReadViewExt as _, Store, WriteBatch};

use crate::routes::auth::testkit::{Credential::*, Harness};

const PIN: &str = "739158";

/// The harness with the zone service, the administrator's session, an operator's and a
/// viewer's.
async fn harness() -> (Harness, String, String, String) {
    let (plain, admin) = Harness::installed().await;
    let env = plain.env;
    let store: Arc<dyn Store> = env.store.clone();
    let zones = ZoneService::with_direct_jobs(store, None, ZoneConfig::default());
    let harness = Harness::wired(env, move |state| {
        crate::api(state).0.layer(Extension(zones))
    });
    harness
        .create_user(&admin, "olle", PIN, &["operator"])
        .await;
    harness.create_user(&admin, "vera", PIN, &["viewer"]).await;
    let operator = harness.login("olle", PIN).await;
    let viewer = harness.login("vera", PIN).await;
    (harness, admin, operator, viewer)
}

fn to_primary() -> Value {
    json!({"to": "primary", "soa": {"mname": "ns1.example.test", "rname": "hostmaster.example.test"}, "ns": ["ns1.example.test"]})
}

fn to_secondary(primary: &Value) -> Value {
    json!({"to": "secondary", "primaries": [primary]})
}

/// Creates the primary zone `example.test` and returns its id.
async fn zone(h: &Harness, admin: &str) -> String {
    let created = h
        .call(
            "POST",
            "/dns/zones",
            Cookie(admin),
            Some(&json!({"name": "example.test", "kind": "primary", "name_servers": ["ns1.example.test"],
                          "soa": {"mname": "ns1.example.test", "rname": "hostmaster.example.test"}})),
        )
        .await;
    created.assert_status(201);
    created.body["id"].as_str().expect("id").to_owned()
}

/// Moves the sign-in of the session `secret` ten minutes back.
async fn age(h: &Harness, secret: &str) {
    let key = tenko_auth::secret::hash_secret(secret);
    let view = h
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let (mut record, _) = view
        .get_typed(&tenko_auth::model::SESSIONS, &key)
        .expect("read")
        .expect("the session");
    let now = Timestamp::now();
    let age = Duration::from_secs(600);
    record.authenticated_at = now.checked_sub(age).expect("a time");
    let mut batch = WriteBatch::new(
        tenko_core::Principal::system(tenko_core::SystemComponent::Auth),
        now,
    );
    batch
        .put_typed(&tenko_auth::model::SESSIONS, &key, &record)
        .expect("encode");
    h.env.store.propose(batch).await.expect("aged");
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "every principal in one sequence")]
async fn the_flip_and_the_release_check_who_asks() {
    let (h, admin, operator, viewer) = harness().await;
    let id = zone(&h, &admin).await;
    let (flip, release) = (
        format!("/dns/zones/{id}/flip"),
        format!("/dns/zones/{id}/release"),
    );
    let plain = to_secondary(&json!({"address": "192.0.2.5"}));

    h.call("POST", &flip, Cookie(&viewer), Some(&plain))
        .await
        .assert_problem(403, "auth.forbidden");
    h.call(
        "POST",
        &release,
        Cookie(&viewer),
        Some(&json!({"dry_run": true})),
    )
    .await
    .assert_problem(403, "auth.forbidden");
    let keyed = to_secondary(&json!({"address": "192.0.2.5", "key": "xfr.example.test"}));
    h.call("POST", &flip, Cookie(&operator), Some(&keyed))
        .await
        .assert_problem(403, "auth.forbidden");
    h.call("POST", &flip, Cookie(&admin), Some(&keyed))
        .await
        .assert_problem(404, "dns.key.not_found");
    let token = h
        .call(
            "POST",
            "/auth/tokens",
            Cookie(&admin),
            Some(&json!({ "name": "ci", "expires_in_days": 30 })),
        )
        .await;
    token.assert_status(201);
    let token = token.body["token"].as_str().expect("token").to_owned();
    h.call("POST", &flip, Bearer(&token), Some(&plain))
        .await
        .assert_problem(403, "auth.forbidden");
    h.call("POST", &release, Bearer(&token), Some(&json!({})))
        .await
        .assert_problem(403, "auth.forbidden");
    h.call(
        "POST",
        &release,
        Bearer(&token),
        Some(&json!({"delete": true})),
    )
    .await
    .assert_problem(403, "auth.forbidden");
    h.call(
        "POST",
        &release,
        Bearer(&token),
        Some(&json!({"dry_run": true})),
    )
    .await
    .assert_status(200);
    h.call("POST", &flip, Cookie(&admin), Some(&to_primary()))
        .await
        .assert_problem(409, "dns.zone.flip.not_secondary");
    for address in ["127.0.0.1", "169.254.169.254", "fe80::1"] {
        let refused = h
            .call(
                "POST",
                &flip,
                Cookie(&admin),
                Some(&to_secondary(&json!({"address": address}))),
            )
            .await;
        refused.assert_problem(400, "dns.zone.invalid");
        assert_eq!(
            refused.body["params"]["field"], "source.primaries",
            "{address}"
        );
    }
    let listed = h
        .call(
            "POST",
            &release,
            Cookie(&operator),
            Some(&json!({"dry_run": true})),
        )
        .await;
    listed.assert_status(200);
    assert_eq!(
        (&listed.body["rrsets"], &listed.body["dry_run"]),
        (&json!(0), &json!(true))
    );

    // To secondary and back before any transfer: the records stay, the SOA moves on.
    let back = h.call("POST", &flip, Cookie(&operator), Some(&plain)).await;
    back.assert_status(200);
    assert_eq!(back.body["kind"], "secondary");
    let serial = back.body["serial"].as_u64().expect("serial");
    h.call("POST", &release, Cookie(&operator), Some(&json!({})))
        .await
        .assert_problem(409, "dns.zone.flip.not_primary");
    let again = h
        .call("POST", &flip, Cookie(&operator), Some(&to_primary()))
        .await;
    again.assert_status(200);
    assert_eq!(again.body["kind"], "primary");
    assert!(again.body["serial"].as_u64().expect("serial") > serial);
    assert_eq!(
        again.body["origins"],
        json!([{"origin": "manual", "rrsets": 2}])
    );
}

#[tokio::test]
async fn a_sign_in_older_than_five_minutes_needs_a_step_up() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    age(&h, &operator).await;
    h.call(
        "POST",
        &format!("/dns/zones/{id}/flip"),
        Cookie(&operator),
        Some(&to_secondary(&json!({"address": "192.0.2.5"}))),
    )
    .await
    .assert_problem(403, "auth.step_up_required");
    let release = format!("/dns/zones/{id}/release");
    h.call(
        "POST",
        &release,
        Cookie(&operator),
        Some(&json!({"delete": true})),
    )
    .await
    .assert_problem(403, "auth.step_up_required");
    h.call(
        "POST",
        &release,
        Cookie(&operator),
        Some(&json!({"dry_run": true})),
    )
    .await
    .assert_status(200);
}

/// Writes a job record of `kind` targeting `targets` in `state`, as a submission and its
/// transitions leave it; answers its id.
async fn put_job(
    h: &Harness,
    kind: &'static str,
    targets: Vec<tenko_core::ObjectRef>,
    state: tenko_jobs::JobState,
) -> tenko_core::JobId {
    use tenko_jobs::tables::{BY_STATE, BY_TARGET, JOBS};
    let id = tenko_core::JobId::generate();
    let principal = tenko_core::Principal::system(tenko_core::SystemComponent::Api);
    let job = tenko_jobs::Job {
        id,
        spec: tenko_jobs::JobSpec {
            kind: tenko_jobs::JobKind::from_static(kind),
            title: tenko_core::MessageKey::from_static("jobs.test.title"),
            targets,
            steps: Vec::new(),
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        },
        state,
        steps: Vec::new(),
        created: tenko_core::ipam::Stamp::new(Timestamp::now(), principal.clone()),
        started: None,
        runner: None,
        revision: tenko_core::Revision::ZERO,
        cancel_requested: None,
        error: None,
        finished: None,
    };
    let mut batch = WriteBatch::new(principal, Timestamp::now());
    batch.put_typed(&JOBS, &id, &job).expect("job");
    batch
        .put_typed(&BY_STATE, &(state, id), &())
        .expect("state");
    for target in &job.spec.targets {
        batch
            .put_typed(&BY_TARGET, &(*target, id), &())
            .expect("target");
    }
    h.env.store.propose(batch).await.expect("the job");
    id
}

/// Row H14 of the takeover start contract: while a takeover, revert or restore job that targets the
/// zone is open, a flip to secondary is refused with `migrate.takeover.running`
/// (`reason=job`, `zone` the zone's name) and the zone stays primary. A job of either kind targets the
/// scope's prefix and every zone near it, so the zone is matched among its targets.
#[tokio::test]
async fn a_zone_of_an_open_holding_job_is_not_flipped_to_secondary() {
    for kind in tenko_core::migrate::jobs::HOLDING {
        let (h, admin, operator, _) = harness().await;
        let id = zone(&h, &admin).await;
        let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
        let targets = vec![
            tenko_core::ObjectRef::from(tenko_core::PrefixId::generate()),
            tenko_core::ObjectRef::from(zone_id),
        ];
        put_job(&h, kind, targets, tenko_jobs::JobState::Waiting).await;
        let before = h.env.store.status().revision;
        let flip = format!("/dns/zones/{id}/flip");
        let refused = h
            .call(
                "POST",
                &flip,
                Cookie(&operator),
                Some(&to_secondary(&json!({"address": "192.0.2.5"}))),
            )
            .await;
        refused.assert_problem(409, "migrate.takeover.running");
        assert_eq!(refused.body["params"]["reason"], "job", "{kind}");
        assert_eq!(refused.body["params"]["zone"], "example.test", "{kind}");
        assert_eq!(
            h.env.store.status().revision,
            before,
            "{kind}: nothing written"
        );
        let read = h
            .call("GET", &format!("/dns/zones/{id}"), Cookie(&admin), None)
            .await;
        assert_eq!(read.body["kind"], "primary", "{kind}");
    }
}

/// The neighbor of H14: a job of the zone that is final, and an open job of another zone,
/// leave the flip as it was. Regression guard, green on the inert shape.
#[tokio::test]
async fn a_zone_without_an_open_job_on_it_is_flipped_to_secondary() {
    use tenko_core::migrate::jobs::TAKEOVER;
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
    for state in [
        tenko_jobs::JobState::Succeeded,
        tenko_jobs::JobState::RolledBack,
    ] {
        let targets = vec![tenko_core::ObjectRef::from(zone_id)];
        put_job(&h, TAKEOVER, targets, state).await;
    }
    let other = tenko_core::ObjectRef::from(tenko_core::dns::ZoneId::generate());
    put_job(&h, TAKEOVER, vec![other], tenko_jobs::JobState::Waiting).await;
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

/// Row H18: while a takeover or revert job that targets the zone is open, a change of the
/// zone (`PATCH`; the zone has no `PUT`), its deletion and an import whose SOA would change
/// the zone's own row are refused with `migrate.takeover.running` (`reason=job`, `zone` the
/// zone's name), and nothing is written.
#[tokio::test]
async fn a_zone_of_an_open_holding_job_is_not_changed_deleted_or_reimported() {
    for kind in tenko_core::migrate::jobs::HOLDING {
        let (h, admin, operator, _) = harness().await;
        let id = zone(&h, &admin).await;
        let path = format!("/dns/zones/{id}");
        let read = h.call("GET", &path, Cookie(&admin), None).await;
        read.assert_status(200);
        let serial = read.body["soa_serial"].as_u64().expect("serial");
        let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
        let targets = vec![
            tenko_core::ObjectRef::from(tenko_core::PrefixId::generate()),
            tenko_core::ObjectRef::from(zone_id),
        ];
        put_job(&h, kind, targets, tenko_jobs::JobState::Waiting).await;
        // A newer serial and another primary name: the import would rewrite the zone's SOA.
        let file = format!(
            "$ORIGIN example.test.\n$TTL 300\n@ SOA ns2.example.test. hostmaster.example.test. {} 3600 600 86400 300\nwww A 192.0.2.10\n",
            serial + 10
        );
        let import = json!({"zone_file": file, "replace": false});
        let before = h.env.store.status().revision;
        for (method, uri, body) in [
            (
                "PATCH",
                path.clone(),
                Some(json!({"description": "changed"})),
            ),
            ("DELETE", path.clone(), None),
            ("POST", format!("{path}/records/import"), Some(import)),
        ] {
            let refused = h.call(method, &uri, Cookie(&operator), body.as_ref()).await;
            refused.assert_problem(409, "migrate.takeover.running");
            assert_eq!(
                refused.body["params"]["reason"], "job",
                "{kind} {method} {uri}"
            );
            assert_eq!(
                refused.body["params"]["zone"], "example.test",
                "{kind} {method} {uri}"
            );
            assert_eq!(
                h.env.store.status().revision,
                before,
                "{kind} {method} {uri}: nothing written"
            );
        }
        let after = h.call("GET", &path, Cookie(&admin), None).await;
        assert_eq!(after.body, read.body, "{kind}: the zone is unchanged");
    }
}

/// The neighbor of H18: a record write into the zone of an open takeover job is accepted.
/// Regression guard, green before the zone guard.
#[tokio::test]
async fn a_record_write_into_a_zone_of_an_open_takeover_job_is_accepted() {
    use tenko_core::migrate::jobs::TAKEOVER;
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
    let targets = vec![tenko_core::ObjectRef::from(zone_id)];
    put_job(&h, TAKEOVER, targets, tenko_jobs::JobState::Waiting).await;
    let change = json!({
        "op": "set", "name": "www.example.test", "type": "A", "ttl": 300,
        "records": [{"type": "A", "address": "192.0.2.10"}],
    });
    let written = h
        .call(
            "POST",
            &format!("/dns/zones/{id}/records/batch"),
            Cookie(&operator),
            Some(&json!({ "changes": [change] })),
        )
        .await;
    written.assert_status(200);
}

/// The zone of `h` with an open takeover job on it, and the store's revision after it.
async fn held_zone(h: &Harness, admin: &str) -> (String, tenko_core::Revision) {
    use tenko_core::migrate::jobs::TAKEOVER;
    let id = zone(h, admin).await;
    let zone_id: tenko_core::dns::ZoneId = id.parse().expect("a zone id");
    let targets = vec![tenko_core::ObjectRef::from(zone_id)];
    put_job(h, TAKEOVER, targets, tenko_jobs::JobState::Waiting).await;
    (id, h.env.store.status().revision)
}

#[track_caller]
fn assert_zone_refused(
    h: &Harness,
    refused: &crate::routes::auth::testkit::Reply,
    before: tenko_core::Revision,
) {
    refused.assert_problem(409, "migrate.takeover.running");
    assert_eq!(refused.body["params"]["reason"], "job");
    assert_eq!(refused.body["params"]["zone"], "example.test");
    assert_eq!(h.env.store.status().revision, before, "nothing written");
}

/// H18, the deletion alone: refused while the job is open.
#[tokio::test]
async fn a_zone_of_an_open_takeover_job_is_not_deleted() {
    let (h, admin, operator, _) = harness().await;
    let (id, before) = held_zone(&h, &admin).await;
    let refused = h
        .call(
            "DELETE",
            &format!("/dns/zones/{id}"),
            Cookie(&operator),
            None,
        )
        .await;
    assert_zone_refused(&h, &refused, before);
}

/// H18, the import alone: a file whose SOA would change the zone's own row is refused.
#[tokio::test]
async fn an_import_that_changes_the_soa_of_a_held_zone_is_refused() {
    let (h, admin, operator, _) = harness().await;
    let (id, before) = held_zone(&h, &admin).await;
    let file = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns2.example.test. hostmaster.example.test. 4000000000 3600 600 86400 300\nwww A 192.0.2.10\n";
    let body = json!({"zone_file": file, "replace": false});
    let uri = format!("/dns/zones/{id}/records/import");
    let refused = h.call("POST", &uri, Cookie(&operator), Some(&body)).await;
    assert_zone_refused(&h, &refused, before);
}

/// The neighbor of H18: an import that keeps the zone's SOA (the zone's own export, and a
/// file without an SOA) writes records only and is accepted while the job is open.
#[tokio::test]
async fn an_import_that_keeps_the_soa_of_a_held_zone_is_accepted() {
    let (h, admin, operator, _) = harness().await;
    let (id, _) = held_zone(&h, &admin).await;
    let export = h
        .call(
            "GET",
            &format!("/dns/zones/{id}/records/export"),
            Cookie(&admin),
            None,
        )
        .await;
    export.assert_status(200);
    let exported = export.text.clone();
    assert!(exported.contains("SOA"), "{exported}");
    let uri = format!("/dns/zones/{id}/records/import");
    for file in [
        exported,
        "$ORIGIN example.test.\nwww 300 A 192.0.2.10\n".to_owned(),
    ] {
        let body = json!({"zone_file": file, "replace": false});
        let started = h.call("POST", &uri, Cookie(&operator), Some(&body)).await;
        started.assert_status(202);
    }
}

/// H18 on the other writer of the zone's own row: a scope's publish mapping is not changed
/// while the job is open.
#[tokio::test]
async fn the_publish_mapping_of_a_held_zone_is_not_changed() {
    let (h, admin, operator, _) = harness().await;
    let (id, before) = held_zone(&h, &admin).await;
    let uri = format!("/dns/zones/{id}/scopes/default/publish");
    let refused = h.call("DELETE", &uri, Cookie(&operator), None).await;
    assert_zone_refused(&h, &refused, before);
}

/// The order of the checks on a held zone: a caller without the DNS rights gets 403
/// `auth.forbidden` for the flip, the change, the deletion, the import and the publish
/// mapping, not the hold's 409, so the refusal tells it nothing of a takeover.
#[tokio::test]
async fn a_caller_without_dns_rights_is_forbidden_before_the_hold_of_a_zone() {
    let (h, admin, _, viewer) = harness().await;
    let (id, before) = held_zone(&h, &admin).await;
    let path = format!("/dns/zones/{id}");
    let file = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns2.example.test. hostmaster.example.test. 4000000000 3600 600 86400 300\n";
    for (method, uri, body) in [
        (
            "POST",
            format!("{path}/flip"),
            Some(to_secondary(&json!({"address": "192.0.2.5"}))),
        ),
        (
            "PATCH",
            path.clone(),
            Some(json!({"description": "changed"})),
        ),
        ("DELETE", path.clone(), None),
        (
            "POST",
            format!("{path}/records/import"),
            Some(json!({"zone_file": file, "replace": false})),
        ),
        ("DELETE", format!("{path}/scopes/default/publish"), None),
    ] {
        let refused = h.call(method, &uri, Cookie(&viewer), body.as_ref()).await;
        refused.assert_problem(403, "auth.forbidden");
        assert_eq!(
            h.env.store.status().revision,
            before,
            "{method} {uri}: nothing written"
        );
    }
}

// ----- the act that makes open names static ------------------------------------------------

fn make_static(id: &str) -> String {
    format!("/dns/zones/{id}/make-static")
}

/// Opens names of the zone `id` as an old flip left them, straight in the store: `files`,
/// written last by the account that a person released it from, and an AAAA beside the address
/// that `PC01$` owns.
async fn open_names(h: &Harness, id: &str) {
    use tenko_core::dns::{
        KerberosUpdate, NameOwner, NameOwnerKey, Origin, OwnerSource, PrincipalName, Rdata, Realm,
        RecordData, RrSet, ScopeName, UpdatePolicy, ZoneId,
        tables::{NAME_OWNERS, RRSETS},
    };
    let store: Arc<dyn Store> = h.env.store.clone();
    let zones = ZoneService::with_direct_jobs(store, None, ZoneConfig::default());
    let cx = tenko_core::RequestCtx::system(tenko_core::SystemComponent::Dns);
    let zone: ZoneId = id.parse().expect("a zone id");
    let realm = Realm::new("EXAMPLE.TEST").expect("realm");
    let kerberos = tenko_dns::zone::ZoneChange {
        update: Some(UpdatePolicy {
            kerberos: Some(KerberosUpdate::for_realm(realm)),
            ..UpdatePolicy::default()
        }),
        ..tenko_dns::zone::ZoneChange::default()
    };
    zones
        .update(&cx, zone, kerberos, None)
        .await
        .expect("the Kerberos settings");
    let principal = |text: &str| PrincipalName::parse(text).expect("principal");
    let v4 = |last: u8| RecordData::A {
        address: [192, 0, 2, last].into(),
    };
    let v6 = RecordData::Aaaa {
        address: "2001:db8::21".parse().expect("address"),
    };
    let mut batch = WriteBatch::for_request(&cx);
    for (label, data, origin, writer) in [
        ("files", v4(80), Origin::Ad, Some("FILES$@EXAMPLE.TEST")),
        ("pc01", v4(21), Origin::Dynamic, Some("PC01$@EXAMPLE.TEST")),
        ("pc01", v6, Origin::Ad, None),
    ] {
        let rrset = RrSet {
            zone,
            scope: ScopeName::DEFAULT,
            name: format!("{label}.example.test").parse().expect("name"),
            rtype: data.rtype(),
            ttl: 1_200,
            rdata: vec![Rdata::from_data(&data)],
            origin,
            key: None,
            principal: writer.map(principal),
            updated: tenko_core::ipam::Stamp::new(cx.now, cx.principal.clone()),
        };
        batch
            .put_typed(&RRSETS, &rrset.key(), &rrset)
            .expect("encode");
    }
    let key = NameOwnerKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: "pc01.example.test".parse().expect("name"),
    };
    let owner = NameOwner {
        sid: None,
        principal: principal("PC01$@EXAMPLE.TEST"),
        since: cx.now,
        hold_until: None,
        how: OwnerSource::Claimed,
    };
    batch.put_typed(&NAME_OWNERS, &key, &owner).expect("encode");
    h.env.store.propose(batch).await.expect("the open names");
}

/// Row S10. The list needs `dns.write`, which a token may hold; the write also needs a session
/// that signed in within five minutes.
#[tokio::test]
async fn the_act_checks_who_asks() {
    let (h, admin, operator, viewer) = harness().await;
    let id = zone(&h, &admin).await;
    open_names(&h, &id).await;
    let uri = make_static(&id);
    let list = json!({"dry_run": true});
    let listed = h.call("POST", &uri, Cookie(&operator), Some(&list)).await;
    listed.assert_status(200);
    let write = json!({"approve": listed.body["digest"]});
    let token = h
        .call(
            "POST",
            "/auth/tokens",
            Cookie(&admin),
            Some(&json!({ "name": "ci", "expires_in_days": 30 })),
        )
        .await;
    token.assert_status(201);
    let token = token.body["token"].as_str().expect("token").to_owned();
    for body in [&list, &write] {
        h.call("POST", &uri, Cookie(&viewer), Some(body))
            .await
            .assert_problem(403, "auth.forbidden");
    }
    h.call("POST", &uri, Bearer(&token), Some(&list))
        .await
        .assert_status(200);
    h.call("POST", &uri, Bearer(&token), Some(&write))
        .await
        .assert_problem(403, "auth.forbidden");

    age(&h, &operator).await;
    h.call("POST", &uri, Cookie(&operator), Some(&write))
        .await
        .assert_problem(403, "auth.step_up_required");
    // The list holds each set's revision, so it is the same only when nothing was written.
    let again = h.call("POST", &uri, Cookie(&operator), Some(&list)).await;
    again.assert_status(200);
    assert_eq!(again.body, listed.body);
    h.call("POST", &uri, Cookie(&admin), Some(&write))
        .await
        .assert_status(200);
}

/// The answer of the act: each set as the zone's record list shows it, with the account that
/// wrote it and the owner that gets it, and the counts; the write answers the same with its
/// revision.
#[tokio::test]
async fn the_act_answers_its_list_as_the_records_show_it() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    open_names(&h, &id).await;
    let records = format!("/dns/zones/{id}/records?origin=ad");
    let shown = h.call("GET", &records, Cookie(&operator), None).await;
    shown.assert_status(200);
    let shown = shown.body["items"].as_array().expect("items").clone();
    assert_eq!(shown.len(), 2);
    let uri = make_static(&id);
    let list = json!({"dry_run": true, "dynamic": false});
    let listed = h.call("POST", &uri, Cookie(&operator), Some(&list)).await;
    listed.assert_status(200);
    let sets = listed.body["sets"].as_array().expect("sets");
    assert_eq!(sets.len(), 2);
    for (set, record) in sets.iter().zip(&shown) {
        for (field, value) in record.as_object().expect("a record") {
            assert_eq!(&set[field], value, "{field} of {record}");
        }
    }
    assert_eq!(sets[0]["principal"], "FILES$@EXAMPLE.TEST");
    assert!(
        sets[0].get("owner").is_none_or(Value::is_null),
        "{}",
        sets[0]
    );
    let owner = sets[1]["owner"].to_string();
    assert!(owner.contains("PC01$@EXAMPLE.TEST"), "{owner}");
    for (field, value) in [
        ("zone", json!(id)),
        ("dry_run", json!(true)),
        ("rrsets", json!(1)),
        ("to_owner", json!(1)),
        ("imported", json!(0)),
        ("left", json!(0)),
        ("more", json!(0)),
    ] {
        assert_eq!(listed.body[field], value, "{field}");
    }
    let digest = listed.body["digest"].as_str().expect("a digest");
    assert!(listed.body.get("revision").is_none_or(Value::is_null));

    let write = json!({"dynamic": false, "approve": digest});
    let written = h.call("POST", &uri, Cookie(&operator), Some(&write)).await;
    written.assert_status(200);
    let mut expected = listed.body.clone();
    expected["dry_run"] = json!(false);
    expected["revision"] = written.body["revision"].clone();
    assert!(!expected["revision"].is_null());
    assert_eq!(written.body, expected);
    let left = h.call("GET", &records, Cookie(&operator), None).await;
    assert_eq!(left.body["items"], json!([]));

    // The list is empty now, so the digest is another list's.
    let stale = h.call("POST", &uri, Cookie(&operator), Some(&write)).await;
    stale.assert_problem(409, "dns.zone.make_static.changed");
    let now = h.call("POST", &uri, Cookie(&operator), Some(&list)).await;
    assert_eq!(stale.body["params"]["digest"], now.body["digest"]);
    let bare = h
        .call("POST", &uri, Cookie(&operator), Some(&json!({})))
        .await;
    bare.assert_problem(400, "dns.zone.invalid");
    assert_eq!(bare.body["params"]["field"], "approve");
}

/// Row S11. No zone, a secondary zone and a catalog zone refuse the list and the write. In a
/// zone with nothing to close both answer zeros, and the write changes and audits nothing.
#[tokio::test]
async fn the_act_refuses_a_zone_that_is_no_primary_and_writes_nothing_without_open_names() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    let uri = make_static(&id);
    let list = json!({"dry_run": true});
    let listed = h.call("POST", &uri, Cookie(&operator), Some(&list)).await;
    listed.assert_status(200);
    let before = h.env.store.status().revision;
    let write = json!({"approve": listed.body["digest"]});
    let written = h.call("POST", &uri, Cookie(&operator), Some(&write)).await;
    written.assert_status(200);
    for body in [&listed.body, &written.body] {
        for count in ["rrsets", "to_owner", "imported", "left", "more"] {
            assert_eq!(body[count], 0, "{count}");
        }
        assert_eq!(body["sets"], json!([]));
        assert!(body.get("revision").is_none_or(Value::is_null), "{body}");
    }
    // An audit record would be a write too.
    assert_eq!(h.env.store.status().revision, before, "nothing written");

    let catalog = h
        .call(
            "POST",
            "/dns/zones",
            Cookie(&admin),
            Some(&json!({"name": "catalog.example.test", "kind": "primary", "catalog": true,
                          "name_servers": ["ns1.example.test"],
                          "soa": {"mname": "ns1.example.test", "rname": "hostmaster.example.test"}})),
        )
        .await;
    catalog.assert_status(201);
    let catalog = catalog.body["id"].as_str().expect("id").to_owned();
    h.call(
        "POST",
        &format!("/dns/zones/{id}/flip"),
        Cookie(&operator),
        Some(&to_secondary(&json!({"address": "192.0.2.5"}))),
    )
    .await
    .assert_status(200);
    let none = tenko_core::dns::ZoneId::generate().to_string();
    let before = h.env.store.status().revision;
    for (zone, status, code) in [
        (&none, 404, "dns.zone.not_found"),
        (&id, 409, "dns.zone.flip.not_primary"),
        (&catalog, 409, "dns.zone.flip.catalog"),
    ] {
        for body in [&list, &write] {
            h.call("POST", &make_static(zone), Cookie(&operator), Some(body))
                .await
                .assert_problem(status, code);
        }
    }
    assert_eq!(h.env.store.status().revision, before, "nothing written");
}

/// Row S13. A field that the server does not know is refused, not passed over: a later form of
/// the call must not be answered as this one.
#[tokio::test]
async fn the_act_refuses_a_field_it_does_not_know() {
    let (h, admin, operator, _) = harness().await;
    let id = zone(&h, &admin).await;
    for body in [
        json!({"dry_run": true, "scope": "inside"}),
        json!({"dry_run": true, "Dynamic": true}),
    ] {
        h.call("POST", &make_static(&id), Cookie(&operator), Some(&body))
            .await
            .assert_problem(400, "sys.invalid_request");
    }
}

mod restore;
