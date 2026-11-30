//! The run's exception to the Hardened profile over the served router: only the run's flip
//! lets the run's domain controllers transfer its zones without TSIG, the run's list only loses
//! entries while it is in force, a person's change of a zone's transfer settings stands, and
//! the start and the end are audited.

use super::*;

impl Ready {
    /// The person's PATCH of the `index`th zone's transfer settings to `transfer`.
    async fn transfer(&self, index: usize, transfer: Value) -> Reply {
        let path = format!("/dns/zones/{}", self.zones[index]);
        let body = json!({ "transfer": transfer }).to_string();
        self.person("PATCH", &path, Some(&body)).await
    }

    /// The person's PATCH of the run's list with `change`.
    async fn edit_list(&self, change: Value) -> Reply {
        let path = format!("/dns/acls/{}", AclId::from_uuid(self.run.uuid()));
        self.person("PATCH", &path, Some(&change.to_string())).await
    }

    /// The run's transfer settings as its flip writes them, `require_tsig` as given.
    fn runs_transfer(&self, require_tsig: bool) -> Value {
        let notify = json!([{ "address": "192.0.2.11" }, { "address": "192.0.2.12" }]);
        let allow = [AclId::from_uuid(self.run.uuid())];
        json!({ "allow": allow, "notify": notify, "require_tsig": require_tsig })
    }
}

/// An entry of the run's list as the flip writes it.
fn host(address: &str) -> Value {
    json!({ "kind": "prefix", "prefix": format!("{address}/32") })
}

/// No zone write turns the exception on: a person removes the run's list from a run zone and
/// cannot attach it again, and turns `require_tsig` on and cannot turn it off again while the
/// list is attached; the run's list on a person's zone passes and starts nothing.
#[tokio::test]
async fn no_zone_write_turns_a_runs_exception_on() {
    let run = copied(true).await;
    for index in [0, 1] {
        run.flip(index, &to_primary()).await.assert_status(200);
    }
    run.transfer(0, json!({ "require_tsig": false }))
        .await
        .assert_status(200);
    let reply = run.transfer(0, run.runs_transfer(false)).await;
    reply.assert_problem(409, "dns.zone.run_list");
    let id = AclId::from_uuid(run.run.uuid()).to_string();
    assert_eq!(reply.body["params"]["list"], id);
    run.transfer(1, run.runs_transfer(true))
        .await
        .assert_status(200);
    let reply = run.transfer(1, run.runs_transfer(false)).await;
    reply.assert_problem(409, "dns.zone.run_list");
    assert!(zone(&run.env, &run.zones[1]).await.transfer.require_tsig);
    let persons = run.person("POST", "/dns/zones", Some(LAB)).await;
    persons.assert_status(201);
    let path = format!("/dns/zones/{}", persons.body["id"].as_str().expect("an id"));
    let attach = json!({ "transfer": run.runs_transfer(false) }).to_string();
    run.person("PATCH", &path, Some(&attach))
        .await
        .assert_status(200);
    assert_eq!(run.audited("dns.transfer.exception_start").await.len(), 2);
    // The run's session reaches neither the zone nor the list.
    let zone_path = format!("/dns/zones/{}", run.zones[0]);
    let reply = run.script("PATCH", &zone_path, Some(&attach)).await;
    assert_refused(&reply, "unlisted");
    let list_path = format!("/dns/acls/{id}");
    let widen = json!({ "entries": [host("203.0.113.9")] }).to_string();
    assert_refused(
        &run.script("PATCH", &list_path, Some(&widen)).await,
        "unlisted",
    );
}

/// While the run's list lets its zones transfer without TSIG it only loses entries: an added
/// or a changed entry is refused and leaves the row as it was; a removed entry, a new name and a
/// new description pass, and the next flip takes the narrowed list. Once the list left its
/// zones a person may add an entry, and the next flip refuses that list.
#[tokio::test]
async fn a_runs_list_only_loses_entries_while_in_force() {
    let run = copied(true).await;
    run.flip(0, &to_primary()).await.assert_status(200);
    let (_, revision) = run.list().await.expect("the run's list");
    for entries in [
        json!([host("192.0.2.11"), host("192.0.2.12"), host("203.0.113.9")]),
        json!([host("192.0.2.11"), host("192.0.2.13")]),
    ] {
        let reply = run.edit_list(json!({ "entries": entries })).await;
        reply.assert_problem(409, "dns.acl.run_list");
        assert_eq!(reply.body["params"]["zones"], "corp.example.test");
        assert_eq!(run.list().await.expect("the list").1, revision);
    }
    for change in [
        json!({ "entries": [host("192.0.2.11")] }),
        json!({ "name": "dc-transfers" }),
        json!({ "description": "the domain controllers" }),
    ] {
        run.edit_list(change).await.assert_status(200);
    }
    run.flip(1, &to_primary()).await.assert_status(200);
    let (list, _) = run.list().await.expect("the list");
    assert_eq!(json!(list.entries)[0]["prefix"], "192.0.2.11/32");
    assert_eq!(list.entries.len(), 1);
    // The list leaves its zones; then it may grow, and the run's flip refuses it.
    for index in [0, 1] {
        run.transfer(index, json!({})).await.assert_status(200);
    }
    let widened = json!({ "entries": [host("192.0.2.11"), host("203.0.113.9")] });
    run.edit_list(widened).await.assert_status(200);
    let reply = run.flip(2, &to_primary()).await;
    reply.assert_problem(409, "migrate.run.acl");
    assert_eq!(
        zone(&run.env, &run.zones[2]).await.kind,
        ZoneKind::Secondary
    );
}

/// The run's flip never sets transfer settings a person changed: after a person removed the
/// run's list, turned `require_tsig` on, or set the defaults, a flip back and forward again
/// refuses the forward flip (`migrate.run.transfer`), keeps the person's settings and starts
/// nothing.
#[tokio::test]
async fn a_run_flip_never_sets_a_transfer_a_person_changed() {
    let run = copied(true).await;
    for index in [0, 1, 2] {
        run.flip(index, &to_primary()).await.assert_status(200);
    }
    run.transfer(0, json!({ "require_tsig": false }))
        .await
        .assert_status(200);
    run.transfer(1, run.runs_transfer(true))
        .await
        .assert_status(200);
    run.transfer(2, json!({})).await.assert_status(200);
    let defaults = tenko_core::dns::TransferPolicy::default();
    assert_eq!(zone(&run.env, &run.zones[2]).await.transfer, defaults);
    for index in [0, 1, 2] {
        let before = zone(&run.env, &run.zones[index]).await.transfer;
        run.flip(index, &back()).await.assert_status(200);
        let reply = run.flip(index, &to_primary()).await;
        reply.assert_problem(409, "migrate.run.transfer");
        assert_eq!(zone(&run.env, &run.zones[index]).await.transfer, before);
    }
    assert_eq!(run.audited("dns.transfer.exception_start").await.len(), 3);
}

/// The exception is audited when it starts, once per zone at the run's flip, and when it ends,
/// at a person's change of the zone and at its delete, each with the run, the list, the zone
/// and the addresses; a person's flip starts nothing.
#[tokio::test]
async fn the_exception_is_audited_at_its_start_and_end() {
    let run = copied(true).await;
    for index in [0, 1] {
        run.flip(index, &to_primary()).await.assert_status(200);
    }
    let started = run.audited("dns.transfer.exception_start").await;
    assert_eq!(started.len(), 2);
    let list = format!("takeover-{}", run.run);
    for (record, apex) in started
        .iter()
        .zip(["corp.example.test", "_msdcs.corp.example.test"])
    {
        let context = &record.draft.details.context;
        assert_eq!(context["run"], run.run.to_string());
        assert_eq!(context["list"], list);
        assert_eq!(context["zone"], apex);
        assert_eq!(context["addresses"], "192.0.2.11,192.0.2.12");
    }
    run.transfer(0, run.runs_transfer(true))
        .await
        .assert_status(200);
    let path = format!("/dns/zones/{}", run.zones[1]);
    run.person("DELETE", &path, None).await.assert_status(204);
    let ended = run.audited("dns.transfer.exception_end").await;
    let zones: Vec<&str> = (ended.iter())
        .map(|record| record.draft.details.context["zone"].as_str())
        .collect();
    assert_eq!(zones, ["corp.example.test", "_msdcs.corp.example.test"]);
    // A person's flip of a person's zone.
    let persons = run.person("POST", "/dns/zones", Some(LAB)).await;
    let id = persons.body["id"].as_str().expect("an id").to_owned();
    hold_copy(&run.env, &id).await;
    let flip = format!("/dns/zones/{id}/flip");
    run.person("POST", &flip, Some(&to_primary().to_string()))
        .await
        .assert_status(200);
    assert_eq!(run.audited("dns.transfer.exception_start").await.len(), 2);
}

/// Under the Hardened profile a person binds the run's window and the run flips its zones.
#[tokio::test]
async fn hardened_binds_a_takeover_and_flips_its_zones() {
    let run = copied(false).await;
    run.profile(Profile::Hardened).await;
    let shown = run.shown().await;
    run.bind(Cookie(&run.admin), &shown)
        .await
        .assert_status(204);
    run.flip(0, &to_primary()).await.assert_status(200);
    assert_eq!(run.audited("dns.transfer.exception_start").await.len(), 1);
}
