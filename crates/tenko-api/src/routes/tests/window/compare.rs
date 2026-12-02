//! A takeover run's compare of its zones with its plan's domain controllers, over the served
//! router: open to its session after the window only and to a person, for a zone an open run
//! created; the controllers and their addresses come from the stored plan alone.

use tenko_core::migrate::{plan::TakeoverPlan, tables::RUN_PLANS};

use super::super::zones::hold_copy;
use super::*;

/// A secondary zone a person creates.
const LAB: &str = r#"{"name":"lab.example.test","kind":"secondary","soa":{"mname":"ns1.lab.example.test","rname":"hostmaster.lab.example.test"},"source":{"primaries":[{"address":"192.0.2.53"}]}}"#;

impl Ready {
    async fn compare(&self, credential: Credential<'_>, zone: &str) -> Reply {
        let path = format!("/dns/zones/{zone}/compare");
        send(&self.app, from(SCRIPT, "POST", &path, credential, None)).await
    }
}

/// Before the window the run's session is refused (`condition`). After it a body with a field
/// is refused, and the session and a person get each controller of the stored plan in its
/// order, here `failed` by the egress policy at the loopback addresses the plan names, with
/// the revision of Tenko's copy; each compare is audited.
#[tokio::test]
async fn a_run_compares_its_zone_with_its_plans_controllers_after_the_window() {
    let run = ready(false, 2).await;
    let zone = run.zones[0].clone();
    hold_copy(&run.env, &zone).await;
    let mut plan = tenko_auth::testing::approval::plan();
    plan["controllers"][0]["addresses"] = json!(["127.0.0.11"]);
    plan["controllers"][1]["addresses"] = json!(["127.0.0.12"]);
    let plan: TakeoverPlan = serde_json::from_value(plan).expect("a plan");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch
        .put_typed(&RUN_PLANS, &run.run, &plan)
        .expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    assert_refused(&run.compare(Bearer(&run.secret), &zone).await, "condition");
    run.bind(Cookie(&run.admin), &run.shown().await)
        .await
        .assert_status(204);
    // No caller names an address: a body with a field is refused.
    let path = format!("/dns/zones/{zone}/compare");
    let body = Some(r#"{"address":"192.0.2.1"}"#);
    let refused = send(
        &run.app,
        from(SCRIPT, "POST", &path, Cookie(&run.admin), body),
    )
    .await;
    refused.assert_problem(400, "sys.invalid_request");
    for reply in [
        run.compare(Bearer(&run.secret), &zone).await,
        run.compare(Cookie(&run.admin), &zone).await,
    ] {
        reply.assert_status(200);
        assert_eq!(reply.body["zone"], zone.as_str(), "{}", reply.text);
        assert_eq!(
            (&reply.body["serial"], &reply.body["equal"]),
            (&json!(1), &json!(false))
        );
        assert!(reply.body["revision"].is_u64(), "{}", reply.text);
        let controllers = reply.body["controllers"].as_array().expect("controllers");
        let seen: Vec<_> = (controllers.iter())
            .map(|c| (c["name"].clone(), c["state"].clone(), c["address"].clone()))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    json!("dc1.corp.example.test"),
                    json!("failed"),
                    json!("127.0.0.11")
                ),
                (
                    json!("dc2.corp.example.test"),
                    json!("failed"),
                    json!("127.0.0.12")
                ),
            ]
        );
        let detail = controllers[0]["detail"].as_str().expect("a detail");
        assert!(detail.contains("loopback"), "{detail}");
    }
    let audited = run.audited("dns.zone.compare").await;
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[0].draft.details.context["run"], run.run.to_string());
}

/// A zone no open run created: a person gets 409 `dns.zone.invalid`, the run's session the
/// same 404 as for a zone that does not exist.
#[tokio::test]
async fn a_zone_no_open_run_created_is_not_compared() {
    let run = ready(false, 2).await;
    run.bind(Cookie(&run.admin), &run.shown().await)
        .await
        .assert_status(204);
    let created = run.person("POST", "/dns/zones", Some(LAB)).await;
    created.assert_status(201);
    let lab = created.body["id"].as_str().expect("an id").to_owned();
    let reply = run.compare(Cookie(&run.admin), &lab).await;
    reply.assert_problem(409, "dns.zone.invalid");
    let detail = reply.body["detail"].as_str().expect("a detail");
    assert!(detail.contains("takeover run"), "{detail}");
    let reply = run.compare(Bearer(&run.secret), &lab).await;
    reply.assert_problem(404, "dns.zone.not_found");
}
