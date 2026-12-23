//! The state a person's revert names: `expect_state`, the state of the takeover's record the
//! person reviewed, chooses the operation, `silencing` the restore and `done` the revert. A
//! record in another state answers 409 `moved` with the state that holds, and starts nothing:
//! a person who read a window before its commit never switches Tenko's scopes off while Windows
//! is silent. Written from the contract, not from the route's or the jobs' code; the windows are
//! made through the product's own calls, and what is written directly is named fabricated.
//!
//! | Given | Request | Expected |
//! |---|---|---|
//! | a noticed window whose jobs wait, then the script's silence call | `silencing`, before and after the commit; `done` | 409 `running`; 409 `moved`, `row_state` `done`, no job, every scope on, also with a revert job open; 202 |
//! | a takeover whose rollback failed | `done`; `silencing` | 409 `moved`, `row_state` `silencing`, no job; 202 |
//! | records `reverted`, `rolled_back` | either state | 409 with the record's state as the reason |
//! | records `done`, `silencing` | their state | the revert's job, the restore's job; the submit's audit names the kind |
//! | the same | the field missing; another value | 400, `field` `expect_state`; 400 |
//! | the same | another state with a wrong confirmation; without the right on the scope | 400 `confirm`; 403 |
//! | the record moves after the route read it, before the submit's read | the state read | `moved` with `row_state`; `rolled_back` and `reverted` as those records answer |
//! | the record written between the submit's read and its batch | the state read | the same; no job |
//! | another VRF's enabled scope at a network of the window | `done`; `silencing`; without the right on that network | 409 `migrate.takeover.scope_enabled`, `scope`; `moved`; 403 |
//! | the OpenAPI document | | `expect_state` required with its two values; the 409 text names `row_state` and `scope_enabled` |

use std::{cell::Cell, sync::OnceLock};

use tenko_core::{
    Action, Denied, DenyReason, ObjectKind, ScopeFilter, VrfId, ipam::Prefix,
    migrate::codes::TAKEOVER_SCOPE_ENABLED as SCOPE_ENABLED,
};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES};
use tenko_migrate::takeover::start::START_LOCK;

use super::super::restore::{accepted, failed_on, job_count, restore_jobs};
use super::*;

use TakeoverState::{Done, Reverted, RolledBack, Silencing};

/// A person's revert of the record of `job` with `body`.
async fn post(lab: &Lab, job: JobId, body: &Value) -> Reply {
    let path = format!("/migrate/takeovers/{}/revert", TakeoverId::for_job(job));
    lab.run.person("POST", &path, Some(&body.to_string())).await
}

/// A person's revert of the record of `job`, confirmed, by a person who read it in `state`.
async fn expecting(lab: &Lab, job: JobId, state: TakeoverState) -> Reply {
    let body = json!({ "confirm": lab.run.run, "expect_state": state.as_str() });
    post(lab, job, &body).await
}

/// The refusal of a request decided on another state than `holds`, the record's.
#[track_caller]
fn moved(reply: &Reply, holds: TakeoverState) {
    refused(reply, 409, STATE, "moved");
    assert_eq!(
        reply.body["params"]["row_state"],
        holds.as_str(),
        "{}",
        reply.text
    );
}

/// The other of the two states a request can name.
fn other_than(state: TakeoverState) -> TakeoverState {
    if state == Done { Silencing } else { Done }
}

fn revision(lab: &Lab) -> Revision {
    lab.run.env.store.status().revision
}

/// How many revert and restore jobs the store holds.
async fn ways_out(lab: &Lab) -> usize {
    (lab.jobs().await.iter())
        .filter(|job| [REVERT, RESTORE].contains(&job.spec.kind.as_str()))
        .count()
}

/// The window on `lab`, its records in `state` through the product's calls: `silencing` after
/// a rollback that failed, or `done`. The server runs both ways out.
async fn window_in(state: TakeoverState, lab: Lab) -> (Lab, Vec<JobId>) {
    if state == Silencing {
        let failed = failed_on(lab, &[0, 1]).await;
        wire(&failed.lab);
        (failed.lab, failed.jobs)
    } else {
        let window = noticed_on(lab).await;
        window.commit().await;
        (window.lab, window.jobs)
    }
}

/// A wired server's run with its window bound, its server built through `seams`.
async fn lab_through(seams: Seams) -> Lab {
    lab_over(Wiring::Wired, Stage::Bound, seams, |_| {}).await
}

/// Fabricated: `rows` written as another writer's batch.
async fn put_rows(store: &Arc<dyn Store>, rows: &[Takeover]) {
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    for row in rows {
        batch.put_typed(&TAKEOVERS, &row.id, row).expect("encode");
    }
    store.propose(batch).await.expect("another write");
}

/// The records of `jobs` as they are, but in `state`.
async fn rows_in(lab: &Lab, jobs: &[JobId], state: TakeoverState) -> Vec<Takeover> {
    let mut rows = Vec::new();
    for job in jobs {
        let mut takeover = row(lab, *job).await.0;
        takeover.state = state;
        rows.push(takeover);
    }
    rows
}

/// What the tests set and read of [`Judge`].
#[derive(Default)]
struct Judged {
    /// `Update` on these is out of the person's scope.
    denied: Mutex<Vec<ObjectRef>>,
    /// How many DHCP scopes were judged.
    scopes: AtomicUsize,
}

impl Judged {
    /// Refuses `Update` on the DHCP scope of `prefix`, and on nothing else.
    fn deny(&self, prefix: PrefixId) {
        let scope = ObjectRef::new(ObjectKind::DhcpScope, ObjectRef::from(prefix).id);
        *self.denied.lock().unwrap_or_else(PoisonError::into_inner) = vec![scope];
    }

    fn count(&self) -> usize {
        self.scopes.load(Ordering::SeqCst)
    }
}

/// The server's authorizer, but for what [`Judged`] refuses.
struct Judge {
    inner: Arc<dyn Authorizer>,
    judged: Arc<Judged>,
}

impl Authorizer for Judge {
    fn check(
        &self,
        principal: &Principal,
        action: Action,
        object: &ObjectRef,
    ) -> Result<(), Denied> {
        if object.kind == ObjectKind::DhcpScope {
            self.judged.scopes.fetch_add(1, Ordering::SeqCst);
        }
        let denied = (self.judged.denied.lock()).unwrap_or_else(PoisonError::into_inner);
        if action == Action::Update && denied.contains(object) {
            return Err(Denied {
                action,
                object: *object,
                reason: DenyReason::OutOfScope,
            });
        }
        drop(denied);
        self.inner.check(principal, action, object)
    }

    fn scope(&self, principal: &Principal, action: Action, kind: ObjectKind) -> ScopeFilter {
        self.inner.scope(principal, action, kind)
    }
}

/// A server whose authorizer is [`Judge`].
fn judged() -> (Arc<Judged>, Seams) {
    let judged = Arc::new(Judged::default());
    let held = Arc::clone(&judged);
    let seams = Seams {
        authorizer: Box::new(move |inner| {
            Arc::new(Judge {
                inner,
                judged: held,
            })
        }),
        ..Seams::default()
    };
    (judged, seams)
}

/// Fabricated: the network of plan scope `k` in a VRF of its own, its DHCP scope on.
async fn beside(lab: &Lab, k: usize) -> Prefix {
    let view = lab.run.view().await;
    let own = lab.prefixes[k];
    let (mut prefix, _) = (view.get_typed(&PREFIXES, &own).expect("read")).expect("the prefix");
    let (mut scope, _) = (view.get_typed(&DHCP_SCOPES, &own).expect("read")).expect("the scope");
    (prefix.id, prefix.vrf) = (PrefixId::generate(), VrfId::generate());
    (scope.prefix, scope.enabled) = (prefix.id, true);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    (batch.put_typed(&PREFIXES, &prefix.id, &prefix)).expect("encode");
    (batch.put_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr), &prefix.id)).expect("encode");
    (batch.put_typed(&DHCP_SCOPES, &prefix.id, &scope)).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    prefix
}

// ---------------------------------------------------------------------------------------
// The state on the route's read.

/// A person reads the window `silencing` while its jobs wait, where a restore is refused
/// `running`; the script's silence call commits it. The same request is then refused `moved`
/// and names `done`: no revert job, every scope of the window on. The state read again starts
/// the revert; while that job is open the old request is still answered `moved`.
#[tokio::test]
async fn a_window_read_before_its_commit_is_never_reverted_by_that_request() {
    let window = noticed_on(lab().await).await;
    let lab = &window.lab;
    assert_eq!(window.states().await, [Silencing; 2], "setup");
    refused(
        &expecting(lab, window.jobs[0], Silencing).await,
        409,
        RUNNING,
        "job",
    );

    window.commit().await;
    let before = window.revision();
    for job in &window.jobs {
        moved(&expecting(lab, *job, Silencing).await, Done);
    }
    assert_eq!(window.revision(), before, "nothing written");
    assert_eq!(ways_out(lab).await, 0, "no job");
    window.assert_tenko_serves().await;

    submitted(lab, &expecting(lab, window.jobs[0], Done).await).await;
    moved(&expecting(lab, window.jobs[0], Silencing).await, Done);
    assert_eq!(ways_out(lab).await, 1);
}

/// A request for a revert (`done`) of a takeover whose rollback failed starts no restore: the
/// record is `silencing`. The request that names it starts the restore.
#[tokio::test]
async fn a_request_for_a_revert_of_a_failed_takeover_starts_no_restore() {
    let (lab, jobs) = window_in(Silencing, lab().await).await;
    let before = revision(&lab);
    for job in &jobs {
        moved(&expecting(&lab, *job, Done).await, Silencing);
    }
    assert_eq!(revision(&lab), before, "nothing written");
    assert_eq!(restore_jobs(&lab).await.len(), 0);
    accepted(&lab, &expecting(&lab, jobs[0], Silencing).await).await;
}

/// A record `reverted` or `rolled_back` answers as such whichever state the request names:
/// nobody is told to read again what is over.
#[tokio::test]
async fn a_record_that_is_over_answers_so_for_either_state() {
    let window = committed().await;
    for state in [Reverted, RolledBack] {
        for k in 0..2 {
            window.put_row(k, |row| row.state = state).await;
        }
        let before = window.revision();
        for named in [Silencing, Done] {
            let reply = expecting(&window.lab, window.jobs[0], named).await;
            refused(&reply, 409, STATE, state.as_str());
        }
        assert_eq!(window.revision(), before, "{state:?}: nothing written");
        assert_eq!(ways_out(&window.lab).await, 0, "{state:?}");
    }
}

/// The state that holds starts its own operation, and the audit of the job's submit names it
/// by the job's kind.
#[tokio::test]
async fn the_state_that_holds_starts_its_operation_and_the_audit_names_it() {
    for (state, kind) in [(Done, REVERT), (Silencing, RESTORE)] {
        let (lab, jobs) = window_in(state, lab().await).await;
        let reply = expecting(&lab, jobs[0], state).await;
        reply.assert_status(202);
        let id: JobId = (reply.body["job"].as_str().expect("the job").parse()).expect("an id");
        assert_eq!(record(&lab, id).await.spec.kind.as_str(), kind);
        assert_eq!(ways_out(&lab).await, 1, "{state:?}");
        let audits = lab.run.audited("jobs.job.submit").await;
        let kinds: Vec<_> = (audits.iter())
            .filter(|record| record.draft.objects.contains(&ObjectRef::from(id)))
            .map(|record| record.draft.details.context.get("kind").map(String::as_str))
            .collect();
        assert_eq!(kinds, [Some(kind)], "{state:?}");
    }
}

// ---------------------------------------------------------------------------------------
// The body, and what is judged before the state.

/// A request without the state is refused naming the field; a state no request can name, or
/// a value that is no state, is refused; nothing is written.
#[tokio::test]
async fn a_request_without_the_state_or_with_another_value_is_refused() {
    for state in [Done, Silencing] {
        let (lab, jobs) = window_in(state, lab().await).await;
        let before = revision(&lab);
        let missing = post(&lab, jobs[0], &json!({ "confirm": lab.run.run })).await;
        missing.assert_problem(400, "sys.invalid_request");
        assert_eq!(
            missing.body["params"]["field"], "expect_state",
            "{}",
            missing.text
        );
        for value in [
            json!("reverted"),
            json!("rolled_back"),
            json!("Done"),
            json!(""),
            json!(null),
            json!(1),
            json!([state.as_str()]),
        ] {
            let body = json!({ "confirm": lab.run.run, "expect_state": value });
            let reply = post(&lab, jobs[0], &body).await;
            reply.assert_problem(400, "sys.invalid_request");
        }
        assert_eq!(revision(&lab), before, "{state:?}: nothing written");
        assert_eq!(ways_out(&lab).await, 0, "{state:?}");
    }
}

/// The confirmation and the right on the record's scope are judged before the state: a person
/// who fails them does not learn the record's state.
#[tokio::test]
async fn the_confirmation_and_the_right_are_judged_before_the_state() {
    for state in [Done, Silencing] {
        let (judged, seams) = judged();
        let (lab, jobs) = window_in(state, lab_through(seams).await).await;
        let before = revision(&lab);
        let wrong = other_than(state);
        let body = json!({
            "confirm": tenko_core::DelegationId::generate(), "expect_state": wrong.as_str()
        });
        let reply = post(&lab, jobs[0], &body).await;
        reply.assert_problem(400, "sys.invalid_request");
        assert_eq!(reply.body["params"]["field"], "confirm", "{}", reply.text);

        judged.deny(lab.prefixes[0]);
        let reply = expecting(&lab, jobs[0], wrong).await;
        reply.assert_problem(403, "auth.out_of_scope");
        assert!(
            reply.body["params"]["row_state"].is_null(),
            "{}",
            reply.text
        );
        assert_eq!(revision(&lab), before, "{state:?}: nothing written");
        assert_eq!(ways_out(&lab).await, 0, "{state:?}");
    }
}

// ---------------------------------------------------------------------------------------
// The state after the route's read.

/// The answer to a request whose record was in another state, or written again, when the
/// submit judged it: `moved` with the state that holds, or as a record that is over.
#[track_caller]
fn answered_as(reply: &Reply, holds: TakeoverState) {
    match holds {
        Done | Silencing => moved(reply, holds),
        Reverted | RolledBack => refused(reply, 409, STATE, holds.as_str()),
    }
}

/// The window's records move while the request, whose state held on the route's read, waits
/// for the start lock: the submit finds it under the lock and starts nothing.
#[tokio::test]
async fn a_record_that_moves_after_the_routes_read_starts_nothing() {
    for (read, now) in [(Silencing, Done), (Silencing, RolledBack), (Done, Reverted)] {
        let (judged, seams) = judged();
        let (lab, jobs) = window_in(read, lab_through(seams).await).await;
        // Fabricated: what the silence call, the window's rollback or an earlier revert writes.
        let rows = rows_in(&lab, &jobs, now).await;
        let store: Arc<dyn Store> = lab.run.env.store.clone();
        let (before, count) = (job_count(&lab).await, judged.count());
        let answered = Cell::new(false);
        let start = START_LOCK.lock().await;
        let request = async {
            let reply = expecting(&lab, jobs[0], read).await;
            answered.set(true);
            reply
        };
        let writer = async {
            // The route has read the record once it judges the record's scope.
            tenko_core::testing::wait_until_async("the route judged the scope", async || {
                judged.count() > count || answered.get()
            })
            .await;
            put_rows(&store, &rows).await;
            drop(start);
        };
        let (reply, ()) = tokio::join!(request, writer);
        answered_as(&reply, now);
        assert_eq!(job_count(&lab).await, before, "{read:?} to {now:?}: no job");
    }
}

/// The record is written between the submit's read, under the start lock, and the job's
/// batch: the batch expects the record as it was read, so no job is there, and the request is
/// answered as one that came after the write. A record written again in the same state counts:
/// the request is not decided anew for the person.
#[tokio::test]
async fn a_record_written_before_the_jobs_batch_starts_no_job() {
    for (read, now) in [
        (Silencing, Silencing),
        (Silencing, Done),
        (Silencing, RolledBack),
        (Done, Done),
        (Done, Reverted),
    ] {
        let what = format!("{read:?} to {now:?}");
        let slot = Arc::new(OnceLock::new());
        let held = Arc::clone(&slot);
        let seams = Seams {
            jobs: Box::new(move |store| {
                held.get_or_init(|| Faults::on(store, JOBS.name(), Act::Open))
                    .clone()
            }),
            ..Seams::default()
        };
        let (lab, jobs) = window_in(read, lab_through(seams).await).await;
        // Fabricated: the other writer's rows.
        let rows = rows_in(&lab, &jobs, now).await;
        let hook: Hook = Arc::new(move |store| {
            let rows = rows.clone();
            Box::pin(async move { put_rows(&store, &rows).await })
        });
        let faults: &Arc<Faults> = slot.get().expect("the engine's store");
        *faults.act.lock().unwrap_or_else(PoisonError::into_inner) = Act::Before(hook);
        let (before, count) = (revision(&lab), job_count(&lab).await);
        let reply = expecting(&lab, jobs[0], read).await;
        assert_eq!(job_count(&lab).await, count, "{what}: no job");
        reply.assert_problem(409, STATE);
        // Whether a record that ended `reverted` here answers `moved` or as one that is over,
        // the contract leaves open.
        if now != Reverted {
            answered_as(&reply, now);
        }
        assert_eq!(
            revision(&lab),
            Revision(before.0 + 1),
            "{what}: the other write alone"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Another scope answers a network of the window.

/// Another VRF's enabled scope at the window's second network refuses the revert of either
/// record with 409 `scope_enabled`, naming that network and nothing of the other scope. The
/// state the person named is judged before it; the right on every network of the window too,
/// whose refusal says nothing of the network.
#[tokio::test]
async fn an_answering_scope_refuses_the_revert_after_the_state_and_the_rights() {
    let (judged, seams) = judged();
    let (lab, jobs) = window_in(Done, lab_through(seams).await).await;
    let other = beside(&lab, 1).await;
    let before = revision(&lab);
    for job in &jobs {
        let reply = expecting(&lab, *job, Done).await;
        reply.assert_problem(409, SCOPE_ENABLED);
        assert_eq!(reply.body["params"]["scope"], SCOPES[1], "{}", reply.text);
        let detail = reply.body["detail"].as_str().expect("a detail");
        assert!(
            detail.ends_with(
                "answers addresses of 198.51.100.0/24. The takeover script's README says what to do \
                 in each state (\"Going back by hand\"); the revert of a committed takeover is sent \
                 only when Windows serves every scope of its window"
            ),
            "{detail}"
        );
        for secret in [other.id.to_string(), other.vrf.to_string()] {
            assert!(!reply.text.contains(&secret), "{}", reply.text);
        }
        moved(&expecting(&lab, *job, Silencing).await, Done);
    }
    judged.deny(lab.prefixes[1]);
    let reply = expecting(&lab, jobs[0], Done).await;
    reply.assert_problem(403, "auth.out_of_scope");
    for named in [SCOPES[1], SCOPE_ENABLED] {
        assert!(!reply.text.contains(named), "{}", reply.text);
    }
    assert_eq!(revision(&lab), before, "nothing written");
    assert_eq!(ways_out(&lab).await, 0);
}

// ---------------------------------------------------------------------------------------
// The document.

/// The string values the document allows for `schema`, its references followed.
fn values(document: &Value, schema: &Value, found: &mut BTreeSet<String>) {
    if let Some(reference) = schema["$ref"].as_str() {
        let pointer = reference.strip_prefix('#').expect("a local reference");
        let target = document.pointer(pointer).expect("the referenced schema");
        values(document, target, found);
    }
    for value in schema["enum"].as_array().into_iter().flatten() {
        found.insert(value.as_str().expect("a string").to_owned());
    }
    for key in ["oneOf", "allOf", "anyOf"] {
        for part in schema[key].as_array().into_iter().flatten() {
            values(document, part, found);
        }
    }
}

/// The document requires both fields of the request, gives `expect_state` its two values and
/// no other, and its 409 names the state that holds and the other scope's refusal.
#[test]
fn the_document_requires_the_state_and_names_the_refusals() {
    let document = serde_json::to_value(crate::openapi()).expect("document");
    let route = format!("{API_BASE}/migrate/takeovers/{{id}}/revert");
    let post = &document["paths"][&route]["post"];
    let body = &post["requestBody"]["content"]["application/json"]["schema"];
    let name = (body["$ref"].as_str().expect("a named schema"))
        .rsplit('/')
        .next()
        .expect("a name");
    let request = &document["components"]["schemas"][name];
    let required: BTreeSet<_> = (request["required"].as_array().expect("required").iter())
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(required, BTreeSet::from(["confirm", "expect_state"]));
    let mut states = BTreeSet::new();
    values(
        &document,
        &request["properties"]["expect_state"],
        &mut states,
    );
    assert_eq!(
        states,
        BTreeSet::from(["done".to_owned(), "silencing".to_owned()])
    );
    let conflict = post["responses"]["409"]["description"]
        .as_str()
        .expect("a text");
    for named in [
        "row_state",
        SCOPE_ENABLED,
        "another Tenko scope of any VRF at, around or inside a network of the window is switched on",
        "never the window's own scope",
    ] {
        assert!(conflict.contains(named), "{named}: {conflict}");
    }
}
