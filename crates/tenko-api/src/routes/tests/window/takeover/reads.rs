//! The takeover window's reads as their clients meet them (WP14.2 T5): the run's skipped
//! items (`GET /migrate/runs/{id}/skipped`), the takeover rows (`GET /migrate/takeovers`,
//! `GET /migrate/takeovers/{id}`) and the leases of a reverted row
//! (`GET /migrate/takeovers/{id}/leases`), for a person, the run's delegated session and a
//! session of another run.
//!
//! The window is the one of [`Lab`]. The adoption outputs, the takeover rows, their jobs, the
//! lease rows and the scope rows' changes are written directly into the store and named
//! fabricated where they are written. Documentation addresses only.

use std::{
    net::Ipv4Addr,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use tenko_core::{
    DelegationId, NodeId, VrfId,
    dhcp::{
        BindingState, ClientKey, DdnsState, Lease,
        tables::{LEASES, SCOPES as DHCP_SCOPES},
    },
    ir::dhcp::IrBinding,
    migrate::codes::skip,
    serde_util::HexBytes,
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, StoreError, StoreStatus, WatchFilter,
};

use super::*;

/// A GET of `path` as `credential` calls it.
async fn get(lab: &Lab, credential: Credential<'_>, path: &str) -> Reply {
    send(&lab.run.app, from(SCRIPT, "GET", path, credential, None)).await
}

/// `path` with `cursor` added to its query.
fn at(path: &str, cursor: Option<&str>) -> String {
    match cursor {
        Some(cursor) => format!("{path}&cursor={cursor}"),
        None => path.to_owned(),
    }
}

/// Every page of `path` (a query without a cursor) as `credential` reads it, following
/// `next_cursor` until it is null: the items in the order read, and each page's body.
async fn pages(lab: &Lab, credential: Credential<'_>, path: &str) -> (Vec<Value>, Vec<Value>) {
    let (mut items, mut bodies) = (Vec::new(), Vec::new());
    let mut cursor: Option<String> = None;
    for _ in 0..200 {
        let reply = get(lab, credential, &at(path, cursor.as_deref())).await;
        reply.assert_status(200);
        let page = reply.body["items"].as_array().expect("items");
        items.extend(page.iter().cloned());
        bodies.push(reply.body.clone());
        match &reply.body["next_cursor"] {
            Value::Null => return (items, bodies),
            Value::String(next) => cursor = Some(next.clone()),
            other => panic!("next_cursor {other}"),
        }
    }
    panic!("more than 200 pages of {path}");
}

/// A person with the global role `viewer` (no `migrate.read`), signed in; the session's secret.
async fn viewer(lab: &Lab) -> String {
    let body = json!({ "name": "viewer1", "password": "482613", "roles": ["viewer"] });
    let created = (lab.run.person("POST", "/users", Some(&body.to_string()))).await;
    created.assert_status(201);
    let user: UserId = serde_json::from_value(created.body["id"].clone()).expect("an id");
    lab.run.env.accept_password(user).await;
    let login = json!({ "user_name": "viewer1", "password": "482613" }).to_string();
    let request = from(
        SCRIPT,
        "POST",
        "/auth/login/password",
        Anonymous,
        Some(&login),
    );
    let signed = send(&lab.run.app, request).await;
    signed.assert_status(200);
    signed.session_secret()
}

/// `replies` (each with the id it asked for) are one and the same 403, once each id is taken
/// out.
#[track_caller]
fn one_refusal(replies: &[(Reply, String)]) {
    let texts: Vec<String> = replies
        .iter()
        .map(|(reply, id)| {
            reply.assert_status(403);
            reply.text.replace(id.as_str(), "<id>")
        })
        .collect();
    assert!(texts.iter().all(|text| *text == texts[0]), "{texts:#?}");
}

// ---------------------------------------------------------------------------------------
// Skipped items.

/// The adoption output's causes, as a fabricated output holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Causes {
    /// Every position under its code.
    Valid,
    /// No `causes`: an output written before the field.
    Absent,
    /// A position past the end of `skipped`.
    OutOfRange,
    /// The last position of `skipped` under no code.
    Unlisted,
}

/// `n` skipped items of the plan scope `k`, each with one code: addresses and names, three
/// codes in turn.
fn items(k: usize, n: usize) -> Vec<(String, &'static str)> {
    let net = SCOPES[k].trim_end_matches(".0/24");
    (0..n)
        .map(|i| match i % 3 {
            0 => (format!("{net}.{}", 10 + i), skip::HELD_OTHER),
            1 => (format!("host{i:03}.corp.example.test"), skip::OWNED_OTHER),
            _ => (format!("name{i:03}.corp.example.test"), skip::NO_DHCID),
        })
        .collect()
}

/// Fabricated: the adoption output (step index 2) of the window job `job` with `items` as
/// its skipped items and `causes`.
async fn adopt(lab: &Lab, job: JobId, items: &[(String, &str)], causes: Causes) {
    let view = lab.run.view().await;
    let (mut record, _) = (view.get_typed(&JOBS, &job).expect("read")).expect("the job");
    let output = record.steps[2]
        .output
        .as_mut()
        .expect("setup: the adoption is done");
    let mut adopted: Adopted = tenko_core::codec::from_cbor(&output.0).expect("decoded");
    adopted.skipped = items.iter().map(|(item, _)| item.clone()).collect();
    let order: Vec<&String> = adopted.skipped.iter().collect();
    let mut by_code: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (item, code) in items {
        let position = order.iter().position(|kept| *kept == item).expect("kept");
        let position = u32::try_from(position).expect("small");
        by_code
            .entry((*code).to_owned())
            .or_default()
            .push(position);
    }
    for positions in by_code.values_mut() {
        positions.sort_unstable();
    }
    let last = u32::try_from(order.len()).expect("small");
    adopted.causes = match causes {
        Causes::Valid => Some(by_code),
        Causes::Absent => None,
        Causes::OutOfRange => {
            (by_code.values_mut().next().expect("a code")).push(last);
            Some(by_code)
        }
        Causes::Unlisted => {
            for positions in by_code.values_mut() {
                positions.retain(|position| *position + 1 != last);
            }
            Some(by_code)
        }
    };
    output.0 = tenko_core::codec::to_cbor(&adopted)
        .expect("encoded")
        .to_vec();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&JOBS, &job, &record).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
}

/// The items the run's list holds for `per_job` (the items of each window job in the
/// window's order), filtered by `code`: by job, then by the item's position in `skipped`.
fn expected(per_job: &[Vec<(String, &str)>], code: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, items) in per_job.iter().enumerate() {
        let mut sorted = items.clone();
        sorted.sort();
        for (item, found) in sorted {
            if code.is_none_or(|code| code == found) {
                out.push(json!({ "scope": SCOPES[k], "item": item, "code": found }));
            }
        }
    }
    out
}

/// The run's skipped list at `query`.
fn skipped_path(run: DelegationId, query: &str) -> String {
    format!("/migrate/runs/{run}/skipped?{query}")
}

/// The window at the silence, each job's adoption output fabricated with `per_job`.
async fn adopted_lab(per_job: &[Vec<(String, &'static str)>]) -> Lab {
    let lab = lab().await;
    lab.at_the_silence().await;
    let jobs = lab.run.window_jobs().await;
    assert_eq!(jobs.len(), per_job.len(), "setup: one job per plan scope");
    for (job, items) in jobs.iter().zip(per_job) {
        adopt(&lab, *job, items, Causes::Valid).await;
    }
    lab
}

/// The run's session pages through every skipped item of the window, in the window's
/// order and then each job's order, each item once, with its scope and code; the last page
/// alone has no next cursor, and no job lacks its causes.
#[tokio::test]
async fn the_session_pages_through_every_skipped_item_once_in_order() {
    let per_job = vec![items(0, 13), items(1, 11)];
    let lab = adopted_lab(&per_job).await;
    let path = skipped_path(lab.run.run, "limit=3");
    let (items, bodies) = pages(&lab, Bearer(&lab.run.secret), &path).await;
    assert_eq!(items, expected(&per_job, None));
    assert_eq!(bodies.len(), 8, "24 items, 3 a page");
    for body in &bodies {
        assert_eq!(body["unknown"], 0, "{body}");
    }
    // The person reads the same list.
    let (by_person, _) = pages(&lab, Cookie(&lab.run.admin), &path).await;
    assert_eq!(by_person, items);
}

/// A `code` filter lists every item of that code over the window, each once, in the same
/// order; `migrate.skip.owned_other` is the list the person reads before the silence.
#[tokio::test]
async fn a_code_filter_lists_each_item_of_the_code_once() {
    let per_job = vec![items(0, 13), items(1, 11)];
    let lab = adopted_lab(&per_job).await;
    for code in [skip::OWNED_OTHER, skip::HELD_OTHER, skip::CONFLICT] {
        let path = skipped_path(lab.run.run, &format!("code={code}&limit=2"));
        let (items, _) = pages(&lab, Bearer(&lab.run.secret), &path).await;
        assert_eq!(items, expected(&per_job, Some(code)), "{code}");
    }
}

/// `limit` is 1 to 1,000, 100 when absent; any other value is refused naming the field.
#[tokio::test]
async fn the_skipped_limit_is_one_to_a_thousand_and_a_hundred_by_default() {
    let per_job = vec![items(0, 150), items(1, 3)];
    let lab = adopted_lab(&per_job).await;
    let all = expected(&per_job, None);
    let first = get(
        &lab,
        Bearer(&lab.run.secret),
        &skipped_path(lab.run.run, ""),
    )
    .await;
    first.assert_status(200);
    assert_eq!(first.body["items"], json!(all[..100]), "{}", first.text);
    assert!(first.body["next_cursor"].is_string(), "{}", first.text);
    let whole = skipped_path(lab.run.run, "limit=1000");
    let whole = get(&lab, Bearer(&lab.run.secret), &whole).await;
    whole.assert_status(200);
    assert_eq!(whole.body["items"], json!(all), "{}", whole.text);
    assert!(whole.body["next_cursor"].is_null(), "{}", whole.text);
    for limit in ["0", "1001", "-1", "many"] {
        let path = skipped_path(lab.run.run, &format!("limit={limit}"));
        let reply = get(&lab, Bearer(&lab.run.secret), &path).await;
        reply.assert_problem(400, "sys.invalid_query");
        assert_eq!(
            reply.body["params"]["parameter"], "limit",
            "{limit}: {}",
            reply.text
        );
    }
}

/// Item texts come through as stored: a wildcard name, labels with `_` and `/`, an
/// address.
#[tokio::test]
async fn skipped_item_texts_come_through_as_stored() {
    let texts = vec![
        ("*.wild.corp.example.test".to_owned(), skip::OWNED_OTHER),
        ("_ldap._tcp.corp.example.test".to_owned(), skip::OWNED_OTHER),
        ("0/25.2.0.192.in-addr.arpa".to_owned(), skip::OWNED_OTHER),
        ("192.0.2.77".to_owned(), skip::HELD_OTHER),
    ];
    let per_job = vec![texts, Vec::new()];
    let lab = adopted_lab(&per_job).await;
    let path = skipped_path(lab.run.run, "limit=10");
    let (items, _) = pages(&lab, Bearer(&lab.run.secret), &path).await;
    assert_eq!(items, expected(&per_job, None));
    for item in &items {
        let text = item["item"].as_str().expect("a text");
        assert!(!text.contains(',') && !text.contains('='), "{text}");
    }
}

/// A job whose causes are absent or fail their checks lists its items with code null, which
/// a `code` filter does not match; `unknown` is their number on every page.
#[tokio::test]
async fn items_without_valid_causes_are_listed_with_code_null() {
    for broken in [Causes::OutOfRange, Causes::Unlisted] {
        let per_job = vec![items(0, 5), items(1, 4)];
        let lab = adopted_lab(&per_job).await;
        let jobs = lab.run.window_jobs().await;
        adopt(&lab, jobs[0], &per_job[0], Causes::Absent).await;
        adopt(&lab, jobs[1], &per_job[1], broken).await;
        let path = skipped_path(lab.run.run, "limit=2");
        let (items, bodies) = pages(&lab, Bearer(&lab.run.secret), &path).await;
        let mut nulls = expected(&per_job, None);
        for item in &mut nulls {
            item["code"] = Value::Null;
        }
        assert_eq!(items, nulls, "{broken:?}");
        for body in &bodies {
            assert_eq!(body["unknown"], 9, "{broken:?}: {body}");
        }
        let path = skipped_path(lab.run.run, &format!("code={}", skip::OWNED_OTHER));
        let filtered = get(&lab, Bearer(&lab.run.secret), &path).await;
        filtered.assert_status(200);
        assert_eq!(filtered.body["items"], json!([]), "{broken:?}");
        assert_eq!(filtered.body["unknown"], 9, "{broken:?}");
    }
}

/// A cursor of another filter, one that does not decode, and one of another run whose window
/// lists the same jobs are refused.
#[tokio::test]
async fn a_skipped_cursor_of_another_filter_or_run_is_refused() {
    let per_job = vec![items(0, 13), items(1, 11)];
    let lab = adopted_lab(&per_job).await;
    let session = Bearer(&lab.run.secret);
    let owned = skipped_path(lab.run.run, &format!("code={}&limit=2", skip::OWNED_OTHER));
    let first = get(&lab, session, &owned).await;
    first.assert_status(200);
    let cursor = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    for query in [
        "limit=2".to_owned(),
        format!("code={}&limit=2", skip::HELD_OTHER),
    ] {
        let path = at(&skipped_path(lab.run.run, &query), Some(&cursor));
        get(&lab, session, &path)
            .await
            .assert_problem(400, "sys.invalid_cursor");
    }
    let garbage = at(
        &skipped_path(lab.run.run, "limit=2"),
        Some("bm90LWEtY3Vyc29y"),
    );
    get(&lab, session, &garbage)
        .await
        .assert_problem(400, "sys.invalid_cursor");
    // Fabricated: another run of the domain `other.example.test` whose window lists this
    // window's jobs, so that only the run tells its cursor apart.
    let mut plan = tenko_auth::testing::approval::plan();
    plan["domain"] = json!("other.example.test");
    let other = put_run(&lab.run.env, &plan).await;
    let view = lab.run.view().await;
    let (own, _) = (view.get_typed(&RUNS, &lab.run.run).expect("read")).expect("the run");
    let (mut row, _) = (view.get_typed(&RUNS, &other).expect("read")).expect("the run");
    row.window.clone_from(&own.window);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch.put_typed(&RUNS, &other, &row).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    let theirs = get(
        &lab,
        Cookie(&lab.run.admin),
        &skipped_path(other, "limit=2"),
    )
    .await;
    theirs.assert_status(200);
    let cursor = theirs.body["next_cursor"].as_str().expect("a cursor");
    let path = at(&skipped_path(lab.run.run, "limit=2"), Some(cursor));
    get(&lab, Cookie(&lab.run.admin), &path)
        .await
        .assert_problem(400, "sys.invalid_cursor");
}

/// A job that finishes its adoption between two pages makes the older cursor invalid, so
/// that its items are not missed without a word; a read from the first page lists them.
#[tokio::test]
async fn a_job_adopted_between_two_pages_refuses_the_older_cursor() {
    let lab = lab().await;
    lab.started().await;
    lab.push(true).await;
    let jobs = lab.run.window_jobs().await;
    let first = lab.engine.drive_once(jobs[0]).await.expect("driven");
    assert_eq!(first.state, JobState::Waiting, "setup: {:?}", first.error);
    let per_job = vec![items(0, 5), items(1, 2)];
    adopt(&lab, jobs[0], &per_job[0], Causes::Valid).await;
    let session = Bearer(&lab.run.secret);
    let path = skipped_path(lab.run.run, "limit=2");
    let page = get(&lab, session, &path).await;
    page.assert_status(200);
    assert_eq!(
        page.body["items"],
        json!(expected(&per_job[..1], None)[..2])
    );
    let cursor = page.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let second = lab.engine.drive_once(jobs[1]).await.expect("driven");
    assert_eq!(second.state, JobState::Waiting, "setup: {:?}", second.error);
    adopt(&lab, jobs[1], &per_job[1], Causes::Valid).await;
    get(&lab, session, &at(&path, Some(&cursor)))
        .await
        .assert_problem(400, "sys.invalid_cursor");
    let (items, _) = pages(&lab, session, &path).await;
    assert_eq!(items, expected(&per_job, None));
}

/// Before the window the session's read is refused `condition`.
#[tokio::test]
async fn before_the_window_the_sessions_skipped_read_is_refused_condition() {
    let lab = lab_with(Wiring::Wired, Stage::Prepared, |_| {}).await;
    let path = skipped_path(lab.run.run, "");
    assert_refused(
        &get(&lab, Bearer(&lab.run.secret), &path).await,
        "condition",
    );
}

/// A session of one run gets one and the same 404 for another run with a window, a run that
/// does not exist and a value that is no id; a person without `migrate.read` one and the
/// same 403 for the run and for a run that does not exist.
#[tokio::test]
async fn the_skipped_list_tells_nothing_to_another_run_or_a_viewer() {
    let lab = adopted_lab(&[items(0, 3), items(1, 3)]).await;
    let mut plan = tenko_auth::testing::approval::plan();
    plan["domain"] = json!("other.example.test");
    let other = put_run(&lab.run.env, &plan).await;
    // Fabricated: the other run's window, with this window's jobs.
    let view = lab.run.view().await;
    let (own, _) = (view.get_typed(&RUNS, &lab.run.run).expect("read")).expect("the run");
    let (mut row, _) = (view.get_typed(&RUNS, &other).expect("read")).expect("the run");
    row.window.clone_from(&own.window);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch.put_typed(&RUNS, &other, &row).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    let mut replies = Vec::new();
    for id in [
        other.to_string(),
        DelegationId::generate().to_string(),
        "not-a-run".to_owned(),
    ] {
        let path = format!("/migrate/runs/{id}/skipped");
        replies.push((get(&lab, Bearer(&lab.run.secret), &path).await, id));
    }
    one_answer(&replies, "migrate.run.not_found");
    let viewer = viewer(&lab).await;
    let mut replies = Vec::new();
    for id in [lab.run.run, DelegationId::generate()] {
        let path = format!("/migrate/runs/{id}/skipped");
        replies.push((get(&lab, Cookie(&viewer), &path).await, id.to_string()));
    }
    one_refusal(&replies);
}

// ---------------------------------------------------------------------------------------
// Takeover rows.

/// Fabricated: a takeover row of the plan scope `k` in `state`, of `run`, written now (so
/// above every row before it in store revision), at `at`; its job, a takeover job that
/// targets the scope's prefix, is final. The row's id.
async fn row(
    lab: &Lab,
    k: usize,
    state: TakeoverState,
    run: Option<DelegationId>,
    at: Timestamp,
) -> TakeoverId {
    let by = Lab::session_of(run.unwrap_or(lab.run.run));
    let targets = vec![ObjectRef::from(lab.prefixes[k])];
    let job = lab.manual_job(TAKEOVER, &by, targets).await;
    lab.force_state(job, JobState::Succeeded).await;
    let mirror: MirrorId = lab.run.mirrors[0].0.parse().expect("an id");
    let binding = IrBinding {
        address: "192.0.2.21".parse().expect("an address"),
        bound: true,
    };
    let row = Takeover {
        id: TakeoverId::for_job(job),
        mirror,
        scope: SCOPES[k].parse().expect("a network"),
        sequence: 1,
        state,
        counts: TakeoverCounts::default(),
        partner: None,
        job,
        at,
        by: UserId::generate(),
        run,
        silencing_at: Some(at),
        restore: BTreeMap::from([(mirror, vec![binding])]),
        committed_at: Some(at),
        final_seq: BTreeMap::from([(mirror, 2)]),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
    row.id
}

/// A row of this run, written now.
async fn own_row(lab: &Lab, k: usize, state: TakeoverState) -> TakeoverId {
    row(lab, k, state, Some(lab.run.run), Timestamp::now()).await
}

/// The fields a person reads of a row, on the list and the single read alike.
const ITEM_FIELDS: [&str; 10] = [
    "id", "mirror", "scope", "sequence", "state", "counts", "run", "job", "at", "by",
];

/// The fields of a row a person never reads.
const HIDDEN: [&str; 5] = [
    "restore",
    "partner",
    "silencing_at",
    "committed_at",
    "final_seq",
];

#[track_caller]
fn assert_item(item: &Value, extra: &[&str]) {
    let object = item.as_object().expect("an item");
    for field in object.keys() {
        let known = ITEM_FIELDS.contains(&field.as_str()) || extra.contains(&field.as_str());
        assert!(known, "{field}: {item}");
    }
    for field in [
        "id", "mirror", "scope", "sequence", "state", "counts", "job", "at", "by",
    ] {
        assert!(object.contains_key(field), "{field}: {item}");
    }
    for field in HIDDEN {
        assert!(!object.contains_key(field), "{field}: {item}");
    }
}

/// A person lists the rows newest first by id, filtered by mirror and scope, without the
/// fields a person does not see; the session is refused `unlisted`.
#[tokio::test]
async fn a_person_lists_the_takeover_rows_newest_first() {
    let lab = lab().await;
    let mut ids = Vec::new();
    for (k, state) in [
        (0, TakeoverState::Done),
        (1, TakeoverState::Reverted),
        (0, TakeoverState::RolledBack),
    ] {
        ids.push(own_row(&lab, k, state).await.to_string());
    }
    let listed = |reply: &Reply| -> Vec<String> {
        reply.assert_status(200);
        let items = reply.body["items"].as_array().expect("items");
        for item in items {
            assert_item(item, &[]);
        }
        let id = |item: &Value| item["id"].as_str().expect("an id").to_owned();
        items.iter().map(id).collect()
    };
    let mut newest = ids.clone();
    newest.sort_unstable();
    newest.reverse();
    let admin = Cookie(&lab.run.admin);
    assert_eq!(
        listed(&get(&lab, admin, "/migrate/takeovers").await),
        newest
    );
    let first: Vec<String> = (newest.iter())
        .filter(|id| **id != ids[1])
        .cloned()
        .collect();
    let path = "/migrate/takeovers?scope=192.0.2.0%2F24";
    assert_eq!(listed(&get(&lab, admin, path).await), first);
    let path = format!("/migrate/takeovers?mirror={}", lab.run.mirrors[0].0);
    assert_eq!(listed(&get(&lab, admin, &path).await), newest);
    let path = format!("/migrate/takeovers?mirror={}", MirrorId::generate());
    assert_eq!(listed(&get(&lab, admin, &path).await), Vec::<String>::new());
    // The session reads no row list and no row (it was never on its list).
    let session = Bearer(&lab.run.secret);
    assert_refused(&get(&lab, session, "/migrate/takeovers").await, "unlisted");
    let path = format!("/migrate/takeovers/{}", ids[0]);
    assert_refused(&get(&lab, session, &path).await, "unlisted");
}

/// A person reads one row with the fields of the list and no `before`; an unknown row is
/// 404.
#[tokio::test]
async fn a_person_reads_one_takeover_row() {
    let lab = lab().await;
    let id = own_row(&lab, 0, TakeoverState::Done).await;
    let reply = get(
        &lab,
        Cookie(&lab.run.admin),
        &format!("/migrate/takeovers/{id}"),
    )
    .await;
    reply.assert_status(200);
    assert_item(&reply.body, &[]);
    assert_eq!(reply.body["id"], id.to_string());
    assert_eq!(reply.body["scope"], SCOPES[0]);
    assert_eq!(reply.body["state"], "done");
    assert!(reply.body.get("before").is_none(), "{}", reply.text);
    let path = format!(
        "/migrate/takeovers/{}",
        TakeoverId::for_job(JobId::generate())
    );
    (get(&lab, Cookie(&lab.run.admin), &path).await)
        .assert_problem(404, "migrate.takeover.not_found");
}

// ---------------------------------------------------------------------------------------
// The leases of a reverted row.

/// A whole second, a day from the first call: the end of an active lease, as the API writes
/// it. The same at every call, so that a second that passes between two calls changes nothing.
fn tomorrow() -> Timestamp {
    static TOMORROW: LazyLock<Timestamp> = LazyLock::new(|| {
        let second = 1_000_000_000;
        let now = Timestamp::now().unix_nanos() / second * second;
        Timestamp::from_unix_nanos(now + 86_400 * second).expect("a time")
    });
    *TOMORROW
}

/// The VRF of the plan scope `k`'s prefix.
async fn vrf_of(lab: &Lab, k: usize) -> VrfId {
    let view = lab.run.view().await;
    let prefix = view.get_typed(&tenko_ipam::tables::PREFIXES, &lab.prefixes[k]);
    (prefix.expect("read")).expect("the prefix").0.vrf
}

/// An Ethernet client by its hardware address alone.
fn hardware(last: u8) -> ClientKey {
    ClientKey {
        htype: 1,
        chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, last]),
        client_id: None,
    }
}

/// Fabricated: the lease row of `addr` in the plan scope `k`, of `client`, in `state`.
async fn lease(lab: &Lab, k: usize, addr: Ipv4Addr, client: ClientKey, state: BindingState) {
    let row = Lease {
        addr,
        vrf: vrf_of(lab, k).await,
        scope: lab.prefixes[k],
        client,
        state,
        cltt: Timestamp::now(),
        ends: tomorrow(),
        tstp: None,
        tsfp: None,
        atsfp: None,
        node: NodeId(1),
        share: None,
        hostname: None,
        fqdn: None,
        fqdn_flags: None,
        ddns_policy: None,
        ddns: DdnsState::default(),
        fingerprint: None,
        relay: None,
        observed_at: None,
        granted: None,
        adopted: None,
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch
        .put_typed(&LEASES, &(row.vrf, addr), &row)
        .expect("encode");
    lab.run.env.store.propose(batch).await.expect("commit");
}

/// The address `last` of the plan scope `k`.
fn addr(k: usize, last: u8) -> Ipv4Addr {
    let net: ipnet::Ipv4Net = SCOPES[k].parse().expect("a network");
    let [a, b, c, _] = net.network().octets();
    Ipv4Addr::new(a, b, c, last)
}

/// Fabricated: the plan scope `k`'s Tenko scope row switched `enabled`, or deleted.
async fn scope_row(lab: &Lab, k: usize, enabled: Option<bool>) {
    let prefix = lab.prefixes[k];
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    if let Some(enabled) = enabled {
        let view = lab.run.view().await;
        let (mut scope, _) =
            (view.get_typed(&DHCP_SCOPES, &prefix).expect("read")).expect("the scope");
        scope.enabled = enabled;
        batch
            .put_typed(&DHCP_SCOPES, &prefix, &scope)
            .expect("encode");
    } else {
        batch.delete_typed(&DHCP_SCOPES, &prefix);
    }
    lab.run.env.store.propose(batch).await.expect("commit");
}

/// The lease page of the row `id` at `query`.
fn leases_path(id: TakeoverId, query: &str) -> String {
    format!("/migrate/takeovers/{id}/leases?{query}")
}

/// The scattered addresses of the first scope's active leases, out of address order.
const ACTIVE: [u8; 13] = [200, 3, 100, 10, 2, 254, 99, 11, 101, 20, 150, 4, 30];

/// A run with a reverted row of the first scope (its scope off) holding the leases
/// [`ACTIVE`], beside rows that are not active and an active lease of the other scope.
async fn reverted_lab() -> (Lab, TakeoverId) {
    let lab = lab().await;
    let id = own_row(&lab, 0, TakeoverState::Reverted).await;
    for last in ACTIVE {
        lease(&lab, 0, addr(0, last), hardware(last), BindingState::Active).await;
    }
    lease(&lab, 0, addr(0, 5), hardware(5), BindingState::Expired).await;
    lease(&lab, 0, addr(0, 6), hardware(6), BindingState::Released).await;
    lease(&lab, 1, addr(1, 7), hardware(7), BindingState::Active).await;
    (lab, id)
}

/// The addresses of `items`.
fn addresses(items: &[Value]) -> Vec<String> {
    let text = |item: &Value| item["addr"].as_str().expect("an address").to_owned();
    items.iter().map(text).collect()
}

/// The first scope's active addresses in address order.
fn in_order() -> Vec<String> {
    let mut sorted = ACTIVE;
    sorted.sort_unstable();
    sorted
        .iter()
        .map(|last| addr(0, *last).to_string())
        .collect()
}

/// A person pages through the active leases of a reverted row's scope in address order, each
/// once, with the scope's total on every page and its end in RFC 3339 UTC; each answered
/// page is audited once with the row.
#[tokio::test]
async fn a_person_pages_through_a_reverted_rows_active_leases() {
    let (lab, id) = reverted_lab().await;
    let (items, bodies) = pages(&lab, Cookie(&lab.run.admin), &leases_path(id, "limit=4")).await;
    assert_eq!(addresses(&items), in_order());
    assert_eq!(bodies.len(), 4, "13 leases, 4 a page");
    for body in &bodies {
        assert_eq!(body["total"], 13, "{body}");
    }
    let ends = serde_json::to_value(tomorrow()).expect("a time");
    for item in &items {
        assert_eq!(item["ends"], ends, "{item}");
        assert!(
            item["ends"].as_str().expect("a text").ends_with('Z'),
            "{item}"
        );
    }
    let audited = lab.run.audited("dhcp.lease.read").await;
    assert_eq!(audited.len(), 4, "one record per page");
    for record in &audited {
        let context = &record.draft.details.context;
        assert_eq!(context["takeover"], id.to_string(), "{context:?}");
    }
}

/// `client` is Windows' form of the client: its identifier without the type octet, else its
/// hardware address, as lowercase hex pairs joined by `-`; null when neither gives a key.
#[tokio::test]
async fn a_leases_client_is_the_windows_key() {
    let lab = lab().await;
    let id = own_row(&lab, 0, TakeoverState::Reverted).await;
    let with_id = |id: &[u8]| ClientKey {
        client_id: Some(HexBytes(id.to_vec())),
        ..hardware(0x01)
    };
    let cases = [
        (
            with_id(&[0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
            json!("aa-bb-cc-dd-ee-0f"),
        ),
        (
            with_id(&[0x00, 0x6c, 0x61, 0x62, 0x2d, 0x31]),
            json!("6c-61-62-2d-31"),
        ),
        (hardware(0xaf), json!("00-00-5e-00-53-af")),
        (with_id(&[0x01]), Value::Null),
        (
            ClientKey {
                htype: 1,
                chaddr: HexBytes(Vec::new()),
                client_id: None,
            },
            Value::Null,
        ),
    ];
    for (k, (client, _)) in cases.iter().enumerate() {
        let last = 10 + u8::try_from(k).expect("small");
        lease(&lab, 0, addr(0, last), client.clone(), BindingState::Active).await;
    }
    let reply = get(&lab, Cookie(&lab.run.admin), &leases_path(id, "")).await;
    reply.assert_status(200);
    let items = reply.body["items"].as_array().expect("items");
    assert_eq!(items.len(), cases.len(), "{}", reply.text);
    for (item, (_, client)) in items.iter().zip(&cases) {
        assert!(item.get("client").is_some(), "{item}");
        assert_eq!(item["client"], *client, "{item}");
    }
}

/// The 409 of a lease page whose row does not govern a reverted, disabled scope; no items,
/// no audit.
#[track_caller]
fn not_reverted(reply: &Reply) {
    reply.assert_problem(409, "migrate.takeover.state");
    assert_eq!(
        reply.body["params"]["reason"], "not_reverted",
        "{}",
        reply.text
    );
    assert!(reply.body.get("items").is_none(), "{}", reply.text);
}

/// The person's first lease page of the row `id`.
async fn page(lab: &Lab, id: TakeoverId) -> Reply {
    get(lab, Cookie(&lab.run.admin), &leases_path(id, "")).await
}

/// The page is answered only while its row governs the scope as `reverted`: a silencing, a
/// done or a rolled-back row is refused; a rolled-back row written later does not govern; a
/// done row written later governs, whatever its `at`.
#[tokio::test]
async fn a_lease_page_needs_its_row_to_govern_the_scope_as_reverted() {
    let lab = lab().await;
    lease(&lab, 0, addr(0, 9), hardware(9), BindingState::Active).await;
    let silencing = own_row(&lab, 0, TakeoverState::Silencing).await;
    not_reverted(&page(&lab, silencing).await);
    let done = own_row(&lab, 0, TakeoverState::Done).await;
    not_reverted(&page(&lab, done).await);
    not_reverted(&page(&lab, silencing).await);
    let rolled_back = own_row(&lab, 0, TakeoverState::RolledBack).await;
    not_reverted(&page(&lab, rolled_back).await);
    let earlier = Timestamp::now();
    let reverted = own_row(&lab, 0, TakeoverState::Reverted).await;
    page(&lab, reverted).await.assert_status(200);
    own_row(&lab, 0, TakeoverState::RolledBack).await;
    let reply = page(&lab, reverted).await;
    reply.assert_status(200);
    let items = reply.body["items"].as_array().expect("items");
    assert_eq!(addresses(items), [addr(0, 9).to_string()]);
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 2);
    // A done row with an older `at`, written later: it governs, by its store revision.
    let hour = Duration::from_secs(3_600);
    let older = earlier.checked_sub(hour).expect("a time");
    row(&lab, 0, TakeoverState::Done, Some(lab.run.run), older).await;
    not_reverted(&page(&lab, reverted).await);
    assert_eq!(
        lab.run.audited("dhcp.lease.read").await.len(),
        2,
        "no audit of a 409"
    );
}

/// The scope switched on between two pages refuses the next page; switched off again, the
/// cursor goes on; a scope row that is gone refuses the page.
#[tokio::test]
async fn a_scope_enabled_between_two_pages_refuses_the_next() {
    let (lab, id) = reverted_lab().await;
    let admin = Cookie(&lab.run.admin);
    let path = leases_path(id, "limit=4");
    let first = get(&lab, admin, &path).await;
    first.assert_status(200);
    let cursor = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    scope_row(&lab, 0, Some(true)).await;
    not_reverted(&get(&lab, admin, &at(&path, Some(&cursor))).await);
    not_reverted(&get(&lab, admin, &path).await);
    scope_row(&lab, 0, Some(false)).await;
    let second = get(&lab, admin, &at(&path, Some(&cursor))).await;
    second.assert_status(200);
    let items = second.body["items"].as_array().expect("items");
    assert_eq!(addresses(items), in_order()[4..8]);
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 2);
    scope_row(&lab, 0, None).await;
    not_reverted(&get(&lab, admin, &path).await);
}

/// A cursor of another row, or one that does not decode, and a `limit` out of 1 to 1,000
/// are refused, before the row's state is judged; none is audited.
#[tokio::test]
async fn a_lease_cursor_of_another_row_and_a_bad_limit_are_refused() {
    let (lab, id) = reverted_lab().await;
    let other = own_row(&lab, 1, TakeoverState::Reverted).await;
    for last in [8, 9, 12] {
        lease(&lab, 1, addr(1, last), hardware(last), BindingState::Active).await;
    }
    let done = own_row(&lab, 0, TakeoverState::Done).await;
    let admin = Cookie(&lab.run.admin);
    let first = get(&lab, admin, &leases_path(other, "limit=1")).await;
    first.assert_status(200);
    let cursor = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    for cursor in [cursor.as_str(), "bm90LWEtY3Vyc29y"] {
        let path = at(&leases_path(id, "limit=1"), Some(cursor));
        (get(&lab, admin, &path).await).assert_problem(400, "sys.invalid_cursor");
    }
    for row in [id, done] {
        for limit in ["0", "1001", "many"] {
            let path = leases_path(row, &format!("limit={limit}"));
            let reply = get(&lab, admin, &path).await;
            reply.assert_problem(400, "sys.invalid_query");
            assert_eq!(reply.body["params"]["parameter"], "limit", "{}", reply.text);
        }
    }
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 1);
}

/// An unknown row is 404 for a person; a person without `migrate.read` gets one and the same
/// 403 for a row and for an unknown one; neither is audited.
#[tokio::test]
async fn a_lease_page_tells_a_viewer_nothing() {
    let (lab, id) = reverted_lab().await;
    let unknown = TakeoverId::for_job(JobId::generate());
    (get(&lab, Cookie(&lab.run.admin), &leases_path(unknown, "")).await)
        .assert_problem(404, "migrate.takeover.not_found");
    let viewer = viewer(&lab).await;
    let mut replies = Vec::new();
    for row in [id, unknown] {
        let reply = get(&lab, Cookie(&viewer), &leases_path(row, "")).await;
        replies.push((reply, row.to_string()));
    }
    one_refusal(&replies);
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 0);
}

/// The run's session reads its own row's leases as the person does; a row of another run, a
/// row of no run and an unknown row are one and the same 404.
#[tokio::test]
async fn the_session_reads_its_own_rows_leases_and_nothing_else() {
    let (lab, id) = reverted_lab().await;
    let session = Bearer(&lab.run.secret);
    let (items, _) = pages(&lab, session, &leases_path(id, "limit=5")).await;
    assert_eq!(addresses(&items), in_order());
    let audited = lab.run.audited("dhcp.lease.read").await;
    assert_eq!(audited.len(), 3, "one record per page");
    let other = row(
        &lab,
        1,
        TakeoverState::Reverted,
        Some(DelegationId::generate()),
        Timestamp::now(),
    )
    .await;
    let none = row(&lab, 1, TakeoverState::Reverted, None, Timestamp::now()).await;
    let unknown = TakeoverId::for_job(JobId::generate());
    let mut replies = Vec::new();
    for row in [other, none, unknown] {
        let reply = get(&lab, session, &leases_path(row, "")).await;
        replies.push((reply, row.to_string()));
    }
    one_answer(&replies, "migrate.takeover.not_found");
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 3);
}

/// Before the window the session's lease read is refused `condition`.
#[tokio::test]
async fn before_the_window_the_sessions_lease_read_is_refused_condition() {
    let lab = lab_with(Wiring::Wired, Stage::Prepared, |_| {}).await;
    let id = own_row(&lab, 0, TakeoverState::Reverted).await;
    let path = leases_path(id, "");
    assert_refused(
        &get(&lab, Bearer(&lab.run.secret), &path).await,
        "condition",
    );
}

/// The store of [`audit_failing`]'s router: once armed, it refuses every batch that writes the
/// audit record `dhcp.lease.read` with [`StoreError::NoQuorum`].
struct FailAudit {
    inner: Arc<dyn Store>,
    armed: AtomicBool,
}

/// A boxed future, as `async_trait` desugars the async methods of [`Store`].
type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

impl Store for FailAudit {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let read =
            |draft: &tenko_core::audit::AuditDraft| draft.action.as_str() == "dhcp.lease.read";
        if self.armed.load(Ordering::SeqCst) && batch.audit.iter().any(read) {
            return Box::pin(async { Err(StoreError::NoQuorum) });
        }
        self.inner.propose(batch)
    }

    fn read<'life0, 'async_trait>(
        &'life0 self,
        consistency: ReadConsistency,
    ) -> Boxed<'async_trait, Result<Arc<dyn ReadView>, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.read(consistency)
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

/// A router over `lab`'s store as [`served_with`] builds it, with every service over a
/// [`FailAudit`] of that store; the store, to arm.
fn audit_failing(lab: &Lab) -> (axum::Router, Arc<FailAudit>) {
    let failing = Arc::new(FailAudit {
        inner: lab.run.env.store.clone(),
        armed: AtomicBool::new(false),
    });
    let store: Arc<dyn Store> = failing.clone();
    let mut state = crate::state::AppState::new(Arc::clone(&store));
    let authenticator: Arc<dyn tenko_core::Authenticator> = lab.run.env.service.clone();
    state.auth = Some(authenticator);
    state.authorizer = Some(lab.run.env.service.authorizer());
    let http = crate::middleware::HttpConfig {
        rate_limit: crate::middleware::RateLimitConfig {
            enabled: false,
            ..crate::middleware::RateLimitConfig::default()
        },
        ..crate::middleware::HttpConfig::default()
    };
    let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
    let mirrors = Arc::new(MirrorService::new(
        Arc::clone(&store),
        Arc::clone(&lab.run.env.service),
    ));
    let zones = ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default());
    let engine = JobEngine::with_clock(
        Arc::clone(&store),
        EngineConfig::default(),
        Arc::new(lab.clock.clone()),
    );
    let app = crate::server::app(state, &http, &crate::ui::UiSource::Embedded)
        .expect("the application")
        .layer(Extension(ipam))
        .layer(Extension(dhcp_config(Arc::clone(&store))))
        .layer(Extension(mirrors))
        .layer(Extension(zones))
        .layer(Extension(engine))
        .layer(Extension(Arc::clone(&lab.run.env.service)));
    (app, failing)
}

/// A page whose audit write fails is refused with the store error's status and code and
/// gives no items; once the store writes again the page is answered.
#[tokio::test]
async fn a_failed_audit_write_gives_no_items() {
    let (lab, id) = reverted_lab().await;
    let (app, failing) = audit_failing(&lab);
    let path = leases_path(id, "");
    let request = || from(SCRIPT, "GET", &path, Cookie(&lab.run.admin), None);
    failing.armed.store(true, Ordering::SeqCst);
    let refused = send(&app, request()).await;
    refused.assert_problem(503, "sys.store.no_quorum");
    assert!(refused.body.get("items").is_none(), "{}", refused.text);
    assert!(
        !refused.text.contains(&addr(0, 2).to_string()),
        "{}",
        refused.text
    );
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 0);
    failing.armed.store(false, Ordering::SeqCst);
    let answered = send(&app, request()).await;
    answered.assert_status(200);
    assert_eq!(
        addresses(answered.body["items"].as_array().expect("items")),
        in_order()
    );
    assert_eq!(lab.run.audited("dhcp.lease.read").await.len(), 1);
}
