//! The window's two paged reads over the served router: `GET /migrate/runs/{id}/skipped` (what
//! the adoptions skipped) and `GET /migrate/takeovers/{id}/leases` (the leases of a reverted
//! takeover's scope). Job records, takeover rows and lease rows are written directly.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use tenko_core::{
    JobId, MirrorId, ObjectRef, PrefixId, RequestCtx, SystemComponent, TakeoverId, VrfId,
    dhcp::{BindingState, ClientKey, Lease, tables::LEASES, tables::SCOPES},
    ipam::Stamp,
    migrate::{SkippedItem, Takeover, TakeoverCounts, TakeoverState, tables::TAKEOVERS},
    serde_util::HexBytes,
};
use tenko_jobs::{Job, JobKind, JobSpec, JobState, StepRecord, StepSpec, StepState, tables::JOBS};
use tenko_migrate::takeover::job::{self, Adopted, Params, skipped_with_causes};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};

use super::*;

/// A boxed future, as `async_trait` desugars the async methods of [`Store`].
type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The application's store: it commits `change` before every read after the first, as a
/// person's write landing between two reads of one request, and refuses a batch carrying a
/// `dhcp.lease.read` audit with `refuse`.
#[derive(Default)]
struct Hooked {
    inner: Arc<tenko_store::MemStore>,
    reads: Mutex<usize>,
    change: Mutex<Option<WriteBatch>>,
    refuse: Mutex<Option<StoreError>>,
}

impl Store for Hooked {
    fn propose<'life0, 'async_trait>(
        &'life0 self,
        batch: WriteBatch,
    ) -> Boxed<'async_trait, Result<Committed, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let read = batch
            .audit
            .iter()
            .any(|draft| draft.action.as_str() == "dhcp.lease.read");
        match self.refuse.lock().expect("lock").take().filter(|_| read) {
            Some(error) => Box::pin(async move { Err(error) }),
            None => self.inner.propose(batch),
        }
    }

    fn read<'life0, 'async_trait>(
        &'life0 self,
        consistency: ReadConsistency,
    ) -> Boxed<'async_trait, Result<Arc<dyn ReadView>, StoreError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let due = {
            let mut reads = self.reads.lock().expect("lock");
            *reads += 1;
            (*reads > 1)
                .then(|| self.change.lock().expect("lock").take())
                .flatten()
        };
        Box::pin(async move {
            if let Some(batch) = due {
                self.inner.propose(batch).await?;
            }
            self.inner.read(consistency).await
        })
    }

    fn watch(
        &self,
        from: Option<tenko_core::Revision>,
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

/// The router over `store` for the requests of persons, with `env`'s sessions.
fn app_over(env: &TestEnv, store: Arc<dyn Store>) -> axum::Router {
    let mut state = crate::state::AppState::new(store);
    let authenticator: Arc<dyn tenko_core::Authenticator> = env.service.clone();
    state.auth = Some(authenticator);
    state.authorizer = Some(env.service.authorizer());
    let http = crate::middleware::HttpConfig {
        rate_limit: crate::middleware::RateLimitConfig {
            enabled: false,
            ..crate::middleware::RateLimitConfig::default()
        },
        ..crate::middleware::HttpConfig::default()
    };
    crate::server::app(state, &http, &crate::ui::UiSource::Embedded)
        .expect("the application")
        .layer(Extension(Arc::clone(&env.service)))
}

/// Tenko's scope of 192.0.2.0/24, switched off.
struct Net {
    prefix: PrefixId,
    vrf: VrfId,
}

impl Ready {
    async fn put(&self, write: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        write(&mut batch);
        self.env.store.propose(batch).await.expect("commit");
    }

    async fn net(&self) -> Net {
        let body = json!({ "cidr": "192.0.2.0/24" }).to_string();
        let prefix = self.person("POST", "/prefixes", Some(&body)).await;
        prefix.assert_status(201);
        let id = prefix.body["item"]["id"]
            .as_str()
            .expect("an id")
            .to_owned();
        let body = json!({ "prefix": id }).to_string();
        self.person("POST", "/dhcp/scopes", Some(&body))
            .await
            .assert_status(201);
        let prefix: PrefixId = id.parse().expect("an id");
        let view = self
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let row = view.get_typed(&tenko_ipam::tables::PREFIXES, &prefix);
        let vrf = row.expect("read").expect("the prefix").0.vrf;
        self.enable(prefix, false).await;
        Net { prefix, vrf }
    }

    async fn enable(&self, prefix: PrefixId, enabled: bool) {
        let batch = enabled_batch(&self.env, prefix, enabled).await;
        self.env.store.propose(batch).await.expect("commit");
    }

    /// A takeover row of `run` for the net in `state`, with its job's record targeting it.
    async fn takeover(
        &self,
        net: &Net,
        state: TakeoverState,
        run: Option<DelegationId>,
    ) -> TakeoverId {
        let id = JobId::generate();
        let record = job(id, vec![ObjectRef::from(net.prefix)], Vec::new());
        let row = Takeover {
            id: TakeoverId::for_job(id),
            mirror: MirrorId::generate(),
            scope: "192.0.2.0/24".parse().expect("a network"),
            sequence: 1,
            state,
            counts: TakeoverCounts::default(),
            partner: None,
            job: id,
            at: Timestamp::now(),
            by: tenko_core::UserId::generate(),
            run,
            silencing_at: None,
            restore: BTreeMap::new(),
            committed_at: None,
            final_seq: BTreeMap::new(),
        };
        self.put(|batch| {
            batch.put_typed(&JOBS, &id, &record).expect("job");
            batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
        })
        .await;
        row.id
    }

    async fn lease(&self, net: &Net, addr: &str, state: BindingState, client_id: Option<&[u8]>) {
        let lease = lease(net, addr, state, client_id);
        self.put(|batch| {
            (batch.put_typed(&LEASES, &(lease.vrf, lease.addr), &lease)).expect("lease");
        })
        .await;
    }
}

/// A batch that writes the scope row of `prefix` with `enabled`.
async fn enabled_batch(env: &TestEnv, prefix: PrefixId, enabled: bool) -> WriteBatch {
    let view = env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let (mut scope, _) = (view.get_typed(&SCOPES, &prefix).expect("read")).expect("the scope");
    scope.enabled = enabled;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
    batch
}

fn lease(net: &Net, addr: &str, state: BindingState, client_id: Option<&[u8]>) -> Lease {
    Lease {
        addr: addr.parse().expect("an address"),
        vrf: net.vrf,
        scope: net.prefix,
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]),
            client_id: client_id.map(|id| HexBytes(id.to_vec())),
        },
        state,
        cltt: Timestamp::now(),
        ends: Timestamp::from_unix_nanos(1_900_000_000_000_000_000).expect("a time"),
        tstp: None,
        tsfp: None,
        atsfp: None,
        node: tenko_core::NodeId(1),
        share: None,
        hostname: None,
        fqdn: None,
        fqdn_flags: None,
        ddns_policy: None,
        ddns: tenko_core::dhcp::DdnsState::default(),
        fingerprint: None,
        relay: None,
        observed_at: None,
        granted: None,
        adopted: None,
    }
}

/// A takeover job's record with `targets`, and `steps` as (state, output).
fn job(id: JobId, targets: Vec<ObjectRef>, steps: Vec<(StepState, Option<Vec<u8>>)>) -> Job {
    let by = RequestCtx::system(SystemComponent::Api);
    let at = Timestamp::now();
    Job {
        id,
        spec: JobSpec {
            kind: JobKind::from_static(job::TAKEOVER_JOB),
            title: tenko_core::MessageKey::from_static("jobs.test.title"),
            targets,
            steps: Vec::new(),
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        },
        state: JobState::Running,
        steps: (steps.into_iter().enumerate())
            .map(|(index, (state, output))| StepRecord {
                index: u16::try_from(index).expect("an index"),
                kind: job::ADOPT,
                state,
                attempts: 1,
                started: Some(at),
                finished: None,
                output: output.map(HexBytes),
            })
            .collect(),
        created: Stamp::new(at, by.principal.clone()),
        started: Some(at),
        runner: None,
        revision: tenko_core::Revision::ZERO,
        cancel_requested: None,
        error: None,
        finished: None,
    }
}

// ---------------------------------------------------------------------------------------
// Skipped items

/// An adoption output of `items` (item, code); with `causes` false, an output written before
/// the causes.
fn adopted(items: &[(&str, &str)], causes: bool) -> Vec<u8> {
    let items: Vec<SkippedItem> = (items.iter())
        .map(|(item, code)| SkippedItem {
            item: (*item).to_owned(),
            code: (*code).to_owned(),
        })
        .collect();
    let (skipped, by_code) = skipped_with_causes(&items);
    let output = Adopted {
        skipped,
        causes: causes.then_some(by_code),
        ..Adopted::default()
    };
    tenko_core::codec::to_cbor(&output)
        .expect("output")
        .to_vec()
}

impl Ready {
    /// A window job of the run for `cidr`, its adoption (step index 2) done with `output`, or
    /// not done without one.
    async fn adoption(&self, id: JobId, cidr: &str, output: Option<Vec<u8>>) {
        let params = Params {
            run: self.run,
            mirror: MirrorId::generate(),
            scope: cidr.parse().expect("a network"),
            starts: BTreeMap::new(),
        };
        let mut record = job(
            id,
            Vec::new(),
            vec![
                (StepState::Done, None),
                (StepState::Done, None),
                match output {
                    Some(output) => (StepState::Done, Some(output)),
                    None => (StepState::Running, None),
                },
            ],
        );
        let params = tenko_core::codec::to_cbor(&params)
            .expect("params")
            .to_vec();
        record.spec.steps = vec![StepSpec {
            kind: job::CHECK,
            params: HexBytes(params),
            timeout: None,
        }];
        self.put(|batch| {
            batch.put_typed(&JOBS, &id, &record).expect("job");
        })
        .await;
    }

    async fn skipped(&self, credential: Credential<'_>, query: &str) -> Reply {
        let path = format!("/migrate/runs/{}/skipped{query}", self.run);
        send(&self.app, from(SCRIPT, "GET", &path, credential, None)).await
    }
}

/// Every page's items as (scope, item, code), following `next_cursor` from `query`.
async fn all_pages(run: &Ready, query: &str) -> (Vec<(Value, Value, Value)>, Vec<Value>) {
    let (mut items, mut unknown) = (Vec::new(), Vec::new());
    let mut cursor: Option<String> = None;
    loop {
        let mut query = query.to_owned();
        if let Some(cursor) = &cursor {
            query.push_str(&format!("&cursor={cursor}"));
        }
        let page = run.skipped(Bearer(&run.secret), &query).await;
        page.assert_status(200);
        unknown.push(page.body["unknown"].clone());
        for item in page.body["items"].as_array().expect("items") {
            items.push((
                item["scope"].clone(),
                item["item"].clone(),
                item["code"].clone(),
            ));
        }
        match page.body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return (items, unknown),
        }
    }
}

/// Q1-Q4: the session's pages list every item once per code, in the window's order of jobs and
/// then the adoption's order; a job without causes lists its items without a code, counted in
/// `unknown` on every page and not under a `code` filter; a job whose adoption is not done
/// lists nothing.
#[tokio::test]
async fn the_skipped_pages_list_every_item_in_the_windows_order() {
    let run = ready(false, 2).await;
    let jobs: Vec<JobId> = (0..4).map(|_| JobId::generate()).collect();
    run.started(&jobs).await;
    let other = "migrate.skip.owned_other";
    let lease = "migrate.skip.lease_conflict";
    run.adoption(
        jobs[0],
        "192.0.2.0/24",
        Some(adopted(
            &[
                ("b.example.test", other),
                ("192.0.2.9", lease),
                ("a.example.test", other),
                ("a.example.test", lease),
            ],
            true,
        )),
    )
    .await;
    run.adoption(jobs[1], "198.51.100.0/24", None).await;
    run.adoption(
        jobs[2],
        "203.0.113.0/24",
        Some(adopted(
            &[("203.0.113.5", lease), ("203.0.113.6", other)],
            false,
        )),
    )
    .await;
    run.adoption(
        jobs[3],
        "192.0.2.128/25",
        Some(adopted(&[("c.example.test", other)], true)),
    )
    .await;

    let (items, unknown) = all_pages(&run, "?limit=2").await;
    let row =
        |scope: &str, item: &str, code: Option<&str>| (json!(scope), json!(item), json!(code));
    assert_eq!(
        items,
        [
            row("192.0.2.0/24", "192.0.2.9", Some(lease)),
            row("192.0.2.0/24", "a.example.test", Some(lease)),
            row("192.0.2.0/24", "a.example.test", Some(other)),
            row("192.0.2.0/24", "b.example.test", Some(other)),
            row("203.0.113.0/24", "203.0.113.5", None),
            row("203.0.113.0/24", "203.0.113.6", None),
            row("192.0.2.128/25", "c.example.test", Some(other)),
        ]
    );
    assert_eq!(unknown, [json!(2), json!(2), json!(2), json!(2)]);

    let (items, unknown) = all_pages(&run, &format!("?code={other}&limit=1")).await;
    let names: Vec<&Value> = items.iter().map(|(_, item, _)| item).collect();
    assert_eq!(
        names,
        ["a.example.test", "b.example.test", "c.example.test"]
    );
    assert!(unknown.iter().all(|unknown| *unknown == 2), "{unknown:?}");
}

/// Q1b: a cursor holds the adoptions done at its page. Once another adoption is done, or the
/// window was replaced, the next page is refused rather than skipping the new job's items.
#[tokio::test]
async fn a_cursor_is_refused_once_another_adoption_is_done() {
    let run = ready(false, 2).await;
    let jobs = [JobId::generate(), JobId::generate()];
    run.started(&jobs).await;
    run.adoption(jobs[0], "192.0.2.0/24", None).await;
    let items = [
        ("192.0.2.7", "migrate.skip.lease_conflict"),
        ("192.0.2.8", "migrate.skip.lease_conflict"),
    ];
    run.adoption(jobs[1], "198.51.100.0/24", Some(adopted(&items, true)))
        .await;
    let first = run.skipped(Bearer(&run.secret), "?limit=1").await;
    first.assert_status(200);
    let cursor = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let next = format!("?limit=1&cursor={cursor}");
    run.skipped(Bearer(&run.secret), &next)
        .await
        .assert_status(200);

    // The earlier job's adoption is done now: its items lie before the cursor.
    run.adoption(
        jobs[0],
        "192.0.2.0/24",
        Some(adopted(
            &[("192.0.2.1", "migrate.skip.lease_conflict")],
            true,
        )),
    )
    .await;
    let refused = run.skipped(Bearer(&run.secret), &next).await;
    refused.assert_problem(400, "sys.invalid_cursor");

    // Another filter, a run of its own: the cursor is not theirs.
    let other = format!("?limit=1&code=migrate.skip.owned_other&cursor={cursor}");
    run.skipped(Bearer(&run.secret), &other)
        .await
        .assert_problem(400, "sys.invalid_cursor");
    run.skipped(Bearer(&run.secret), "?limit=0")
        .await
        .assert_problem(400, "sys.invalid_query");
}

/// D6: before the window the session is refused `condition`; a person with `migrate.read` reads
/// the run; another run's id answers the session 404, whether it exists or not.
#[tokio::test]
async fn the_skipped_list_is_the_runs_own_after_the_window() {
    let run = ready(false, 2).await;
    let early = run.skipped(Bearer(&run.secret), "").await;
    early.assert_problem(403, "auth.delegation.refused");
    assert_eq!(early.body["params"]["reason"], "condition");
    run.started(&[]).await;
    let empty = run.skipped(Bearer(&run.secret), "").await;
    empty.assert_status(200);
    assert_eq!(
        empty.body,
        json!({ "items": [], "next_cursor": null, "unknown": 0 })
    );
    run.skipped(Cookie(&run.admin), "").await.assert_status(200);
    let path = format!("/migrate/runs/{}/skipped", DelegationId::generate());
    let other = send(
        &run.app,
        from(SCRIPT, "GET", &path, Bearer(&run.secret), None),
    )
    .await;
    other.assert_problem(404, tenko_core::migrate::codes::RUN_NOT_FOUND);
}

// ---------------------------------------------------------------------------------------
// Leases

async fn leases(
    app: &axum::Router,
    credential: Credential<'_>,
    id: TakeoverId,
    query: &str,
) -> Reply {
    let path = format!("/migrate/takeovers/{id}/leases{query}");
    send(app, from(SCRIPT, "GET", &path, credential, None)).await
}

/// L4, L8: a reverted takeover's active leases in address order with Windows' client form,
/// paged with a cursor bound to the takeover, `total` on every page; each answered page is
/// audited as `dhcp.lease.read` before it is answered.
#[tokio::test]
async fn a_reverted_takeovers_leases_are_paged_and_audited() {
    let run = ready(false, 2).await;
    run.started(&[]).await;
    let net = run.net().await;
    let id = run
        .takeover(&net, TakeoverState::Reverted, Some(run.run))
        .await;
    run.lease(&net, "192.0.2.12", BindingState::Active, None)
        .await;
    run.lease(
        &net,
        "192.0.2.10",
        BindingState::Active,
        Some(&[1, 0xaa, 0x0b]),
    )
    .await;
    run.lease(&net, "192.0.2.11", BindingState::Released, None)
        .await;
    run.lease(&net, "192.0.2.13", BindingState::Active, None)
        .await;

    let first = leases(&run.app, Bearer(&run.secret), id, "?limit=2").await;
    first.assert_status(200);
    assert_eq!(first.body["total"], 3);
    let ends = first.body["items"][0]["ends"].clone();
    assert!(
        ends.as_str().is_some_and(|ends| ends.ends_with('Z')),
        "{ends}"
    );
    assert_eq!(
        first.body["items"],
        json!([
            { "addr": "192.0.2.10", "client": "aa-0b", "ends": ends },
            { "addr": "192.0.2.12", "client": "00-00-5e-00-53-01", "ends": ends },
        ])
    );
    let cursor = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let second = leases(
        &run.app,
        Bearer(&run.secret),
        id,
        &format!("?limit=2&cursor={cursor}"),
    )
    .await;
    second.assert_status(200);
    assert_eq!(second.body["total"], 3);
    assert_eq!(second.body["items"][0]["addr"], "192.0.2.13");
    assert_eq!(second.body["next_cursor"], Value::Null);

    let reads = run.audited("dhcp.lease.read").await;
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0].draft.details.context["takeover"], id.to_string());
    assert_eq!(reads[0].draft.details.context["rows"], "2");

    // Another takeover's cursor, a bad limit.
    let other = run.takeover(&net, TakeoverState::Done, None).await;
    let query = format!("?cursor={cursor}");
    leases(&run.app, Cookie(&run.admin), other, &query)
        .await
        .assert_problem(400, "sys.invalid_cursor");
    leases(&run.app, Cookie(&run.admin), id, "?limit=1001")
        .await
        .assert_problem(400, "sys.invalid_query");
}

/// L4 (B3): only the row governing the scope as `reverted`, with the scope switched off, lists
/// leases; else 409 `not_reverted`, nothing listed and nothing audited.
#[tokio::test]
async fn a_takeover_not_reverted_or_a_scope_switched_on_lists_nothing() {
    let run = ready(false, 2).await;
    let net = run.net().await;
    run.lease(&net, "192.0.2.10", BindingState::Active, None)
        .await;
    let refused = |reply: Reply| {
        reply.assert_problem(409, tenko_core::migrate::codes::TAKEOVER_STATE);
        assert_eq!(reply.body["params"]["reason"], "not_reverted");
        assert!(reply.body.get("items").is_none());
    };
    let done = run.takeover(&net, TakeoverState::Done, None).await;
    refused(leases(&run.app, Cookie(&run.admin), done, "").await);
    // A reverted row that a later window's row governs.
    let reverted = run.takeover(&net, TakeoverState::Reverted, None).await;
    leases(&run.app, Cookie(&run.admin), reverted, "")
        .await
        .assert_status(200);
    let later = run.takeover(&net, TakeoverState::Done, None).await;
    refused(leases(&run.app, Cookie(&run.admin), reverted, "").await);
    // The later row reverted too, then the scope switched on.
    let view = run
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let (mut row, _) = (view.get_typed(&TAKEOVERS, &later).expect("read")).expect("the row");
    row.state = TakeoverState::Reverted;
    run.put(|batch| {
        batch.put_typed(&TAKEOVERS, &later, &row).expect("row");
    })
    .await;
    leases(&run.app, Cookie(&run.admin), later, "")
        .await
        .assert_status(200);
    run.enable(net.prefix, true).await;
    refused(leases(&run.app, Cookie(&run.admin), later, "").await);
    // The scope gone.
    run.put(|batch| {
        batch.delete_typed(&SCOPES, &net.prefix);
    })
    .await;
    refused(leases(&run.app, Cookie(&run.admin), later, "").await);
    assert_eq!(run.audited("dhcp.lease.read").await.len(), 2);
}

/// The check and the leases are read in one view: a person switching the scope on and a lease
/// written between two reads of the request never show in a page.
#[tokio::test]
async fn a_write_between_two_reads_of_a_page_never_shows_in_it() {
    let run = ready(false, 2).await;
    let net = run.net().await;
    let id = run.takeover(&net, TakeoverState::Reverted, None).await;
    run.lease(&net, "192.0.2.10", BindingState::Active, None)
        .await;
    let store = Arc::new(Hooked {
        inner: Arc::clone(&run.env.store),
        ..Hooked::default()
    });
    let mut change = enabled_batch(&run.env, net.prefix, true).await;
    let late = lease(&net, "192.0.2.11", BindingState::Active, None);
    change
        .put_typed(&LEASES, &(late.vrf, late.addr), &late)
        .expect("lease");
    *store.change.lock().expect("lock") = Some(change);
    let app = app_over(&run.env, store.clone());
    let page = leases(&app, Cookie(&run.admin), id, "").await;
    page.assert_status(200);
    assert_eq!(page.body["total"], 1, "{}", page.body);
    assert_eq!(page.body["items"][0]["addr"], "192.0.2.10");
}

/// L8: a page whose audit record cannot be stored is not answered: the store's status and
/// code, no items.
#[tokio::test]
async fn a_page_whose_audit_fails_is_refused_with_the_stores_error() {
    let run = ready(false, 2).await;
    let net = run.net().await;
    let id = run.takeover(&net, TakeoverState::Reverted, None).await;
    run.lease(&net, "192.0.2.10", BindingState::Active, None)
        .await;
    let store = Arc::new(Hooked {
        inner: Arc::clone(&run.env.store),
        refuse: Mutex::new(Some(StoreError::NoQuorum)),
        ..Hooked::default()
    });
    let app = app_over(&run.env, store);
    let refused = leases(&app, Cookie(&run.admin), id, "").await;
    refused.assert_problem(503, "sys.store.no_quorum");
    assert!(refused.body.get("items").is_none());
    assert_eq!(run.audited("dhcp.lease.read").await.len(), 0);
    leases(&app, Cookie(&run.admin), id, "")
        .await
        .assert_status(200);
}

/// L6, L7, D5: the session reads its own run's takeover after the window; a takeover of another
/// run, of none, or none at all answers 404 alike; before the window `condition`.
#[tokio::test]
async fn a_session_reads_only_its_own_runs_takeover() {
    let run = ready(false, 2).await;
    let net = run.net().await;
    let own = run
        .takeover(&net, TakeoverState::Reverted, Some(run.run))
        .await;
    let early = leases(&run.app, Bearer(&run.secret), own, "").await;
    early.assert_problem(403, "auth.delegation.refused");
    assert_eq!(early.body["params"]["reason"], "condition");
    run.started(&[]).await;
    leases(&run.app, Bearer(&run.secret), own, "")
        .await
        .assert_status(200);
    let foreign = run
        .takeover(
            &net,
            TakeoverState::Reverted,
            Some(DelegationId::generate()),
        )
        .await;
    let person = run.takeover(&net, TakeoverState::Reverted, None).await;
    for id in [foreign, person, TakeoverId::for_job(JobId::generate())] {
        let reply = leases(&run.app, Bearer(&run.secret), id, "").await;
        reply.assert_problem(404, tenko_core::migrate::codes::TAKEOVER_NOT_FOUND);
    }
}

/// L5: a person without `migrate.read` is refused before anything is read.
#[tokio::test]
async fn a_viewer_reads_no_takeovers_leases() {
    let run = ready(false, 2).await;
    let net = run.net().await;
    let id = run.takeover(&net, TakeoverState::Reverted, None).await;
    let body = json!({ "name": "vera", "password": "739158", "roles": ["viewer"] }).to_string();
    let user = run.person("POST", "/users", Some(&body)).await;
    user.assert_status(201);
    let user: tenko_core::UserId = serde_json::from_value(user.body["id"].clone()).expect("an id");
    run.env.accept_password(user).await;
    let login = json!({ "user_name": "vera", "password": "739158" }).to_string();
    let session = send(
        &run.app,
        from(
            SCRIPT,
            "POST",
            "/auth/login/password",
            Anonymous,
            Some(&login),
        ),
    )
    .await;
    session.assert_status(200);
    let secret = session.session_secret();
    let reply = leases(&run.app, Cookie(&secret), id, "").await;
    reply.assert_problem(403, "auth.forbidden");
    assert_eq!(run.audited("dhcp.lease.read").await.len(), 0);
}
