//! The lease store on the replicated store (WP7.2 content 1 and 5): every lease change is
//! one batch with its client index rows and its history row; the ticket completes only
//! after the commit and after the role's table applied it; rows, index and table agree with
//! the reference store of WP7.0 and with each other whatever order concurrent commits
//! finish in; another client's binding is never overwritten; a slow commit is reported
//! failed at its bound and still reaches the table; a refusing store closes the gate
//! (P3-Q14) and a commit opens it again.

mod lease_support;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lease_support::{
    NODE, addr, change, completions, decided_on, from_now, identity_of, mac, mem_store, rows,
    scope_rows, start,
};
use proptest::prelude::*;
use tenko_core::{
    MirrorId, PrefixId, Principal, Revision, SystemComponent, Timestamp, VrfId,
    dhcp::{Adopted, BindingState, Lease, LeaseEventKind, tables},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    feed::{Change, Delta},
    lease::{
        CommitSettings, ExpiryService, ExpirySettings, LeaseFollower, LeaseIndex, LeaseTable,
        MemLeaseTable, PendingChange, SharedLeases, StoreLeases, WhileRefused,
        batch::{self, held_by_other},
        follow::index_from_data,
        metrics, rebuild_from_view,
    },
    store::{CommitError, LeaseStore, MemLeaseStore, SubmitError, Ticket},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, ReadConsistency, ReadView, ReadViewExt,
    Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    addr: u8,
    client: u32,
    step: u8,
    secs: u64,
}

fn spec() -> impl Strategy<Value = Spec> {
    (0u8..4, 0u32..4, 0u8..4, 0u64..4).prop_map(|(addr, client, step, secs)| Spec {
        addr,
        client,
        step,
        secs,
    })
}

/// The change of a spec at its second after `base`: equal and earlier client times than a
/// row's last change reach the committer, as after a clock step back.
fn change_of(spec: Spec, base: Timestamp, vrf: VrfId, scopes: [PrefixId; 2]) -> PendingChange {
    let cltt = base
        .checked_add(Duration::from_secs(spec.secs))
        .expect("a time");
    let (kind, state, ends) = match spec.step {
        0 => (LeaseEventKind::Granted, BindingState::Active, 3_600),
        1 => (LeaseEventKind::Renewed, BindingState::Active, 7_200),
        2 => (LeaseEventKind::Released, BindingState::Released, 0),
        _ => (LeaseEventKind::Declined, BindingState::Abandoned, 600),
    };
    let ends = cltt.checked_add(Duration::from_secs(ends)).expect("a time");
    change(
        kind,
        vrf,
        scopes[usize::from(spec.addr % 2)],
        addr(10 + spec.addr),
        spec.client,
        state,
        cltt,
        ends,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn changes_one_by_one_give_the_rows_of_the_reference_store(
        specs in prop::collection::vec(spec(), 1..24),
    ) {
        let rt = runtime();
        rt.block_on(async {
            let store = mem_store();
            let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
            let reference = MemLeaseStore::with_capacity(NODE, 1);
            let vrf = VrfId::generate();
            let scopes = [PrefixId::generate(), PrefixId::generate()];
            let fence = scope_rows(store.as_ref(), &scopes).await;
            let base = Timestamp::now();
            for (i, spec) in specs.iter().enumerate() {
                let pending = decided_on(change_of(*spec, base, vrf, scopes), fence);
                let held = reference.leases().get(&(vrf, pending.addr)).cloned();
                let expect_ok = !held_by_other(&pending, held.as_ref(), Timestamp::now());
                prop_assert_eq!(leases_store.submit(&pending, Ticket(i as u64)), Ok(()));
                let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
                prop_assert_eq!(done.len(), 1);
                prop_assert_eq!(done[0].ticket, Ticket(i as u64));
                prop_assert_eq!(done[0].outcome.is_ok(), expect_ok, "{:?}", &done[0]);
                if let Ok(revision) = done[0].outcome {
                    // The completion comes after the table applied the commit.
                    let table = leases.read();
                    prop_assert!(table.revision() >= revision);
                    prop_assert_eq!(table.row_revision(vrf, pending.addr), Some(revision));
                    drop(table);
                    reference.submit(&pending, Ticket(i as u64)).expect("queued");
                    reference.commit();
                }
            }
            stop.cancel();
            task.await.expect("the committer");
            let found = rows(store.as_ref()).await;
            prop_assert_eq!(&found.leases, &reference.leases());
            prop_assert_eq!(&found.index, &reference.client_index());
            let mut expected_history = reference.history();
            expected_history.sort_by_key(|event| (event.at, event.vrf, event.addr));
            // The lean rows name the lease row they wrote (ADR 0031); the reference store has none.
            let mut found_history = found.history.clone();
            for event in &mut found_history {
                prop_assert!(event.revision.is_some());
                event.revision = None;
            }
            prop_assert_eq!(&found_history, &expected_history);
            let table = leases.read();
            prop_assert_eq!(&table.sorted_rows(), &found.leases);
            prop_assert_eq!(&table.client_index(), &found.index);
            Ok(())
        })?;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_keeps_rows_index_and_table_equal() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let vrf = VrfId::generate();
    let scopes = [PrefixId::generate(), PrefixId::generate()];
    let fence = scope_rows(store.as_ref(), &scopes).await;
    let base = Timestamp::now();
    let total = 400usize;
    for i in 0..400u64 {
        let spec = Spec {
            addr: u8::try_from(i * 7 % 16).expect("small"),
            client: u32::try_from(i * 5 % 24).expect("small"),
            step: u8::try_from(i % 3).expect("small"),
            secs: i,
        };
        let pending = decided_on(change_of(spec, base, vrf, scopes), fence);
        leases_store
            .submit(&pending, Ticket(i))
            .expect("the queue has room");
    }
    let done = completions(&leases_store, total, Duration::from_secs(30)).await;
    assert_eq!(done.len(), total);
    let tickets: BTreeSet<Ticket> = done.iter().map(|completion| completion.ticket).collect();
    assert_eq!(tickets.len(), total, "every ticket completes once");
    let committed = done.iter().filter(|c| c.outcome.is_ok()).count();
    assert!(committed > 0);
    let highest = done
        .iter()
        .filter_map(|c| c.outcome.as_ref().ok().copied())
        .max()
        .expect("a commit");
    assert!(leases.revision() >= highest);
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let table = leases.read();
    assert_eq!(table.sorted_rows(), found.leases);
    assert_eq!(table.client_index(), found.index);
    // The stored index is the one the rows imply (each client's lease in a scope).
    let reference = MemLeaseTable::from_rows(found.leases.values().cloned());
    for ((scope, identity), target) in &found.index {
        let lease = reference
            .by_client(*scope, identity)
            .expect("an indexed client");
        assert_eq!((lease.vrf, lease.addr), (target.vrf, target.addr));
    }
    for lease in found.leases.values() {
        assert!(
            found
                .index
                .contains_key(&(lease.scope, lease.client.identity()))
        );
    }
    // One history row per commit, and an expired one per row a commit ended.
    let ended = found
        .history
        .iter()
        .filter(|event| event.kind == LeaseEventKind::Expired)
        .count();
    assert_eq!(found.history.len() - ended, committed);
    assert_eq!(leases_store.stats().committed, committed as u64);
}

#[tokio::test]
async fn another_clients_binding_is_never_taken() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let vrf = VrfId::generate();
    let scope = PrefixId::generate();
    let now = Timestamp::now();
    let first = change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        addr(50),
        1,
        BindingState::Active,
        now,
        from_now(3_600),
    );
    let second = change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        addr(50),
        2,
        BindingState::Active,
        from_now(1),
        from_now(3_600),
    );
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let (first, second) = (decided_on(first, fence), decided_on(second, fence));
    leases_store.submit(&first, Ticket(1)).expect("queued");
    leases_store.submit(&second, Ticket(2)).expect("queued");
    let done = completions(&leases_store, 2, Duration::from_secs(10)).await;
    let outcome = |ticket| {
        done.iter()
            .find(|completion| completion.ticket == Ticket(ticket))
            .map(|completion| completion.outcome.clone())
            .expect("a completion")
    };
    assert!(outcome(1).is_ok());
    assert!(matches!(outcome(2), Err(CommitError::Refused(_))));
    assert_eq!(leases_store.stats().held_by_other, 1);
    let held = leases.read().lease(vrf, addr(50)).expect("a row");
    assert_eq!(held.client.identity(), identity_of(1));
    // An operator's reclaim may take it.
    let mut reclaim = second.clone();
    reclaim.kind = LeaseEventKind::Reclaimed;
    reclaim.state = BindingState::Reset;
    reclaim.cltt = from_now(2);
    leases_store.submit(&reclaim, Ticket(3)).expect("queued");
    let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
    assert!(done[0].outcome.is_ok());
    stop.cancel();
    task.await.expect("the committer");
}

#[tokio::test]
async fn a_full_queue_answers_full() {
    let leases = SharedLeases::new(LeaseIndex::new());
    let settings = CommitSettings {
        queue: 2,
        ..CommitSettings::default()
    };
    // No committer runs: the queue fills.
    let (leases_store, _committer) = StoreLeases::new(mem_store(), leases, NODE, settings);
    let pending = change(
        LeaseEventKind::Granted,
        VrfId::generate(),
        PrefixId::generate(),
        addr(9),
        1,
        BindingState::Active,
        Timestamp::now(),
        from_now(60),
    );
    assert_eq!(leases_store.submit(&pending, Ticket(1)), Ok(()));
    assert_eq!(leases_store.submit(&pending, Ticket(2)), Ok(()));
    assert_eq!(
        leases_store.submit(&pending, Ticket(3)),
        Err(SubmitError::Full)
    );
    assert_eq!(leases_store.queued(), 2);
}

/// A store whose writes wait, or are refused while a flag is set.
struct TestStore {
    inner: Arc<dyn Store>,
    delay: Duration,
    refuse: AtomicBool,
}

#[async_trait::async_trait]
impl Store for TestStore {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(StoreError::NoQuorum);
        }
        tokio::time::sleep(self.delay).await;
        self.inner.propose(batch).await
    }
    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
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

#[tokio::test]
async fn a_slow_commit_is_reported_at_its_bound_and_still_reaches_the_table() {
    let store = Arc::new(TestStore {
        inner: mem_store(),
        delay: Duration::from_millis(400),
        refuse: AtomicBool::new(false),
    });
    let settings = CommitSettings {
        commit_wait: Duration::from_millis(50),
        ..CommitSettings::default()
    };
    let (leases_store, leases, stop, task) = start(store.clone(), settings);
    let scope = PrefixId::generate();
    let fence = scope_rows(store.inner.as_ref(), &[scope]).await;
    let pending = decided_on(
        change(
            LeaseEventKind::Granted,
            VrfId::generate(),
            scope,
            addr(20),
            3,
            BindingState::Active,
            Timestamp::now(),
            from_now(600),
        ),
        fence,
    );
    leases_store.submit(&pending, Ticket(7)).expect("queued");
    let done = completions(&leases_store, 1, Duration::from_secs(5)).await;
    assert_eq!(done.len(), 1);
    assert!(
        matches!(&done[0].outcome, Err(CommitError::Refused(text)) if text.contains("did not commit within"))
    );
    assert_eq!(leases_store.stats().timed_out, 1);
    // The commit lands later; the table takes it, and no second completion comes.
    assert!(leases.wait_for(fence.next(), Duration::from_secs(5)).await);
    assert!(leases.read().get(pending.vrf, pending.addr).is_some());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut more = Vec::new();
    leases_store.completions(&mut more);
    assert_eq!(more.len(), 0, "no second completion");
    stop.cancel();
    task.await.expect("the committer");
    assert_eq!(rows(store.as_ref()).await.leases.len(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
async fn a_refusing_store_closes_the_gate_until_a_commit() {
    let store = Arc::new(TestStore {
        inner: mem_store(),
        delay: Duration::ZERO,
        refuse: AtomicBool::new(false),
    });
    let settings = CommitSettings {
        retry_after: Duration::from_millis(200),
        ..CommitSettings::default()
    };
    let (leases_store, leases, stop, task) = start(store.clone(), settings);
    let vrf = VrfId::generate();
    let scope = PrefixId::generate();
    let fence = scope_rows(store.inner.as_ref(), &[scope]).await;
    let granted = decided_on(
        change(
            LeaseEventKind::Granted,
            vrf,
            scope,
            addr(30),
            4,
            BindingState::Active,
            Timestamp::now(),
            from_now(3_600),
        ),
        fence,
    );
    leases_store.submit(&granted, Ticket(1)).expect("queued");
    assert!(
        completions(&leases_store, 1, Duration::from_secs(5)).await[0]
            .outcome
            .is_ok()
    );
    let before: Lease = leases.read().lease(vrf, addr(30)).expect("the row");
    assert!(leases_store.gate().finding().is_none());

    // The store refuses: the renewal's commit fails, and the gate closes.
    store.refuse.store(true, Ordering::SeqCst);
    let refused_before = metrics::STORE_REFUSED.get();
    let dropped_before = metrics::DROPPED.get(metrics::DropReason::StoreRefused as u16);
    let mut renewal = granted.clone();
    renewal.kind = LeaseEventKind::Renewed;
    renewal.cltt = from_now(1);
    renewal.ends = from_now(7_200);
    leases_store.submit(&renewal, Ticket(2)).expect("queued");
    let done = completions(&leases_store, 1, Duration::from_secs(5)).await;
    assert!(matches!(done[0].outcome, Err(CommitError::Refused(_))));
    assert!(!leases_store.accepting());
    assert_eq!(
        leases_store.submit(&renewal, Ticket(3)),
        Err(SubmitError::Refused)
    );
    let finding = leases_store
        .gate()
        .finding()
        .expect("the finding is raised");
    assert_eq!(finding.code, "dhcp.role.store_refused");
    assert!(metrics::STORE_REFUSED.get() > refused_before);

    // The renewal is answered for the time the lease has left; a new client is dropped.
    {
        let table = leases.read();
        let verdict = leases_store
            .gate()
            .decide(&*table, &renewal, Timestamp::now());
        assert!(
            matches!(verdict, WhileRefused::Remaining { secs } if (3_500..=3_600).contains(&secs))
        );
        let newcomer = change(
            LeaseEventKind::Granted,
            vrf,
            scope,
            addr(31),
            5,
            BindingState::Active,
            Timestamp::now(),
            from_now(3_600),
        );
        assert_eq!(
            leases_store
                .gate()
                .decide(&*table, &newcomer, Timestamp::now()),
            WhileRefused::Drop
        );
    }
    assert!(metrics::DROPPED.get(metrics::DropReason::StoreRefused as u16) > dropped_before);
    let finding = leases_store.gate().finding().expect("still raised");
    assert_eq!((finding.answered, finding.dropped), (1, 1));
    // Nothing was written for the renewal.
    assert_eq!(leases.read().lease(vrf, addr(30)), Some(before.clone()));
    assert_eq!(
        rows(store.as_ref()).await.leases.get(&(vrf, addr(30))),
        Some(&before)
    );

    // The store heals: after the interval a trial goes through and clears the finding.
    store.refuse.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(leases_store.accepting());
    leases_store.submit(&renewal, Ticket(4)).expect("queued");
    assert!(
        completions(&leases_store, 1, Duration::from_secs(5)).await[0]
            .outcome
            .is_ok()
    );
    assert!(leases_store.gate().finding().is_none());
    assert_eq!(
        leases.read().get(vrf, addr(30)).map(|lease| lease.ends),
        Some(renewal.ends)
    );
    stop.cancel();
    task.await.expect("the committer");
}

#[tokio::test]
async fn stopping_fails_what_is_still_queued() {
    let leases = SharedLeases::new(LeaseIndex::new());
    let (leases_store, committer) =
        StoreLeases::new(mem_store(), leases, NODE, CommitSettings::default());
    let pending = change(
        LeaseEventKind::Granted,
        VrfId::generate(),
        PrefixId::generate(),
        addr(40),
        6,
        BindingState::Active,
        Timestamp::now(),
        from_now(60),
    );
    leases_store.submit(&pending, Ticket(1)).expect("queued");
    let stop = tokio_util::sync::CancellationToken::new();
    stop.cancel();
    committer.run(stop).await;
    let mut done = Vec::new();
    leases_store.completions(&mut done);
    assert_eq!(done.len(), 1);
    assert!(done[0].outcome.is_err());
}

// WP14.2: a takeover's adopted row at the committer.

/// A bound row of client `k` at 192.0.2.60 with a host name and the identity a takeover
/// guesses (option 61 of type 1 with the MAC address), adopted with `guessed` when given.
fn adopted_row(vrf: VrfId, scope: PrefixId, k: u32, adopted: Option<bool>) -> Lease {
    let granted = change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        addr(60),
        k,
        BindingState::Active,
        Timestamp::now(),
        from_now(3_600),
    );
    let mut lease = granted.to_lease(NODE, None);
    lease.client.client_id = Some(HexBytes([&[1][..], &lease_support::mac(k)].concat()));
    lease.hostname = Some("printer".to_owned());
    lease.adopted = adopted.map(|guessed| Adopted {
        mirror: MirrorId::generate(),
        sequence: 7,
        guessed,
    });
    lease
}

/// Client `k`'s renewal of 192.0.2.60; an even `k` below 256 sends no option 61, another
/// form of the row's Windows key.
fn renewal(vrf: VrfId, scope: PrefixId, k: u32) -> PendingChange {
    change(
        LeaseEventKind::Renewed,
        vrf,
        scope,
        addr(60),
        k,
        BindingState::Active,
        from_now(1),
        from_now(7_200),
    )
}

/// Commits `change` on a committer whose table holds `held`: its outcome, the row after and
/// the count of refusals for another client's row.
async fn commit_over(
    held: Lease,
    change: &PendingChange,
) -> (Result<Revision, CommitError>, Lease, u64) {
    let store = mem_store();
    let fence = scope_rows(store.as_ref(), &[change.scope]).await;
    let (leases_store, leases, stop, task) = start(store, CommitSettings::default());
    let (vrf, at) = (held.vrf, held.addr);
    leases.apply_at(held, Revision(1));
    leases_store
        .submit(&decided_on(change.clone(), fence), Ticket(1))
        .expect("queued");
    let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
    let row = leases.read().lease(vrf, at).expect("a row");
    stop.cancel();
    task.await.expect("the committer");
    (
        done[0].outcome.clone(),
        row,
        leases_store.stats().held_by_other,
    )
}

#[tokio::test]
async fn another_form_renews_an_adopted_row_and_keeps_its_identity_and_mark() {
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let held = adopted_row(vrf, scope, 2, Some(true));
    let (outcome, row, _) = commit_over(held.clone(), &renewal(vrf, scope, 2)).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        row.client, held.client,
        "the stored identity, byte for byte"
    );
    assert_eq!(
        row.adopted, held.adopted,
        "the mark stays while the client holds it"
    );
    assert_eq!(
        row.hostname.as_deref(),
        Some("printer"),
        "the same client's names"
    );
}

#[tokio::test]
async fn another_form_of_a_row_that_lost_its_mark_before_the_commit_is_refused() {
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let held = adopted_row(vrf, scope, 2, None);
    let (outcome, row, refused) = commit_over(held.clone(), &renewal(vrf, scope, 2)).await;
    assert!(
        matches!(outcome, Err(CommitError::Refused(_))),
        "{outcome:?}"
    );
    assert_eq!(refused, 1);
    assert_eq!(row, held);
}

#[tokio::test]
async fn after_a_release_another_form_is_another_client_and_carries_nothing_over() {
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let mut released = adopted_row(vrf, scope, 2, Some(true));
    released.state = BindingState::Released;
    released.fqdn = Some("printer.example.com".to_owned());
    let (outcome, row, _) = commit_over(released, &renewal(vrf, scope, 2)).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(row.client.identity(), identity_of(2));
    assert_eq!((row.hostname, row.fqdn, row.adopted), (None, None, None));
}

/// Two changes of one address stamped at one instant, and one stamped before the row's
/// client time (a backward step): each keeps its own history row in the store, one
/// nanosecond after the row it replaced, with the end the client was told.
#[tokio::test]
async fn changes_at_or_before_the_rows_client_time_keep_every_history_row() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let now = Timestamp::now();
    let before = Timestamp::from_unix_nanos(now.unix_nanos() - 1_000_000_000).expect("a time");
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let steps = [
        (LeaseEventKind::Granted, now, from_now(3_600)),
        (LeaseEventKind::Renewed, now, from_now(7_200)),
        (LeaseEventKind::Renewed, before, from_now(10_800)),
    ];
    for (ticket, (kind, cltt, ends)) in (1..).zip(steps) {
        let pending = change(
            kind,
            vrf,
            scope,
            addr(40),
            1,
            BindingState::Active,
            cltt,
            ends,
        );
        leases_store
            .submit(&decided_on(pending, fence), Ticket(ticket))
            .expect("queued");
        let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
        assert!(done[0].outcome.is_ok(), "{:?}", done[0]);
    }
    leases_store.derived().flush().await;
    let nanos = |n: i128| Timestamp::from_unix_nanos(now.unix_nanos() + n).expect("a time");
    let found = rows(store.as_ref()).await;
    let history: Vec<_> = found
        .history
        .iter()
        .map(|event| (event.at, event.kind, event.ends))
        .collect();
    assert_eq!(
        history,
        steps
            .iter()
            .zip(0..)
            .map(|((kind, _, ends), step)| (nanos(step), *kind, *ends))
            .collect::<Vec<_>>()
    );
    assert_eq!(found.leases[&(vrf, addr(40))].cltt, nanos(2));
    assert_eq!(
        leases.read().lease(vrf, addr(40)).expect("the row").cltt,
        nanos(2)
    );
    stop.cancel();
    task.await.expect("the committer");
}

/// A grant of client `k` at `addr`, `secs` after `base`, for an hour.
fn grant_at(
    vrf: VrfId,
    scope: PrefixId,
    k: u32,
    last: u8,
    base: Timestamp,
    secs: u64,
) -> PendingChange {
    let cltt = base.checked_add(Duration::from_secs(secs)).expect("a time");
    let ends = cltt
        .checked_add(Duration::from_secs(3_600))
        .expect("a time");
    change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        addr(last),
        k,
        BindingState::Active,
        cltt,
        ends,
    )
}

/// The active rows of the client of `identity` in `scope`, by address.
fn active_rows(
    rows: &BTreeMap<(VrfId, Ipv4Addr), Lease>,
    scope: PrefixId,
    identity: &[u8],
) -> Vec<Ipv4Addr> {
    rows.values()
        .filter(|lease| {
            lease.scope == scope
                && lease.client.identity() == identity
                && lease.state == BindingState::Active
        })
        .map(|lease| lease.addr)
        .collect()
}

/// One bound row per client in a scope: a client given another address (its renewal was
/// refused with a NAK, or its last commit timed out) has its old row ended in the same
/// commit as the new grant, as the expiry service ends a row (its client time kept, so the
/// index points at the new row), with an expired history row of its own. Another identity form of the same MAC
/// address, and a change that leaves the client without an active row, end nothing.
#[tokio::test]
async fn a_client_given_another_address_keeps_one_bound_row() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    // Client 1 at .60, then at .61; client 2's two forms (no option 61, then option 61 of
    // type 1 with its MAC address) at .62 and .63; client 4 active at .64, then a release
    // at .65.
    let os_form = |mut pending: PendingChange| {
        pending.client_id =
            Some(tenko_dhcp::lease::InlineBytes::new(&[[1].as_slice(), &mac(2)].concat()).0);
        pending
    };
    let mut released = grant_at(vrf, scope, 4, 65, base, 5);
    released.kind = LeaseEventKind::Released;
    released.state = BindingState::Released;
    let changes = [
        grant_at(vrf, scope, 1, 60, base, 0),
        grant_at(vrf, scope, 1, 61, base, 1),
        grant_at(vrf, scope, 2, 62, base, 2),
        os_form(grant_at(vrf, scope, 2, 63, base, 3)),
        grant_at(vrf, scope, 4, 64, base, 4),
        released,
    ];
    for (ticket, pending) in (1..).zip(&changes) {
        leases_store
            .submit(&decided_on(pending.clone(), fence), Ticket(ticket))
            .expect("queued");
        let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
        assert!(done[0].outcome.is_ok(), "{:?}", done[0]);
    }
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");
    let found = rows(store.as_ref()).await;

    let old = &found.leases[&(vrf, addr(60))];
    let moved_at = changes[1].cltt;
    assert_eq!(old.state, BindingState::Expired);
    assert_eq!(
        (old.cltt, old.ends),
        (changes[0].cltt, moved_at),
        "its client time kept"
    );
    assert_eq!(
        found.revisions[&(vrf, addr(60))],
        found.revisions[&(vrf, addr(61))],
        "ended in the commit of the new grant"
    );
    assert_eq!(
        active_rows(&found.leases, scope, &identity_of(1)),
        vec![addr(61)]
    );
    let index = |identity: Vec<u8>| found.index.get(&(scope, identity)).map(|entry| entry.addr);
    assert_eq!(index(identity_of(1)), Some(addr(61)));
    let expired: Vec<_> = found
        .history
        .iter()
        .filter(|event| event.kind == LeaseEventKind::Expired)
        .map(|event| {
            (
                event.addr,
                event.at,
                event.ends,
                event.client.identity(),
                event.revision,
            )
        })
        .collect();
    assert_eq!(
        expired,
        vec![(
            addr(60),
            moved_at,
            moved_at,
            identity_of(1),
            Some(found.revisions[&(vrf, addr(61))])
        )],
        "one expired event, at the new grant's client time"
    );

    // Another identity form of client 2's MAC address is another client: both rows stay.
    let forms = [
        &found.leases[&(vrf, addr(62))],
        &found.leases[&(vrf, addr(63))],
    ];
    assert!(
        forms
            .iter()
            .all(|lease| lease.state == BindingState::Active)
    );
    assert_ne!(forms[0].client.identity(), forms[1].client.identity());
    // A release ends nothing else.
    assert_eq!(found.leases[&(vrf, addr(64))].state, BindingState::Active);

    // The table holds the same rows, its index points at the new row, and the MAC address
    // counts one active binding.
    let table = leases.read();
    assert_eq!(table.sorted_rows(), found.leases);
    assert_eq!(table.client_index(), found.index);
    let own = table
        .by_client(scope, &identity_of(1))
        .expect("the client's row");
    assert_eq!((own.addr, own.state), (addr(61), BindingState::Active));
    assert_eq!(table.mac_bindings(scope, mac(1)), 1);
    assert_eq!(
        table.mac_bindings(scope, mac(2)),
        2,
        "two forms, two clients"
    );
}

/// A grant whose commit outlasts the wait is reported failed without an ACK and still lands;
/// the client's next grant at another address, built after it landed, ends it.
#[tokio::test]
async fn a_late_commit_and_the_retry_at_another_address_leave_one_bound_row() {
    let store = Arc::new(TestStore {
        inner: mem_store(),
        delay: Duration::from_millis(300),
        refuse: AtomicBool::new(false),
    });
    let settings = CommitSettings {
        // test-lint: allow deadline a commit slower than this wait is the case under test
        commit_wait: Duration::from_millis(50),
        ..CommitSettings::default()
    };
    let (leases_store, leases, stop, task) = start(store.clone(), settings);
    let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.inner.as_ref(), &[scope]).await;
    let first = decided_on(grant_at(vrf, scope, 5, 70, base, 0), fence);
    let retry = decided_on(grant_at(vrf, scope, 5, 71, base, 1), fence);
    leases_store.submit(&first, Ticket(1)).expect("queued");
    leases_store.submit(&retry, Ticket(2)).expect("queued");
    let done = completions(&leases_store, 2, Duration::from_secs(30)).await;
    assert!(
        done.iter().all(|completion| completion.outcome.is_err()),
        "{done:?}"
    );
    assert!(
        leases
            .wait_for(Revision(fence.get() + 2), Duration::from_secs(30))
            .await
    );
    stop.cancel();
    task.await.expect("the committer");
    let found = rows(store.as_ref()).await;
    assert_eq!(found.leases[&(vrf, addr(70))].state, BindingState::Expired);
    assert_eq!(
        active_rows(&found.leases, scope, &identity_of(5)),
        vec![addr(71)]
    );
    let table = leases.read();
    assert_eq!(table.sorted_rows(), found.leases);
    assert_eq!(
        table.by_client(scope, &identity_of(5)).map(|own| own.addr),
        Some(addr(71))
    );
}

/// Commits `changes`, decided on the scope row stored at `fence`, one by one through
/// `store` and waits for each.
async fn commit_each(store: &StoreLeases, fence: Revision, changes: &[PendingChange]) {
    for (ticket, pending) in (1..).zip(changes) {
        store
            .submit(&decided_on(pending.clone(), fence), Ticket(ticket))
            .expect("queued");
        let done = completions(store, 1, Duration::from_secs(10)).await;
        assert!(done[0].outcome.is_ok(), "{:?}", done[0]);
    }
}

/// The history of `at` in the store, in key order: (time, kind, client identity).
fn history_at(
    found: &lease_support::Rows,
    at: Ipv4Addr,
) -> Vec<(Timestamp, LeaseEventKind, Vec<u8>)> {
    found
        .history
        .iter()
        .filter(|event| event.addr == at)
        .map(|event| (event.at, event.kind, event.client.identity()))
        .collect()
}

/// A row ended by a client's move stamped before it (its expired event one nanosecond
/// after its client time) and then taken by another client stamped before it too (the
/// clock still behind): the new holder's history row comes after the expired one and
/// replaces nothing in the real store.
#[tokio::test]
async fn a_row_ended_by_a_move_keeps_its_expired_event_when_another_client_takes_it() {
    let store = mem_store();
    let (leases_store, _leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let changes = [
        grant_at(vrf, scope, 1, 70, base, 10),
        grant_at(vrf, scope, 1, 71, base, 0),
        grant_at(vrf, scope, 2, 70, base, 5),
    ];
    commit_each(&leases_store, fence, &changes).await;
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let c = changes[0].cltt;
    let after = |n: u64| c.checked_add(Duration::from_nanos(n)).expect("a time");
    assert_eq!(
        history_at(&found, addr(70)),
        [
            (c, LeaseEventKind::Granted, identity_of(1)),
            (after(1), LeaseEventKind::Expired, identity_of(1)),
            (after(2), LeaseEventKind::Granted, identity_of(2)),
        ]
    );
    // The new row keeps its own client time.
    assert_eq!(found.leases[&(vrf, addr(71))].cltt, changes[1].cltt);
}

/// The same for a row the expiry sweep ended: it ends, and its expired event is, at the end
/// the client was told; a client stamped at that end takes the next key.
#[tokio::test]
async fn a_row_the_sweep_ended_keeps_its_expired_event_when_another_client_takes_it() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let granted_at = Timestamp::now()
        .checked_sub(Duration::from_secs(7_200))
        .expect("a time");
    commit_each(
        &leases_store,
        fence,
        &[grant_at(vrf, scope, 1, 72, granted_at, 0)],
    )
    .await;
    let swept = Timestamp::now();
    let service = ExpiryService::new(Arc::clone(&store), NODE, ExpirySettings::default())
        .with_table(leases.clone());
    let round = service.round(0, swept).await.expect("a round");
    assert_eq!(round.expired, 1);
    let told = granted_at
        .checked_add(Duration::from_secs(3_600))
        .expect("a time");
    commit_each(
        &leases_store,
        fence,
        &[grant_at(vrf, scope, 2, 72, told, 0)],
    )
    .await;
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    assert_eq!(
        history_at(&found, addr(72)),
        [
            (granted_at, LeaseEventKind::Granted, identity_of(1)),
            (told, LeaseEventKind::Expired, identity_of(1)),
            (
                told.checked_add(Duration::from_nanos(1)).expect("a time"),
                LeaseEventKind::Granted,
                identity_of(2)
            ),
        ]
    );
}

/// A client moved after its old lease's end, before the sweep reached it: the old row ends
/// at the end the client was told, not later, and its expired event at that end.
#[tokio::test]
async fn a_move_after_the_old_leases_end_keeps_that_end() {
    let store = mem_store();
    let (leases_store, _leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    // The old lease ends an hour after `base`; the move comes two hours after it.
    let changes = [
        grant_at(vrf, scope, 1, 73, base, 0),
        grant_at(vrf, scope, 1, 74, base, 7_200),
    ];
    commit_each(&leases_store, fence, &changes).await;
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let old = &found.leases[&(vrf, addr(73))];
    assert_eq!(
        (old.state, old.ends),
        (BindingState::Expired, changes[0].ends)
    );
    assert_eq!(
        history_at(&found, addr(73))[1],
        (changes[0].ends, LeaseEventKind::Expired, identity_of(1))
    );
}

/// One step of the property below: a change by a client at an address, an expiry round at
/// the wall clock plus `offset` seconds, a step of the wall clock, an operator's release of
/// an address, or a restart that rebuilds the committer's table from an image.
#[derive(Debug, Clone, Copy)]
enum Step {
    Change { client: u32, last: u8, kind: u8 },
    Sweep { offset: i64 },
    Clock { secs: i64 },
    Reclaim { last: u8 },
    Restart { loaded: Loaded },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (0u32..2, 0u8..3, 0u8..4).prop_map(|(client, last, kind)| Step::Change { client, last, kind }),
        2 => (-1_200i64..1_200).prop_map(|offset| Step::Sweep { offset }),
        // Standing still, small steps, and steps back by more than the lease time.
        2 => prop::sample::select(vec![0i64, 30, 700, -30, -700, -4_000]).prop_map(|secs| Step::Clock { secs }),
        1 => (0u8..3).prop_map(|last| Step::Reclaim { last }),
        1 => prop::sample::select(vec![Loaded::Image, Loaded::Delta]).prop_map(|loaded| Step::Restart { loaded }),
    ]
}

/// An operator's release of the row at `at` as the role writes it, when the row is bound
/// at `now`; the committer's table takes the row as the role's table does.
async fn reclaim(store: &dyn Store, leases: &SharedLeases, at: (VrfId, Ipv4Addr), now: Timestamp) {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let Some((held, revision)) = view.get_typed(&tables::LEASES, &at).expect("a row") else {
        return;
    };
    if !held.is_bound(now) {
        return;
    }
    let (row, event) = batch::reclaim(&held, NODE, now);
    let mut write = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    write.expect_typed(&tables::LEASES, &at, Some(revision));
    write
        .put_typed(&tables::LEASES, &at, &row)
        .expect("encodes");
    batch::put_history(&mut write, &event, None).expect("encodes");
    let committed = store.propose(write).await.expect("released");
    leases.apply_at(row, committed.revision);
}

/// How a committer's table came to hold the stored rows: a start (or an image reset)
/// builds it from an image, every row at the image's revision; a promoted follower took
/// them from one delta, every row at the delta's end. Neither is the revision that wrote
/// the row.
#[derive(Debug, Clone, Copy)]
enum Loaded {
    Image,
    Delta,
}

/// Replaces the table of `leases` with the stored rows as `loaded` brings them.
async fn reload(store: &dyn Store, leases: &SharedLeases, loaded: Loaded) {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let image = tenko_dhcp::config::load::data(view.as_ref(), true).expect("an image");
    match loaded {
        Loaded::Image => *leases.write() = index_from_data(&image),
        // A store with nothing written has no delta to follow.
        Loaded::Delta if image.revision == Revision::ZERO => *leases.write() = LeaseIndex::new(),
        Loaded::Delta => {
            *leases.write() = LeaseIndex::new();
            let changes = image
                .leases
                .iter()
                .map(|(key, lease)| Change::Lease(*key, Some(lease.clone())))
                .collect();
            LeaseFollower::new(leases.clone())
                .apply(&Delta {
                    from: Revision::ZERO,
                    to: image.revision,
                    changes,
                })
                .expect("the delta follows");
        }
    }
    leases.changed();
}

fn shifted(time: Timestamp, secs: i64) -> Timestamp {
    let by = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        time.checked_add(by)
    } else {
        time.checked_sub(by)
    }
    .expect("a time")
}

/// The lease time of the property's changes.
const LEASE: u64 = 600;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Every writer (grant, renewal, a move, release, decline, an operator's release, the
    /// expiry sweep at any time, another client taking an ended address) under a wall clock
    /// that stands still, steps forward and steps back, and restarts that rebuild the
    /// committer's table from an image, through the production committer and store. After
    /// each step: (i) each address has one history row per write of its row, (ii) its
    /// history keys are in the order of the writes, (iii) a client holds at most one active
    /// row in the scope, the table's index and a rebuild from the rows name the same row
    /// (whether the client has an active row or not), and the stored index names the active
    /// one, (iv) a bound row's end is the end
    /// last told at its address and an ended row's end is not later.
    #[test]
    fn every_writer_keeps_history_order_one_active_row_and_the_told_end(
        steps in prop::collection::vec(step(), 1..18),
    ) {
        let rt = runtime();
        rt.block_on(async {
            let store = mem_store();
            let (leases_store, leases, stop, task) =
                start(Arc::clone(&store), CommitSettings::default());
            let sweeper = ExpiryService::new(Arc::clone(&store), NODE, ExpirySettings::default())
                .with_table(leases.clone());
            let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
            let fence = scope_rows(store.as_ref(), &[scope]).await;
            let mut wall = Timestamp::now();
            let mut writes: BTreeMap<Ipv4Addr, (Option<Revision>, usize)> = BTreeMap::new();
            let mut told: BTreeMap<Ipv4Addr, Timestamp> = BTreeMap::new();
            for (ticket, step) in (0..).zip(&steps) {
                match *step {
                    Step::Change { client, last, kind } => {
                        let (kind, state, secs) = match kind {
                            0 => (LeaseEventKind::Granted, BindingState::Active, LEASE),
                            1 => (LeaseEventKind::Renewed, BindingState::Active, LEASE),
                            2 => (LeaseEventKind::Released, BindingState::Released, 0),
                            _ => (LeaseEventKind::Declined, BindingState::Abandoned, LEASE),
                        };
                        let ends = shifted(wall, i64::try_from(secs).expect("small"));
                        let pending = decided_on(change(kind, vrf, scope, addr(20 + last), client, state, wall, ends), fence);
                        let view = store.read(ReadConsistency::Local).await.expect("a view");
                        let previous = view.get_typed(&tables::LEASES, &(vrf, pending.addr)).expect("a row").map(|(row, _)| row);
                        drop(view);
                        // The table is current in this sequence: another client's binding
                        // or abandoned address is the only refusal.
                        let held = held_by_other(&pending, previous.as_ref(), Timestamp::now());
                        leases_store.submit(&pending, Ticket(ticket)).expect("queued");
                        let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
                        prop_assert_eq!(done.len(), 1);
                        prop_assert_eq!(done[0].outcome.is_ok(), !held, "{:?} over {:?}", done[0], previous);
                        // The end told to the client, or a declined address's hold.
                        if done[0].outcome.is_ok() && state != BindingState::Released {
                            told.insert(pending.addr, ends);
                        }
                    }
                    Step::Sweep { offset } => {
                        sweeper.round(0, shifted(wall, offset)).await.expect("a round");
                    }
                    Step::Clock { secs } => wall = shifted(wall, secs),
                    Step::Reclaim { last } => {
                        reclaim(store.as_ref(), &leases, (vrf, addr(20 + last)), wall).await;
                    }
                    Step::Restart { loaded } => reload(store.as_ref(), &leases, loaded).await,
                }
                leases_store.derived().flush().await;
                let found = rows(store.as_ref()).await;

                for (at, revision) in &found.revisions {
                    let entry = writes.entry(at.1).or_insert((None, 0));
                    if entry.0 != Some(*revision) {
                        *entry = (Some(*revision), entry.1 + 1);
                    }
                }
                for (at, (_, count)) in &writes {
                    // (i) and (ii): the history rows of an address, in key order, are its
                    // writes in order.
                    let revisions: Vec<Revision> = found
                        .history
                        .iter()
                        .filter(|event| event.addr == *at)
                        .map(|event| event.revision.expect("a revision"))
                        .collect();
                    prop_assert_eq!(revisions.len(), *count, "history of {} after {:?}", at, step);
                    prop_assert!(revisions.windows(2).all(|pair| pair[0] < pair[1]), "order of {}: {:?}", at, revisions);
                }

                // (iii)
                let view = store.read(ReadConsistency::Local).await.expect("a view");
                let rebuilt = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
                let table = leases.read();
                for client in 0..2 {
                    let identity = identity_of(client);
                    let active: Vec<Ipv4Addr> = found
                        .leases
                        .values()
                        .filter(|row| row.client.identity() == identity && row.state == BindingState::Active)
                        .map(|row| row.addr)
                        .collect();
                    prop_assert!(active.len() <= 1, "{:?} after {:?}", active, step);
                    let name = |lease: Option<tenko_dhcp::lease::LeaseView<'_>>| lease.map(|row| row.addr);
                    let named = name(rebuilt.by_client(scope, &identity));
                    prop_assert_eq!(name(table.by_client(scope, &identity)), named, "table after {:?}", step);
                    // The stored index is written by the client's changes only: once the
                    // sweep ended the client's last active row it keeps naming that row.
                    if let Some(at) = active.first() {
                        prop_assert_eq!(named, Some(*at));
                        prop_assert_eq!(found.index.get(&(scope, identity.clone())).map(|target| target.addr), named, "stored index after {:?}", step);
                    }
                }
                drop(table);

                // (iv)
                for row in found.leases.values() {
                    if matches!(row.state, BindingState::Active | BindingState::Expired) {
                        let end = told.get(&row.addr).copied().expect("a told end");
                        prop_assert!(row.ends <= end, "{:?} told {}", row, end);
                        if row.state == BindingState::Active {
                            prop_assert_eq!(row.ends, end);
                        }
                    }
                }
            }
            stop.cancel();
            task.await.expect("the committer");
            Ok(())
        })?;
    }
}

/// The keys of the history of `at` are in the order of the writes (their revisions).
fn in_write_order(found: &lease_support::Rows, at: Ipv4Addr) -> bool {
    let revisions: Vec<_> = found
        .history
        .iter()
        .filter(|event| event.addr == at)
        .map(|event| event.revision)
        .collect();
    revisions.windows(2).all(|pair| pair[0] < pair[1])
}

/// A lease of 600 s renewed after the clock stepped back an hour (its row keeps a client time
/// after the old one, its told end an hour earlier), then the client moves: the old row
/// ends at the move, not later than the end the client was told.
#[tokio::test]
async fn a_move_after_a_step_back_ends_the_old_row_by_its_told_end() {
    let store = mem_store();
    let (leases_store, _leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, c) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let at = |secs: i64| shifted(c, secs);
    let lease = |last: u8, cltt: Timestamp| {
        change(
            LeaseEventKind::Granted,
            vrf,
            scope,
            addr(last),
            1,
            BindingState::Active,
            cltt,
            shifted(cltt, 600),
        )
    };
    let changes = [
        lease(80, at(0)),
        lease(80, at(-3_600)),
        lease(81, at(-3_590)),
    ];
    commit_each(&leases_store, fence, &changes).await;
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let old = &found.leases[&(vrf, addr(80))];
    assert_eq!(old.state, BindingState::Expired);
    assert_eq!(old.ends, at(-3_590), "ended at the move");
    assert!(old.ends <= changes[1].ends, "never later than told");
    assert_eq!(
        found.history.iter().filter(|e| e.addr == addr(80)).count(),
        3
    );
    assert!(in_write_order(&found, addr(80)));
}

/// The sweep ends the client's old row while the committer's table still holds it active
/// (the feed has not brought the sweep yet): the move that would end it too is refused, as
/// the store holds the row otherwise than the table, and once the table holds the sweep's row the retry commits and ends
/// nothing. The old address has one expired event.
#[tokio::test]
async fn a_move_racing_the_sweep_ends_the_old_row_once() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, now) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let old = grant_at(vrf, scope, 1, 82, shifted(now, -7_200), 0);
    commit_each(&leases_store, fence, std::slice::from_ref(&old)).await;
    // A sweep that does not tell this committer's table.
    let round = ExpiryService::new(Arc::clone(&store), NODE, ExpirySettings::default())
        .round(0, now)
        .await
        .expect("a round");
    assert_eq!(round.expired, 1);

    let moved = decided_on(grant_at(vrf, scope, 1, 83, now, 0), fence);
    leases_store.submit(&moved, Ticket(10)).expect("queued");
    let done = completions(&leases_store, 1, Duration::from_secs(10)).await;
    assert!(
        matches!(&done[0].outcome, Err(CommitError::Refused(text)) if text.contains("precondition")),
        "refused by the row's precondition: {:?}",
        done[0]
    );

    let found = rows(store.as_ref()).await;
    let key = (vrf, addr(82));
    leases.apply_at(found.leases[&key].clone(), found.revisions[&key]);
    commit_each(&leases_store, fence, std::slice::from_ref(&moved)).await;
    leases_store.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let expired = found
        .history
        .iter()
        .filter(|event| event.addr == addr(82) && event.kind == LeaseEventKind::Expired)
        .count();
    assert_eq!(expired, 1);
    assert_eq!(found.leases[&(vrf, addr(83))].state, BindingState::Active);
}

/// Data that already holds two active rows of one client in a scope (written before the
/// rule): the client's next grant ends both.
#[tokio::test]
async fn a_grant_heals_two_stored_active_rows_of_its_client() {
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    for (last, secs) in [(84, 0), (85, 1)] {
        let row = grant_at(vrf, scope, 1, last, base, secs).to_lease(NODE, None);
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), base);
        batch
            .put_typed(&tables::LEASES, &(vrf, row.addr), &row)
            .expect("encodes");
        let committed = store.propose(batch).await.expect("written");
        leases.apply_at(row, committed.revision);
    }
    commit_each(
        &leases_store,
        fence,
        &[grant_at(vrf, scope, 1, 86, base, 2)],
    )
    .await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    assert_eq!(
        active_rows(&found.leases, scope, &identity_of(1)),
        [addr(86)]
    );
    assert_eq!(
        found.index[&(scope, identity_of(1))],
        tenko_core::dhcp::LeaseRef {
            vrf,
            addr: addr(86)
        }
    );
}

/// A row of the client stamped in the future (the clock was ahead, then corrected) and
/// ended does not push the client's grant at another address into the future: the grant
/// keeps its own client time, and the index names it.
#[tokio::test]
async fn a_future_stamped_ended_row_leaves_a_grant_elsewhere_at_its_own_time() {
    let store = mem_store();
    let (leases_store, _leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope, now) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    let mut released = grant_at(vrf, scope, 1, 87, now, 3_600);
    released.kind = LeaseEventKind::Released;
    released.state = BindingState::Released;
    let changes = [
        grant_at(vrf, scope, 1, 87, now, 3_600),
        released,
        grant_at(vrf, scope, 1, 88, now, 0),
    ];
    commit_each(&leases_store, fence, &changes).await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    assert_eq!(found.leases[&(vrf, addr(88))].cltt, now);
    assert_eq!(found.index[&(scope, identity_of(1))].addr, addr(88));
}

/// After a start and after a follower's promotion the table holds each row at a later
/// revision than the one that wrote it. A client's move and the heal of a client's two
/// active rows (data written before the rule) still commit, as the revision they expect
/// comes from the store; the sweep, which reads its rows from the store, ends a due row.
#[tokio::test]
async fn a_move_and_a_heal_commit_after_a_restart_and_a_promotion() {
    for loaded in [Loaded::Image, Loaded::Delta] {
        let store = mem_store();
        let (leases_store, leases, stop, task) =
            start(Arc::clone(&store), CommitSettings::default());
        let (vrf, scope, base) = (VrfId::generate(), PrefixId::generate(), Timestamp::now());
        let fence = scope_rows(store.as_ref(), &[scope]).await;
        commit_each(
            &leases_store,
            fence,
            &[grant_at(vrf, scope, 1, 90, base, 0)],
        )
        .await;
        for (last, secs) in [(91, 1), (92, 2)] {
            let row = grant_at(vrf, scope, 2, last, base, secs).to_lease(NODE, None);
            let mut write = WriteBatch::new(Principal::system(SystemComponent::Dhcp), base);
            write
                .put_typed(&tables::LEASES, &(vrf, row.addr), &row)
                .expect("encodes");
            store.propose(write).await.expect("written");
        }
        // A row due at `base`, written last: the image's revision is later than the others.
        let due = grant_at(vrf, scope, 3, 93, shifted(base, -7_200), 0);
        commit_each(&leases_store, fence, &[due]).await;
        reload(store.as_ref(), &leases, loaded).await;

        commit_each(
            &leases_store,
            fence,
            &[
                grant_at(vrf, scope, 1, 94, base, 10),
                grant_at(vrf, scope, 2, 95, base, 10),
            ],
        )
        .await;
        let round = ExpiryService::new(Arc::clone(&store), NODE, ExpirySettings::default())
            .with_table(leases.clone())
            .round(0, base)
            .await
            .expect("a round");
        assert_eq!(round.expired, 1, "{loaded:?}");
        leases_store.derived().flush().await;
        stop.cancel();
        task.await.expect("the committer");

        let found = rows(store.as_ref()).await;
        assert_eq!(
            active_rows(&found.leases, scope, &identity_of(1)),
            [addr(94)]
        );
        assert_eq!(
            active_rows(&found.leases, scope, &identity_of(2)),
            [addr(95)]
        );
        assert_eq!(found.leases[&(vrf, addr(93))].state, BindingState::Expired);
        for at in [90, 91, 92] {
            assert_eq!(found.leases[&(vrf, addr(at))].state, BindingState::Expired);
            assert!(in_write_order(&found, addr(at)), "{loaded:?} {at}");
        }
    }
}
