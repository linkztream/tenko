//! One bound lease per client and scope, at the lease store: a grant of another address of
//! the scope ends the client's bound lease in the same stored change and records its end in
//! the history (whatever the order of the two client times); afterwards the table and the
//! stored client index answer the new address and count one bound lease of the hardware
//! address; another client, another identity of the same device and another scope keep
//! their leases, and a release, a decline or an expiry ends nothing else; a grant that
//! missed its wait and lands later is ended by the grant that followed it.

mod lease_support;
mod one_lease_support;

use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc, time::Duration};

use lease_support::{
    NODE, addr, change, completions, decided_on, from_now, identity_of, mac, mem_store, rows,
    scope_rows,
};
use one_lease_support::{GatedStore, bound, history, seed};
use tenko_core::{
    PrefixId, Revision, Timestamp, VrfId,
    dhcp::{BindingState, Lease, LeaseEventKind, LeaseRef},
    testing::wait_until_async,
};
use tenko_dhcp::{
    lease::{
        CommitSettings, ExpiryService, ExpirySettings, LeaseTable, PendingChange, SharedLeases,
        StoreLeases,
    },
    store::{CommitError, LeaseStore, Ticket},
};
use tenko_store::Store;

/// The client of the moves: odd, so it sends option 61.
const CLIENT: u32 = 1;
/// The address the client holds first.
const Y: u8 = 150;
/// The address it is granted next, below `Y` so that the higher address never decides.
const X: u8 = 120;

/// `base` plus `secs` seconds (negative: before).
fn shifted(base: Timestamp, secs: i64) -> Timestamp {
    Timestamp::from_unix_nanos(base.unix_nanos() + i128::from(secs) * 1_000_000_000)
        .expect("a time")
}

/// A grant to `client` of `at` in `scope` at client time `cltt`, for an hour.
fn grant(vrf: VrfId, scope: PrefixId, at: Ipv4Addr, client: u32, cltt: Timestamp) -> PendingChange {
    change(
        LeaseEventKind::Granted,
        vrf,
        scope,
        at,
        client,
        BindingState::Active,
        cltt,
        shifted(cltt, 3_600),
    )
}

/// A lease store on `store` with its committer running.
struct Committing {
    store: Arc<dyn Store>,
    leases: StoreLeases,
    table: SharedLeases,
    stop: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
    ticket: u64,
    /// The revision of each scope's stored row, written on first use.
    fences: BTreeMap<PrefixId, Revision>,
}

impl Committing {
    fn on(store: Arc<dyn Store>, settings: CommitSettings) -> Self {
        let (leases, table, stop, task) = lease_support::start(Arc::clone(&store), settings);
        Self {
            store,
            leases,
            table,
            stop,
            task,
            ticket: 0,
            fences: BTreeMap::new(),
        }
    }

    fn new() -> Self {
        Self::on(mem_store(), CommitSettings::default())
    }

    /// The revision of `scope`'s stored row, which a change of the scope is decided on;
    /// the row is written on first use.
    async fn fence(&mut self, scope: PrefixId) -> Revision {
        if let Some(revision) = self.fences.get(&scope) {
            return *revision;
        }
        let revision = scope_rows(self.store.as_ref(), &[scope]).await;
        self.fences.insert(scope, revision);
        revision
    }

    /// Hands `pending` off and waits for its completion; the history is written after.
    async fn commit(&mut self, pending: &PendingChange) -> Result<Revision, CommitError> {
        let fence = self.fence(pending.scope).await;
        self.ticket += 1;
        self.leases
            .submit(&decided_on(pending.clone(), fence), Ticket(self.ticket))
            .expect("the queue has room");
        let done = completions(&self.leases, 1, Duration::from_secs(30)).await;
        assert_eq!(done.len(), 1, "one completion for one change");
        self.leases.derived().flush().await;
        done[0].outcome.clone()
    }

    /// Commits `pending`, which must succeed.
    async fn commit_ok(&mut self, pending: &PendingChange) -> Revision {
        let outcome = self.commit(pending).await;
        outcome.unwrap_or_else(|error| panic!("{:?} was not stored: {error}", pending.kind))
    }

    async fn stored(&self, vrf: VrfId, at: Ipv4Addr) -> (Lease, Revision) {
        let found = rows(self.store.as_ref()).await;
        (
            found.leases.get(&(vrf, at)).cloned().expect("a stored row"),
            found.revisions[&(vrf, at)],
        )
    }

    async fn finish(self) {
        self.stop.cancel();
        self.task.await.expect("the committer");
    }
}

/// The world of a move: client 1 holds `Y` from `y_cltt`, then is granted `X` at `x_cltt`.
async fn moved(y_cltt: Timestamp, x_cltt: Timestamp) -> (Committing, VrfId, PrefixId) {
    let mut world = Committing::new();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    world
        .commit_ok(&grant(vrf, scope, addr(Y), CLIENT, y_cltt))
        .await;
    world
        .commit_ok(&grant(vrf, scope, addr(X), CLIENT, x_cltt))
        .await;
    (world, vrf, scope)
}

// P1: the end of the former lease, in the grant's own stored change.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_of_another_address_ends_the_clients_bound_lease_in_the_same_stored_change() {
    let t = Timestamp::now();
    let (world, vrf, _) = moved(t, shifted(t, 1)).await;
    let (x, x_revision) = world.stored(vrf, addr(X)).await;
    let (y, y_revision) = world.stored(vrf, addr(Y)).await;
    assert!(bound(&x, x.cltt), "the new grant is bound: {x:?}");
    assert!(
        !bound(&y, x.cltt),
        "the former lease is still bound when the new one is granted: {y:?}"
    );
    assert_eq!(
        y_revision, x_revision,
        "the former lease ends in the grant's own stored change, not in another one"
    );
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_ends_the_clients_bound_lease_even_when_its_client_time_is_earlier() {
    // The clock stepped back between the two grants.
    let t = Timestamp::now();
    let (world, vrf, _) = moved(t, shifted(t, -30)).await;
    let (x, x_revision) = world.stored(vrf, addr(X)).await;
    let (y, y_revision) = world.stored(vrf, addr(Y)).await;
    assert!(
        !bound(&y, x.cltt),
        "the former lease is still bound after the grant: {y:?}"
    );
    assert_eq!(y_revision, x_revision, "in the grant's own stored change");
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_records_the_end_of_the_former_lease_after_its_grant() {
    let t = Timestamp::now();
    let (world, vrf, _) = moved(t, shifted(t, 1)).await;
    let events = history(world.store.as_ref(), vrf, addr(Y)).await;
    assert_eq!(
        events.len(),
        2,
        "the grant of the former lease and its end: {events:#?}"
    );
    assert_eq!(
        (events[0].kind, events[0].at, events[0].ends),
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        "the first entry is the grant as it was stored"
    );
    assert!(
        !matches!(
            events[1].kind,
            LeaseEventKind::Granted | LeaseEventKind::Renewed | LeaseEventKind::Rebound
        ) && events[1].state != BindingState::Active,
        "the second entry ends the lease: {:?}",
        events[1]
    );
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_the_former_lease_has_its_own_history_entry_when_both_grants_share_one_client_time()
 {
    let t = Timestamp::now();
    let (world, vrf, _) = moved(t, t).await;
    let events = history(world.store.as_ref(), vrf, addr(Y)).await;
    assert_eq!(
        events.len(),
        2,
        "the grant of the former lease keeps its entry beside its end: {events:#?}"
    );
    assert_eq!(events[0].kind, LeaseEventKind::Granted);
    world.finish().await;
}

// P2: the server's own view after the move.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_move_the_table_and_the_stored_index_answer_the_new_address() {
    // Equal client times and a lower new address: neither the time nor the address may
    // decide the client's lease.
    let t = Timestamp::now();
    let (world, vrf, scope) = moved(t, t).await;
    let identity = identity_of(CLIENT);
    let answered = world
        .table
        .read()
        .by_client(scope, &identity)
        .map(|view| view.addr);
    assert_eq!(answered, Some(addr(X)), "the table's lease of the client");
    let found = rows(world.store.as_ref()).await;
    assert_eq!(
        found.index.get(&(scope, identity)),
        Some(&LeaseRef { vrf, addr: addr(X) }),
        "the stored client index"
    );
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_move_one_lease_of_the_hardware_address_is_bound_in_the_scope() {
    let t = Timestamp::now();
    let (world, _, scope) = moved(t, shifted(t, 1)).await;
    assert_eq!(world.table.read().mac_bindings(scope, mac(CLIENT)), 1);
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_move_a_renewal_of_the_new_address_is_stored() {
    let t = Timestamp::now();
    let (mut world, vrf, scope) = moved(t, shifted(t, 1)).await;
    let renewal = change(
        LeaseEventKind::Renewed,
        vrf,
        scope,
        addr(X),
        CLIENT,
        BindingState::Active,
        shifted(t, 2),
        shifted(t, 7_200),
    );
    let outcome = world.commit(&renewal).await;
    assert!(outcome.is_ok(), "the renewal of X: {outcome:?}");
    let (x, _) = world.stored(vrf, addr(X)).await;
    assert_eq!(x.ends, shifted(t, 7_200));
    world.finish().await;
}

// P3: what a grant never ends, and what is not a grant.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_never_ends_another_clients_lease() {
    let t = Timestamp::now();
    let mut world = Committing::new();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let other = world.commit_ok(&grant(vrf, scope, addr(160), 3, t)).await;
    world
        .commit_ok(&grant(vrf, scope, addr(Y), CLIENT, shifted(t, 1)))
        .await;
    world
        .commit_ok(&grant(vrf, scope, addr(X), CLIENT, shifted(t, 2)))
        .await;
    let (held, revision) = world.stored(vrf, addr(160)).await;
    assert!(bound(&held, shifted(t, 2)), "client 3's lease: {held:?}");
    assert_eq!(revision, other, "client 3's row is not written again");
    assert_eq!(history(world.store.as_ref(), vrf, addr(160)).await.len(), 1);
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_never_ends_a_lease_of_the_same_device_under_another_client_identity() {
    let t = Timestamp::now();
    let mut world = Committing::new();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    // Client 2 is known by its hardware address; the same device then sends option 61.
    let device = 2;
    let first = world
        .commit_ok(&grant(vrf, scope, addr(Y), device, t))
        .await;
    let with_id = PendingChange::new(
        LeaseEventKind::Granted,
        vrf,
        scope,
        addr(X),
        1,
        &mac(device),
        Some(&[0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02]),
        BindingState::Active,
        shifted(t, 1),
        shifted(t, 3_601),
    );
    world.commit_ok(&with_id).await;
    let (held, revision) = world.stored(vrf, addr(Y)).await;
    assert!(
        bound(&held, shifted(t, 1)),
        "the lease of the other identity: {held:?}"
    );
    assert_eq!(revision, first, "its row is not written again");
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_never_ends_the_clients_lease_in_another_scope() {
    let t = Timestamp::now();
    let mut world = Committing::new();
    let vrf = VrfId::generate();
    let (scope, elsewhere) = (PrefixId::generate(), PrefixId::generate());
    let there = Ipv4Addr::new(198, 51, 100, Y);
    let first = world
        .commit_ok(&grant(vrf, elsewhere, there, CLIENT, t))
        .await;
    world
        .commit_ok(&grant(vrf, scope, addr(X), CLIENT, shifted(t, 1)))
        .await;
    let (held, revision) = world.stored(vrf, there).await;
    assert!(
        bound(&held, shifted(t, 1)),
        "the lease in the other scope: {held:?}"
    );
    assert_eq!(revision, first, "its row is not written again");
    world.finish().await;
}

/// Client 1 bound on `Y` and on 192.0.2.160 in one scope, as an older version could have
/// left it; `y_ends` is when `Y` ends.
async fn twice_bound(y_ends: Timestamp) -> (Committing, VrfId, PrefixId, Revision) {
    let world = Committing::new();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let t = Timestamp::now();
    let mut y = grant(vrf, scope, addr(Y), CLIENT, shifted(t, -7_200)).to_lease(NODE, None);
    y.ends = y_ends;
    let other = grant(vrf, scope, addr(160), CLIENT, t).to_lease(NODE, None);
    seed(world.store.as_ref(), &world.table, &[y, other]).await;
    let (_, revision) = world.stored(vrf, addr(160)).await;
    (world, vrf, scope, revision)
}

/// Commits a change of client 1 at `Y` that is not a grant, and checks that 192.0.2.160
/// stays bound and unwritten.
async fn ends_nothing_else(kind: LeaseEventKind, state: BindingState) {
    let (mut world, vrf, scope, seeded) = twice_bound(from_now(3_600)).await;
    let t = Timestamp::now();
    let pending = change(kind, vrf, scope, addr(Y), CLIENT, state, t, shifted(t, 600));
    world.commit_ok(&pending).await;
    let (held, revision) = world.stored(vrf, addr(160)).await;
    assert!(
        bound(&held, t),
        "a {kind:?} at Y ended the client's other lease: {held:?}"
    );
    assert_eq!(revision, seeded, "a {kind:?} at Y wrote the other row");
    world.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_ends_nothing_but_its_own_lease() {
    ends_nothing_else(LeaseEventKind::Released, BindingState::Released).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decline_ends_nothing_but_its_own_lease() {
    ends_nothing_else(LeaseEventKind::Declined, BindingState::Abandoned).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expiry_ends_nothing_but_its_own_lease() {
    let t = Timestamp::now();
    let (world, vrf, _, seeded) = twice_bound(shifted(t, -60)).await;
    let round = ExpiryService::new(Arc::clone(&world.store), NODE, ExpirySettings::default())
        .with_table(world.table.clone())
        .round(0, t)
        .await
        .expect("a round");
    assert_eq!(round.expired, 1, "Y expires");
    let (held, revision) = world.stored(vrf, addr(160)).await;
    assert!(
        bound(&held, t),
        "the expiry ended the other lease: {held:?}"
    );
    assert_eq!(revision, seeded, "the expiry wrote the other row");
    world.finish().await;
}

// P4: a grant that missed its wait and lands later.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_grant_of_the_former_address_is_ended_by_the_grant_handed_off_after_it() {
    let gate = GatedStore::new(mem_store());
    let settings = CommitSettings {
        // test-lint: allow deadline the product's commit bound under test; the closed gate holds the commit past it whatever the speed
        commit_wait: Duration::from_millis(200),
        ..CommitSettings::default()
    };
    let mut world = Committing::on(gate.clone(), settings);
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let t = Timestamp::now();
    let fence = world.fence(scope).await;
    gate.close();
    let late = world.commit(&grant(vrf, scope, addr(Y), CLIENT, t)).await;
    assert!(
        matches!(&late, Err(CommitError::Refused(text)) if text.contains("did not commit within")),
        "the grant of Y misses its wait: {late:?}"
    );
    // The client asks again and is granted X while Y is still being committed.
    world.ticket += 1;
    world
        .leases
        .submit(
            &decided_on(grant(vrf, scope, addr(X), CLIENT, shifted(t, 1)), fence),
            Ticket(world.ticket),
        )
        .expect("the queue has room");
    gate.open();
    let table = world.table.clone();
    wait_until_async("both grants reach the table", || {
        let table = table.clone();
        async move {
            let table = table.read();
            table.get(vrf, addr(X)).is_some() && table.get(vrf, addr(Y)).is_some()
        }
    })
    .await;
    world.leases.derived().flush().await;
    let (x, x_revision) = world.stored(vrf, addr(X)).await;
    let (y, y_revision) = world.stored(vrf, addr(Y)).await;
    assert!(bound(&x, x.cltt), "X is bound: {x:?}");
    assert!(
        !bound(&y, x.cltt),
        "the late grant of Y is still bound: {y:?}"
    );
    assert_eq!(y_revision, x_revision, "Y ends in X's stored change");
    assert_eq!(
        world
            .table
            .read()
            .by_client(scope, &identity_of(CLIENT))
            .map(|view| view.addr),
        Some(addr(X))
    );
    assert_eq!(world.table.read().mac_bindings(scope, mac(CLIENT)), 1);
    world.finish().await;
}
