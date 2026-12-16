//! The lease history keeps every stored change (DHCPv4 and DHCPv6): two changes of one
//! address are two entries even when the second one's client time equals or precedes the
//! first one's (workers that stamped their packets in the other order, a clock that stepped
//! back), and the entries of an address read back in the order the changes were stored.
//! Time on a lease never runs backwards, and no entry or row moves the end time the client
//! was told.

mod lease_support;
mod one_lease_support;

use std::{net::Ipv6Addr, sync::Arc, time::Duration};

use lease_support::{addr, change, completions, decided_on, mem_store, rows, scope_rows, start};
use one_lease_support::history;
use tenko_core::{
    NodeId, PrefixId, Timestamp, VrfId,
    dhcp::{BindingState, Lease6Kind, LeaseEventKind},
};
use tenko_dhcp::{
    lease::{CommitSettings, LeaseIndex, LeaseTable, PendingChange, SharedLeases, StoreLeases},
    role::commands::{self, HistoryArgs},
    store::{LeaseStore, Ticket},
    v6::lease::{
        Binding6, Lease6Index, PendingChange6, SharedLeases6, commit::StoreLeases6,
        store::Lease6Store as _,
    },
};
use tenko_store::{ReadConsistency, Store};

const CLIENT: u32 = 1;

/// `base` plus `secs` seconds (negative: before).
fn shifted(base: Timestamp, secs: i64) -> Timestamp {
    Timestamp::from_unix_nanos(base.unix_nanos() + i128::from(secs) * 1_000_000_000)
        .expect("a time")
}

/// A change of client 1 at 192.0.2.10: its kind, client time and end.
type Step = (LeaseEventKind, Timestamp, Timestamp);

fn pending(vrf: VrfId, scope: PrefixId, (kind, cltt, ends): Step) -> PendingChange {
    let state = if kind == LeaseEventKind::Released {
        BindingState::Released
    } else {
        BindingState::Active
    };
    change(kind, vrf, scope, addr(10), CLIENT, state, cltt, ends)
}

/// Stores `steps` one after another on a fresh store; the store, its VRF and the committer
/// still running (stopped with the token).
async fn stored(
    steps: &[Step],
) -> (
    Arc<dyn Store>,
    VrfId,
    StoreLeases,
    SharedLeases,
    tokio_util::sync::CancellationToken,
) {
    let store = mem_store();
    let (leases, table, stop, _task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let fence = scope_rows(store.as_ref(), &[scope]).await;
    for (ticket, step) in (1u64..).zip(steps) {
        leases
            .submit(
                &decided_on(pending(vrf, scope, *step), fence),
                Ticket(ticket),
            )
            .expect("the queue has room");
        let done = completions(&leases, 1, Duration::from_secs(30)).await;
        assert_eq!(done.len(), 1);
        assert!(
            done[0].outcome.is_ok(),
            "{:?} was not stored: {:?}",
            step.0,
            done[0].outcome
        );
    }
    leases.derived().flush().await;
    (store, vrf, leases, table, stop)
}

/// The kinds and end times of the history of 192.0.2.10, oldest first.
async fn kinds_and_ends(store: &dyn Store, vrf: VrfId) -> Vec<(LeaseEventKind, Timestamp)> {
    history(store, vrf, addr(10))
        .await
        .iter()
        .map(|event| (event.kind, event.ends))
        .collect()
}

// P5, DHCPv4.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_changes_of_one_address_with_equal_client_times_keep_two_history_entries() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, t, shifted(t, 7_200)),
    ];
    let (store, vrf, _, _, stop) = stored(&steps).await;
    assert_eq!(
        kinds_and_ends(store.as_ref(), vrf).await,
        [
            (LeaseEventKind::Granted, shifted(t, 3_600)),
            (LeaseEventKind::Renewed, shifted(t, 7_200)),
        ]
    );
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_with_an_earlier_client_time_keeps_its_own_history_entry() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, shifted(t, -5), shifted(t, 7_200)),
    ];
    let (store, vrf, _, _, stop) = stored(&steps).await;
    assert_eq!(
        kinds_and_ends(store.as_ref(), vrf).await,
        [
            (LeaseEventKind::Granted, shifted(t, 3_600)),
            (LeaseEventKind::Renewed, shifted(t, 7_200)),
        ]
    );
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_of_one_address_reads_back_in_the_order_the_changes_were_stored() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, t, shifted(t, 7_200)),
        (LeaseEventKind::Renewed, shifted(t, -3), shifted(t, 5_400)),
        (LeaseEventKind::Released, shifted(t, -1), shifted(t, -1)),
    ];
    let (store, vrf, _, _, stop) = stored(&steps).await;
    let expected: Vec<_> = steps.iter().map(|(kind, _, ends)| (*kind, *ends)).collect();
    assert_eq!(kinds_and_ends(store.as_ref(), vrf).await, expected);
    stop.cancel();
}

// P6.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_with_an_earlier_client_time_never_moves_the_stored_client_time_back() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, shifted(t, -5), shifted(t, 7_200)),
    ];
    let (store, vrf, _, table, stop) = stored(&steps).await;
    let row = rows(store.as_ref()).await.leases[&(vrf, addr(10))].clone();
    assert!(row.cltt >= t, "the stored client time went back: {row:?}");
    let held = table.read().get(vrf, addr(10)).map(|view| view.cltt);
    assert!(
        held.is_some_and(|cltt| cltt >= t),
        "the table's went back: {held:?}"
    );
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_change_keeps_the_end_time_the_client_was_told() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, t, shifted(t, 5_400)),
        (LeaseEventKind::Renewed, shifted(t, -5), shifted(t, 7_200)),
    ];
    let (store, vrf, _, _, stop) = stored(&steps).await;
    let row = rows(store.as_ref()).await.leases[&(vrf, addr(10))].clone();
    assert_eq!(row.ends, shifted(t, 7_200), "the end the last change told");
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_entries_of_one_address_never_run_backwards_in_time() {
    let t = Timestamp::now();
    let steps = [
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, shifted(t, -5), shifted(t, 7_200)),
        (LeaseEventKind::Renewed, t, shifted(t, 5_400)),
    ];
    let (store, vrf, _, _, stop) = stored(&steps).await;
    let events = history(store.as_ref(), vrf, addr(10)).await;
    assert!(
        events.windows(2).all(|pair| pair[0].at <= pair[1].at),
        "{events:#?}"
    );
    stop.cancel();
}

// P5, DHCPv6.

const NODE: NodeId = NodeId(1);

fn addr6() -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x110)
}

/// Client 1's change of `2001:db8:1::110` (DUID-LL of a documentation MAC).
fn pending6(vrf: VrfId, scope: PrefixId, (kind, cltt, ends): Step) -> PendingChange6 {
    let mut change = PendingChange6::new(&[0, 3, 0, 1, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01], cltt);
    assert!(change.push(Binding6 {
        event: kind,
        kind: Lease6Kind::Na,
        vrf,
        scope,
        iaid: 1,
        addr: addr6(),
        prefix_len: 128,
        state: BindingState::Active,
        preferred_ends: ends,
        ends,
    }));
    change
}

/// Stores the DHCPv6 `steps` one after another; the kinds and end times of the history of
/// the address, oldest first.
async fn history6(steps: &[Step]) -> Vec<(LeaseEventKind, Timestamp)> {
    let store = mem_store();
    let v4 = SharedLeases::new(LeaseIndex::new());
    let (lease_store4, _committer4) =
        StoreLeases::new(Arc::clone(&store), v4, NODE, CommitSettings::default());
    let (leases, committer) = StoreLeases6::new(
        Arc::clone(&store),
        SharedLeases6::new(Lease6Index::new()),
        NODE,
        CommitSettings::default(),
        lease_store4.gate_handle(),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(committer.run(stop.clone()));
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    for (ticket, step) in (1u64..).zip(steps) {
        assert_eq!(
            leases.submit6(&pending6(vrf, scope, *step), Ticket(ticket)),
            Ok(())
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut done = Vec::new();
        while done.is_empty() {
            leases.completions6(&mut done);
            if done.is_empty() {
                tokio::time::timeout_at(deadline, leases.completed())
                    .await
                    .expect("the change completes");
            }
        }
        assert!(
            done[0].outcome.is_ok(),
            "{:?} was not stored: {:?}",
            step.0,
            done[0].outcome
        );
    }
    leases.derived().flush().await;
    stop.cancel();
    task.await.expect("the committer");
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let page = commands::read_history_both(
        view.as_ref(),
        &HistoryArgs {
            addr6: Some(addr6()),
            ..HistoryArgs::default()
        },
    )
    .expect("the history reads");
    page.items6
        .iter()
        .rev()
        .filter(|event| event.vrf == vrf)
        .map(|event| (event.kind, event.ends))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_dhcpv6_changes_of_one_address_with_equal_client_times_keep_two_history_entries() {
    let t = Timestamp::now();
    let found = history6(&[
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, t, shifted(t, 7_200)),
    ])
    .await;
    assert_eq!(
        found,
        [
            (LeaseEventKind::Granted, shifted(t, 3_600)),
            (LeaseEventKind::Renewed, shifted(t, 7_200)),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dhcpv6_change_with_an_earlier_client_time_keeps_its_own_history_entry_in_stored_order() {
    let t = Timestamp::now();
    let found = history6(&[
        (LeaseEventKind::Granted, t, shifted(t, 3_600)),
        (LeaseEventKind::Renewed, shifted(t, -5), shifted(t, 7_200)),
        (LeaseEventKind::Renewed, t, shifted(t, 5_400)),
    ])
    .await;
    assert_eq!(
        found,
        [
            (LeaseEventKind::Granted, shifted(t, 3_600)),
            (LeaseEventKind::Renewed, shifted(t, 7_200)),
            (LeaseEventKind::Renewed, shifted(t, 5_400)),
        ]
    );
}
