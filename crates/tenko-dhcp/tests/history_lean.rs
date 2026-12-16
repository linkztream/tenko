//! The lean history row and its read (ADR 0031): a row holds what the change was and the
//! revision of the lease row it wrote, not the client's host name; the history read joins
//! the name from the lease row. A row whose lease row is still at its revision answers the
//! name of the change (`lease`); after a renewal of the same client the older events answer
//! the name the row has now (`lease_now`); after the address went to another client they
//! answer none (`unknown`); a row written by an earlier version answers its own name
//! (`stored`). The retention purge deletes lean and old rows alike.

mod lease_support;

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use lease_support::{
    NODE, addr, at, change, completions, decided_on, mem_store, rows, scope_row_of, start,
};
use tenko_core::{
    MirrorId, PrefixId, Principal, Revision, SystemComponent, Timestamp, VrfId,
    codec::to_cbor,
    dhcp::{
        Adopted, BindingState, ClientKey, DhcpSettings, HistoryNames, HistoryRow, Lease,
        LeaseEvent, LeaseEventKind, tables,
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    lease::{
        CommitSettings, HistoryProfile, HistoryRetention, PendingChange, PurgeService,
        PurgeSettings,
    },
    role::commands::{self, HistoryArgs},
    store::{LeaseStore, Ticket},
};
use tenko_store::{ReadConsistency, Store, WriteBatch};

/// A change of client `client` at `addr(10)` at `second` seconds after `t0`, with a host
/// name.
fn named(
    kind: LeaseEventKind,
    vrf: VrfId,
    scope: PrefixId,
    client: u32,
    state: BindingState,
    second: u64,
    name: &str,
) -> PendingChange {
    let ends = if state == BindingState::Active {
        at(second + 3_600)
    } else {
        at(second)
    };
    let mut pending = change(kind, vrf, scope, addr(10), client, state, at(second), ends);
    pending.hostname.set(name.as_bytes());
    pending
}

/// The history of `address`, newest first, as `dhcp.history.read` answers it.
async fn history_of(store: &Arc<dyn Store>, address: Ipv4Addr) -> Vec<LeaseEvent> {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    commands::read_history(
        view.as_ref(),
        &HistoryArgs {
            addr: Some(address),
            ..HistoryArgs::default()
        },
    )
    .expect("the history reads")
    .items
}

/// The names of the events with the host name they carry, newest first.
fn names(events: &[LeaseEvent]) -> Vec<(LeaseEventKind, Option<HistoryNames>, Option<&str>)> {
    events
        .iter()
        .map(|event| (event.kind, event.names, event.hostname.as_deref()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_read_joins_the_host_name_from_the_lease_row() {
    let store = mem_store();
    let (lease_store, _leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let fence = scope_row_of(store.as_ref(), scope).await;
    let mut ticket = 0;
    let mut commit = async |pending: PendingChange| {
        ticket += 1;
        lease_store
            .submit(&decided_on(pending, fence), Ticket(ticket))
            .expect("the queue has room");
        let done = completions(&lease_store, 1, Duration::from_secs(10)).await;
        assert!(done[0].outcome.is_ok(), "{:?}", done[0].outcome);
        lease_store.derived().flush().await;
    };

    // A grant whose lease row is still at the grant's revision: the name of the change.
    commit(named(
        LeaseEventKind::Granted,
        vrf,
        scope,
        1,
        BindingState::Active,
        10,
        "alpha",
    ))
    .await;
    let found = rows(store.as_ref()).await;
    let row_revision = found.revisions[&(vrf, addr(10))];
    let history = history_of(&store, addr(10)).await;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].revision, Some(row_revision));
    assert_eq!(
        names(&history),
        [(
            LeaseEventKind::Granted,
            Some(HistoryNames::Lease),
            Some("alpha")
        )]
    );

    // A renewal of the same client: the grant now answers the name the row has now, the
    // renewal the name of the change.
    commit(named(
        LeaseEventKind::Renewed,
        vrf,
        scope,
        1,
        BindingState::Active,
        20,
        "alpha",
    ))
    .await;
    let history = history_of(&store, addr(10)).await;
    assert_eq!(
        names(&history),
        [
            (
                LeaseEventKind::Renewed,
                Some(HistoryNames::Lease),
                Some("alpha")
            ),
            (
                LeaseEventKind::Granted,
                Some(HistoryNames::LeaseNow),
                Some("alpha")
            ),
        ]
    );

    // The client lets go and another one gets the address: the first client's events no
    // longer know a name, the second's grant answers its own.
    commit(named(
        LeaseEventKind::Released,
        vrf,
        scope,
        1,
        BindingState::Released,
        30,
        "alpha",
    ))
    .await;
    commit(named(
        LeaseEventKind::Granted,
        vrf,
        scope,
        2,
        BindingState::Active,
        40,
        "beta",
    ))
    .await;
    let history = history_of(&store, addr(10)).await;
    assert_eq!(
        names(&history),
        [
            (
                LeaseEventKind::Granted,
                Some(HistoryNames::Lease),
                Some("beta")
            ),
            (LeaseEventKind::Released, Some(HistoryNames::Unknown), None),
            (LeaseEventKind::Renewed, Some(HistoryNames::Unknown), None),
            (LeaseEventKind::Granted, Some(HistoryNames::Unknown), None),
        ]
    );
    stop.cancel();
    task.await.expect("the committer");
}

/// A change of the machine with `mac(2)` at `addr(10)`, sending option 61 `id` or none.
fn machine(
    kind: LeaseEventKind,
    (vrf, scope): (VrfId, PrefixId),
    id: Option<&[u8]>,
    state: BindingState,
    second: u64,
) -> PendingChange {
    let ends = at(second
        + if state == BindingState::Active {
            3_600
        } else {
            0
        });
    let mac = lease_support::mac(2);
    let mut pending = PendingChange::new(
        kind,
        vrf,
        scope,
        addr(10),
        1,
        &mac,
        id,
        state,
        at(second),
        ends,
    );
    pending.hostname.set(b"printer");
    pending
}

/// Commits each change through a lease store whose table holds `held` at its revision.
async fn commit_all(
    store: &Arc<dyn Store>,
    held: Option<(Lease, Revision)>,
    changes: &[PendingChange],
) {
    let (lease_store, leases, stop, task) = start(Arc::clone(store), CommitSettings::default());
    if let Some((row, revision)) = held {
        leases.write().apply_at(row, revision);
    }
    for (ticket, pending) in (1..).zip(changes) {
        let fence = scope_row_of(store.as_ref(), pending.scope).await;
        lease_store
            .submit(&decided_on(pending.clone(), fence), Ticket(ticket))
            .expect("the queue has room");
        let done = completions(&lease_store, 1, Duration::from_secs(10)).await;
        assert!(done[0].outcome.is_ok(), "{:?}", done[0].outcome);
        lease_store.derived().flush().await;
    }
    stop.cancel();
    task.await.expect("the committer");
}

/// WP14.2: a takeover's adopted row keeps its stored client (option 61 of type 1 with the
/// MAC address) while each history event names its sender. While the row carries the mark,
/// its client's events without option 61 show the row's host name; the release drops the
/// mark, so then only the release, the row's own write, shows it.
/// A row adopted under option 61 of type 1 with `mac(2)`, renewed twice without option 61;
/// the scope and the row's stored identity.
async fn marked_and_renewed(store: &Arc<dyn Store>) -> ((VrfId, PrefixId), Vec<u8>) {
    let at_scope = (VrfId::generate(), PrefixId::generate());
    let type1 = [&[1][..], &lease_support::mac(2)].concat();
    let mut adopted = machine(
        LeaseEventKind::Granted,
        at_scope,
        Some(&type1),
        BindingState::Active,
        5,
    )
    .to_lease(NODE, None);
    adopted.adopted = Some(Adopted {
        mirror: MirrorId::generate(),
        sequence: 7,
        guessed: true,
    });
    let renew = |second| {
        machine(
            LeaseEventKind::Renewed,
            at_scope,
            None,
            BindingState::Active,
            second,
        )
    };
    commit_all(store, Some((adopted, Revision(1))), &[renew(20), renew(25)]).await;
    (at_scope, type1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adopted_rows_events_in_another_form_keep_the_rows_names_while_marked() {
    let store = mem_store();
    let (at_scope, type1) = marked_and_renewed(&store).await;
    let (lease, now) = (Some(HistoryNames::Lease), Some(HistoryNames::LeaseNow));
    let renewed = LeaseEventKind::Renewed;
    let history = history_of(&store, addr(10)).await;
    assert_eq!(
        names(&history),
        [
            (renewed, lease, Some("printer")),
            (renewed, now, Some("printer"))
        ]
    );
    assert_eq!(history[0].client.client_id, None, "the sender");

    let release = machine(
        LeaseEventKind::Released,
        at_scope,
        None,
        BindingState::Released,
        30,
    );
    let found = rows(store.as_ref()).await;
    let key = (at_scope.0, addr(10));
    let held = (found.leases[&key].clone(), found.revisions[&key]);
    commit_all(&store, Some(held), &[release]).await;
    let stored = &rows(store.as_ref()).await.leases[&(at_scope.0, addr(10))].client;
    assert_eq!(
        stored.client_id,
        Some(HexBytes::from(type1)),
        "the row keeps its client"
    );
    let unknown = (renewed, Some(HistoryNames::Unknown), None);
    assert_eq!(
        names(&history_of(&store, addr(10)).await),
        [
            (LeaseEventKind::Released, lease, Some("printer")),
            unknown,
            unknown
        ]
    );
}

/// An expired adopted row keeps its mark, but no lookup matches it any more: its events in
/// another form read unknown, as they do after a release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_adopted_rows_events_in_another_form_read_unknown() {
    let store = mem_store();
    let (at_scope, _) = marked_and_renewed(&store).await;
    let row = &rows(store.as_ref()).await.leases[&(at_scope.0, addr(10))];
    let expired = tenko_dhcp::lease::expiry::expired(row, NODE, at(4_000));
    assert!(expired.adopted.is_some(), "the expiry keeps the mark");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    batch
        .put_typed(&tables::LEASES, &(at_scope.0, addr(10)), &expired)
        .expect("encodes");
    store.propose(batch).await.expect("the row is written");
    let unknown = (LeaseEventKind::Renewed, Some(HistoryNames::Unknown), None);
    assert_eq!(
        names(&history_of(&store, addr(10)).await),
        [unknown, unknown]
    );
}

/// A row Tenko made itself, stored as option 61 of type 1 with the MAC address, is never
/// joined to the events of the same `chaddr` without option 61 or with option 61 of type 0:
/// the allocator sees those as other clients, and so does the history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_never_adopted_joins_its_exact_identity_only() {
    let store = mem_store();
    let at_scope = (VrfId::generate(), PrefixId::generate());
    let type0 = [&[0][..], &lease_support::mac(2)].concat();
    let type1 = [&[1][..], &lease_support::mac(2)].concat();
    let (granted, released) = (LeaseEventKind::Granted, LeaseEventKind::Released);
    let (active, gone) = (BindingState::Active, BindingState::Released);
    commit_all(
        &store,
        None,
        &[
            machine(granted, at_scope, None, active, 10),
            machine(released, at_scope, None, gone, 11),
            machine(granted, at_scope, Some(&type0), active, 20),
            machine(released, at_scope, Some(&type0), gone, 21),
            machine(granted, at_scope, Some(&type1), active, 30),
        ],
    )
    .await;
    let other = |kind| (kind, Some(HistoryNames::Unknown), None);
    assert_eq!(
        names(&history_of(&store, addr(10)).await),
        [
            (granted, Some(HistoryNames::Lease), Some("printer")),
            other(released),
            other(granted),
            other(released),
            other(granted),
        ]
    );
}

/// A whole `LeaseEvent` as an earlier version wrote it: a CBOR map put as raw octets.
fn put_old(batch: &mut WriteBatch, event: &LeaseEvent) {
    batch.put(
        tables::HISTORY.name().clone(),
        tables::HISTORY.key(&(event.at, event.vrf, event.addr)),
        to_cbor(event).expect("the old shape encodes"),
    );
}

fn event_at(
    at: Timestamp,
    vrf: VrfId,
    scope: PrefixId,
    address: Ipv4Addr,
    hostname: Option<&str>,
) -> LeaseEvent {
    LeaseEvent {
        at,
        kind: LeaseEventKind::Renewed,
        addr: address,
        vrf,
        scope,
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x09]),
            client_id: None,
        },
        state: BindingState::Active,
        ends: at.checked_add(Duration::from_secs(3_600)).expect("a time"),
        hostname: hostname.map(str::to_owned),
        node: NODE,
        revision: None,
        names: None,
    }
}

#[tokio::test]
async fn an_old_full_row_answers_its_own_host_name() {
    let store = mem_store();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let old = event_at(at(5), vrf, scope, addr(11), Some("legacy"));
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    put_old(&mut batch, &old);
    store.propose(batch).await.expect("the row is written");

    let history = history_of(&store, addr(11)).await;
    assert_eq!(
        names(&history),
        [(
            LeaseEventKind::Renewed,
            Some(HistoryNames::Stored),
            Some("legacy")
        )]
    );
    assert_eq!(history[0].revision, None, "an old row names no lease row");
}

#[tokio::test]
async fn the_purge_deletes_lean_and_old_rows_alike() {
    let store = mem_store();
    let (vrf, scope) = (VrfId::generate(), PrefixId::generate());
    let ago = |days: u64, extra: u64| {
        let now = Timestamp::now().unix_nanos();
        Timestamp::from_unix_nanos(now - i128::from(days * 86_400 + extra) * 1_000_000_000)
            .expect("a time")
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
    // 20 days old (twenty rows, alternating shapes) and one day old (four rows).
    for (days, count) in [(20, 20u64), (1, 4)] {
        for k in 0..count {
            let event = event_at(ago(days, k * 60 + 60), vrf, scope, addr(12), Some("legacy"));
            if k % 2 == 0 {
                put_old(&mut batch, &event);
            } else {
                batch
                    .put_typed(
                        &tables::HISTORY,
                        &(event.at, event.vrf, event.addr),
                        &HistoryRow::of(&LeaseEvent {
                            revision: Some(tenko_core::Revision(7)),
                            ..event
                        }),
                    )
                    .expect("the lean row encodes");
            }
        }
    }
    batch
        .put_typed(
            &tables::SETTINGS,
            &(),
            &DhcpSettings {
                history_days: Some(10),
                ..DhcpSettings::default()
            },
        )
        .expect("encodes");
    store.propose(batch).await.expect("the rows are written");
    assert_eq!(rows(store.as_ref()).await.history.len(), 24);

    let service = PurgeService::new(
        Arc::clone(&store),
        Arc::new(HistoryRetention::new(HistoryProfile::Home, None)),
        PurgeSettings {
            period: Duration::from_secs(3_600),
            batch: 5,
        },
    );
    let round = service.round(0, Timestamp::now()).await.expect("a round");
    assert_eq!(round.purged, 20, "the old and the lean rows of 20 days ago");
    let left = rows(store.as_ref()).await.history;
    assert_eq!(left.len(), 4);
    assert!(left.iter().all(|event| event.at >= round.cutoff));
    // The rows left decode by their own shapes.
    assert_eq!(
        left.iter()
            .filter(|event| event.names == Some(HistoryNames::Stored))
            .count(),
        2,
        "two old rows and two lean ones"
    );
}
