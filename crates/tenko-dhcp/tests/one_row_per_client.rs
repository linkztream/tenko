//! A client moved to another address at the same or an earlier client time (a clock step
//! back) through the production committer: the client index of the table, of the store, of
//! a table rebuilt from the store and of a follower fed the rows all point at the new row,
//! so that the engine knows the client: at `leases_per_mac` 1 its DISCOVER is not limited,
//! is offered its address, and its renewal is acknowledged, leaving one bound row.

mod engine_world;
mod lease_support;

use std::{net::SocketAddrV4, sync::Arc, time::Duration};

use engine_world::{Ask, World, ip, source_of};
use lease_support::{completions, decided_on, mem_store, rows, scope_rows, start};
use tenko_core::{
    Revision, Timestamp,
    dhcp::{BindingState, DhcpLimits, Lease, LeaseEventKind, LeaseRef},
};
use tenko_dhcp::{
    feed::{Change, Delta, DhcpData},
    guard::DhcpProfile,
    lease::{
        CommitSettings, LeaseFollower, LeaseTable, PendingChange, SharedLeases, StoreLeases,
        rebuild_from_view,
    },
    store::{LeaseStore, Ticket},
    v4::{
        Message, MessageType,
        engine::{Action, DropReason, Scratch},
    },
};
use tenko_store::ReadConsistency;

/// The client of these tests: MAC :30 with option 61 of type 1, as `Ask::new` sends it.
const CLIENT: u8 = 0x30;

/// A grant of `addr` to the client at `cltt`, for an hour.
fn grant(world: &World, addr: &str, cltt: Timestamp) -> PendingChange {
    let addr = ip(addr);
    let mut id = vec![1];
    id.extend(engine_world::mac(CLIENT));
    PendingChange::new(
        LeaseEventKind::Granted,
        world.vrf,
        world.scope_of(addr).prefix,
        addr,
        1,
        &engine_world::mac(CLIENT),
        Some(&id),
        BindingState::Active,
        cltt,
        cltt.checked_add(Duration::from_secs(3_600))
            .expect("a time"),
    )
}

async fn commit(store: &StoreLeases, change: &PendingChange, ticket: u64) {
    store.submit(change, Ticket(ticket)).expect("queued");
    let done = completions(store, 1, Duration::from_secs(10)).await;
    assert!(done[0].outcome.is_ok(), "{:?}", done[0]);
}

/// A follower that installed `first` and applied `rows` as the next delta.
fn follow(first: Lease, rows: [Lease; 2]) -> SharedLeases {
    let leases = SharedLeases::default();
    let mut follower = LeaseFollower::new(leases.clone());
    let mut data = DhcpData::at(Revision(1));
    data.leases.insert((first.vrf, first.addr), first);
    follower.install(&data);
    let delta = Delta {
        from: Revision(1),
        to: Revision(2),
        changes: rows
            .into_iter()
            .map(|row| Change::Lease((row.vrf, row.addr), Some(row)))
            .collect(),
    };
    follower.apply(&delta).expect("the delta applies");
    leases
}

/// The client moves from .150 to the lower .140 at `back` seconds before the old row's
/// client time (0: the same time).
async fn moved_client_is_known(back: u64) {
    let world = World::limited(
        DhcpProfile::Standard,
        DhcpLimits {
            leases_per_mac: Some(1),
            renew_cache_percent: Some(0),
            ..DhcpLimits::default()
        },
    );
    let store = mem_store();
    let (leases_store, leases, stop, task) = start(Arc::clone(&store), CommitSettings::default());
    let now = Timestamp::now();
    let old = grant(&world, "192.0.2.150", now);
    let earlier = now.checked_sub(Duration::from_secs(back)).expect("a time");
    let new = grant(&world, "192.0.2.140", earlier);
    assert_eq!(old.scope, new.scope, "one scope");
    let fence = scope_rows(store.as_ref(), &[old.scope]).await;
    let (old, new) = (decided_on(old, fence), decided_on(new, fence));
    commit(&leases_store, &old, 1).await;
    let first = rows(store.as_ref()).await.leases[&(world.vrf, old.addr)].clone();
    commit(&leases_store, &new, 2).await;

    // Every index points at the new row: the live table, the store's, a rebuild from the
    // store, and a follower fed the batch's rows after the old row.
    let found = rows(store.as_ref()).await;
    let moved = &found.leases[&(world.vrf, new.addr)];
    assert_eq!(
        (moved.cltt, moved.ends),
        (new.cltt, new.ends),
        "its own times"
    );
    let ended = &found.leases[&(world.vrf, old.addr)];
    assert_eq!(ended.state, BindingState::Expired);
    assert!(ended.ends <= old.ends, "not later than the client was told");
    let identity = moved.client.identity();
    let target = Some(LeaseRef {
        vrf: world.vrf,
        addr: new.addr,
    });
    let scope = new.scope;
    let at_of = |table: &dyn LeaseTable| {
        table.by_client(scope, &identity).map(|lease| LeaseRef {
            vrf: lease.vrf,
            addr: lease.addr,
        })
    };
    assert_eq!(at_of(&*leases.read()), target, "the live table");
    assert_eq!(
        found.index.get(&(scope, identity.clone())).copied(),
        target,
        "the store"
    );
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let rebuilt = rebuild_from_view(view.as_ref()).expect("the table rebuilds");
    assert_eq!(at_of(&rebuilt), target, "the rebuild");
    let followed = follow(
        first,
        [new.addr, old.addr].map(|addr| found.leases[&(world.vrf, addr)].clone()),
    );
    assert_eq!(at_of(&*followed.read()), target, "the follower");

    // The engine knows the client: its DISCOVER is not limited and is offered its address,
    // and its renewal is acknowledged.
    let mut scratch = Scratch::new();
    let run = |ask: &Ask, scratch: &mut Scratch| {
        let bytes = ask.bytes();
        let source: SocketAddrV4 = source_of(&bytes);
        world.run_over(&*leases.read(), &bytes, source, Timestamp::now(), scratch)
    };
    let offer = run(&Ask::new(MessageType::Discover, CLIENT), &mut scratch);
    assert_ne!(offer.action, Action::Drop(DropReason::Limited));
    let Action::Reply { len, .. } = offer.action else {
        panic!("an offer, got {offer:?}");
    };
    let offered = Message::parse(&scratch.reply[..len]).expect("an offer");
    assert_eq!(offered.yiaddr(), new.addr);
    let mut renewal = Ask::new(MessageType::Request, CLIENT);
    renewal.giaddr = None;
    renewal.ciaddr = Some(new.addr);
    let ack = run(&renewal, &mut scratch);
    assert!(
        matches!(
            ack.action,
            Action::CommitThenReply {
                kind: MessageType::Ack,
                ..
            }
        ),
        "{ack:?}"
    );
    // The world's image is built by hand: the renewal is decided on the stored scope row.
    let renewed = decided_on(scratch.change.clone(), fence);
    commit(&leases_store, &renewed, 3).await;
    stop.cancel();
    task.await.expect("the committer");

    let found = rows(store.as_ref()).await;
    let bound: Vec<_> = found
        .leases
        .values()
        .filter(|lease| lease.client.identity() == identity && lease.state == BindingState::Active)
        .map(|lease| lease.addr)
        .collect();
    assert_eq!(bound, [new.addr]);
}

#[tokio::test]
async fn a_client_moved_at_the_same_client_time_is_known_by_its_new_row() {
    moved_client_is_known(0).await;
}

#[tokio::test]
async fn a_client_moved_at_an_earlier_client_time_is_known_by_its_new_row() {
    moved_client_is_known(5).await;
}
