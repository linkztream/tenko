//! The listeners and workers over loopback (WP7.3): a relay-mode listener, the DORA path,
//! a renewal and a release through the in-memory store, the ACK sent only after the commit
//! and the lease table updated from it, the store-refusal drop of P3-Q14, and the same
//! answers with the metrics off (M33).

mod engine_world;

use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::{Arc, RwLock},
    time::Duration,
};

use engine_world::{Ask, World, ip};
use tenko_core::testing::wait_until;
use tenko_core::{NodeId, dhcp::BindingState};
use tenko_dhcp::{
    lease::{LeaseTable, MemLeaseTable},
    server::{DhcpServer, Listen, ServerConfig, SocketLayout},
    store::{LeaseStore, MemLeaseStore},
    v4::{
        Message, MessageType,
        engine::{ListenMode, MetricsSnapshot},
    },
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn relayed(kind: MessageType, client: u8) -> Ask {
    let mut ask = Ask::new(kind, client);
    ask.giaddr = Some(LOOPBACK);
    ask.subnet = Some(ip("192.0.2.0"));
    ask
}

fn exchange(relay: &UdpSocket, server: SocketAddrV4, ask: &Ask) -> Option<Vec<u8>> {
    relay.send_to(&ask.bytes(), server).expect("send");
    let mut buf = [0u8; 1500];
    match relay.recv_from(&mut buf) {
        Ok((len, _)) => Some(buf[..len].to_vec()),
        Err(_) => None,
    }
}

/// The server of `world` on loopback over the in-memory store, answering `relay_port`.
fn start(
    world: &World,
    relay_port: u16,
    workers: usize,
    metrics: bool,
) -> (DhcpServer<RwLock<MemLeaseTable>>, Arc<MemLeaseStore>) {
    let store = Arc::new(MemLeaseStore::with_capacity(NodeId(1), 1_024));
    let mut config = ServerConfig {
        listen: vec![Listen {
            address: SocketAddrV4::new(LOOPBACK, 0),
            mode: ListenMode::Relay,
            interface: None,
        }],
        workers,
        layout: SocketLayout::Shared,
        node: NodeId(1),
        // Lab: the relay on loopback is trusted as every sender was before the relay list.
        guard: std::sync::Arc::new(tenko_dhcp::guard::Guard::new(
            tenko_dhcp::guard::DhcpProfile::Lab,
        )),
        metrics,
        ..ServerConfig::default()
    };
    config.engine.relay_port = relay_port;
    let driven = Arc::clone(&store);
    let server = DhcpServer::start(
        &config,
        world.image.clone(),
        world.leases.clone(),
        Arc::clone(&store) as Arc<dyn LeaseStore>,
        Some(Box::new(move || {
            driven.commit();
        })),
    )
    .expect("start");
    (server, store)
}

#[test]
fn a_relay_listener_runs_dora_renew_and_release_through_the_store() {
    let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
    relay
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");
    let relay_port = relay.local_addr().expect("addr").port();
    let world = World::new();
    let (server, store) = start(&world, relay_port, 2, true);
    let address = server.local_addrs()[0];

    // DISCOVER and OFFER.
    let offer = exchange(&relay, address, &relayed(MessageType::Discover, 0x30)).expect("offer");
    let offer = Message::parse(&offer).expect("parse");
    assert_eq!(offer.message_type().expect("53"), Some(MessageType::Offer));
    let addr = offer.yiaddr();
    assert_eq!(addr.octets()[..3], [192, 0, 2]);
    assert_eq!(offer.server_identifier().expect("54"), Some(LOOPBACK));
    assert!(store.leases().is_empty(), "a DISCOVER writes nothing");

    // REQUEST and ACK: the ACK comes after the commit, and the table holds the row.
    let mut request = relayed(MessageType::Request, 0x30);
    request.requested = Some(addr);
    request.server_id = Some(LOOPBACK);
    let ack = exchange(&relay, address, &request).expect("ack");
    let ack = Message::parse(&ack).expect("parse");
    assert_eq!(ack.message_type().expect("53"), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr(), addr);
    let committed = store.leases();
    let row = committed
        .values()
        .find(|lease| lease.addr == addr)
        .expect("committed");
    assert_eq!(row.state, BindingState::Active);
    wait_until("the table takes the commit", || {
        server.with_table(|table| table.lease(row.vrf, addr).is_some_and(|l| &l == row))
    });

    // A renewal through the relay moves the end.
    let mut renew = relayed(MessageType::Request, 0x30);
    renew.ciaddr = Some(addr);
    let first_end = row.ends;
    std::thread::sleep(Duration::from_millis(1_100));
    let renewed = exchange(&relay, address, &renew).expect("renewal ack");
    assert_eq!(
        Message::parse(&renewed)
            .expect("parse")
            .message_type()
            .expect("53"),
        Some(MessageType::Ack)
    );
    let vrf = row.vrf;
    wait_until("the renewal is applied", || {
        server.with_table(|table| table.get(vrf, addr).is_some_and(|l| l.ends > first_end))
    });

    // A release is committed without a reply.
    let mut release = relayed(MessageType::Release, 0x30);
    release.ciaddr = Some(addr);
    release.server_id = Some(LOOPBACK);
    assert!(
        exchange(&relay, address, &release).is_none(),
        "no reply to a release"
    );
    wait_until("the release is committed", || {
        store
            .leases()
            .values()
            .any(|lease| lease.addr == addr && lease.state == BindingState::Released)
    });

    // While the store refuses, a new lease is dropped and counted.
    store.set_refusing(true);
    let mut refused = relayed(MessageType::Request, 0x31);
    refused.requested = Some(ip("192.0.2.170"));
    refused.server_id = Some(LOOPBACK);
    assert!(exchange(&relay, address, &refused).is_none());
    store.set_refusing(false);

    let metrics = server.metrics();
    assert_eq!(metrics.packets("discover", "answered"), 1);
    assert_eq!(metrics.packets("request", "answered"), 2);
    assert_eq!(metrics.packets("release", "answered"), 1);
    assert_eq!(metrics.dropped("store_refused"), 1);
    assert_eq!(metrics.store_refused, 1);
    assert_eq!(
        metrics.exchange[0].0.iter().sum::<u64>(),
        1,
        "one offer timed"
    );
    assert_eq!(
        metrics.exchange[1].0.iter().sum::<u64>(),
        2,
        "two acks timed"
    );
    assert_eq!(metrics.commit.0.iter().sum::<u64>(), 3, "three commits");
    assert_eq!(server.in_flight(), 0);
    server.stop();
}

/// One client's DORA, a refused address (NAK) and a request the store refuses, over a server
/// with the metrics on or off: the three replies and the counters.
fn answers_and_counters(world: &World, metrics: bool) -> ([Vec<u8>; 3], MetricsSnapshot) {
    let relay = UdpSocket::bind(SocketAddrV4::new(LOOPBACK, 0)).expect("bind");
    relay
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    // One worker answers in order: a reply shows that what was sent before it is done.
    let relay_port = relay.local_addr().expect("addr").port();
    let (server, store) = start(world, relay_port, 1, metrics);
    let address = server.local_addrs()[0];

    let offer = exchange(&relay, address, &relayed(MessageType::Discover, 0x30)).expect("offer");
    let mut request = relayed(MessageType::Request, 0x30);
    request.requested = Some(Message::parse(&offer).expect("parse").yiaddr());
    request.server_id = Some(LOOPBACK);
    let ack = exchange(&relay, address, &request).expect("ack");
    assert_eq!(
        Message::parse(&ack).expect("parse").message_type(),
        Ok(Some(MessageType::Ack))
    );

    store.set_refusing(true);
    let mut refused = relayed(MessageType::Request, 0x31);
    refused.requested = Some(ip("192.0.2.170"));
    refused.server_id = Some(LOOPBACK);
    relay.send_to(&refused.bytes(), address).expect("send");
    let mut foreign = relayed(MessageType::Request, 0x32);
    foreign.requested = Some(ip("198.51.100.99"));
    let nak = exchange(&relay, address, &foreign).expect("nak");
    assert_eq!(
        Message::parse(&nak).expect("parse").message_type(),
        Ok(Some(MessageType::Nak))
    );

    assert!(server.last_commit().is_some(), "not a metric: still timed");
    // The committer times an ACK after it has sent it.
    wait_until("the ACK is timed", || {
        !metrics || server.metrics().exchange[1].0.iter().sum::<u64>() == 1
    });
    let counters = server.metrics();
    server.stop();
    ([offer, ack, nak], counters)
}

/// M33 (OPS-21): the switch takes the counters away and nothing else.
#[test]
fn with_the_metrics_off_the_answers_are_the_same_and_every_counter_is_zero() {
    let world = World::new();
    let (with, on) = answers_and_counters(&world, true);
    let (without, off) = answers_and_counters(&world, false);
    assert_eq!(without, with);
    assert_eq!(off, MetricsSnapshot::default());

    // The same exchange moved these counters. It does not reach `retract`: the engine itself
    // drops the refused request, before the hand-off.
    assert_eq!(on.packets("discover", "answered"), 1);
    assert_eq!(on.packets("request", "answered"), 1);
    assert_eq!((on.naks, on.store_refused), (1, 1));
    assert_eq!(on.dropped("store_refused"), 1);
    for (step, times) in [&on.exchange[0], &on.exchange[1], &on.commit]
        .into_iter()
        .enumerate()
    {
        assert_eq!(times.0.iter().sum::<u64>(), 1, "step {step}");
    }
}
