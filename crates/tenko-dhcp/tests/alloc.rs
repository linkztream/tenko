//! The no-allocation rule of the DHCPv4 codec, as a test: a counting global allocator
//! (`stats_alloc`, as in the DNS engine's `tests/alloc.rs`) wraps the system allocator,
//! and parsing a message, walking its options, every typed accessor, the concatenation of
//! split options and building a reply must not allocate. The first section proves that
//! the counter sees an allocation, so a pass means something.
//!
//! WP7.0 wires the same counter to the DORA path up to its commit hand-off: parse, scope
//! selection, the client identity, the filters, the reservation and lease lookups, the
//! allocator, the lease change and its hand-off to the `LeaseStore`, and the reply. The
//! engine of WP7.3 replaces the skeleton (`dora::dora`) and must keep the section at
//! zero. A deliberate allocation in a `LeaseStore::submit` makes the section fail, which
//! the test checks too, so the guard is known to bite.
//!
//! The allocator counts every thread of the process, so the file has one test that runs
//! the measured sections one after another, and the binary is its own harness (`harness =
//! false` in Cargo.toml, `tests/harness`).

// WP8.4: the world of the classes, policies and boot paths.
mod class_world;
mod dora;
// ADR 0027: the world of the engine tests with moving clients.
mod engine_world;
mod harness;
// The scopes on and off whose networks the node says it hears.
mod heard_world;
mod support;
// The world of the vendor spaces (option 43).
mod vendor_world;

use std::{alloc::System, hint::black_box, net::Ipv4Addr};

use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use support::{WELL_FORMED, fixture};
use tenko_dhcp::guard::{DhcpProfile, Guard};
use tenko_dhcp::v4::{
    ClientFqdn, DomainSearch, Message, MessageBuilder, MessageType, Route, Routes, WireName, code,
};

/// Lab: every sender is a trusted relay, as before the relay list existed.
/// Standard: the relay list of the image applies, and the limits per client and per scope
/// run, so that the measured path holds them too.
static GUARD: std::sync::LazyLock<Guard> =
    std::sync::LazyLock::new(|| Guard::new(DhcpProfile::Standard));

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// Runs `f` `rounds` times after one warm-up round and returns the allocations, the
/// reallocations and the bytes allocated during the measured rounds.
fn measure(rounds: usize, mut f: impl FnMut()) -> (usize, usize, usize) {
    f();
    let region = Region::new(GLOBAL);
    for _ in 0..rounds {
        f();
    }
    let stats = region.change();
    (
        stats.allocations,
        stats.reallocations,
        stats.bytes_allocated,
    )
}

/// Every read a server makes of a request, folded into a number so nothing is optimized
/// away.
fn read_all(bytes: &[u8]) -> usize {
    let Ok(message) = Message::parse(bytes) else {
        return 0;
    };
    let mut sum = usize::from(message.op()) + message.xid() as usize;
    sum += message.chaddr().map_or(0, <[u8]>::len);
    sum += usize::from(message.mac().is_ok());
    sum += usize::from(message.overload().unwrap_or(0));
    sum += message.server_name().ok().flatten().map_or(0, <[u8]>::len);
    sum += message.boot_file_str().ok().flatten().map_or(0, str::len);
    let mut scratch = [0u8; 1024];
    for option in message.options() {
        let Ok(option) = option else { break };
        sum += option.data.len();
        sum += message
            .option_data(option.code, &mut scratch)
            .ok()
            .flatten()
            .map_or(0, <[u8]>::len);
    }
    sum += usize::from(
        message
            .message_type()
            .ok()
            .flatten()
            .map_or(0, MessageType::code),
    );
    sum += usize::from(message.server_identifier().ok().flatten().is_some());
    sum += usize::from(message.requested_address().ok().flatten().is_some());
    sum += message.lease_time().ok().flatten().unwrap_or(0) as usize;
    sum += message
        .parameter_request_list()
        .ok()
        .flatten()
        .map_or(0, <[u8]>::len);
    sum += message.max_reply_len();
    sum += message
        .vendor_class_identifier()
        .ok()
        .flatten()
        .map_or(0, <[u8]>::len);
    if let Ok(Some(id)) = message.client_identifier() {
        sum += usize::from(id.kind());
        if let Some((iaid, duid)) = id.iaid_duid() {
            sum +=
                iaid as usize + usize::from(duid.kind()) + duid.enterprise().unwrap_or(0) as usize;
        }
    }
    sum += message.host_name().ok().flatten().map_or(0, <[u8]>::len);
    if let Ok(Some(fqdn)) = message.client_fqdn() {
        sum += fqdn.name().as_wire().len() + usize::from(fqdn.flags());
    }
    if let Ok(Some(relay)) = message.relay_agent_info() {
        sum += relay.circuit_id().map_or(0, <[u8]>::len) + relay.remote_id().map_or(0, <[u8]>::len);
    }
    if let Ok(Some(architectures)) = message.client_architectures() {
        sum += architectures.iter().map(usize::from).sum::<usize>();
    }
    if let Ok(Some(interface)) = message.network_interface() {
        sum += usize::from(interface.minor);
    }
    if let Ok(Some(machine)) = message.machine_id() {
        sum += machine.guid().map_or(0, |guid| usize::from(guid[0]));
    }
    if let Ok(Some(servers)) = message.domain_name_servers() {
        sum += servers.len();
    }
    if let Ok(Some(data)) = message.option_data(code::DOMAIN_SEARCH, &mut scratch)
        && let Ok(list) = DomainSearch::parse(data)
    {
        sum += list.iter().map(|name| name.as_wire().len()).sum::<usize>();
    }
    if let Ok(Some(data)) = message.option_data(code::CLASSLESS_STATIC_ROUTES, &mut scratch)
        && let Ok(routes) = Routes::parse(code::CLASSLESS_STATIC_ROUTES, data)
    {
        sum += routes
            .iter()
            .map(|route| usize::from(route.prefix_len))
            .sum::<usize>();
    }
    sum
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("an address")
}

/// The ACK of `fixtures/ack-fqdn-search.hex`, written into `out`.
fn build_ack(request: &[u8], search: &[WireName], out: &mut [u8]) -> usize {
    let request = Message::parse(request).expect("parse");
    let mut reply = MessageBuilder::reply(out, &request, MessageType::Ack).expect("reply");
    reply
        .yiaddr(ip("192.0.2.50"))
        .server_identifier(ip("198.51.100.10"))
        .and_then(|b| b.lease_time(86_400))
        .and_then(|b| b.renewal_time(43_200))
        .and_then(|b| b.rebinding_time(75_600))
        .and_then(|b| b.subnet_mask(ip("255.255.255.0")))
        .and_then(|b| b.routers(&[ip("192.0.2.1")]))
        .and_then(|b| b.domain_name_servers(&[ip("192.0.2.53"), ip("198.51.100.53")]))
        .and_then(|b| b.domain_name(b"example.test"))
        .and_then(|b| b.domain_search(search))
        .expect("options");
    let fqdn = request.client_fqdn().expect("ok").expect("81");
    reply
        .client_fqdn(ClientFqdn::FLAG_S | ClientFqdn::FLAG_E, &fqdn.name())
        .expect("81");
    let relay = request.relay_agent_info().expect("ok").expect("82");
    reply.relay_agent_info(relay.as_bytes()).expect("82");
    reply.finish().expect("finish")
}

/// An OFFER that overloads into `file` and `sname` and an ACK with split routes.
fn build_overload_and_split(request: &[u8], routes: &[Route], out: &mut [u8]) -> usize {
    let request = Message::parse(request).expect("parse");
    let mut offer =
        MessageBuilder::reply(&mut out[..300], &request, MessageType::Offer).expect("reply");
    offer
        .allow_overload()
        .expect("overload")
        .server_identifier(ip("198.51.100.10"))
        .and_then(|b| b.vendor_specific(&[7; 120]))
        .and_then(|b| b.tftp_server_name(b"tftp.example.test"))
        .and_then(|b| b.bootfile_name(b"boot/x64/bootfile.efi"))
        .and_then(|b| b.pad_to(300))
        .expect("options");
    let mut len = offer.finish().expect("finish");
    let mut ack = MessageBuilder::reply(out, &request, MessageType::Ack).expect("reply");
    ack.classless_routes(routes).expect("121");
    len += ack.finish().expect("finish");
    len
}

fn main() {
    harness::run(
        "the_codec_and_the_dora_path_do_not_allocate",
        the_codec_and_the_dora_path_do_not_allocate,
    );
}

fn the_codec_and_the_dora_path_do_not_allocate() {
    the_codec_does_not_allocate();
    // WP7.3: the engine runs the fixtures and the request corpus (`fixtures/requests`).
    let mut requests: Vec<Vec<u8>> = WELL_FORMED.iter().map(|name| fixture(name)).collect();
    requests.extend(corpus());
    dora::section(&requests, GLOBAL);
    // WP8.5: the worker's step of conflict detection.
    conflict_section(&requests);
    // WP8.4: classes, policies, network boot and proxy DHCP.
    class_section();
    // Option 43 of the vendor spaces, merged over the levels, and the PXE boot reply.
    vendor_section();
    // ADR 0027: the short lease and the activity of a client a move job moves.
    moving_section();
    // WP14.2: reservations by Windows' key.
    windows_key_section();
    // The options a full reply leaves out, their metric and their log.
    left_out_section();
    // When the node last heard each scope's network, on or off.
    heard_section();
}

// Noting a request on its scope's cell, once a second, does not allocate: a scope that is off
// through its relay and on the listener's link, one a denied device names, one its relay may
// not name, and one that is on.
fn heard_section() {
    use engine_world::{Ask, SERVER, World, at, ip, t0};
    use heard_world::{DENIED, image, net};
    use std::net::SocketAddrV4;
    use tenko_dhcp::v4::engine::Scratch;

    let (relay, elsewhere) = (ip("192.0.2.1"), ip("203.0.113.1"));
    let (off, on) = (net("192.0.2.0/25", false), net("192.0.2.128/25", true));
    let (own, outside) = (net("198.51.100.0/24", false), net("203.0.113.0/24", false));
    let mut world = World::trusting(DhcpProfile::Home, None);
    let listed = "192.0.2.1/32=192.0.2.0/24";
    world.image = image(&[&off, &on, &own, &outside], &[listed], None, t0());
    let ask = |client, giaddr| {
        let ask = Ask {
            giaddr,
            ..Ask::new(MessageType::Discover, client)
        };
        (ask.bytes(), giaddr.map_or(Ipv4Addr::UNSPECIFIED, |_| relay))
    };
    let requests = [
        ask(1, Some(relay)),
        ask(DENIED, Some(relay)),
        ask(1, Some(ip("192.0.2.129"))),
        ask(1, None),
        ask(1, Some(elsewhere)),
    ];
    assert!(own.network.contains(&std::net::IpAddr::V4(SERVER)));
    let mut scratch = Scratch::new();
    let mut secs = 0;
    let (allocations, reallocations, bytes) = measure(50, || {
        secs += 1;
        for (bytes, source) in &requests {
            let source = SocketAddrV4::new(*source, 67);
            black_box(world.run_from(black_box(bytes), source, at(secs), &mut scratch));
        }
    });
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "what the node says it hears"
    );
    // The measured rounds took the way that writes, and the refused relay the one that logs.
    for (scope, heard) in [(&off, true), (&on, true), (&own, true), (&outside, false)] {
        let row = (world.image.heard().report(|_| true).into_iter())
            .find(|row| row.scope == scope.id)
            .expect("a row");
        let last = row.last.map(|last| last.at);
        assert_eq!(last, heard.then(|| at(secs)), "{}", scope.network);
    }
    let refused = world.guard.relay_report(Some(&world.image)).refused;
    assert_eq!((refused.len(), refused[0].count), (1, secs));
}

// Forty options without room: the reply that leaves out the first one, the log filling up and
// then full, and the renewal do not allocate.
fn left_out_section() {
    use engine_world::{Ask, World, at, ip};
    use tenko_core::dhcp::OptionValue;
    use tenko_dhcp::{
        image::ImageBuilder,
        v4::engine::{Action, Scratch},
    };

    let mut world = World::new();
    let codes: Vec<u8> = (160..200).collect();
    let mut builder = ImageBuilder::new(world.image.revision());
    for held in world.image.scopes() {
        let mut held = held.clone();
        held.options = codes
            .iter()
            .map(|&code| OptionValue::v4(code, vec![0; 300]))
            .collect();
        builder.scope(held);
    }
    builder
        .limits(world.image.limits().clone())
        .relays(world.image.relay_trust().clone());
    world.image = builder.build();
    // The warm-up asks for none of the forty, so the first one is left out in the region.
    let warm_discover = Ask::new(MessageType::Discover, 0x30);
    let warm_renew = Ask {
        giaddr: None,
        ciaddr: Some(ip("192.0.2.110")),
        ..Ask::new(MessageType::Request, 0x10)
    };
    let warm_up = [warm_discover.bytes(), warm_renew.bytes()];
    let [discover, renew] = [warm_discover, warm_renew].map(|ask| {
        let prl = codes.clone();
        Ask { prl, ..ask }.bytes()
    });
    let mut scratch = Scratch::new();
    let mut answered = 0;
    let mut run = |bytes: &[u8], secs| {
        let answer = world.run(black_box(bytes), at(secs), &mut scratch);
        answered += usize::from(!matches!(answer.action, Action::Drop(_)));
    };
    for bytes in &warm_up {
        run(bytes, 0);
    }
    let region = Region::new(GLOBAL);
    for secs in 0..50 {
        run(&discover, secs);
        run(&renew, secs);
    }
    let stats = region.change();
    assert_eq!(answered, 102, "the engine answers every request");
    assert_eq!(
        (
            stats.allocations,
            stats.reallocations,
            stats.bytes_allocated
        ),
        (0, 0, 0),
        "the options a full reply leaves out"
    );
    let rows = world.guard.limit_report(None).warnings();
    assert!(
        rows.iter().any(|row| row.code == "dhcp.options.left_out"),
        "{rows:?}"
    );
}

// WP14.2: with a reservation by Windows' key in the image (so the lookup by that key runs
// on every request the other lookups miss), the reservation's client in two forms and a
// client that matches no reservation do not allocate; the client gets its reservation.
fn windows_key_section() {
    use engine_world::{Ask, World, at, ip};
    use tenko_core::{HostId, InterfaceId, dhcp::lease::WINDOWS_KEY_TAG};
    use tenko_dhcp::{
        image::ReservationImage,
        v4::engine::{Action, Scratch},
    };

    const KEY: [u8; 6] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
    let reserved = ip("192.0.2.40");
    let mut world = World::new();
    let held = ReservationImage {
        scope: world.scope_of(reserved).prefix,
        addr: reserved,
        host: HostId::generate(),
        interface: InterfaceId::generate(),
        identity: [&[WINDOWS_KEY_TAG][..], &KEY].concat(),
        options: Vec::new(),
    };
    world.reserve(|_| {}, [held]);
    let ask = |kind: MessageType, client: u8, kind_octet: u8, key: &[u8]| {
        let mut ask = Ask::new(kind, client);
        ask.id = Some([&[kind_octet][..], key].concat());
        ask
    };
    let mut select = ask(MessageType::Request, 0x41, 1, &KEY);
    select.requested = Some(reserved);
    select.server_id = Some(engine_world::SERVER);
    // A client without option 61 whose `chaddr` is the key.
    let mut bare = Ask::new(MessageType::Discover, 0x44);
    (bare.chaddr, bare.with_id, bare.id) = (Some(KEY), false, None);
    let requests = [
        bare.bytes(),
        ask(MessageType::Discover, 0x41, 1, &KEY).bytes(),
        ask(MessageType::Discover, 0x42, 0xff, &KEY).bytes(),
        select.bytes(),
        ask(
            MessageType::Discover,
            0x43,
            1,
            &[0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x99],
        )
        .bytes(),
    ];
    let mut scratch = Scratch::new();
    for bytes in &requests[..3] {
        let answer = world.run(bytes, at(60), &mut scratch);
        let Action::Reply { len, .. } = answer.action else {
            panic!("an offer: {answer:?}");
        };
        let offered = Message::parse(&scratch.reply[..len])
            .expect("parsed")
            .yiaddr();
        assert_eq!(offered, reserved, "the client gets its reservation");
    }
    let mut answered = 0;
    let (allocations, reallocations, bytes) = measure(50, || {
        for bytes in &requests {
            let answer = world.run(black_box(bytes), at(60), &mut scratch);
            answered += usize::from(!matches!(answer.action, Action::Drop(_)));
        }
    });
    assert!(answered > 0, "the engine answers");
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "the lookup by Windows' key"
    );
}

// ADR 0027: with clients of move jobs in the image, the renewal that gets the short lease,
// the renewal of another client, the rebinding through the new network's relay that is
// NAKed and the DISCOVER there (both noted as the client's activity) do not allocate.
fn moving_section() {
    use engine_world::{Ask, World, at, ip, mac};
    use tenko_core::{
        JobId, MacAddr,
        dhcp::{MovingClient, MovingLease},
    };
    use tenko_dhcp::v4::engine::{Action, Scratch};

    let world = World::moving(|vrf, target| {
        (0x10..0x18u8)
            .map(|k| MovingClient {
                job: JobId::generate(),
                mac: MacAddr::new(mac(k)),
                lease: Some(MovingLease {
                    vrf,
                    addr: Ipv4Addr::new(192, 0, 2, 100 + k),
                }),
                short_secs: 120,
                target: Some(target),
                until: at(3_000),
                extended: false,
            })
            .collect()
    });
    let renew = |k: u8| {
        let mut ask = Ask::new(MessageType::Request, k);
        ask.giaddr = None;
        ask.ciaddr = Some(ip("192.0.2.110"));
        ask.bytes()
    };
    let rebind = {
        let mut ask = Ask::new(MessageType::Request, 0x10);
        ask.giaddr = Some(ip("198.51.100.1"));
        ask.ciaddr = Some(ip("192.0.2.110"));
        ask.bytes()
    };
    let discover = {
        let mut ask = Ask::new(MessageType::Discover, 0x10);
        ask.giaddr = Some(ip("198.51.100.1"));
        ask.bytes()
    };
    let requests = [renew(0x10), renew(0x32), rebind, discover];
    let mut scratch = Scratch::new();
    let mut acked = 0;
    let (allocations, reallocations, bytes) = measure(50, || {
        for bytes in &requests {
            let answer = world.run(black_box(bytes), at(60), &mut scratch);
            acked += usize::from(matches!(answer.action, Action::CommitThenReply { .. }));
        }
    });
    assert!(acked > 0, "the engine answers the renewals");
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "the short lease and the activity of moving clients"
    );
}

// WP8.4: the engine over an image with classes and policies (the matcher's decision, the
// class allow lists of scopes and pools, a policy range, the boot options of PXE, iPXE and
// UEFI HTTP boot, reservations by MAC for clients with option 61) and the proxy DHCP path
// do not allocate.
fn class_section() {
    use std::net::SocketAddrV4;

    use class_world::{Ask, RELAY_L, World, type1_id};
    use tenko_dhcp::v4::engine::{Action, Scratch};

    let world = World::new();
    let requests: Vec<Vec<u8>> = vec![
        Ask::pxe(0x80, 0).bytes(),
        Ask::pxe(0x81, 7).bytes(),
        Ask {
            user_class: Some(b"iPXE".to_vec()),
            ..Ask::pxe(0x82, 0)
        }
        .bytes(),
        Ask {
            vendor_class: Some(b"HTTPClient:Arch:00016:UNDI:003001".to_vec()),
            architecture: Some(16),
            ..Ask::discover(0x83)
        }
        .bytes(),
        Ask {
            vendor_class: Some(b"Printer-Laser-2".to_vec()),
            ..Ask::discover(0x60)
        }
        .bytes(),
        Ask::discover(0x45).bytes(),
        Ask::discover(0x20).with_id(type1_id(0x20)).bytes(),
        Ask::discover(0x31).with_id(type1_id(0x31)).bytes(),
    ];
    let mut scratch = Scratch::new();
    let source = SocketAddrV4::new(RELAY_L, 67);
    let mut answered = 0;
    let (allocations, reallocations, bytes) = measure(50, || {
        for bytes in &requests {
            let answer = world.run_from(black_box(bytes), source, &mut scratch);
            answered += usize::from(matches!(answer.action, Action::Reply { .. }));
            let answer = world.proxy(black_box(bytes), source, &mut scratch);
            answered += usize::from(matches!(answer.action, Action::Reply { .. }));
        }
    });
    assert!(answered > 0, "the engine answers the class requests");
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "classes, policies and network boot"
    );
}

// The sub-options of the vendor spaces are merged over the levels and written into the
// worker's buffer without allocating: DISCOVERs, an INFORM, a client with a policy and one with a
// reservation, a raw option 43 and a PXE client, on the DORA path and the proxy path.
fn vendor_section() {
    use class_world::{Ask, ip};
    use tenko_dhcp::v4::{
        MessageType, code,
        engine::{Action, Scratch},
    };

    let world = vendor_world::World::new();
    let ap = |client: u8, class: &[u8]| Ask {
        vendor_class: Some(class.to_vec()),
        prl: vec![code::SUBNET_MASK, code::ROUTERS, code::VENDOR_SPECIFIC],
        ..Ask::discover(client)
    };
    let requests: Vec<Vec<u8>> = vec![
        ap(0x60, b"Cisco AP c3700").bytes(),
        ap(0x61, b"ubnt").bytes(),
        ap(0x71, b"ubnt").bytes(),
        ap(0x72, b"ubnt").bytes(),
        ap(0x73, b"ubnt").bytes(),
        Ask {
            kind: MessageType::Inform,
            ciaddr: Some(ip("192.0.2.150")),
            ..ap(0x65, b"ubnt")
        }
        .bytes(),
        Ask::pxe(0x81, 7).bytes(),
    ];
    let mut scratch = Scratch::new();
    let mut answered = 0;
    let (allocations, reallocations, bytes) = measure(50, || {
        for bytes in &requests {
            let answer = world.run(black_box(bytes), &mut scratch);
            answered += usize::from(matches!(answer.action, Action::Reply { .. }));
            let answer = world.proxy(black_box(bytes), &mut scratch);
            answered += usize::from(matches!(answer.action, Action::Reply { .. }));
        }
    });
    assert!(answered > 0, "the engine answers the vendor requests");
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "vendor spaces in option 43"
    );
}

// WP8.5: the worker's step of conflict detection does not allocate: the rules of when, the
// park into the pending table, the DECLINE limit and its report (and the dispatcher's take
// of a parked slot).
#[allow(
    clippy::too_many_lines,
    reason = "the world, the step and the measure, read top to bottom"
)]
fn conflict_section(requests: &[Vec<u8>]) {
    use std::{
        net::SocketAddrV4,
        time::{Duration, Instant},
    };

    use tenko_core::{
        NodeId, Timestamp,
        dhcp::{BindingState, LeaseEventKind, lease::MAX_IDENTITY},
    };
    use tenko_dhcp::{
        allocator::SingleNode,
        conflict::{
            ConflictSettings, Conflicts, Parked, Report, ReportKind,
            pending::Parking,
            rules::{self, candidate},
        },
        lease::{LeaseTable as _, MemLeaseTable, PendingChange},
        v4::engine::{
            self, Action, Context, EngineSettings, HashedAllocator, ListenMode, OfferTable,
            Received, Scratch,
        },
    };

    let interface = Ipv4Addr::new(198, 51, 100, 10);
    let mut links = vec![interface];
    for bytes in requests {
        if let Ok(message) = Message::parse(bytes)
            && !message.giaddr().is_unspecified()
        {
            links.push(message.giaddr());
        }
    }
    let image = dora::image(&links);
    let now = Timestamp::now();
    let mut leases = MemLeaseTable::default();
    let scope = &image.scopes()[0];
    let change = PendingChange::new(
        LeaseEventKind::Granted,
        scope.vrf,
        scope.prefix,
        Ipv4Addr::from(u32::from(scope.pools[0].first) + 5),
        1,
        &[0x00, 0x00, 0x5e, 0x00, 0x53, 0xee],
        None,
        BindingState::Active,
        now,
        now.checked_add(Duration::from_secs(3_600)).expect("time"),
    );
    leases.apply(change.to_lease(NodeId(1), None));
    let conflicts = Conflicts::new(&ConflictSettings {
        pending: 64,
        ..ConflictSettings::default()
    });
    let offers = OfferTable::with_capacity(1_024);
    let settings = EngineSettings::default();
    let mut scratch = Scratch::new();
    let mut taken = Parked::boxed();
    let mut parked = 0usize;
    let mut declines = 0usize;
    let mut identity = [0u8; MAX_IDENTITY];
    let mut step = || {
        for bytes in requests {
            let ctx = Context {
                image: &image,
                leases: &leases,
                offers: &offers,
                ownership: &SingleNode,
                allocator: &HashedAllocator,
                settings: &settings,
                guard: &GUARD,
                accepting: true,
                now,
            };
            let received = Received {
                bytes: black_box(bytes),
                source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 67),
                local: interface,
                mode: ListenMode::Relay,
            };
            let answer = engine::handle(&ctx, &received, &mut scratch);
            if let Action::Reply { len, dest, .. } = answer.action
                && let Some(found) = candidate(
                    &conflicts,
                    &GUARD,
                    &image,
                    &leases,
                    &received,
                    &scratch.reply[..len],
                    now,
                )
                && conflicts.park(&Parking {
                    request: bytes,
                    source: received.source,
                    local: interface,
                    mode: ListenMode::Relay,
                    listener: 0,
                    worker: 0,
                    reply: &scratch.reply[..len],
                    dest,
                    candidate: found,
                    received: Instant::now(),
                })
            {
                parked += 1;
                let ready = conflicts.pending().next_ready().expect("a parked slot");
                assert!(
                    conflicts
                        .pending()
                        .take(ready.index, ready.generation, &mut taken)
                );
            }
            if let Some(len) = rules::identity_of(bytes, &mut identity)
                && conflicts.decline_allowed(&identity[..len], Instant::now())
            {
                declines += 1;
                conflicts.declined(&Report {
                    kind: ReportKind::Decline,
                    vrf: scope.vrf,
                    prefix: scope.prefix,
                    addr: Ipv4Addr::new(192, 0, 2, 150),
                    mac: None,
                    at: now,
                });
            }
        }
    };
    step();
    let region = Region::new(GLOBAL);
    for _ in 0..20 {
        step();
    }
    let stats = region.change();
    assert_eq!(
        (
            stats.allocations,
            stats.reallocations,
            stats.bytes_allocated
        ),
        (0, 0, 0),
        "the worker's step of conflict detection"
    );
    assert!(parked > 0, "offers were parked");
    assert!(declines > 0, "declines were counted");
}

/// The requests of `fixtures/requests/*.hex` (WP7.3), in name order.
fn corpus() -> Vec<Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/requests");
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the corpus")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.strip_suffix(".hex").map(str::to_owned)
        })
        .collect();
    names.sort();
    names
        .iter()
        .map(|name| fixture(&format!("requests/{name}")))
        .collect()
}

/// The codec's sections (WP7.1a).
fn the_codec_does_not_allocate() {
    // The counter sees an allocation.
    let (allocations, _, bytes) = measure(10, || {
        let v: Vec<u8> = black_box(Vec::with_capacity(64));
        black_box(&v);
    });
    assert_eq!(allocations, 10);
    assert!(bytes >= 640);

    // Everything the tests need is loaded before the measured sections.
    let fixtures: Vec<Vec<u8>> = WELL_FORMED.iter().map(|name| fixture(name)).collect();
    let malformed: Vec<Vec<u8>> = support::MALFORMED
        .iter()
        .map(|name| fixture(name))
        .collect();
    let request = fixture("relayed-request");
    let discover = fixture("windows-discover");
    let search = [
        WireName::from_str_text("eng.example.test.").expect("name"),
        WireName::from_str_text("marketing.example.test.").expect("name"),
    ];
    let routes: Vec<Route> = (0..40u8)
        .map(|host| Route {
            destination: Ipv4Addr::new(203, 0, 113, host),
            prefix_len: 32,
            router: ip("192.0.2.254"),
        })
        .collect();

    let mut total = 0;
    let (allocations, reallocations, bytes) = measure(100, || {
        for bytes in fixtures.iter().chain(&malformed) {
            total += read_all(black_box(bytes));
        }
    });
    assert!(total > 0);
    assert_eq!(
        (allocations, reallocations, bytes),
        (0, 0, 0),
        "parsing and reading"
    );

    let mut out = [0u8; 1500];
    let (allocations, reallocations, bytes) = measure(100, || {
        let len = build_ack(black_box(&request), &search, &mut out);
        black_box(&out[..len]);
        let len = build_overload_and_split(black_box(&discover), &routes, &mut out);
        black_box(len);
    });
    assert_eq!((allocations, reallocations, bytes), (0, 0, 0), "building");
}
