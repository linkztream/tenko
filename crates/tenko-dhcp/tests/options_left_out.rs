//! What a full reply leaves out, through both engines: an option without room is left out
//! whole, counted in `tenko_dhcp_options_left_out_total{family}` and named in the health row
//! `dhcp.options.left_out`. The DHCPv4 clients send no option 57 unless a test says so, so
//! their replies hold 548 octets. Documentation addresses (RFC 5737, RFC 3849) and MACs (RFC
//! 7042) only.
//!
//! That none of it allocates is in `tests/alloc.rs` and `tests/alloc6.rs`, the offer built
//! again after an address conflict in `tests/conflict.rs`, the busy log in the unit tests.

mod class_world;
mod engine6_world;
mod engine_world;

use std::{
    net::SocketAddrV4,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use engine_world::{Ask, RELAY, SERVER, World, at, ip, routes, t0};
use engine6_world::World6;
use tenko_core::{
    dhcp::{
        DhcpLimits, OptionDef, OptionDefId, OptionKind, OptionSpace, OptionValue, SERVER_MANAGED_V6,
    },
    ipam::Stamp,
    metrics::{Registry, Value},
    principal::{Principal, SystemComponent},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    allocator::SingleNode,
    guard::{DhcpProfile, Guard},
    image::{ConfigImage, ImageBuilder},
    relay::RelayWarning,
    v4::{
        Message, MessageType, code,
        engine::{
            Action, Answer, Context, DropReason, HashedAllocator, ListenMode, Received, Scratch,
            boot,
        },
    },
    v6,
};

/// The metric belongs to the process: one test at a time counts in it.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `tenko_dhcp_options_left_out_total{family}` as the registry reads it.
fn counted(family: &str) -> u64 {
    let registry = Registry::new();
    tenko_dhcp::role::metrics::register(&registry);
    let snapshot = registry.snapshot();
    snapshot
        .family("tenko_dhcp_options_left_out")
        .into_iter()
        .flat_map(|found| &found.series)
        .filter(|series| series.labels.matches(&[family]))
        .map(|series| match series.value {
            Value::Counter(value) => value,
            _ => panic!("a counter"),
        })
        .sum()
}

/// What `run` adds to the metric of `family`.
fn added(family: &str, run: impl FnOnce()) -> u64 {
    let before = counted(family);
    run();
    counted(family) - before
}

/// The health row `dhcp.options.left_out`.
fn row(guard: &Guard, image: &ConfigImage) -> Option<RelayWarning> {
    guard
        .limit_report(Some(image))
        .warnings()
        .into_iter()
        .find(|row| row.code == "dhcp.options.left_out")
}

fn detail(guard: &Guard, image: &ConfigImage) -> String {
    row(guard, image).expect("the health row").detail
}

fn v4(code: u8, len: usize) -> OptionValue {
    OptionValue::v4(code, vec![0x5e; len])
}

fn v6(code: u16, len: usize) -> OptionValue {
    OptionValue {
        space: OptionSpace::dhcp6(),
        code,
        data: HexBytes(vec![0x5e; len]),
    }
}

/// Gives the scope of the relay these options, its pool those, and the image `defs`.
fn configure(world: &mut World, scope: &[OptionValue], pool: &[OptionValue], defs: &[OptionDef]) {
    let mut builder = ImageBuilder::new(world.image.revision());
    for held in world.image.scopes() {
        let mut held = held.clone();
        if held.network.contains(&RELAY) {
            held.options = scope.to_vec();
            held.pools[0].options = pool.to_vec();
        }
        builder.scope(held);
    }
    builder
        .option_defs(defs)
        .limits(world.image.limits().clone())
        .relays(world.image.relay_trust().clone());
    world.image = builder.build();
}

/// The world with these options in the scope of the relay.
fn world_of(options: &[OptionValue]) -> World {
    let mut world = World::new();
    configure(&mut world, options, &[], &[]);
    world
}

fn discover(client: u8, asked: &[u8]) -> Ask {
    Ask {
        with_id: false,
        prl: asked.to_vec(),
        ..Ask::new(MessageType::Discover, client)
    }
}

/// The type of an answer's reply and its option codes in order, one per instance.
fn read(answer: &Answer, scratch: &Scratch) -> (MessageType, Vec<u8>) {
    let (Action::Reply { len, .. } | Action::CommitThenReply { len, .. }) = answer.action else {
        panic!("a reply, not {answer:?}");
    };
    let message = Message::parse(&scratch.reply[..len]).expect("the reply parses");
    let codes = message
        .options()
        .map(|option| option.expect("an option").code)
        .collect();
    (message.message_type().expect("53").expect("a type"), codes)
}

fn run(world: &World, request: &[u8]) -> (MessageType, Vec<u8>) {
    let mut scratch = Scratch::new();
    read(&world.run(request, t0(), &mut scratch), &scratch)
}

/// The world of the DHCPv6 engine with these options in its first scope.
fn world6_of(options: Vec<OptionValue>) -> World6 {
    World6::with(|first, _, _| first.options = options)
}

/// A relayed DHCPv6 message of one client: its server identifier for every type that needs
/// one, the options `asked`, and an `IA_NA` except in an INFORMATION-REQUEST.
fn ask6(kind: v6::MessageType, asked: &[u16]) -> Vec<u8> {
    let bytes = engine6_world::message(kind, 7, |b| {
        let duid = engine6_world::duid_ll(engine6_world::mac(0x51));
        b.option(v6::code::CLIENTID, &duid).expect("client id");
        b.option(v6::code::ELAPSED_TIME, &[0, 0]).expect("elapsed");
        let oro: Vec<u8> = asked.iter().flat_map(|code| code.to_be_bytes()).collect();
        b.option(v6::code::ORO, &oro).expect("oro");
        if matches!(kind, v6::MessageType::Request | v6::MessageType::Renew) {
            b.option(v6::code::SERVERID, &engine6_world::SERVER_DUID)
                .expect("server id");
        }
        if kind != v6::MessageType::InformationRequest {
            let hint = engine6_world::addr("2001:db8:1::150");
            engine6_world::ia_na(b, 1, Some(hint));
        }
    });
    engine6_world::relay1(&bytes)
}

/// The type of the reply to `bytes` and the codes of its configuration options in order.
fn run6(world: &mut World6, bytes: &[u8]) -> (v6::MessageType, Vec<u16>) {
    let (answer, reply) = world.exchange(bytes);
    let reply = engine6_world::unwrap(&reply.unwrap_or_else(|| panic!("a reply: {answer:?}")));
    let message = v6::Message::parse(&reply).expect("the reply parses");
    let codes = message
        .options()
        .map(|option| option.expect("an option").code)
        .filter(|code| !SERVER_MANAGED_V6.contains(code))
        .collect();
    (message.kind(), codes)
}

// L1.
#[test]
fn an_option_without_room_is_left_out_whole_and_a_later_smaller_one_is_written() {
    let _one = alone();
    let world = world_of(&[
        OptionValue::v4(code::CLASSLESS_STATIC_ROUTES, routes()),
        v4(code::NTP_SERVERS, 4),
        v4(code::ROUTERS, 4),
    ]);
    let small = discover(0x30, &[1, 121, 42, 3]).bytes();
    let mut large = small.clone();
    // Option 57 after option 53: 1500 octets hold everything.
    large.splice(243..243, [57, 2, 0x05, 0xdc]);
    assert_eq!(
        added("v4", || {
            let (_, codes) = run(&world, &large);
            assert_eq!(codes, [53, 54, 51, 58, 59, 1, 121, 121, 42, 3]);
        }),
        0
    );
    assert_eq!(row(&world.guard, &world.image), None);
    assert_eq!(
        added("v4", || {
            let (_, codes) = run(&world, &small);
            assert_eq!(codes, [53, 54, 51, 58, 59, 1, 42, 3]);
        }),
        1
    );
}

// L1, and the 274 octets the note calculates for a client without options 57, 61, 81 and 82.
#[test]
fn a_client_without_option_57_leaves_274_octets_for_the_configured_options() {
    let _one = alone();
    // 270 octets cost 274 with the code and length of two instances (RFC 3396).
    for (len, left_out) in [(270, 0), (271, 1)] {
        let world = world_of(&[v4(128, len)]);
        let mut scratch = Scratch::new();
        let count = added("v4", || {
            let answer = world.run(&discover(0x30, &[128]).bytes(), t0(), &mut scratch);
            let (_, codes) = read(&answer, &scratch);
            assert_eq!(codes.contains(&128), left_out == 0, "{len}: {codes:?}");
            if let Action::Reply { len, .. } = answer.action
                && left_out == 0
            {
                assert_eq!(len, 548, "the reply is full to its last octet");
            }
        });
        assert_eq!(count, left_out, "{len}");
    }
}

// L1: the room kept for the options that close the reply. Options 61, 81 and 82 of this
// client cost 9, 21 and 8 of the 274 octets, so 234 octets of data fit before them.
#[test]
fn a_configured_option_does_not_take_the_room_of_options_61_81_and_82() {
    let _one = alone();
    let ask = Ask {
        with_id: true,
        relay: Some(vec![1, 4, 0, 0, 0, 7]),
        ..discover(0x30, &[128])
    };
    let mut request = ask.bytes();
    // Option 81 after option 53: its name in wire form (flag E).
    let fqdn = [&[81, 19, 4, 0, 0][..], b"\x01h\x07example\x04test\0"].concat();
    request.splice(243..243, fqdn);
    for (len, left_out) in [(234, 0), (235, 1)] {
        let world = world_of(&[v4(128, len)]);
        let mut scratch = Scratch::new();
        let count = added("v4", || {
            let answer = world.run(&request, t0(), &mut scratch);
            let (kind, codes) = read(&answer, &scratch);
            assert_eq!(kind, MessageType::Offer);
            let mut expected = vec![53, 54, 51, 58, 59, 1, 128, 61, 81, 82];
            expected.retain(|&code| code != 128 || left_out == 0);
            assert_eq!(codes, expected, "{len}");
            if let Action::Reply { len, .. } = answer.action
                && left_out == 0
            {
                assert_eq!(len, 548, "the reply is full to its last octet");
            }
        });
        assert_eq!(count, left_out, "{len}");
    }
}

// L1 for DHCPv6, with its exception: option 56 holds the first 16 servers.
#[test]
fn a_dhcpv6_option_without_room_is_left_out_whole_and_the_next_one_is_written() {
    let _one = alone();
    let mut world = world6_of(vec![v6(2001, 1_000), v6(2002, 1_000), v6(2003, 8)]);
    let request = ask6(v6::MessageType::Solicit, &[2001, 2002, 2003]);
    assert_eq!(
        added("v6", || assert_eq!(
            run6(&mut world, &request),
            (v6::MessageType::Advertise, vec![2001, 2003])
        )),
        1
    );
    assert!(
        detail(&world.guard, &world.image).contains("option 2002 in 2001:db8:1::/64 (1 time(s)")
    );
    let mut world = world6_of(vec![v6(v6::code::NTP_SERVER, 17 * 16)]);
    let request = ask6(v6::MessageType::Solicit, &[v6::code::NTP_SERVER]);
    assert_eq!(
        added("v6", || {
            let (_, codes) = run6(&mut world, &request);
            assert_eq!(codes, [v6::code::NTP_SERVER]);
        }),
        0
    );
}

// L2, DHCPv4: OFFER (built again: counted again) and every way to an ACK; no NAK, no drop.
#[test]
fn every_offer_and_ack_counts_each_option_it_leaves_out() {
    let _one = alone();
    let limits = DhcpLimits {
        renew_cache_percent: Some(25),
        ..DhcpLimits::default()
    };
    let mut world = World::limited(DhcpProfile::Lab, limits);
    configure(&mut world, &[v4(128, 300), v4(129, 300)], &[], &[]);
    let asked = [1, 128, 129];
    let request = |client, edit: &dyn Fn(&mut Ask)| {
        let mut ask = Ask::new(MessageType::Request, client);
        ask.prl = asked.to_vec();
        edit(&mut ask);
        ask.bytes()
    };
    let offered = ip("192.0.2.150");
    let leased = ip("192.0.2.110");
    let mut first = discover(0x31, &asked);
    first.requested = Some(offered);
    let select = request(0x31, &|ask| {
        ask.with_id = false;
        ask.requested = Some(offered);
        ask.server_id = Some(SERVER);
    });
    let renew = request(0x10, &|ask| {
        ask.giaddr = None;
        ask.ciaddr = Some(leased);
    });
    let inform = request(0x32, &|ask| {
        ask.kind = MessageType::Inform;
        ask.ciaddr = Some(ip("192.0.2.151"));
    });
    let refused = request(0x33, &|ask| {
        ask.requested = Some(leased);
        ask.server_id = Some(SERVER);
    });
    let mut scratch = Scratch::new();
    let mut check = |world: &World, name: &str, bytes: &[u8], secs, kind, count| {
        let counted = added("v4", || {
            let answer = world.run(bytes, at(secs), &mut scratch);
            assert_eq!(read(&answer, &scratch).0, kind, "{name}");
        });
        assert_eq!(counted, count, "{name}");
    };
    check(&world, "offer", &first.bytes(), 0, MessageType::Offer, 2);
    check(&world, "again", &first.bytes(), 1, MessageType::Offer, 2);
    check(&world, "selecting", &select, 1, MessageType::Ack, 2);
    check(&world, "cached", &renew, 60, MessageType::Ack, 2);
    check(&world, "renewal", &renew, 1_800, MessageType::Ack, 2);
    check(&world, "inform", &inform, 0, MessageType::Ack, 2);
    check(&world, "nak", &refused, 0, MessageType::Nak, 0);
    world.accepting = false;
    check(&world, "refusing store", &renew, 60, MessageType::Ack, 2);
    // No room for option 82 after the server's own options: no reply, so nothing left out.
    world.accepting = true;
    let mut full = first;
    full.relay = Some([[1, 126].as_slice(), &[7; 126], &[2, 123], &[7; 123]].concat());
    full.id = Some(vec![7; 255]);
    let mut scratch = Scratch::new();
    let counted = added("v4", || {
        let answer = world.run(&full.bytes(), at(2), &mut scratch);
        assert_eq!(answer.action, Action::Drop(DropReason::Malformed));
    });
    assert_eq!(counted, 0);
}

// L2, DHCPv6: ADVERTISE and the REPLY of every message that gets options.
#[test]
fn every_advertise_and_reply_counts_each_option_it_leaves_out() {
    use v6::MessageType::{Advertise, InformationRequest, Renew, Reply, Request, Solicit};
    let _one = alone();
    let mut world = world6_of(vec![v6(2001, 1_452), v6(2002, 1_452), v6(23, 16)]);
    for (kind, answer) in [
        (Solicit, Advertise),
        (Request, Reply),
        (Renew, Reply),
        (InformationRequest, Reply),
    ] {
        let request = ask6(kind, &[2001, 2002]);
        let counted = added("v6", || {
            assert_eq!(run6(&mut world, &request), (answer, vec![23]), "{kind:?}");
        });
        assert_eq!(counted, 2, "{kind:?}");
    }
    assert_eq!(world.rows(), 1);
}

// L3.
#[test]
fn the_health_row_names_five_options_with_their_scope_count_and_times() {
    let _one = alone();
    let options: Vec<OptionValue> = (128..135).map(|code| v4(code, 300)).collect();
    let mut world = world_of(&options);
    let mut scratch = Scratch::new();
    let codes: Vec<u8> = (128..135).collect();
    // Option 128 is left out seven times, 134 once.
    for n in 1..=7u8 {
        let request = discover(0x30, &codes[..usize::from(8 - n)]).bytes();
        world.run(&request, at(u64::from(n)), &mut scratch);
    }
    let text = detail(&world.guard, &world.image);
    let time = |secs| at(secs).to_string();
    for (code, count) in [(128, 7), (129, 6), (130, 5), (131, 4), (132, 3)] {
        let entry = format!(
            "option {code} in 192.0.2.0/24 ({count} time(s), first {}, last {})",
            time(1),
            time(count)
        );
        assert!(text.contains(&entry), "{entry}: {text}");
    }
    assert!(!text.contains("option 133"), "{text}");
    assert!(text.contains("2 more"), "{text}");
    assert!(
        text.contains("a DHCPv4 client accepts 548 octets unless it sends option 57"),
        "{text}"
    );
    assert!(
        text.contains("shorten or remove this option or another one at a level the scope uses"),
        "{text}"
    );
    assert!(text.contains("its last time no longer moves"), "{text}");

    // Repaired: the entry stays with the times it had, and the others go on.
    let mut repaired = options;
    repaired[0] = v4(128, 4);
    configure(&mut world, &repaired, &[], &[]);
    world.run(&discover(0x30, &[128, 129]).bytes(), at(90), &mut scratch);
    let text = detail(&world.guard, &world.image);
    for (code, last) in [(128, 7), (129, 90)] {
        let entry = format!(
            "option {code} in 192.0.2.0/24 (7 time(s), first {}, last {})",
            time(1),
            time(last)
        );
        assert!(text.contains(&entry), "{entry}: {text}");
    }
}

// L3: both families share the log, and the scope an image does not hold keeps its identifier.
#[test]
fn both_families_are_in_one_row() {
    let _one = alone();
    let world = world_of(&[v4(128, 300)]);
    run(&world, &discover(0x30, &[128]).bytes());
    let scope = world.scope_of(RELAY).prefix;
    let mut both = world6_of(vec![v6(2001, 1_452)]);
    both.guard = world.guard;
    run6(&mut both, &ask6(v6::MessageType::Solicit, &[2001]));
    let text = detail(&both.guard, &both.image);
    assert!(
        text.contains(&format!("option 128 in {scope} (1 time(s)")),
        "{text}"
    );
    assert!(
        text.contains("option 2001 in 2001:db8:1::/64 (1 time(s)"),
        "{text}"
    );
}

// L4: a full log; the busy one is in the unit tests.
#[test]
fn a_full_log_keeps_32_and_says_how_many_it_did_not_keep() {
    let _one = alone();
    let codes: Vec<u8> = (160..200).collect();
    let options: Vec<OptionValue> = codes.iter().map(|&code| v4(code, 300)).collect();
    let world = world_of(&options);
    let request = discover(0x30, &codes).bytes();
    assert_eq!(added("v4", || drop(run(&world, &request))), 40);
    let text = detail(&world.guard, &world.image);
    // Five of the 32 kept are named.
    assert!(text.contains("27 more"), "{text}");
    assert!(text.contains("8 the log did not keep"), "{text}");
}

// L5.
#[test]
fn an_option_the_client_did_not_ask_for_is_not_left_out() {
    let _one = alone();
    let world = world_of(&[v4(128, 300), v4(code::ROUTERS, 4)]);
    assert_eq!(
        added("v4", || {
            let (_, codes) = run(&world, &discover(0x30, &[1]).bytes());
            assert_eq!(codes, [53, 54, 51, 58, 59, 1, 3]);
        }),
        0
    );
    assert_eq!(row(&world.guard, &world.image), None);
    let mut world = world6_of(vec![v6(2001, 1_452), v6(23, 16)]);
    assert_eq!(
        added("v6", || {
            let (_, codes) = run6(&mut world, &ask6(v6::MessageType::Solicit, &[24]));
            assert_eq!(codes, [23]);
        }),
        0
    );
    assert_eq!(row(&world.guard, &world.image), None);
}

// L7: 65 codes, one more than the list held.
#[test]
fn a_dhcpv6_code_after_the_64th_is_written_once() {
    let _one = alone();
    let codes: Vec<u16> = (2_001..2_066).collect();
    let mut world = world6_of(codes.iter().map(|&code| v6(code, 1)).collect());
    let mut asked = codes.clone();
    asked.push(codes[64]);
    assert_eq!(
        added("v6", || {
            let (_, written) = run6(&mut world, &ask6(v6::MessageType::Solicit, &asked));
            assert_eq!(written, codes);
        }),
        0
    );
}

// L7: past 363 codes every further one is left out and counted, and still none goes twice.
#[test]
fn past_the_list_every_dhcpv6_code_is_left_out_and_counted() {
    let _one = alone();
    let codes: Vec<u16> = (2_001..2_401).collect();
    let mut world = world6_of(codes.iter().map(|&code| v6(code, 0)).collect());
    let mut asked = codes.clone();
    asked.extend([codes[0], codes[399]]);
    let mut written = Vec::new();
    let left_out = added("v6", || {
        written = run6(&mut world, &ask6(v6::MessageType::Solicit, &asked)).1;
    });
    assert_eq!(written, codes[..written.len()], "in order, each once");
    assert!(written.len() > 300 && written.len() < 363, "{written:?}");
    assert_eq!(left_out, 400 - written.len() as u64);
}

// L8.
#[test]
fn a_restart_starts_the_log_empty() {
    let _one = alone();
    let mut world = world_of(&[v4(128, 300)]);
    let request = discover(0x30, &[128]).bytes();
    let mut scratch = Scratch::new();
    world.run(&request, at(1), &mut scratch);
    assert!(row(&world.guard, &world.image).is_some());
    world.guard = Guard::new(DhcpProfile::Lab);
    assert_eq!(row(&world.guard, &world.image), None);
    let later = at(60)
        .checked_add(Duration::from_millis(250))
        .expect("time");
    world.run(&request, later, &mut scratch);
    let text = detail(&world.guard, &world.image);
    assert!(
        text.contains(&format!("(1 time(s), first {0}, last {0})", at(60))),
        "{text}"
    );
}

/// The values of six codes of a vendor space, 1,542 octets as sub-options: longer than any
/// reply.
fn too_long() -> Vec<OptionValue> {
    (1..=6)
        .map(|code| OptionValue {
            space: OptionSpace::new("acme").expect("a space"),
            code,
            data: HexBytes(vec![0x5e; 255]),
        })
        .collect()
}

/// The definitions of [`too_long`] for the vendor class `class`.
fn defs(class: &str) -> Vec<OptionDef> {
    let stamp = Stamp::new(t0(), Principal::system(SystemComponent::Dhcp));
    (1..=6)
        .map(|code| OptionDef {
            id: OptionDefId::generate(),
            space: OptionSpace::new("acme").expect("a space"),
            code,
            name: format!("acme-{code}"),
            kind: OptionKind::Binary,
            array: false,
            vendor_class: Some(class.to_owned()),
            description: None,
            created: stamp.clone(),
            updated: stamp.clone(),
        })
        .collect()
}

/// Option 43 of the reply to `ask`.
fn option_43(world: &World, ask: &class_world::Ask) -> Option<Vec<u8>> {
    let mut scratch = Scratch::new();
    let answer = world.run(&ask.bytes(), t0(), &mut scratch);
    let Action::Reply { len, .. } = answer.action else {
        panic!("an offer, not {answer:?}");
    };
    let message = Message::parse(&scratch.reply[..len]).expect("the reply parses");
    message.vendor_specific().expect("43").map(<[u8]>::to_vec)
}

// L9.
#[test]
fn an_option_43_longer_than_any_reply_counts_once_whatever_goes_out_in_its_place() {
    let _one = alone();
    let class = "ACME-AP";
    let ap = |class: &str| class_world::Ask {
        vendor_class: Some(class.as_bytes().to_vec()),
        prl: vec![1, code::VENDOR_SPECIFIC],
        ..class_world::Ask::discover(0x60)
    };
    let raw = OptionValue::v4(code::VENDOR_SPECIFIC, vec![1, 1, 7]);
    let mut world = World::new();
    let mut check =
        |scope: &[OptionValue], pool: &[OptionValue], defs: &[OptionDef], ask, sent, count| {
            world.guard = Guard::new(DhcpProfile::Lab);
            configure(&mut world, scope, pool, defs);
            let counted = added("v4", || assert_eq!(option_43(&world, &ask), sent));
            assert_eq!(counted, count);
            let named = row(&world.guard, &world.image).is_some_and(|row| {
                row.detail.contains("option 43 in 192.0.2.0/24 (1 time(s)")
                    && row
                        .detail
                        .contains("Option 43 can stand for the values of a vendor space")
            });
            assert_eq!(named, count == 1);
        };
    // Nothing else holds option 43.
    check(&too_long(), &[], &defs(class), ap(class), None, 1);
    // A client of another class gets no sub-option, so nothing is left out.
    check(&too_long(), &[], &defs(class), ap("other"), None, 0);
    // The less specific raw option 43 goes out in its place.
    check(
        std::slice::from_ref(&raw),
        &too_long(),
        &defs(class),
        ap(class),
        Some(raw.data.0.clone()),
        1,
    );
    // Neither the vendor space nor the raw option fits: one option 43 is left out.
    check(
        &[v4(code::VENDOR_SPECIFIC, 300)],
        &too_long(),
        &defs(class),
        ap(class),
        None,
        1,
    );
    // The more specific raw option 43 is the client's, however long the vendor space is.
    check(
        &too_long(),
        std::slice::from_ref(&raw),
        &defs(class),
        ap(class),
        Some(raw.data.0.clone()),
        0,
    );
    // PXE firmware asks for 43 and the boot set holds it too: the default goes out.
    let mut boots = too_long();
    boots.push(OptionValue::v4(code::BOOTFILE_NAME, b"a.kpxe".to_vec()));
    check(
        &boots,
        &[],
        &defs("PXEClient:Arch:00000:UNDI:002001"),
        class_world::Ask::pxe(0x60, 0),
        Some(boot::PXE_VENDOR_DEFAULT.to_vec()),
        1,
    );
}

fn proxy(world: &World, ask: &class_world::Ask, scratch: &mut Scratch) -> Answer {
    let ctx = Context {
        image: &world.image,
        leases: &world.leases,
        offers: &world.offers,
        ownership: &SingleNode,
        allocator: &HashedAllocator,
        settings: &world.settings,
        guard: &world.guard,
        accepting: true,
        now: t0(),
    };
    let received = Received {
        bytes: &ask.bytes(),
        source: SocketAddrV4::new(RELAY, 67),
        local: SERVER,
        mode: ListenMode::Relay,
    };
    boot::proxy(&ctx, &received, scratch)
}

// L10.
#[test]
fn a_proxy_reply_counts_the_boot_options_and_the_echoed_97_it_leaves_out() {
    let _one = alone();
    let boots = [
        OptionValue::v4(code::BOOTFILE_NAME, b"a.kpxe".to_vec()),
        v4(code::TFTP_SERVER_NAME, 255),
        v4(209, 200),
        v4(210, 15),
    ];
    let world = world_of(&boots);
    let mut scratch = Scratch::new();
    let ask = class_world::Ask::pxe(0x60, 0);
    let counted = added("v4", || {
        let answer = proxy(&world, &ask, &mut scratch);
        assert_eq!(
            read(&answer, &scratch),
            (MessageType::Offer, vec![53, 54, 60, 43, 66, 67])
        );
    });
    assert_eq!(counted, 3);
    let text = detail(&world.guard, &world.image);
    for code in [97, 209, 210] {
        let entry = format!("option {code} in 192.0.2.0/24 (1 time(s)");
        assert!(text.contains(&entry), "{entry}: {text}");
    }
    // Without room for option 61 there is no reply, as before: dropped, not left out.
    let ask = ask.with_id(vec![0xff; 20]);
    let counted = added("v4", || {
        let answer = proxy(&world, &ask, &mut scratch);
        assert_eq!(answer.action, Action::Drop(DropReason::Malformed));
    });
    assert_eq!(counted, 0);
    // With a set that fits, the reply is whole and nothing is counted.
    let world = world_of(&boots[..1]);
    let counted = added("v4", || {
        let answer = proxy(&world, &ask, &mut scratch);
        assert_eq!(read(&answer, &scratch).1, [53, 54, 60, 43, 67, 97, 61]);
    });
    assert_eq!(counted, 0);
    assert_eq!(row(&world.guard, &world.image), None);
}
