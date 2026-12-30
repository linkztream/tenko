//! What the node says it heard from the network of each scope (`tenko_dhcp::heard`,
//! `docs/dhcp.md` section 9.9), through the engines' public entries: a request counts for the
//! scope that takes it, or that would take it if it were on, and for no other; a relay counts
//! only for the links it may name, a client without one only from its own link. The answers and
//! the drops are the ones the engines give without the note.

mod engine6_world;
mod engine_world;
mod heard_world;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use engine_world::{Ask, World, at, ip, mac, t0};
use heard_world::{DENIED, Net, image, net};
use tenko_core::{
    Revision, Timestamp,
    dhcp::{DdnsPolicy, SharedNetworkId},
};
use tenko_dhcp::{
    guard::DhcpProfile,
    heard::{HeardScope, LastHeard},
    image::{ConfigImage, DisabledScope, ImageBuilder},
    relay::LINK_REFUSED,
    v4::{
        MessageType,
        engine::{Action, DropReason, IgnoreReason, Scratch},
    },
    v6::{
        self,
        engine::{Action6, Ignore6},
    },
};

/// The relay agent of the network N, `192.0.2.0/24`.
const RELAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const N: &str = "192.0.2.0/24";
/// The network of the listener, `198.51.100.10`.
const OWN: &str = "198.51.100.0/24";
/// The relay with its whole network as the link.
const LISTED: &str = "192.0.2.1/32=192.0.2.0/24";

/// The world of the DHCPv4 engine over the image of `nets`, its cells made at [`t0`].
fn world(nets: &[&Net], relays: &[&str]) -> World {
    let mut world = World::trusting(DhcpProfile::Home, None);
    world.image = image(nets, relays, None, t0());
    world
}

/// The report of one scope.
fn heard(image: &ConfigImage, net: &Net) -> HeardScope {
    let mut rows = image
        .heard()
        .report(|scope| image.disabled(scope).is_none());
    rows.retain(|row| row.scope == net.id);
    rows.pop().expect("a row for the scope")
}

fn last(image: &ConfigImage, net: &Net) -> Option<LastHeard> {
    heard(image, net).last
}

/// A request noted at `now` that came through `relay` (none: directly).
fn noted(now: Timestamp, relay: Option<Ipv4Addr>) -> LastHeard {
    let relay = relay.map(IpAddr::V4);
    LastHeard { at: now, relay }
}

/// A DISCOVER of client `client` with this `giaddr` (none: not relayed).
fn discover(client: u8, giaddr: Option<Ipv4Addr>) -> Ask {
    let mut ask = Ask::new(MessageType::Discover, client);
    ask.giaddr = giaddr;
    ask
}

/// What the engine does with `ask`, received from `source` at `now`.
fn run(world: &World, ask: &Ask, source: Ipv4Addr, now: Timestamp) -> Action {
    let source = SocketAddrV4::new(source, if ask.giaddr.is_some() { 67 } else { 68 });
    world
        .run_from(&ask.bytes(), source, now, &mut Scratch::new())
        .action
}

const NO_SCOPE: Action = Action::Drop(DropReason::NoScope);
const NOWHERE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// Rows 1 and 2: with the whole network as the relay's link, and with the link `giaddr/32`
/// that the Trust button writes.
#[test]
fn row_1_and_2_an_off_scope_hears_its_listed_relay_and_stays_silent() {
    for listed in [LISTED, "192.0.2.1/32=192.0.2.1/32"] {
        let off = net(N, false);
        let world = world(&[&off], &[listed]);
        assert_eq!(
            heard(&world.image, &off),
            HeardScope {
                scope: off.id,
                network: off.network,
                served: false,
                since: t0(),
                last: None,
            }
        );
        let answer = run(&world, &discover(1, Some(RELAY)), RELAY, at(5));
        assert_eq!(answer, NO_SCOPE, "{listed}");
        assert_eq!(last(&world.image, &off), Some(noted(at(5), Some(RELAY))));
        let report = world.guard.relay_report(Some(&world.image));
        assert_eq!(report.refused, Vec::new(), "{listed}");
    }
}

#[test]
fn row_3_an_off_scope_hears_a_broadcast_on_the_listeners_own_link() {
    let off = net(OWN, false);
    let world = world(&[&off], &[]);
    assert_eq!(run(&world, &discover(1, None), NOWHERE, at(5)), NO_SCOPE);
    assert_eq!(last(&world.image, &off), Some(noted(at(5), None)));
}

#[test]
fn row_4_a_client_from_another_network_does_not_count_for_the_listeners_off_scope() {
    let off = net(OWN, false);
    let world = world(&[&off], &[]);
    let ask = discover(1, None);
    assert_eq!(run(&world, &ask, ip("203.0.113.9"), at(5)), NO_SCOPE);
    assert_eq!(last(&world.image, &off), None);
    // A client that has an address there does.
    assert_eq!(run(&world, &ask, ip("198.51.100.77"), at(6)), NO_SCOPE);
    assert_eq!(last(&world.image, &off), Some(noted(at(6), None)));
    // The scope that is on refuses the same stranger, and it does not count there either.
    let on = net(OWN, true);
    let served = self::world(&[&on], &[]);
    let refused = run(&served, &ask, ip("203.0.113.9"), at(5));
    assert_eq!(refused, Action::Drop(DropReason::WrongNetwork));
    assert_eq!(last(&served.image, &on), None);
}

#[test]
fn row_5_the_time_stays_when_the_scope_is_switched_on_or_off() {
    let mut scope = net(N, false);
    let mut world = world(&[&scope], &[LISTED]);
    run(&world, &discover(1, Some(RELAY)), RELAY, at(5));
    for on in [true, false] {
        scope.on = on;
        world.image = image(&[&scope], &[LISTED], Some(&world.image), at(60));
        let row = heard(&world.image, &scope);
        assert_eq!((row.served, row.since), (on, t0()));
        assert_eq!(row.last, Some(noted(at(5), Some(RELAY))));
    }
    // A worker that still answers from the image before writes the same cell.
    let next = image(&[&scope], &[LISTED], Some(&world.image), at(60));
    run(&world, &discover(1, Some(RELAY)), RELAY, at(61));
    assert_eq!(last(&next, &scope), Some(noted(at(61), Some(RELAY))));
}

#[test]
fn row_6_a_listed_relay_does_not_count_outside_its_links_and_the_report_names_the_link() {
    for (on, dropped) in [
        (false, DropReason::NoScope),
        (true, DropReason::UntrustedRelay),
    ] {
        let scope = net(N, on);
        let world = world(&[&scope], &["192.0.2.1/32=203.0.113.0/24"]);
        for secs in [5, 5, 6] {
            let answer = run(&world, &discover(1, Some(RELAY)), RELAY, at(secs));
            assert_eq!(answer, Action::Drop(dropped));
        }
        assert_eq!(last(&world.image, &scope), None);
        let report = world.guard.relay_report(Some(&world.image));
        let [refused] = report.refused.as_slice() else {
            panic!("one relay: {:?}", report.refused);
        };
        assert_eq!(
            (refused.source, refused.relay, refused.link, refused.count),
            (RELAY.into(), RELAY.into(), Some(scope.network), 3)
        );
        let codes: Vec<_> = report.warnings().iter().map(|row| row.code).collect();
        assert_eq!(codes, [LINK_REFUSED]);
    }
}

/// Row 6: a link given as an address is the one of the narrowest scope that holds it, on or
/// off, and not of a wider scope around that one.
#[test]
fn row_6_a_link_in_a_narrower_scope_does_not_count_for_the_wide_one_that_is_off() {
    for (link, counts) in [("192.0.2.1/32", false), ("192.0.2.200/32", true)] {
        let (wide, narrow) = (net(N, false), net("192.0.2.0/25", true));
        let world = world(&[&wide, &narrow], &[&format!("192.0.2.1/32={link}")]);
        let answer = run(&world, &discover(1, Some(ip("192.0.2.200"))), RELAY, at(5));
        assert_eq!(answer, NO_SCOPE, "{link}");
        let expected = counts.then(|| noted(at(5), Some(RELAY)));
        assert_eq!(last(&world.image, &wide), expected, "{link}");
        assert_eq!(last(&world.image, &narrow), None, "{link}");
    }
}

#[test]
fn row_7_an_unlisted_relay_does_not_count_and_is_refused_as_before() {
    let off = net(N, false);
    let world = world(&[&off], &[]);
    let answer = run(&world, &discover(1, Some(RELAY)), RELAY, at(5));
    assert_eq!(answer, Action::Drop(DropReason::UntrustedRelay));
    assert_eq!(last(&world.image, &off), None);
    let refused = world.guard.relay_report(Some(&world.image)).refused;
    assert_eq!((refused.len(), refused[0].link), (1, None));
}

#[test]
fn row_8_a_request_for_a_network_without_a_scope_counts_nowhere() {
    let (on, off) = (net(OWN, true), net(N, false));
    let any = "203.0.113.1/32=0.0.0.0/0";
    let world = world(&[&on, &off], &[any]);
    let stranger = ip("203.0.113.1");
    let answer = run(&world, &discover(1, Some(stranger)), stranger, at(5));
    assert_eq!(answer, NO_SCOPE);
    assert_eq!(last(&world.image, &on), None);
    assert_eq!(last(&world.image, &off), None);
    assert_eq!(
        world.image.heard().report(|_| true).len(),
        2,
        "a request makes no cell"
    );
}

#[test]
fn row_9_a_request_counts_for_one_scope_of_a_shared_network() {
    let shared = Some(SharedNetworkId::generate());
    let on = Net {
        shared,
        ..net(N, true)
    };
    let off = Net {
        shared,
        ..net("203.0.113.0/24", false)
    };
    let inner = ip("203.0.113.1");
    let world = world(&[&on, &off], &[LISTED, "203.0.113.1/32=203.0.113.0/24"]);
    run(&world, &discover(1, Some(RELAY)), RELAY, at(5));
    assert_eq!(last(&world.image, &on), Some(noted(at(5), Some(RELAY))));
    assert_eq!(last(&world.image, &off), None);
    // The relay that names the scope that is off gets no answer, and counts there.
    let answer = run(&world, &discover(1, Some(inner)), inner, at(6));
    assert_eq!(answer, NO_SCOPE);
    assert_eq!(last(&world.image, &on), Some(noted(at(5), Some(RELAY))));
    assert_eq!(last(&world.image, &off), Some(noted(at(6), Some(inner))));
}

#[test]
fn row_10_the_address_of_two_off_scopes_counts_for_neither() {
    let (wide, narrow) = (net(N, false), net("192.0.2.0/25", false));
    let world = world(&[&wide, &narrow], &[LISTED]);
    let answer = run(&world, &discover(1, Some(RELAY)), RELAY, at(5));
    assert_eq!(answer, NO_SCOPE);
    assert_eq!(last(&world.image, &wide), None);
    assert_eq!(last(&world.image, &narrow), None);
    // The scope that is on takes the address it holds, whatever is off around it.
    let on = net("192.0.2.0/25", true);
    let served = self::world(&[&wide, &on], &[LISTED]);
    run(&served, &discover(1, Some(RELAY)), RELAY, at(5));
    assert_eq!(last(&served.image, &wide), None);
    assert_eq!(last(&served.image, &on), Some(noted(at(5), Some(RELAY))));
}

#[test]
fn row_11_a_denied_device_counts_and_is_dropped_as_before() {
    for on in [false, true] {
        let scope = net(N, on);
        let world = world(&[&scope], &[LISTED]);
        let answer = run(&world, &discover(DENIED, Some(RELAY)), RELAY, at(5));
        assert_eq!(answer, Action::Drop(DropReason::Filtered));
        assert_eq!(last(&world.image, &scope), Some(noted(at(5), Some(RELAY))));
    }
}

#[test]
fn row_12_a_renewal_sent_straight_to_the_server_does_not_count() {
    let client = ip("198.51.100.120");
    for on in [false, true] {
        let scope = net(OWN, on);
        let world = world(&[&scope], &[]);
        for kind in [
            MessageType::Request,
            MessageType::Inform,
            MessageType::Release,
        ] {
            let mut ask = Ask::new(kind, 1);
            (ask.giaddr, ask.ciaddr) = (None, Some(client));
            let answer = run(&world, &ask, client, at(5));
            assert_eq!(answer == NO_SCOPE, !on, "{kind:?}: {answer:?}");
        }
        assert_eq!(last(&world.image, &scope), None);
    }
}

/// A message no server answers, and one that is no message, prove nothing.
#[test]
fn what_the_engine_does_not_read_as_a_request_does_not_count() {
    let off = net(N, false);
    let world = world(&[&off], &[LISTED]);
    let answer = run(&world, &Ask::new(MessageType::Offer, 1), RELAY, at(5));
    assert_eq!(answer, Action::Ignore(IgnoreReason::OtherType));
    let mut short = discover(1, Some(RELAY)).bytes();
    short[2] = 5; // An Ethernet address of five octets.
    let source = SocketAddrV4::new(RELAY, 67);
    let answer = world.run_from(&short, source, at(5), &mut Scratch::new());
    assert_eq!(answer.action, Action::Drop(DropReason::Malformed));
    assert_eq!(last(&world.image, &off), None);
}

/// The first request of each second is noted, and a clock that was set back is followed.
#[test]
fn the_time_is_the_clocks_also_when_it_was_set_back() {
    let off = net(N, false);
    let world = world(&[&off], &[LISTED]);
    let ask = discover(1, Some(RELAY));
    let half = std::time::Duration::from_millis(500);
    for now in [at(100), at(101), at(40)] {
        run(&world, &ask, RELAY, now);
        run(&world, &ask, RELAY, now.checked_add(half).expect("time"));
        assert_eq!(last(&world.image, &off), Some(noted(now, Some(RELAY))));
    }
}

/// An image of one scope that is off, without a relay list.
fn image_without_a_list(off: &Net) -> ConfigImage {
    let mut builder = ImageBuilder::new(Revision(1));
    builder.disabled(
        off.id,
        DisabledScope {
            ddns: DdnsPolicy::default(),
            domain: None,
            network: off.network,
            shared_network: None,
            interface_id: None,
        },
    );
    builder.build()
}

/// Under Lab without a list every sender is a relay, for a scope that is off too.
#[test]
fn under_lab_without_a_list_any_relay_counts() {
    let off = net(N, false);
    let mut world = World::trusting(DhcpProfile::Lab, None);
    world.image = image_without_a_list(&off);
    world.image.adopt_heard(None, t0());
    let sender = ip("203.0.113.9");
    let answer = run(&world, &discover(1, Some(RELAY)), sender, at(5));
    assert_eq!(answer, NO_SCOPE);
    assert_eq!(last(&world.image, &off), Some(noted(at(5), Some(sender))));
}

/// Under Lab without a list the network a client names (option 118) selects the scope. One
/// that sends from no address is no relay agent for that: it came directly.
#[test]
fn a_sender_without_an_address_is_not_named_as_a_relay() {
    let mut world = World::trusting(DhcpProfile::Lab, None);
    let mut ask = discover(1, None);
    ask.subnet = Some(RELAY);
    for on in [true, false] {
        if !on {
            world.image = image_without_a_list(&net(N, false));
        }
        world.image.adopt_heard(None, t0());
        run(&world, &ask, NOWHERE, at(5));
        let rows = world.image.heard().report(|_| on);
        let row = rows.iter().find(|row| row.network.to_string() == N);
        assert_eq!(row.and_then(|row| row.last), Some(noted(at(5), None)));
    }
}

// Row 13: the same for DHCPv6.

/// The listener's network, and its relay's link.
const OWN6: &str = "2001:db8:1::/64";
/// The network behind the second link of the relay.
const N6: &str = "2001:db8:2::/64";
const LISTED6: &str = "2001:db8:ff::1/128=2001:db8:2::/64";

/// The world of the DHCPv6 engine over the image of `nets`, its cells made at [`t0`].
fn world6(nets: &[&Net], relays: &[&str]) -> engine6_world::World6 {
    let mut world = engine6_world::World6::trusting(DhcpProfile::Home, None);
    world.image = image(nets, relays, None, t0());
    world
}

fn solicit(client: u8) -> Vec<u8> {
    engine6_world::message(v6::MessageType::Solicit, 7, |b| {
        engine6_world::client_options(b, &engine6_world::duid_ll(mac(client)));
        engine6_world::ia_na(b, 1, None);
    })
}

/// `inner` through the relay, which names `link` and `interface_id`.
fn relayed6(inner: &[u8], link: Ipv6Addr, interface_id: Option<&[u8]>) -> Vec<u8> {
    let client = engine6_world::addr("fe80::200:5eff:fe00:5301");
    engine6_world::relayed(inner, &[(link, client, interface_id)], None)
}

/// What the engine does with `bytes`, received from `source` at `now`.
fn run6(
    world: &mut engine6_world::World6,
    bytes: &[u8],
    source: Ipv6Addr,
    now: Timestamp,
) -> Action6 {
    world.now = now;
    world
        .handle_from(bytes, SocketAddrV6::new(source, 547, 0, 0))
        .action
}

fn noted6(now: Timestamp, relay: Option<Ipv6Addr>) -> LastHeard {
    let relay = relay.map(IpAddr::V6);
    LastHeard { at: now, relay }
}

const NO_SCOPE6: Action6 = Action6::Drop(DropReason::NoScope);

#[test]
fn row_13_an_off_dhcpv6_scope_hears_its_relay_by_link_address() {
    use engine6_world::{LINK2, RELAY};
    for listed in [LISTED6, "2001:db8:ff::1/128=2001:db8:2::1/128"] {
        let mut scope = net(N6, false);
        let mut world = world6(&[&scope], &[listed]);
        let ask = relayed6(&solicit(1), LINK2, None);
        assert_eq!(run6(&mut world, &ask, RELAY, at(5)), NO_SCOPE6, "{listed}");
        assert_eq!(last(&world.image, &scope), Some(noted6(at(5), Some(RELAY))));
        scope.on = true;
        let on = image(&[&scope], &[listed], Some(&world.image), at(60));
        let row = heard(&on, &scope);
        assert!(row.served && row.since == t0(), "{row:?}");
        assert_eq!(row.last, Some(noted6(at(5), Some(RELAY))));
    }
}

#[test]
fn row_13_an_off_dhcpv6_scope_hears_its_relay_by_interface_id() {
    use engine6_world::RELAY;
    let vlan = |network, on| Net {
        interface_id: Some("vlan-20"),
        ..net(network, on)
    };
    let ask = relayed6(&solicit(1), Ipv6Addr::UNSPECIFIED, Some(b"vlan-20"));
    let any = "2001:db8:ff::1/128=::/0";
    let (off, other) = (vlan(N6, false), net("2001:db8:3::/64", false));
    let mut world = world6(&[&off, &other], &[any]);
    assert_eq!(run6(&mut world, &ask, RELAY, at(5)), NO_SCOPE6);
    assert_eq!(last(&world.image, &off), Some(noted6(at(5), Some(RELAY))));
    assert_eq!(last(&world.image, &other), None);
    // The same Interface-Id on two scopes that are off tells them apart for neither.
    let twin = vlan("2001:db8:3::/64", false);
    let mut world = world6(&[&off, &twin], &[any]);
    assert_eq!(run6(&mut world, &ask, RELAY, at(5)), NO_SCOPE6);
    assert_eq!(last(&world.image, &off), None);
    assert_eq!(last(&world.image, &twin), None);
    // The scope that is on takes it.
    let on = vlan("2001:db8:4::/64", true);
    let mut world = world6(&[&off, &on], &[any]);
    run6(&mut world, &ask, RELAY, at(5));
    assert_eq!(last(&world.image, &off), None);
    assert_eq!(last(&world.image, &on), Some(noted6(at(5), Some(RELAY))));
}

#[test]
fn row_13_a_dhcpv6_client_counts_from_the_listeners_own_link_alone() {
    use engine6_world::addr;
    for on in [false, true] {
        let scope = net(OWN6, on);
        let mut world = world6(&[&scope], &[]);
        run6(&mut world, &solicit(1), addr("2001:db8:9::9"), at(5));
        assert_eq!(last(&world.image, &scope), None);
        for (secs, source) in [(6, "fe80::200:5eff:fe00:5301"), (7, "2001:db8:1::77")] {
            run6(&mut world, &solicit(1), addr(source), at(secs));
            assert_eq!(last(&world.image, &scope), Some(noted6(at(secs), None)));
        }
    }
}

#[test]
fn row_13_a_dhcpv6_relay_counts_for_the_links_it_may_name() {
    use engine6_world::{LINK1, LINK2, RELAY};
    // Outside its links: the report names the link, on or off.
    for on in [false, true] {
        let scope = net(OWN6, on);
        let mut world = world6(&[&scope], &[LISTED6]);
        let ask = relayed6(&solicit(1), LINK1, None);
        let answer = run6(&mut world, &ask, RELAY, at(5));
        let reason = if on {
            DropReason::UntrustedRelay
        } else {
            DropReason::NoScope
        };
        assert_eq!(answer, Action6::Drop(reason));
        assert_eq!(last(&world.image, &scope), None);
        let refused = world.guard.relay_report(Some(&world.image)).refused;
        let [entry] = refused.as_slice() else {
            panic!("one relay: {refused:?}");
        };
        assert_eq!(
            (entry.source, entry.relay, entry.link, entry.count),
            (RELAY.into(), LINK1.into(), Some(scope.network), 1)
        );
    }
    // Not listed: refused as before.
    let off = net(N6, false);
    let mut world = world6(&[&off], &[]);
    let ask = relayed6(&solicit(1), LINK2, None);
    let answer = run6(&mut world, &ask, RELAY, at(5));
    assert_eq!(answer, Action6::Drop(DropReason::UntrustedRelay));
    assert_eq!(last(&world.image, &off), None);
}

/// Every relay of a chain must be bound to the scope's link, not the outermost one alone.
#[test]
fn row_13_an_inner_dhcpv6_relay_counts_only_within_its_links() {
    use engine6_world::{LINK1, LINK2, RELAY, addr};
    let inner = addr("2001:db8:1::2");
    let layers = [(LINK2, addr("fe80::1"), None), (LINK1, inner, None)];
    let ask = engine6_world::relayed(&solicit(1), &layers, None);
    for on in [false, true] {
        for (link, counts) in [(OWN6, false), (N6, true)] {
            let scope = net(N6, on);
            let relays = [
                "2001:db8:ff::1/128=2001:db8::/32",
                &format!("{inner}/128={link}"),
            ];
            let mut world = world6(&[&scope], &relays);
            run6(&mut world, &ask, RELAY, at(5));
            let expected = counts.then(|| noted6(at(5), Some(RELAY)));
            assert_eq!(last(&world.image, &scope), expected, "on {on}, {link}");
            let refused = world.guard.relay_report(Some(&world.image)).refused;
            let refused: Vec<_> = refused.iter().map(|row| (row.source, row.link)).collect();
            let named = (IpAddr::V6(inner), Some(scope.network));
            assert_eq!(refused, if counts { vec![] } else { vec![named] });
        }
    }
}

#[test]
fn row_13_a_dhcpv6_request_counts_for_one_scope_denied_or_not() {
    use engine6_world::{LINK2, RELAY, addr};
    let shared = Some(SharedNetworkId::generate());
    let on = Net {
        shared,
        ..net(N6, true)
    };
    let off = Net {
        shared,
        ..net("2001:db8:3::/64", false)
    };
    let any = "2001:db8:ff::1/128=::/0";
    let mut world = world6(&[&on, &off], &[any]);
    let ask = relayed6(&solicit(DENIED), LINK2, None);
    let answer = run6(&mut world, &ask, RELAY, at(5));
    assert_eq!(answer, Action6::Drop(DropReason::Filtered));
    assert_eq!(last(&world.image, &on), Some(noted6(at(5), Some(RELAY))));
    assert_eq!(last(&world.image, &off), None);
    // A network without a scope, and one that two scopes hold.
    let nowhere = relayed6(&solicit(1), addr("2001:db8:7::1"), None);
    assert_eq!(run6(&mut world, &nowhere, RELAY, at(6)), NO_SCOPE6);
    let (wide, narrow) = (net("2001:db8:2::/48", false), net(N6, false));
    let mut two = world6(&[&wide, &narrow], &[any]);
    let ask = relayed6(&solicit(1), LINK2, None);
    assert_eq!(run6(&mut two, &ask, RELAY, at(6)), NO_SCOPE6);
    for scope in [&wide, &narrow] {
        assert_eq!(last(&two.image, scope), None);
    }
    assert_eq!(last(&world.image, &off), None);
}

#[test]
fn row_13_a_dhcpv6_message_to_another_server_does_not_count() {
    use engine6_world::{LINK2, RELAY};
    let off = net(N6, false);
    let mut world = world6(&[&off], &[LISTED6]);
    let request = engine6_world::message(v6::MessageType::Request, 8, |b| {
        engine6_world::client_options(b, &engine6_world::duid_ll(mac(1)));
        b.option(v6::code::SERVERID, &[0, 4, 1, 2]).expect("sid");
        engine6_world::ia_na(b, 1, None);
    });
    let answer = run6(&mut world, &relayed6(&request, LINK2, None), RELAY, at(5));
    assert_eq!(answer, Action6::Ignore(Ignore6::OtherServer));
    assert_eq!(last(&world.image, &off), None);
}
