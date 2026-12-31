//! The infrastructure cache against the rules of the contract and its bounds.

use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use tenko_core::dns::DnsName;

use super::*;
use crate::recursion::infra::EdnsSupport;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

#[test]
fn cuts_names_and_servers_keep_the_contract() {
    let infra = Infra::new(InfraBounds::HOME);
    let now = Instant::now();
    let id = infra.put_cut(&DnsName::root(), vec![name("a.root.test")], 60, now);
    assert_eq!(
        infra.put_cut(&DnsName::root(), vec![name("b.root.test")], 60, now),
        id,
        "a known cut keeps its identifier"
    );
    infra.put_cut(&name("test"), vec![name("ns.test")], 30, now);
    assert_eq!(
        infra
            .closest_cut(&name("www.example.test"), now)
            .expect("a cut")
            .zone,
        name("test")
    );
    assert_eq!(
        infra
            .closest_cut(&name("www.example.test"), now + Duration::from_secs(31))
            .expect("the root")
            .zone,
        DnsName::root(),
        "an expired cut falls back to the one above"
    );
    infra.set_ds(
        &name("test"),
        DsState::Insecure {
            until: now + Duration::from_secs(5),
        },
    );
    infra.set_minimize_fallback(&name("test"), now + Duration::from_secs(5));
    let cut = infra.cut(&name("test"), now).expect("cut");
    assert_eq!(cut.ds.as_str(), "insecure");
    assert!(cut.minimize_fallback.is_some());

    let host = name("ns.test");
    infra.put_addresses(&host, &[(v4(20), 60)], AddressOrigin::SiblingGlue, now);
    infra.put_addresses(&host, &[(v4(21), 60)], AddressOrigin::Glue, now);
    let known = infra.name_server(&host, now).expect("addresses");
    assert_eq!(
        known
            .addresses
            .iter()
            .map(|address| (address.address, address.origin))
            .collect::<Vec<_>>(),
        [(v4(21), AddressOrigin::Glue)],
        "in-domain glue replaces sibling glue"
    );
    infra.put_addresses(&host, &[(v4(22), 60)], AddressOrigin::Hints, now);
    assert_eq!(
        infra.name_server(&host, now).expect("addresses").addresses[0].address,
        v4(21),
        "the hints never replace glue"
    );

    infra.update_server(v4(21), now, &mut |state| {
        state.edns = EdnsSupport::No;
        state
            .lame
            .mark(&name("test"), now + Duration::from_secs(10), now);
    });
    let state = infra.server(v4(21), now);
    assert!(state.is_lame(&name("test"), now));
    assert_eq!(state.edns, EdnsSupport::No);
    assert_eq!(infra.sizes().servers, 1);
    let listed = infra.list(None, None, 10, now);
    assert_eq!(
        listed
            .iter()
            .map(|cut| cut.zone.as_str())
            .collect::<Vec<_>>(),
        [".", "test"]
    );
    assert_eq!(infra.list(None, Some(&DnsName::root()), 10, now).len(), 1);
    assert_eq!(infra.flush(Some(&name("test"))), 2, "the cut and the name");
    // The learned capability holds for the infrastructure TTL, then the server is probed
    // again.
    assert_eq!(
        infra.server(v4(21), now + Duration::from_secs(899)).edns,
        EdnsSupport::No
    );
    assert_eq!(
        infra.server(v4(21), now + Duration::from_secs(901)).edns,
        EdnsSupport::Unknown
    );
    assert_eq!(
        infra.purge(now + Duration::from_secs(3600)),
        2,
        "the expired root and the server with nothing left to remember"
    );
    assert_eq!(infra.flush(None), 0);
    assert_eq!(infra.sizes(), InfraSizes::default());
}

#[test]
fn whether_a_server_sends_cookies_is_remembered_after_its_cookie_is_dropped() {
    let infra = Infra::new(InfraBounds::HOME);
    let now = Instant::now();
    infra.update_server(v4(40), now, &mut |state| state.sends_cookies = Some(true));
    infra.update_server(v4(41), now, &mut |state| state.sends_cookies = Some(false));
    let later = now + Duration::from_secs(3_600);
    assert_eq!(infra.purge(later), 0, "there is something left to remember");
    assert_eq!(infra.server(v4(40), later).sends_cookies, Some(true));
    assert_eq!(infra.server(v4(41), later).sends_cookies, Some(false));
}

#[test]
fn the_bounds_hold_least_recently_used_out() {
    let infra = Infra::new(InfraBounds {
        cuts: 32,
        servers: 32,
        ttl: Duration::from_secs(900),
    });
    let now = Instant::now();
    infra.put_cut(&DnsName::root(), vec![name("a.root.test")], 600, now);
    for index in 0..200 {
        let zone = name(&format!("zone{index}.test"));
        infra.put_cut(&zone, vec![name("ns.test")], 600, now);
        // The root is used all the time and stays.
        assert!(infra.cut(&DnsName::root(), now).is_some());
        infra.put_addresses(
            &name(&format!("ns{index}.test")),
            &[(v4(1), 600)],
            AddressOrigin::Glue,
            now,
        );
        infra.update_server(
            IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                100,
                u8::try_from(index % 250).unwrap_or(0),
            )),
            now,
            &mut |state| state.tcp_only = true,
        );
    }
    let sizes = infra.sizes();
    assert!(
        sizes.cuts <= 32 && sizes.names <= 32 && sizes.servers <= 32,
        "{sizes:?}"
    );
    assert!(infra.cut(&name("zone199.test"), now).is_some());
}

#[test]
fn trim_drops_a_sixteenth_of_the_oldest() {
    let mut map: HashMap<u32, u64> = (0..33).map(|key| (key, u64::from(key))).collect();
    trim(&mut map, 32, |used| *used);
    assert_eq!(map.len(), 31, "two: the excess and a sixteenth of 32");
    assert!(!map.contains_key(&0) && !map.contains_key(&1));
}

#[test]
fn a_name_server_keeps_at_most_its_first_addresses() {
    let infra = Infra::new(InfraBounds::HOME);
    let now = Instant::now();
    let server = name("ns.many.test");
    let many: Vec<(IpAddr, u32)> = (1..=200u8).map(|last| (v4(last), 600)).collect();
    infra.put_addresses(&server, &many, AddressOrigin::Authoritative, now);
    let known = infra.name_server(&server, now).expect("known");
    let kept: Vec<IpAddr> = known
        .addresses
        .iter()
        .map(|address| address.address)
        .collect();
    assert_eq!(
        kept,
        (1..=4u8).map(v4).collect::<Vec<_>>(),
        "the first {MAX_ADDRESSES_PER_SERVER}"
    );
    // A known address is refreshed; a new one finds no room.
    infra.put_addresses(
        &server,
        &[(v4(2), 900), (v4(250), 900)],
        AddressOrigin::Authoritative,
        now,
    );
    let known = infra.name_server(&server, now).expect("known");
    assert_eq!(known.addresses.len(), MAX_ADDRESSES_PER_SERVER);
    assert!(
        !known
            .addresses
            .iter()
            .any(|address| address.address == v4(250))
    );
}

#[test]
fn an_address_is_remembered_lame_for_at_most_sixteen_zones() {
    use crate::recursion::infra::{INFRA_TTL, MAX_LAME_PER_SERVER};
    let infra = Infra::new(InfraBounds::HOME);
    let start = Instant::now();
    let server = v4(30);
    // A peer that answers lame for every zone the resolver meets under it.
    for n in 0..10_000u64 {
        let at = start + Duration::from_millis(n);
        infra.update_server(server, at, &mut |state| {
            state
                .lame
                .mark(&name(&format!("x{n}.attacker.test")), at + INFRA_TTL, at);
        });
    }
    let at = start + Duration::from_millis(10_000);
    let state = infra.server(server, at);
    assert_eq!(state.lame.len(), MAX_LAME_PER_SERVER);
    assert!(
        state.is_lame(&name("x9999.attacker.test"), at),
        "the newest stays"
    );
    assert!(
        !state.is_lame(&name("x0.attacker.test"), at),
        "the earliest went"
    );
    // Marking a zone again moves it; it adds no second entry.
    infra.update_server(server, at, &mut |state| {
        state
            .lame
            .mark(&name("x9999.attacker.test"), at + INFRA_TTL, at);
    });
    assert_eq!(infra.server(server, at).lame.len(), MAX_LAME_PER_SERVER);
    // Past the infrastructure TTL nothing is left.
    let later = at + INFRA_TTL + Duration::from_secs(11);
    infra.update_server(server, later, &mut |_| {});
    assert!(infra.server(server, later).lame.is_empty());
}
