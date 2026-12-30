//! `DhcpStatus::leases_v4`: whether the reported role gives DHCPv4 addresses (WP14.2, the
//! takeover's start gate, rows G2, G4 and G5). Only a `relay` or `direct` DHCPv4 listener
//! does; a DHCPv6 or a proxy DHCP listener gives a client of a DHCPv4 scope no address. The
//! reports are fabricated, since a real `direct` listener needs root on Linux.
//! Documentation addresses (RFC 5737, RFC 3849) only.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use tenko_core::{NodeId, Revision, Timestamp, dhcp::BindingState};
use tenko_dhcp::{
    limits::LimitReport,
    ra::RaReport,
    relay::RelayReport,
    role::{DhcpStatus, Lagging},
    server::ListenerInfo,
    v4::engine::ListenMode,
    v6::server::Listener6Info,
};

/// The report of a running role without a listener.
fn no_listener() -> DhcpStatus {
    let none = [
        (BindingState::Free, 0),
        (BindingState::Active, 0),
        (BindingState::Expired, 0),
        (BindingState::Released, 0),
        (BindingState::Abandoned, 0),
        (BindingState::Reset, 0),
        (BindingState::Backup, 0),
    ];
    DhcpStatus {
        node: NodeId(1),
        serving: false,
        accepting: true,
        refusal: None,
        derived: None,
        probe: false,
        probe_expected: false,
        listeners: Vec::new(),
        scopes: 1,
        leases: none,
        last_commit: None,
        revision: Revision(40),
        lag: 0,
        started: Timestamp::UNIX_EPOCH,
        installs: 0,
        proxies: Vec::new(),
        listeners6: Vec::new(),
        scopes6: 1,
        leases6: none,
        ra: RaReport::default(),
        server_duid: None,
        relays: RelayReport::default(),
        limits: LimitReport::default(),
        lagging: None,
        heard: Vec::new(),
    }
}

fn v4(mode: ListenMode) -> ListenerInfo {
    ListenerInfo {
        address: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 67),
        mode,
        interface: (mode == ListenMode::Direct).then(|| "eth0".to_owned()),
        workers: 1,
        link_layer: mode == ListenMode::Direct,
    }
}

/// The report of a role that runs with these listeners, `serving` as the role reports it: a
/// DHCPv4 or a DHCPv6 listener, not a proxy.
fn report(listeners: &[ListenMode], v6: bool, proxy: bool) -> DhcpStatus {
    let on_link = Listener6Info {
        address: SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 547, 0, 0),
        mode: ListenMode::Direct,
        interface: Some("eth0".to_owned()),
        workers: 1,
    };
    DhcpStatus {
        serving: v6 || !listeners.is_empty(),
        listeners: listeners.iter().copied().map(v4).collect(),
        listeners6: v6.then_some(on_link).into_iter().collect(),
        proxies: proxy
            .then_some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 4011))
            .into_iter()
            .collect(),
        ..no_listener()
    }
}

#[test]
fn only_a_relay_or_a_direct_dhcpv4_listener_leases_dhcpv4() {
    use ListenMode::{Direct, Relay};
    for (what, listeners, v6, proxy, leases) in [
        ("direct", &[Direct][..], false, false, true),
        ("relay", &[Relay], false, false, true),
        ("relay and direct", &[Relay, Direct], false, false, true),
        ("direct beside the others", &[Direct], true, true, true),
        ("no listener, or stopped", &[], false, false, false),
        ("DHCPv6 only", &[], true, false, false),
        ("a proxy only", &[], false, true, false),
        ("DHCPv6 and a proxy", &[], true, true, false),
    ] {
        assert_eq!(report(listeners, v6, proxy).leases_v4(), leases, "{what}");
    }
}

/// The method answers for the listeners alone: a store that refuses lease writes clears the
/// flag only at the next lease commit, and a role that lags is the findings' work.
#[test]
fn a_listener_leases_while_the_store_refuses_or_the_role_lags() {
    let refused = DhcpStatus {
        accepting: false,
        ..report(&[ListenMode::Relay], false, false)
    };
    assert!(refused.leases_v4(), "accepting is not asked");
    let lagging = DhcpStatus {
        lagging: Some(Lagging {
            behind_secs: 75,
            scopes: Vec::new(),
            networks: Vec::new(),
        }),
        ..report(&[ListenMode::Relay], false, false)
    };
    assert!(lagging.leases_v4(), "lagging is not asked");
}
