//! An image of scopes that are on or off, of either family, with listed relays and one denied
//! client: what `tests/heard.rs` runs the engines over, and `tests/alloc.rs` and
//! `tests/alloc6.rs` measure. Documentation addresses (RFC 5737, RFC 3849) and MACs (RFC 7042)
//! only.

#![allow(dead_code, reason = "each test binary uses a part of the world")]

use ipnet::IpNet;
use tenko_core::{
    PrefixId, Revision, Timestamp, VrfId,
    dhcp::{
        DdnsPolicy, Filter, FilterId, FilterKind, LeaseTimes, MacPattern, Scope6Settings,
        SharedNetworkId, TrustedRelay,
    },
    ipam::Stamp,
    principal::{Principal, SystemComponent},
};
use tenko_dhcp::{
    image::{ConfigImage, DisabledScope, ImageBuilder, ScopeImage},
    relay::RelayTrust,
    v6::image::Scope6Image,
};

/// The client the filters deny: the last octet of its MAC.
pub const DENIED: u8 = 0x66;

/// One scope of an image.
#[derive(Clone)]
pub struct Net {
    pub id: PrefixId,
    pub network: IpNet,
    pub on: bool,
    pub shared: Option<SharedNetworkId>,
    pub interface_id: Option<&'static str>,
}

/// A scope of `network` that is on or off.
pub fn net(network: &str, on: bool) -> Net {
    Net {
        id: PrefixId::generate(),
        network: network.parse().expect("a network"),
        on,
        shared: None,
        interface_id: None,
    }
}

/// The image of `nets` with `relays` listed (`relay=link`) and [`DENIED`] on the deny list, as
/// the server takes it at `now` in place of `previous`.
pub fn image(
    nets: &[&Net],
    relays: &[&str],
    previous: Option<&ConfigImage>,
    now: Timestamp,
) -> ConfigImage {
    let mut builder = ImageBuilder::new(Revision(1));
    for net in nets {
        let interface_id = net.interface_id.map(|id| id.as_bytes().to_vec());
        match net.network {
            _ if !net.on => {
                let off = DisabledScope {
                    ddns: DdnsPolicy::default(),
                    domain: None,
                    network: net.network,
                    shared_network: net.shared,
                    interface_id,
                };
                builder.disabled(net.id, off);
            }
            IpNet::V4(network) => {
                builder.scope(ScopeImage {
                    prefix: net.id,
                    revision: Revision::ZERO,
                    vrf: VrfId::generate(),
                    network,
                    authoritative: true,
                    restricted: false,
                    server_id: None,
                    lease: LeaseTimes::default(),
                    shared_network: net.shared,
                    pools: Vec::new(),
                    excluded: Vec::new(),
                    options: Vec::new(),
                    classes: Vec::new(),
                    ddns: DdnsPolicy::default(),
                });
            }
            IpNet::V6(network) => builder.v6().add_scope(Scope6Image {
                prefix: net.id,
                vrf: VrfId::generate(),
                network,
                authoritative: true,
                restricted: false,
                lease: LeaseTimes::default(),
                v6: Scope6Settings::default(),
                interface_id,
                shared_network: net.shared,
                pools: Vec::new(),
                pd_pools: Vec::new(),
                excluded: Vec::new(),
                options: Vec::new(),
                ddns: DdnsPolicy::default(),
            }),
        }
    }
    let relays: Vec<TrustedRelay> = (relays.iter())
        .map(|entry| entry.parse().expect("a relay and its links"))
        .collect();
    let stamp = Stamp::new(now, Principal::system(SystemComponent::Dhcp));
    builder
        .relays(RelayTrust::new(Some(&relays)))
        .filters(vec![Filter {
            id: FilterId::generate(),
            mac: MacPattern::new("00:00:5e:00:53:66").expect("a pattern"),
            kind: FilterKind::Deny,
            note: None,
            created: stamp.clone(),
            updated: stamp,
        }]);
    let mut image = builder.build();
    image.adopt_heard(previous, now);
    image
}
