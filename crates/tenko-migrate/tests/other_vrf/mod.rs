//! Another VRF's network with its DHCP scope beside a takeover's network, written directly,
//! and the check that a refusal names the caller's own network and nothing of the other one.
//! Shared by the takeover tests that ask who else answers the network.

// Each test binary uses a part of it.
#![allow(dead_code)]

use ipnet::{IpNet, Ipv4Net};
use tenko_core::{
    CodedError, PrefixId, VrfId,
    dhcp::{DdnsPolicy, Scope, tables::SCOPES},
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    migrate::codes,
};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES};
use tenko_store::WriteBatch;

/// A DHCPv6 network: never answers a DHCPv4 network.
pub const V6: &str = "2001:db8::/64";

/// The networks that overlap `n`: around it (/23), equal to it, inside it (its upper half).
pub fn overlapping(n: Ipv4Net) -> [IpNet; 3] {
    let inside = n
        .subnets(n.prefix_len() + 1)
        .expect("halves")
        .last()
        .expect("upper half");
    [
        IpNet::V4(n.supernet().expect("around")),
        IpNet::V4(n),
        IpNet::V4(inside),
    ]
}

/// A network beside `n` that does not overlap it.
pub fn disjoint() -> IpNet {
    "203.0.113.0/24".parse().expect("cidr")
}

/// How the other network and its scope are left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seed {
    /// A live network, its scope switched on.
    On,
    /// A live network, its scope switched off.
    Off,
    /// A deleted network whose scope row says on.
    Deleted,
}

/// What a refusal must not name.
#[derive(Debug, Clone, Copy)]
pub struct Other {
    pub cidr: IpNet,
    pub prefix: PrefixId,
    pub vrf: VrfId,
}

/// Stages a Network prefix at `cidr` in a VRF of its own and its DHCP scope as `seed` leaves
/// them.
pub fn stage(batch: &mut WriteBatch, cidr: IpNet, seed: Seed, stamp: &Stamp) -> Other {
    let (prefix, vrf) = (PrefixId::generate(), VrfId::generate());
    let mut meta = Meta::new(stamp.clone());
    if seed == Seed::Deleted {
        meta.deleted = Some(stamp.clone());
    }
    let row = Prefix {
        id: prefix,
        vrf,
        cidr,
        role: PrefixRole::Network,
        status: Status::Active,
        vlan: None,
        site: None,
        alarm: None,
        alloc: AllocPolicy::Lowest,
        dns_reverse: None,
        meta,
    };
    let scope = Scope {
        prefix,
        enabled: seed != Seed::Off,
        lease: None,
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy::default(),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: stamp.clone(),
        updated: stamp.clone(),
    };
    batch.put_typed(&PREFIXES, &prefix, &row).expect("prefix");
    if seed != Seed::Deleted {
        (batch.put_typed(&PREFIX_CIDRS, &(vrf, cidr), &prefix)).expect("index");
    }
    batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
    Other { cidr, prefix, vrf }
}

/// A 409 refusal with `code` whose `key` names the caller's network `own`; for
/// `scope_enabled`, the text that says another scope answers it. Neither the text nor a
/// param names the other network, its VRF or its prefix.
#[track_caller]
pub fn assert_refusal(error: &CodedError, code: &str, key: &str, own: &str, other: &Other) {
    assert_eq!(
        (error.code.as_ref(), error.status),
        (code, 409),
        "{error:?}"
    );
    assert_eq!(
        error.params.get(key).map(String::as_str),
        Some(own),
        "{error:?}"
    );
    if code == codes::TAKEOVER_SCOPE_ENABLED {
        let said = format!("another Tenko scope, in some VRF, answers addresses of {own}");
        assert!(error.detail.contains(&said), "{}", error.detail);
    }
    let mut secrets = vec![other.prefix.to_string(), other.vrf.to_string()];
    if other.cidr.to_string() != own {
        secrets.push(other.cidr.to_string());
    }
    let told = error.params.values().chain(std::iter::once(&error.detail));
    for text in told {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{secret} told: {text}");
        }
    }
}
