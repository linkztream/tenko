//! Tenko's copy of a mirrored scope as the prepare writes it, for the test stores that write
//! their rows directly: the pool range, the exclusions, the source's lease time as one fixed
//! time and the source's DDNS settings. The forward zone is what a person sets on top of it:
//! the run's own zone, so that the names of the scope have a place whether or not Windows
//! gives a domain. The network itself is the caller's.

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::net::Ipv4Addr;

use tenko_core::{
    AddressId, HostId, InterfaceId, MacAddr, PrefixId, RangeId,
    dhcp::{DdnsPolicy, ExclusionId, ExclusionRange, LeaseTimes, Scope, tables::EXCLUSIONS},
    dns::ZoneId,
    ipam::{
        Address, AssignmentMode, Host, Interface, Meta, Prefix, Range, RangeRole, Stamp, Status,
    },
    ir::{
        SourceLocation,
        dhcp::{IrClientId, IrReservation, IrScope},
    },
    net::HostName,
    serde_util::HexBytes,
};
use tenko_ipam::tables::{
    ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES, INTERFACES,
    PREFIX_RANGES, RANGES, TENANT_NAMES,
};
use tenko_store::{ReadView, ReadViewExt, WriteBatch};

/// Stages the pool range and the exclusions of `source` in Tenko's network `prefix`; the
/// range's id. A mirrored scope has one range.
pub fn stage_ranges(
    batch: &mut WriteBatch,
    prefix: PrefixId,
    source: &IrScope,
    stamp: &Stamp,
) -> RangeId {
    let [pool] = &source.ranges[..] else {
        panic!(
            "a mirrored scope has one range, not {}",
            source.ranges.len()
        );
    };
    let range = Range {
        id: RangeId::generate(),
        prefix,
        first: pool.first,
        last: pool.last,
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: Meta::new(stamp.clone()),
    };
    batch.put_typed(&RANGES, &range.id, &range).expect("range");
    batch
        .put_typed(&PREFIX_RANGES, &(prefix, range.id), &())
        .expect("index");
    for excluded in &source.exclusions {
        let exclusion = ExclusionRange {
            id: ExclusionId::generate(),
            scope: prefix,
            first: excluded.first,
            last: excluded.last,
            description: None,
            created: stamp.clone(),
        };
        batch
            .put_typed(&EXCLUSIONS, &(prefix, exclusion.id), &exclusion)
            .expect("exclusion");
    }
    range.id
}

/// Tenko's scope of the network `prefix` prepared from `source`: switched off, not
/// authoritative, its names in `forward_zone`.
pub fn scope(
    prefix: PrefixId,
    source: &IrScope,
    forward_zone: Option<ZoneId>,
    stamp: &Stamp,
) -> Scope {
    Scope {
        prefix,
        enabled: false,
        lease: source.lease_secs.map(LeaseTimes::fixed),
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy {
            forward_zone,
            ttl: None,
            ..source.ddns.clone().unwrap_or_default()
        },
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: stamp.clone(),
        updated: stamp.clone(),
    }
}

/// Windows' reservation of `ip` for the client whose MAC address is `02:00` and `ip`.
pub fn reservation(ip: Ipv4Addr) -> IrReservation {
    let [a, b, c, d] = ip.octets();
    IrReservation {
        ip: ip.into(),
        client: IrClientId {
            mac: Some(MacAddr::new([2, 0, a, b, c, d])),
            client_id: None,
        },
        name: None,
        source_name: None,
        description: None,
        bootp: false,
        options: Vec::new(),
        origin: SourceLocation::default(),
    }
}

/// Stages the run's own rows of [`reservation`] at `ip` in `prefix`: a reserved host whose one
/// interface holds Windows' key.
pub fn stage_reservation(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    prefix: &Prefix,
    ip: Ipv4Addr,
    stamp: &Stamp,
) {
    let tenant = view.get_typed(&TENANT_NAMES, &"default".to_owned());
    let (tenant, _) = tenant.expect("read").expect("the default tenant");
    let meta = || Meta::new(stamp.clone());
    let name = format!("dhcp-{}", ip.to_string().replace('.', "-"));
    let host = Host {
        id: HostId::generate(),
        tenant,
        name: HostName::new(&name).expect("a name"),
        mode: AssignmentMode::Reserved,
        lock: false,
        site: None,
        decommissioned: None,
        meta: meta(),
    };
    let mac = reservation(ip).client.mac.expect("a MAC address");
    let interface = Interface {
        id: InterfaceId::generate(),
        host: host.id,
        name: "eth0".to_owned(),
        mac: None,
        duid: None,
        client_id: None,
        windows_key: Some(HexBytes(mac.octets().to_vec())),
        meta: meta(),
    };
    let address = Address {
        id: AddressId::generate(),
        vrf: prefix.vrf,
        ip: ip.into(),
        prefix: prefix.id,
        status: Status::Active,
        interface: Some(interface.id),
        dns_name: None,
        meta: meta(),
    };
    let (h, i, a) = (host.id, interface.id, address.id);
    batch.put_typed(&HOSTS, &h, &host).expect("host");
    let name = (tenant, host.name.clone());
    batch.put_typed(&HOST_NAMES, &name, &h).expect("index");
    batch.put_typed(&INTERFACES, &i, &interface).expect("eth0");
    batch
        .put_typed(&HOST_INTERFACES, &(h, i), &())
        .expect("index");
    batch.put_typed(&ADDRESSES, &a, &address).expect("address");
    let at = (address.vrf, address.ip);
    batch.put_typed(&ADDRESS_IPS, &at, &a).expect("index");
    batch
        .put_typed(&INTERFACE_ADDRESSES, &(i, a), &())
        .expect("index");
}
