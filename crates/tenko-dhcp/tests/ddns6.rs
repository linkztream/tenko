//! The DDNS worker for DHCPv6 leases over the in-memory store (WP9.1, plan section 2.9):
//! `dhcp.leases6` rows are written as the committer and the expiry service write them, and
//! the worker follows them into the zones through the zone service, as `ddns.rs` does for
//! DHCPv4; the zone service writes through the job engine.
//!
//! - A lease with option 39 (S and E set) gets its AAAA record, its DHCID of identifier
//!   type 2 over the DUID and its PTR under `ip6.arpa`, all of origin `dhcp`, and no job;
//!   the outcome lands on the row.
//! - A second DUID that claims the name is refused by name protection.
//! - A release removes the AAAA, the DHCID and the PTR.
//! - A client that writes its own AAAA record gets only its PTR.
//! - A dual-stack client (an RFC 4361 client identifier on the DHCPv4 side with the IAID
//!   and DUID of its DHCPv6 lease) holds one name with an A and an AAAA record and one
//!   DHCID, which goes with the second of the two releases.
//! - A name that holds records of another origin of the other family (a manual A, a
//!   manual AAAA, an IPAM host with only an IPv4 address) is refused, and the holder of a
//!   name keeps updating it with its own DHCID.
//! - A disabled scope of either family keeps the names its leases hold, by its domain
//!   option when it names no forward zone, and creates none; DDNS turned off on it, or
//!   its deletion, removes them.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tenko_core::testing::wait_until_async;
use tenko_core::{
    AddressId, NodeId, PrefixId, Principal, RangeId, RequestCtx, SystemComponent, Timestamp, VrfId,
    cluster::LeaderService as _,
    dhcp::{
        BindingState, ClientKey, DdnsConflict, DdnsPolicy, DdnsState, Lease, Lease6, Lease6Kind,
        OptionOwner, OptionSpace, Scope6Settings,
        tables::{LEASES, LEASES6},
    },
    dns::{
        DnsName, Origin, RecordData, RrSet, RrSetKey, Rtype, ScopeName, SerialPolicy, SoaDefaults,
        TextBytes, UpdatePolicy, ZoneId, ZoneKind, tables::RRSETS,
    },
    ipam::{Address, AllocPolicy, Meta, Prefix, PrefixRole, Range, RangeRole, Stamp, Status},
    net::{Duid, Fqdn},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    config::{
        ConfigService,
        options::OptionInput,
        scopes::{NewScope, ScopeChange},
    },
    ddns::{DdnsProfile, DdnsService, DdnsSettings, dhcid, plan::DHCID},
    v4::ClientFqdn,
};
use tenko_dns::zone::{
    ImportStaging, NewZone, ZoneConfig, ZoneService,
    records::{Change, Op},
    register_steps,
};
use tenko_ipam::tables::{ADDRESS_IPS, ADDRESSES, PREFIX_RANGES, PREFIXES, RANGES};
use tenko_jobs::{EngineConfig, JobEngine, tables::JOBS};
use tenko_store::{
    KeyRange, MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch, tables::AUDIT,
};
use tokio_util::sync::CancellationToken;

/// The forward zone.
const FORWARD: &str = "example.test";
/// The reverse zone of `2001:db8:1::/64`: the sixteen nibbles of `2001:0db8:0001:0000`,
/// least significant first.
const REVERSE6: &str = "0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
/// The reverse zone of the DHCPv4 network of the dual-stack client.
const REVERSE4: &str = "2.0.192.in-addr.arpa";

/// S and E, in the layout of option 81: the server writes the AAAA record, the name is in
/// the canonical wire format.
const FLAGS_S_E: u8 = ClientFqdn::FLAG_S | 0x04;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::new(Principal::system(SystemComponent::Api))
}

fn meta() -> Meta {
    Meta::new(Stamp::new(
        "2026-10-22T12:00:00Z".parse().expect("time"),
        Principal::system(SystemComponent::Api),
    ))
}

/// The DUID-LL of the client with this last MAC octet (RFC 7042 documentation MACs).
fn duid(last: u8) -> Vec<u8> {
    vec![0, 3, 0, 1, 0x00, 0x00, 0x5e, 0x00, 0x53, last]
}

fn ip6(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x100 + last)
}

fn ip4(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

/// The name of the PTR record of `addr` under `ip6.arpa`.
fn ptr6(addr: Ipv6Addr) -> String {
    let mut out = String::new();
    for octet in addr.octets().iter().rev() {
        let _ = write!(out, "{:x}.{:x}.", octet & 0x0f, octet >> 4);
    }
    out.push_str("ip6.arpa");
    out
}

fn new_zone(apex: &str) -> NewZone {
    NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
        name_servers: vec![name("ns1.example.test")],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    }
}

struct Lab {
    store: Arc<dyn Store>,
    zones: Arc<ZoneService>,
    config: Arc<ConfigService>,
    vrf: VrfId,
    scope6: PrefixId,
    scope4: PrefixId,
    forward: ZoneId,
    reverse6: ZoneId,
    reverse4: ZoneId,
    stop: CancellationToken,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Writes an IPAM network with a DHCP pool.
async fn network(store: &Arc<dyn Store>, vrf: VrfId, cidr: &str, pool: (&str, &str)) -> PrefixId {
    let prefix = Prefix {
        id: PrefixId::generate(),
        vrf,
        cidr: cidr.parse().expect("cidr"),
        role: PrefixRole::Network,
        status: Status::Active,
        vlan: None,
        site: None,
        alarm: None,
        alloc: AllocPolicy::Lowest,
        dns_reverse: None,
        meta: meta(),
    };
    let range = Range {
        id: RangeId::generate(),
        prefix: prefix.id,
        first: pool.0.parse().expect("first"),
        last: pool.1.parse().expect("last"),
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: meta(),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch
        .put_typed(&PREFIXES, &prefix.id, &prefix)
        .expect("prefix");
    batch.put_typed(&RANGES, &range.id, &range).expect("range");
    batch
        .put_typed(&PREFIX_RANGES, &(prefix.id, range.id), &())
        .expect("index");
    store.propose(batch).await.expect("IPAM rows");
    prefix.id
}

fn new_scope(prefix: PrefixId, v6: bool, forward: ZoneId) -> NewScope {
    NewScope {
        v6: v6.then(Scope6Settings::default),
        prefix,
        enabled: None,
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: Some(DdnsPolicy {
            enabled: true,
            forward_zone: Some(forward),
            ..DdnsPolicy::default()
        }),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
    }
}

async fn lab() -> Lab {
    lab_spaced(Duration::from_millis(10)).await
}

/// The lab with the worker's `spacing`.
async fn lab_spaced(spacing: Duration) -> Lab {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    // The zone service writes through the job engine, as the server's does.
    let staging = Arc::new(ImportStaging::default());
    let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
    register_steps(&mut engine, &staging);
    let zones = ZoneService::new(
        Arc::clone(&store),
        Arc::new(engine),
        None,
        staging,
        ZoneConfig::default(),
    );
    let mut ids = Vec::new();
    for apex in [FORWARD, REVERSE6, REVERSE4] {
        ids.push(
            zones
                .create(&cx(), new_zone(apex))
                .await
                .expect("zone")
                .zone
                .id,
        );
    }
    let config = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = VrfId::generate();
    let scope6 = network(
        &store,
        vrf,
        "2001:db8:1::/64",
        ("2001:db8:1::100", "2001:db8:1::1ff"),
    )
    .await;
    let scope4 = network(&store, vrf, "192.0.2.0/24", ("192.0.2.100", "192.0.2.199")).await;
    config
        .create_scope(&cx(), new_scope(scope6, true, ids[0]), true)
        .await
        .expect("the DHCPv6 scope");
    config
        .create_scope(&cx(), new_scope(scope4, false, ids[0]), true)
        .await
        .expect("the DHCPv4 scope");
    let profile = Arc::new(Mutex::new(DdnsProfile::HOME));
    let source = {
        let profile = Arc::clone(&profile);
        Arc::new(move |_: &dyn tenko_store::ReadView| {
            *profile.lock().unwrap_or_else(PoisonError::into_inner)
        })
    };
    let service = Arc::new(DdnsService::new(
        Arc::clone(&store),
        Arc::clone(&zones),
        source,
        DdnsSettings {
            backoff: Duration::from_millis(20),
            retry_after: Duration::from_millis(200),
            spacing,
            ..DdnsSettings::default()
        },
    ));
    let stop = CancellationToken::new();
    let token = stop.child_token();
    tokio::spawn(async move { service.run(0, token).await });
    Lab {
        store,
        zones,
        config,
        vrf,
        scope6,
        scope4,
        forward: ids[0],
        reverse6: ids[1],
        reverse4: ids[2],
        stop,
    }
}

impl Lab {
    /// A DHCPv6 lease of the client with `who` as the last octet of its DUID.
    fn lease6(&self, last: u16, who: u8, fqdn: Option<(&str, u8)>) -> Lease6 {
        let now = Timestamp::now();
        Lease6 {
            addr: IpAddr::V6(ip6(last)),
            prefix_len: 128,
            kind: Lease6Kind::Na,
            vrf: self.vrf,
            scope: self.scope6,
            iaid: 1,
            duid: Duid::new(duid(who)).expect("a DUID"),
            link_layer: None,
            link_layer_type: None,
            state: BindingState::Active,
            cltt: now,
            ends: now.checked_add(Duration::from_secs(3_600)).expect("end"),
            preferred_ends: now.checked_add(Duration::from_secs(1_800)).expect("end"),
            node: NodeId(1),
            fqdn: fqdn.map(|(name, _)| name.to_owned()),
            fqdn_flags: fqdn.map(|(_, flags)| flags),
            relay: None,
            observed_at: None,
            granted: None,
            ddns: DdnsState::default(),
        }
    }

    /// A DHCPv4 lease whose client identifier is the RFC 4361 form of `iaid` and the DUID of
    /// client `who`.
    fn lease4_rfc4361(&self, last: u8, who: u8, iaid: u32, fqdn: (&str, u8)) -> Lease {
        let now = Timestamp::now();
        let mut id = vec![255];
        id.extend_from_slice(&iaid.to_be_bytes());
        id.extend_from_slice(&duid(who));
        Lease {
            addr: ip4(last),
            vrf: self.vrf,
            scope: self.scope4,
            client: ClientKey {
                htype: 1,
                chaddr: HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, who]),
                client_id: Some(HexBytes(id)),
            },
            state: BindingState::Active,
            cltt: now,
            ends: now.checked_add(Duration::from_secs(3_600)).expect("end"),
            tstp: None,
            tsfp: None,
            atsfp: None,
            node: NodeId(1),
            share: None,
            hostname: None,
            fqdn: Some(fqdn.0.to_owned()),
            fqdn_flags: Some(fqdn.1),
            ddns_policy: None,
            ddns: DdnsState::default(),
            fingerprint: None,
            relay: None,
            observed_at: None,
            granted: None,
            adopted: None,
        }
    }

    /// Writes a DHCPv6 row as the committer does: the held row's DDNS outcome stays when
    /// the client is the same.
    async fn commit6(&self, mut lease: Lease6) {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let key = (lease.vrf, lease.addr6());
        if let Some((held, _)) = view.get_typed(&LEASES6, &key).expect("row")
            && held.client_key() == lease.client_key()
        {
            lease.ddns = held.ddns;
        }
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
        batch.put_typed(&LEASES6, &key, &lease).expect("lease");
        self.store.propose(batch).await.expect("commit");
    }

    async fn commit4(&self, mut lease: Lease) {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        if let Some((held, _)) = view
            .get_typed(&LEASES, &(lease.vrf, lease.addr))
            .expect("row")
            && held.client == lease.client
        {
            lease.ddns = held.ddns;
        }
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), Timestamp::now());
        batch
            .put_typed(&LEASES, &(lease.vrf, lease.addr), &lease)
            .expect("lease");
        self.store.propose(batch).await.expect("commit");
    }

    /// Ends a DHCPv6 binding as a release or the expiry service does.
    async fn end6(&self, last: u16, state: BindingState) {
        let mut lease = self.row6(last).await.expect("lease");
        lease.state = state;
        lease.ends = Timestamp::now();
        self.commit6(lease).await;
    }

    async fn end4(&self, last: u8, state: BindingState) {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let (mut lease, _) = view
            .get_typed(&LEASES, &(self.vrf, ip4(last)))
            .expect("row")
            .expect("lease");
        lease.state = state;
        lease.ends = Timestamp::now();
        self.commit4(lease).await;
    }

    async fn row6(&self, last: u16) -> Option<Lease6> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&LEASES6, &(self.vrf, ip6(last)))
            .expect("row")
            .map(|(lease, _)| lease)
    }

    async fn ddns6(&self, last: u16) -> DdnsState {
        let legacy = self
            .row6(last)
            .await
            .map(|lease| lease.ddns)
            .unwrap_or_default();
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        tenko_dhcp::ddns::names_of(view.as_ref(), self.vrf, IpAddr::V6(ip6(last)), &legacy)
            .expect("record")
            .state()
    }

    async fn ddns4(&self, last: u8) -> DdnsState {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let legacy = view
            .get_typed(&LEASES, &(self.vrf, ip4(last)))
            .expect("row")
            .map(|(lease, _)| lease.ddns)
            .unwrap_or_default();
        tenko_dhcp::ddns::names_of(view.as_ref(), self.vrf, IpAddr::V4(ip4(last)), &legacy)
            .expect("record")
            .state()
    }

    async fn rrset(&self, zone: ZoneId, owner: &str, rtype: Rtype) -> Option<RrSet> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(
            &RRSETS,
            &RrSetKey {
                zone,
                scope: ScopeName::DEFAULT,
                name: name(owner),
                rtype,
            },
        )
        .expect("rrset")
        .map(|(set, _)| set)
    }

    async fn aaaa(&self, owner: &str) -> Vec<RecordData> {
        self.rrset(self.forward, owner, Rtype::AAAA)
            .await
            .map(|set| {
                set.rdata
                    .iter()
                    .map(|rdata| rdata.decode(Rtype::AAAA).expect("AAAA"))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn a(&self, owner: &str) -> Vec<RecordData> {
        self.rrset(self.forward, owner, Rtype::A)
            .await
            .map(|set| {
                set.rdata
                    .iter()
                    .map(|rdata| rdata.decode(Rtype::A).expect("A"))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn ptr6(&self, last: u16) -> Option<RecordData> {
        self.rrset(self.reverse6, &ptr6(ip6(last)), Rtype::PTR)
            .await
            .map(|set| set.rdata[0].decode(Rtype::PTR).expect("PTR"))
    }

    /// The times of the worker's change sets to the zone `apex` (their audit records).
    async fn set_times(&self, apex: &str) -> Vec<Timestamp> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| {
                record.principal == Principal::system(SystemComponent::Dhcp)
                    && record.draft.action.as_str() == "dns.record.change"
                    && record.draft.details.context.get("zone").map(String::as_str) == Some(apex)
            })
            .map(|(_, record, _)| record.at)
            .collect()
    }

    async fn ptr4(&self, last: u8) -> Option<RecordData> {
        self.rrset(
            self.reverse4,
            &format!("{last}.2.0.192.in-addr.arpa"),
            Rtype::PTR,
        )
        .await
        .map(|set| set.rdata[0].decode(Rtype::PTR).expect("PTR"))
    }
}

fn aaaa_of(last: u16) -> RecordData {
    RecordData::Aaaa { address: ip6(last) }
}

fn ptr_to(target: &str) -> RecordData {
    RecordData::Ptr {
        target: name(target),
    }
}

#[test]
fn the_reverse_zone_of_the_scope_is_the_one_the_test_names() {
    // The nibbles of 2001:db8:1::/64, least significant first, and a host's PTR below it.
    assert_eq!(
        ptr6(ip6(0)),
        "0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
    );
    assert!(ptr6(ip6(0)).ends_with(REVERSE6));
}

/// The jobs in the store.
async fn jobs(store: &dyn Store) -> usize {
    store
        .read(ReadConsistency::Local)
        .await
        .expect("view")
        .scan_typed(&JOBS, KeyRange::all(), usize::MAX, false)
        .expect("jobs")
        .len()
}

#[tokio::test]
async fn a_dhcpv6_lease_gets_its_aaaa_dhcid_and_ptr_and_a_release_takes_them_away() {
    let lab = lab().await;
    let before = jobs(lab.store.as_ref()).await;
    let lease = lab.lease6(0x10, 1, Some(("laptop", FLAGS_S_E)));
    let key = lease.client_key();
    lab.commit6(lease).await;
    let owner = "laptop.example.test";
    wait_until_async("the names", async || {
        lab.aaaa(owner).await == vec![aaaa_of(0x10)]
            && lab.ptr6(0x10).await.is_some()
            && lab.ddns6(0x10).await.dhcid.is_some()
    })
    .await;
    assert_eq!(
        jobs(lab.store.as_ref()).await,
        before,
        "the name updates wrote no job"
    );

    // The AAAA record carries the lease's address, of origin dhcp, with a third of the
    // lease time as its TTL.
    let aaaa = lab
        .rrset(lab.forward, owner, Rtype::AAAA)
        .await
        .expect("AAAA");
    assert_eq!(aaaa.origin, Origin::Dhcp);
    assert_eq!(aaaa.ttl, 1_200, "a third of the lease time");
    assert!(
        lab.rrset(lab.forward, owner, Rtype::A).await.is_none(),
        "no A record for an IPv6 lease"
    );

    // The DHCID: identifier type 2 over the DUID, as dhcid() computes it for the lease's
    // client key.
    let set = lab.rrset(lab.forward, owner, DHCID).await.expect("DHCID");
    assert_eq!(set.origin, Origin::Dhcp);
    assert_eq!(set.rdata.len(), 1);
    let expected = dhcid::dhcid(&key, &name(owner));
    assert_eq!(set.rdata[0].as_bytes(), expected.as_slice());
    assert_eq!(&set.rdata[0].as_bytes()[..2], &[0x00, 0x02]);

    // The PTR under ip6.arpa points at the name; it is of origin dhcp too.
    assert_eq!(lab.ptr6(0x10).await, Some(ptr_to(owner)));
    let ptr = lab
        .rrset(lab.reverse6, &ptr6(ip6(0x10)), Rtype::PTR)
        .await
        .expect("PTR");
    assert_eq!(ptr.origin, Origin::Dhcp);

    // The outcome is on the row.
    let state = lab.ddns6(0x10).await;
    assert_eq!(state.forward, Some(name(owner)));
    assert_eq!(state.reverse, Some(name(&ptr6(ip6(0x10)))));
    assert_eq!(state.dhcid, Some(HexBytes(expected)));
    assert_eq!(state.last_error, None);

    // A second DUID claims the name: refused by name protection, and the row says why.
    lab.commit6(lab.lease6(0x11, 2, Some(("LAPTOP.example.test", FLAGS_S_E))))
        .await;
    wait_until_async("the refusal", async || {
        lab.ddns6(0x11)
            .await
            .last_error
            .is_some_and(|error| error.contains("name protection"))
    })
    .await;
    assert_eq!(lab.aaaa(owner).await, vec![aaaa_of(0x10)]);
    assert!(lab.ptr6(0x11).await.is_none());

    // A renewal changes nothing in the zones.
    let serial_before = lab
        .rrset(lab.forward, FORWARD, Rtype::SOA)
        .await
        .expect("SOA")
        .rdata;
    lab.commit6(lab.lease6(0x10, 1, Some(("laptop", FLAGS_S_E))))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let serial_after = lab
        .rrset(lab.forward, FORWARD, Rtype::SOA)
        .await
        .expect("SOA")
        .rdata;
    assert_eq!(serial_before, serial_after);

    // The release removes the AAAA, the DHCID and the PTR.
    lab.end6(0x10, BindingState::Released).await;
    wait_until_async("the removal", async || {
        lab.aaaa(owner).await.is_empty()
            && lab.ptr6(0x10).await.is_none()
            && lab.rrset(lab.forward, owner, DHCID).await.is_none()
    })
    .await;
    wait_until_async("the cleared row", async || {
        let state = lab.ddns6(0x10).await;
        state.forward.is_none() && state.reverse.is_none()
    })
    .await;
    // Now the second client may have the name, on its next renewal.
    lab.commit6(lab.lease6(0x11, 2, Some(("laptop", FLAGS_S_E))))
        .await;
    wait_until_async("the name for the second client", async || {
        lab.aaaa(owner).await == vec![aaaa_of(0x11)]
    })
    .await;
    // Its DHCID differs from the first client's.
    let second = lab.rrset(lab.forward, owner, DHCID).await.expect("DHCID");
    assert_ne!(second.rdata[0].as_bytes(), set.rdata[0].as_bytes());
    assert_eq!(&second.rdata[0].as_bytes()[..2], &[0x00, 0x02]);
}

#[tokio::test]
async fn an_expiry_removes_the_names_and_a_client_may_write_its_own_aaaa_record() {
    let lab = lab().await;
    lab.config
        .update_scope(
            &cx(),
            lab.scope6,
            ScopeChange {
                ddns: Some(DdnsPolicy {
                    enabled: true,
                    forward_zone: Some(lab.forward),
                    conflict: DdnsConflict::Protect,
                    client_may_update_a: true,
                    ..DdnsPolicy::default()
                }),
                ..ScopeChange::default()
            },
            None,
            true,
        )
        .await
        .expect("scope");
    lab.commit6(lab.lease6(0x20, 3, Some(("tv", FLAGS_S_E))))
        .await;
    // A client that writes its AAAA record itself (S clear) gets only its PTR.
    lab.commit6(lab.lease6(0x21, 4, Some(("phone", 0x04))))
        .await;
    wait_until_async("the PTRs", async || {
        lab.ptr6(0x20).await.is_some() && lab.ptr6(0x21).await.is_some()
    })
    .await;
    assert_eq!(lab.aaaa("tv.example.test").await, vec![aaaa_of(0x20)]);
    assert_eq!(
        lab.aaaa("phone.example.test").await,
        Vec::<RecordData>::new()
    );
    assert_eq!(lab.ptr6(0x21).await, Some(ptr_to("phone.example.test")));
    // The expiry ends the first client's binding.
    lab.end6(0x20, BindingState::Expired).await;
    wait_until_async("the expiry's removal", async || {
        lab.aaaa("tv.example.test").await.is_empty() && lab.ptr6(0x20).await.is_none()
    })
    .await;
    assert!(
        lab.ptr6(0x21).await.is_some(),
        "the other client keeps its PTR"
    );
}

#[tokio::test]
async fn a_dual_stack_client_holds_one_name_with_an_a_and_an_aaaa_record_and_one_dhcid() {
    let lab = lab().await;
    let owner = "desktop.example.test";
    // The same IAID and DUID on both sides: the DHCPv4 client sends an RFC 4361 client
    // identifier.
    let lease4 = lab.lease4_rfc4361(150, 7, 1, ("desktop", ClientFqdn::FLAG_S));
    let lease6 = lab.lease6(0x30, 7, Some(("desktop", FLAGS_S_E)));
    let expected = dhcid::dhcid(&lease6.client_key(), &name(owner));
    assert_eq!(
        dhcid::dhcid(&lease4.client, &name(owner)),
        expected,
        "both families give one DHCID"
    );
    lab.commit4(lease4).await;
    wait_until_async("the A record", async || {
        lab.a(owner).await == vec![RecordData::A { address: ip4(150) }]
            && lab.ptr4(150).await.is_some()
    })
    .await;
    lab.commit6(lease6).await;
    wait_until_async("the AAAA record", async || {
        lab.aaaa(owner).await == vec![aaaa_of(0x30)] && lab.ptr6(0x30).await.is_some()
    })
    .await;
    // Both address records, one DHCID.
    assert_eq!(
        lab.a(owner).await,
        vec![RecordData::A { address: ip4(150) }]
    );
    let set = lab.rrset(lab.forward, owner, DHCID).await.expect("DHCID");
    assert_eq!(set.rdata.len(), 1);
    assert_eq!(set.rdata[0].as_bytes(), expected.as_slice());
    assert_eq!(&set.rdata[0].as_bytes()[..2], &[0x00, 0x02]);
    assert_eq!(set.origin, Origin::Dhcp);
    wait_until_async("both outcomes on the rows", async || {
        lab.ddns6(0x30).await.dhcid == Some(HexBytes(expected.clone()))
    })
    .await;

    // Releasing the DHCPv4 lease removes the A record and its PTR; the AAAA record and the
    // DHCID stay.
    lab.end4(150, BindingState::Released).await;
    wait_until_async("the A record's removal", async || {
        lab.a(owner).await.is_empty() && lab.ptr4(150).await.is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(lab.aaaa(owner).await, vec![aaaa_of(0x30)]);
    assert_eq!(lab.ptr6(0x30).await, Some(ptr_to(owner)));
    let kept = lab
        .rrset(lab.forward, owner, DHCID)
        .await
        .expect("the DHCID stays while the AAAA record does");
    assert_eq!(kept.rdata[0].as_bytes(), expected.as_slice());

    // Releasing the DHCPv6 lease takes the rest.
    lab.end6(0x30, BindingState::Released).await;
    wait_until_async("the last removal", async || {
        lab.aaaa(owner).await.is_empty()
            && lab.ptr6(0x30).await.is_none()
            && lab.rrset(lab.forward, owner, DHCID).await.is_none()
    })
    .await;

    // The other order: the DHCPv6 release first leaves the A record and the DHCID.
    let lease4 = lab.lease4_rfc4361(151, 8, 1, ("tablet", ClientFqdn::FLAG_S));
    let lease6 = lab.lease6(0x31, 8, Some(("tablet", FLAGS_S_E)));
    lab.commit4(lease4).await;
    wait_until_async("tablet A", async || {
        lab.a("tablet.example.test").await == vec![RecordData::A { address: ip4(151) }]
    })
    .await;
    lab.commit6(lease6).await;
    wait_until_async("tablet AAAA", async || {
        lab.aaaa("tablet.example.test").await == vec![aaaa_of(0x31)]
    })
    .await;
    lab.end6(0x31, BindingState::Expired).await;
    wait_until_async("tablet AAAA removal", async || {
        lab.aaaa("tablet.example.test").await.is_empty() && lab.ptr6(0x31).await.is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        lab.a("tablet.example.test").await,
        vec![RecordData::A { address: ip4(151) }]
    );
    assert!(
        lab.rrset(lab.forward, "tablet.example.test", DHCID)
            .await
            .is_some(),
        "the DHCID stays while the A record does"
    );
    lab.end4(151, BindingState::Released).await;
    wait_until_async("tablet removal", async || {
        lab.a("tablet.example.test").await.is_empty()
            && lab
                .rrset(lab.forward, "tablet.example.test", DHCID)
                .await
                .is_none()
    })
    .await;
}

/// A dual-stack client whose two leases end in one batch: each removal sees the other
/// family's address record in the batch's view, and the DHCID still goes with the last.
#[tokio::test]
async fn a_dual_stack_client_whose_leases_end_together_leaves_no_dhcid() {
    let lab = lab().await;
    let owner = "desktop.example.test";
    lab.commit4(lab.lease4_rfc4361(150, 7, 1, ("desktop", ClientFqdn::FLAG_S)))
        .await;
    wait_until_async("the A record", async || !lab.a(owner).await.is_empty()).await;
    lab.commit6(lab.lease6(0x30, 7, Some(("desktop", FLAGS_S_E))))
        .await;
    wait_until_async("the AAAA record", async || {
        lab.aaaa(owner).await == vec![aaaa_of(0x30)]
    })
    .await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let (mut lease4, _) = view
        .get_typed(&LEASES, &(lab.vrf, ip4(150)))
        .expect("row")
        .expect("lease");
    drop(view);
    let mut lease6 = lab.row6(0x30).await.expect("lease");
    let now = Timestamp::now();
    (lease4.state, lease4.ends) = (BindingState::Released, now);
    (lease6.state, lease6.ends) = (BindingState::Released, now);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    batch
        .put_typed(&LEASES, &(lab.vrf, ip4(150)), &lease4)
        .expect("lease");
    batch
        .put_typed(&LEASES6, &(lab.vrf, ip6(0x30)), &lease6)
        .expect("lease");
    lab.store.propose(batch).await.expect("both ends");
    wait_until_async("every record of the name gone", async || {
        lab.a(owner).await.is_empty()
            && lab.aaaa(owner).await.is_empty()
            && lab.rrset(lab.forward, owner, DHCID).await.is_none()
    })
    .await;
}

/// A name is one owner's whatever the family of its records (RFC 4703 section 5, ADR 0020
/// point 2): a manual A with no AAAA beside it refuses a DHCPv6 claim, a manual AAAA
/// refuses a DHCPv4 claim, a name IPAM gives a host with only an IPv4 address keeps it
/// against a DHCPv6 claim (before and after the DNS actuator wrote the host's records),
/// and the client that holds a name keeps updating it with its own DHCID, whatever else
/// an operator put beside its records.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the claims of both families against one set of records"
)]
async fn a_name_of_another_origin_is_refused_whatever_the_family_of_its_records() {
    let lab = lab().await;
    let record = |owner: &str, origin: Origin, data: RecordData| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: data.rtype(),
        ttl: None,
        records: vec![data],
        take_over: false,
        origin,
    };
    lab.zones
        .change_records(
            &cx(),
            lab.forward,
            &[
                record(
                    "nas.example.test",
                    Origin::Manual,
                    RecordData::A { address: ip4(9) },
                ),
                record("cam.example.test", Origin::Manual, aaaa_of(9)),
                record(
                    "files.example.test",
                    Origin::Ipam,
                    RecordData::A { address: ip4(8) },
                ),
            ],
            false,
        )
        .await
        .expect("the records of other origins");
    // An IPAM host with only an IPv4 address and a name, before the actuator wrote it.
    let address = Address {
        id: AddressId::generate(),
        vrf: lab.vrf,
        ip: IpAddr::V4(ip4(7)),
        prefix: lab.scope4,
        status: Status::Active,
        interface: None,
        dns_name: Some(Fqdn::new("server.example.test").expect("fqdn")),
        meta: Meta::new(Stamp::new(
            Timestamp::now(),
            Principal::system(SystemComponent::Api),
        )),
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch
        // Written directly, past the name index (ipam.address_names): this store must
        // never get a stored format record, or readers would trust the empty index.
        .put_typed(&ADDRESSES, &address.id, &address)
        .expect("address");
    batch
        .put_typed(&ADDRESS_IPS, &(lab.vrf, address.ip), &address.id)
        .expect("index");
    lab.store.propose(batch).await.expect("IPAM address");

    // The DHCPv6 claims.
    for (last, who, host) in [(0x40, 1, "nas"), (0x41, 2, "files"), (0x42, 3, "server")] {
        lab.commit6(lab.lease6(last, who, Some((host, FLAGS_S_E))))
            .await;
    }
    wait_until_async("the refusal of the manual name", async || {
        lab.ddns6(0x40)
            .await
            .last_error
            .is_some_and(|error| error.contains("holds A records of the origin manual"))
    })
    .await;
    for last in [0x41, 0x42] {
        wait_until_async("the refusal of IPAM's name", async || {
            lab.ddns6(last)
                .await
                .last_error
                .is_some_and(|error| error.contains("IPAM manages"))
        })
        .await;
    }
    for (last, owner) in [
        (0x40, "nas.example.test"),
        (0x41, "files.example.test"),
        (0x42, "server.example.test"),
    ] {
        assert_eq!(lab.aaaa(owner).await, Vec::<RecordData>::new(), "{owner}");
        assert!(
            lab.rrset(lab.forward, owner, DHCID).await.is_none(),
            "{owner}"
        );
        assert!(lab.ptr6(last).await.is_none(), "{owner}");
        assert_eq!(lab.ddns6(last).await.forward, None, "{owner}");
    }
    assert_eq!(
        lab.a("nas.example.test").await,
        vec![RecordData::A { address: ip4(9) }]
    );

    // The mirror: a manual AAAA refuses a DHCPv4 claim.
    lab.commit4(lab.lease4_rfc4361(160, 4, 1, ("cam", ClientFqdn::FLAG_S)))
        .await;
    wait_until_async("the refusal of the manual AAAA's name", async || {
        lab.ddns4(160)
            .await
            .last_error
            .is_some_and(|error| error.contains("holds AAAA records of the origin manual"))
    })
    .await;
    assert_eq!(lab.a("cam.example.test").await, Vec::<RecordData>::new());
    assert!(
        lab.rrset(lab.forward, "cam.example.test", DHCID)
            .await
            .is_none()
    );
    assert!(lab.ptr4(160).await.is_none());
    assert_eq!(lab.aaaa("cam.example.test").await, vec![aaaa_of(9)]);

    // The holder of a name keeps updating it: its own DHCID stands there, a manual TXT
    // an operator added beside it changes nothing.
    lab.commit6(lab.lease6(0x43, 5, Some(("phone", FLAGS_S_E))))
        .await;
    wait_until_async("the phone's name", async || {
        lab.aaaa("phone.example.test").await == vec![aaaa_of(0x43)]
    })
    .await;
    lab.zones
        .change_records(
            &cx(),
            lab.forward,
            &[record(
                "phone.example.test",
                Origin::Manual,
                RecordData::Txt {
                    strings: vec![TextBytes(b"asset=7".to_vec())],
                },
            )],
            false,
        )
        .await
        .expect("a manual TXT beside the client's records");
    lab.commit6(lab.lease6(0x44, 5, Some(("phone", FLAGS_S_E))))
        .await;
    wait_until_async("the phone's new address", async || {
        lab.aaaa("phone.example.test").await == vec![aaaa_of(0x44)]
    })
    .await;
    assert_eq!(lab.ddns6(0x44).await.last_error, None);
    assert_eq!(lab.ptr6(0x44).await, Some(ptr_to("phone.example.test")));
}

/// A steady flow of DHCPv4 and DHCPv6 leases, 20 a tick of 100 ms for 100 ticks, each lease
/// with a new name every tick, writes one change set a spacing to each zone at most, and the
/// last names all the same; a lone lease after a quiet spacing comes in one set of its own.
#[tokio::test]
async fn a_steady_flow_of_both_families_writes_one_set_a_spacing_to_each_zone() {
    let spacing = Duration::from_secs(5);
    let lab = lab_spaced(spacing).await;
    let host = |tick: u8, client: u8| format!("t{tick}c{client}");
    let started = Timestamp::now();
    for tick in 0..100u8 {
        for client in 0..10u8 {
            let name = host(tick, client);
            let fqdn = (name.as_str(), ClientFqdn::FLAG_S);
            lab.commit4(lab.lease4_rfc4361(100 + client, client, 1, fqdn))
                .await;
            let name = format!("{name}v6");
            let lease = lab.lease6(u16::from(client), 100 + client, Some((&name, FLAGS_S_E)));
            lab.commit6(lease).await;
        }
        // test-lint: allow sleep the pace of the flow is what the spacing is measured against
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ended = Timestamp::now();
    for client in 0..10u8 {
        let name = host(99, client);
        wait_until_async("the last names of the flow", async || {
            lab.a(&format!("{name}.example.test")).await.len() == 1
                && lab.aaaa(&format!("{name}v6.example.test")).await.len() == 1
                && lab.ptr4(100 + client).await.is_some()
                && lab.ptr6(u16::from(client)).await.is_some()
        })
        .await;
    }
    let elapsed = ended.saturating_since(started);
    let bound = usize::try_from(elapsed.as_millis() / spacing.as_millis()).expect("bound") + 1;
    for apex in [FORWARD, REVERSE4, REVERSE6] {
        let times = lab.set_times(apex).await;
        let sets = times.iter().filter(|at| **at <= ended).count();
        // The measured rate, for the report.
        eprintln!("{apex}: {sets} change sets in {elapsed:?} of flow");
        assert!(
            sets <= bound,
            "{apex}: {sets} sets, bound {bound}: {times:?}"
        );
    }

    // test-lint: allow sleep a quiet spacing after the last set is the case under test
    tokio::time::sleep(spacing).await;
    let sets = lab.set_times(FORWARD).await.len();
    let asked = Timestamp::now();
    lab.commit4(lab.lease4_rfc4361(150, 50, 1, ("lone", ClientFqdn::FLAG_S)))
        .await;
    wait_until_async("the lone name", async || {
        lab.a("lone.example.test").await.len() == 1
    })
    .await;
    let times = lab.set_times(FORWARD).await;
    assert_eq!(times.len(), sets + 1, "one set for the lone lease");
    eprintln!(
        "the lone lease's name came {:?} after its commit",
        times[sets].saturating_since(asked)
    );
}

/// Changes the scope with `prefix` as an operator does.
async fn change_scope(lab: &Lab, prefix: PrefixId, change: ScopeChange) {
    lab.config
        .update_scope(&cx(), prefix, change, None, true)
        .await
        .expect("scope");
}

fn disabled() -> ScopeChange {
    ScopeChange {
        enabled: Some(false),
        ..ScopeChange::default()
    }
}

// WP14.2 T4w: names live as long as their lease row.
/// Two disabled scopes that name no forward zone, the DHCPv4 one with the domain option of
/// the server, the DHCPv6 one with its own: their leases keep the names they hold; a new
/// client at an address whose earlier client's names are removed (the removal proves the
/// new lease was planned) gets none; deleting the scopes removes the names.
#[tokio::test]
async fn disabled_scopes_of_both_families_keep_names_by_their_domain_option_and_create_none() {
    let lab = lab().await;
    for prefix in [lab.scope4, lab.scope6] {
        let ddns = Some(DdnsPolicy {
            enabled: true,
            ..DdnsPolicy::default()
        });
        let change = ScopeChange {
            ddns,
            ..ScopeChange::default()
        };
        change_scope(&lab, prefix, change).await;
    }
    let domains = [
        (
            OptionOwner::Server,
            OptionSpace::dhcp4(),
            15,
            &b"example.test"[..],
        ),
        (
            OptionOwner::Scope(lab.scope6),
            OptionSpace::dhcp6(),
            24,
            &b"\x07example\x04test\x00"[..],
        ),
    ];
    for (owner, space, code, data) in domains {
        let input = OptionInput {
            space,
            code,
            data: Some(data.to_vec()),
            typed: None,
        };
        lab.config
            .set_option_set(&cx(), owner, vec![input], None, true)
            .await
            .expect("the domain option");
    }
    let flags = ClientFqdn::FLAG_S;
    lab.commit4(lab.lease4_rfc4361(100, 1, 1, ("laptop", flags)))
        .await;
    lab.commit4(lab.lease4_rfc4361(101, 2, 1, ("old4", flags)))
        .await;
    lab.commit6(lab.lease6(0x100, 3, Some(("phone", FLAGS_S_E))))
        .await;
    lab.commit6(lab.lease6(0x101, 4, Some(("old6", FLAGS_S_E))))
        .await;
    let held = async |a: &str, aaaa: &str| {
        !lab.a(&format!("{a}.{FORWARD}")).await.is_empty()
            && !lab.aaaa(&format!("{aaaa}.{FORWARD}")).await.is_empty()
    };
    wait_until_async("the names by the domain options", async || {
        held("laptop", "phone").await && held("old4", "old6").await
    })
    .await;

    change_scope(&lab, lab.scope4, disabled()).await;
    change_scope(&lab, lab.scope6, disabled()).await;
    lab.commit4(lab.lease4_rfc4361(101, 5, 1, ("new4", flags)))
        .await;
    lab.commit6(lab.lease6(0x101, 6, Some(("new6", FLAGS_S_E))))
        .await;
    wait_until_async("the earlier clients' names gone", async || {
        lab.a(&format!("old4.{FORWARD}")).await.is_empty()
            && lab.aaaa(&format!("old6.{FORWARD}")).await.is_empty()
            && lab.ptr4(101).await.is_none()
            && lab.ptr6(0x101).await.is_none()
    })
    .await;
    assert_eq!(
        lab.a(&format!("new4.{FORWARD}")).await,
        Vec::<RecordData>::new()
    );
    assert_eq!(
        lab.aaaa(&format!("new6.{FORWARD}")).await,
        Vec::<RecordData>::new()
    );
    assert!(held("laptop", "phone").await, "the held names stay");
    assert!(lab.ptr6(0x100).await.is_some() && lab.ptr4(100).await.is_some());

    for prefix in [lab.scope4, lab.scope6] {
        lab.config
            .delete_scope(&cx(), prefix, None)
            .await
            .expect("delete");
    }
    wait_until_async("the names gone with the scopes", async || {
        lab.a(&format!("laptop.{FORWARD}")).await.is_empty()
            && lab.aaaa(&format!("phone.{FORWARD}")).await.is_empty()
            && lab.ptr4(100).await.is_none()
            && lab.ptr6(0x100).await.is_none()
    })
    .await;
}

/// DDNS turned off on a disabled DHCPv6 scope removes its leases' names.
#[tokio::test]
async fn ddns_off_on_a_disabled_dhcpv6_scope_removes_its_names() {
    let lab = lab().await;
    lab.commit6(lab.lease6(0x100, 1, Some(("phone", FLAGS_S_E))))
        .await;
    wait_until_async("the name", async || {
        lab.aaaa(&format!("phone.{FORWARD}")).await == vec![aaaa_of(0x100)]
            && lab.ptr6(0x100).await.is_some()
    })
    .await;
    change_scope(&lab, lab.scope6, disabled()).await;
    let off = ScopeChange {
        ddns: Some(DdnsPolicy::default()),
        ..ScopeChange::default()
    };
    change_scope(&lab, lab.scope6, off).await;
    wait_until_async("the name gone", async || {
        lab.aaaa(&format!("phone.{FORWARD}")).await.is_empty() && lab.ptr6(0x100).await.is_none()
    })
    .await;
}
