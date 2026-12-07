//! The lease rows a DHCP takeover adopts (WP14.2 package T1, design note section 2.4),
//! through the real components: IPAM and the scope written by `IpamService` and
//! `ConfigService` on an in-memory store, the existing rows put in the store, the changes
//! of `adopt::adopt` committed to it and read back. Documentation addresses (RFC 5737), MACs
//! (RFC 7042) and names (`example.test`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use tenko_core::{
    HostId, InterfaceId, MacAddr, MirrorId, NodeId, PrefixId, Principal, RequestCtx, SessionId,
    Timestamp, UserId, VrfId,
    dhcp::{
        BindingState, ClientKey, DdnsNames, DdnsPolicy, DdnsState, Lease, LeaseTimes,
        tables::{LEASES, LEASES_BY_CLIENT},
    },
    dns::{DnsName, ZoneId},
    ipam::{AssignmentMode, RangeRole},
    ir::{
        LossReport, MirrorOrigin, MirrorSnapshot, SourceKindLabel, SourceLocation,
        dhcp::{DhcpIr, IrClientId, IrLease, IrLeaseState},
        mirror::FORMAT,
    },
    migrate::{Snapshot, codes::skip},
    serde_util::HexBytes,
};
use tenko_dhcp::{
    adopt::{Adoption, Input, Names, adopt, identity, ipam_named},
    config::{ConfigService, scopes::NewScope},
    ddns::dhcid::dhcid,
    lease::PendingChange,
    v4::ClientFqdn,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{AddressInput, HostInput, InterfaceInput, PrefixInput, RangeInput},
};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt as _, Store};

const HOUR: u32 = 3_600;
const HOLD: u32 = 600;

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn mac(k: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, k]
}

fn secs(at: Timestamp, by: i64) -> Timestamp {
    Timestamp::from_unix_nanos(at.unix_nanos() + i128::from(by) * 1_000_000_000).expect("a time")
}

fn person() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: None,
    })
}

/// The guessed key of client `k`: option 61 of type 1 with its MAC address.
fn guessed(k: u8) -> ClientKey {
    identity(&mirrored(k), None).0
}

fn mirrored(k: u8) -> IrClientId {
    IrClientId {
        mac: Some(MacAddr::new(mac(k))),
        client_id: None,
    }
}

/// `192.0.2.0/24` with the pool .50 to .99, a disabled scope of one-hour leases with DDNS
/// on, client :20 reserved by its MAC address at .60, and IPAM naming .20.
struct Lab {
    store: Arc<dyn Store>,
    scope: PrefixId,
    vrf: VrfId,
    now: Timestamp,
    mirror: MirrorId,
}

impl Lab {
    async fn new() -> Self {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        let scope = PrefixId::generate();
        let interface = InterfaceId::generate();
        let commands = vec![
            IpamCommand::CreatePrefix(PrefixInput {
                id: Some(scope),
                vrf: None,
                cidr: "192.0.2.0/24".parse().expect("cidr"),
                role: None,
                status: None,
                vlan: None,
                site: None,
                alarm: None,
                alloc: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            IpamCommand::CreateRange(RangeInput {
                id: None,
                prefix: scope,
                first: ip(50).into(),
                last: ip(99).into(),
                role: RangeRole::DhcpPool,
                status: None,
                lease_secs: None,
                delegated_len: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            IpamCommand::CreateHost(HostInput {
                id: Some(HostId::generate()),
                tenant: None,
                name: "printer".parse().expect("name"),
                mode: Some(AssignmentMode::Reserved),
                lock: None,
                site: None,
                interfaces: vec![InterfaceInput {
                    id: Some(interface),
                    host: None,
                    name: "eth0".to_owned(),
                    mac: Some(MacAddr::new(mac(0x20))),
                    duid: None,
                    client_id: None,
                    tags: BTreeSet::new(),
                    custom: BTreeMap::new(),
                    description: None,
                }],
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            address(ip(60), Some(interface), None),
            address(ip(20), None, Some("nas.example.test")),
        ];
        ipam.execute(&commands, &person(), &PlanOptions::default())
            .await
            .expect("IPAM rows");
        ConfigService::with_direct_jobs(Arc::clone(&store))
            .create_scope(
                &person(),
                NewScope {
                    prefix: scope,
                    enabled: Some(false),
                    lease: Some(LeaseTimes::fixed(HOUR)),
                    authoritative: None,
                    server_id: None,
                    ddns: Some(DdnsPolicy {
                        enabled: true,
                        ..DdnsPolicy::default()
                    }),
                    shared_network: None,
                    restricted: false,
                    classes: Vec::new(),
                    description: None,
                    v6: None,
                },
            )
            .await
            .expect("scope");
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let vrf = view
            .get_typed(&tenko_ipam::tables::PREFIXES, &scope)
            .expect("read")
            .expect("prefix")
            .0
            .vrf;
        Self {
            store,
            scope,
            vrf,
            now: Timestamp::now(),
            mirror: MirrorId::generate(),
        }
    }

    /// A push of `leases`, read `skew` seconds off Tenko's clock and received at `now`.
    fn push(&self, mirror: MirrorId, sequence: u64, skew: i64, leases: Vec<IrLease>) -> Snapshot {
        Snapshot {
            mirror,
            sequence,
            hash: HexBytes::default(),
            received: self.now,
            envelope: MirrorSnapshot {
                format: FORMAT,
                sequence,
                taken_at: secs(self.now, skew),
                source: MirrorOrigin {
                    kind: SourceKindLabel::new(SourceKindLabel::WINDOWS_DHCP).expect("label"),
                    server: "dc1.example.test".to_owned(),
                    adapter: "Tenko-DhcpMirror.ps1".to_owned(),
                    adapter_version: "0.1.0".to_owned(),
                },
                dhcp: DhcpIr {
                    leases,
                    ..DhcpIr::default()
                },
                losses: LossReport::default(),
            },
        }
    }

    /// Client `k`'s lease at `last`, ending `left` seconds after `taken_at` of a push with
    /// `skew`.
    fn lease(&self, last: u8, k: u8, skew: i64, left: i64) -> IrLease {
        IrLease {
            ip: ip(last).into(),
            scope: "192.0.2.0/24".parse().expect("cidr"),
            client: mirrored(k),
            hostname: Some(format!("host{k}")),
            expires: Some(secs(self.now, skew + left)),
            state: IrLeaseState::Active,
            origin: SourceLocation::default(),
        }
    }

    /// A stored row for `client` at `last` in `state` until `ends`.
    async fn put(&self, last: u8, client: &ClientKey, state: BindingState, ends: Timestamp) {
        let row = PendingChange::new(
            tenko_core::dhcp::LeaseEventKind::Granted,
            self.vrf,
            self.scope,
            ip(last),
            client.htype,
            &client.chaddr.0,
            client.client_id.as_ref().map(|id| id.0.as_slice()),
            state,
            secs(self.now, -60),
            ends,
        )
        .to_lease(NodeId(1), None);
        let mut batch = tenko_store::WriteBatch::new(
            Principal::system(tenko_core::SystemComponent::Dhcp),
            self.now,
        );
        batch
            .put_typed(&LEASES, &(self.vrf, ip(last)), &row)
            .expect("row");
        self.store.propose(batch).await.expect("put");
    }

    async fn adopt(
        &self,
        pushes: &[Snapshot],
        names: &BTreeMap<Ipv4Addr, Names>,
        own: &BTreeSet<Ipv4Addr>,
    ) -> Adoption {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let input = Input {
            scope: self.scope,
            pushes,
            names,
            own,
            decline_hold_secs: HOLD,
            node: NodeId(1),
        };
        adopt(view.as_ref(), &input, self.now).expect("adoption")
    }

    /// Adopts one push of the lab's mirror and commits every change.
    async fn run(&self, leases: Vec<IrLease>, names: &BTreeMap<Ipv4Addr, Names>) -> Adoption {
        let adoption = self
            .adopt(
                &[self.push(self.mirror, 7, 0, leases)],
                names,
                &BTreeSet::new(),
            )
            .await;
        self.commit(&adoption).await;
        adoption
    }

    async fn commit(&self, adoption: &Adoption) {
        for change in &adoption.changes {
            self.store
                .propose(change.batch.clone())
                .await
                .expect("commit");
        }
    }

    async fn row(&self, last: u8) -> Option<Lease> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&LEASES, &(self.vrf, ip(last)))
            .expect("read")
            .map(|(row, _)| row)
    }

    async fn index(&self, client: &ClientKey) -> Option<Ipv4Addr> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&LEASES_BY_CLIENT, &(self.scope, client.identity()))
            .expect("read")
            .map(|(entry, _)| entry.addr)
    }
}

fn address(ip: Ipv4Addr, interface: Option<InterfaceId>, name: Option<&str>) -> IpamCommand {
    IpamCommand::CreateAddress(AddressInput {
        id: None,
        vrf: None,
        ip: ip.into(),
        status: None,
        interface,
        dns_name: name.map(|name| name.parse().expect("fqdn")),
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    })
}

fn codes(adoption: &Adoption) -> Vec<(String, String)> {
    adoption
        .skipped
        .iter()
        .map(|item| (item.item.clone(), item.code.clone()))
        .collect()
}

fn none() -> BTreeMap<Ipv4Addr, Names> {
    BTreeMap::new()
}

/// No row: put, expected absent. The end is the source's remaining time from Tenko's
/// reception, whatever the source's clock says, at most the scope's longest lease.
#[tokio::test]
async fn a_free_address_gets_the_adopted_row_with_its_end_on_tenkos_clock() {
    let lab = Lab::new().await;
    // The source's clock runs an hour behind; one lease has 600 s left, one ten hours.
    let leases = vec![
        lab.lease(51, 1, -3_600, 600),
        lab.lease(52, 2, -3_600, 36_000),
    ];
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 7, -3_600, leases)],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert!(adoption.changes[0].images[0].before.is_none());
    assert!(matches!(
        &adoption.changes[0].batch.preconditions[0],
        tenko_store::Precondition::Version { expect: None, .. }
    ));
    lab.commit(&adoption).await;
    let row = lab.row(51).await.expect("adopted");
    assert_eq!(
        (row.state, row.client.clone()),
        (BindingState::Active, guessed(1))
    );
    assert_eq!(row.ends, secs(lab.now, 600));
    assert_eq!(row.granted, Some(lab.now));
    assert_eq!(row.hostname.as_deref(), Some("host1"));
    let adopted = row.adopted.expect("adopted");
    assert_eq!(
        (adopted.mirror, adopted.sequence, adopted.guessed),
        (lab.mirror, 7, true)
    );
    assert_eq!(
        lab.row(52).await.expect("row").ends,
        secs(lab.now, i64::from(HOUR)),
        "clamped"
    );
    assert_eq!(lab.index(&guessed(1)).await, Some(ip(51)));
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.leases_guessed
        ),
        (2, 2)
    );
}

/// Ended rows are replaced, each with its image and a precondition on its revision.
#[tokio::test]
async fn ended_rows_are_replaced_with_their_images() {
    let lab = Lab::new().await;
    let past = secs(lab.now, -10);
    lab.put(53, &guessed(9), BindingState::Expired, secs(lab.now, 300))
        .await;
    lab.put(54, &guessed(9), BindingState::Released, secs(lab.now, 300))
        .await;
    lab.put(55, &guessed(9), BindingState::Active, past).await;
    lab.put(
        56,
        &ClientKey {
            htype: 0,
            chaddr: HexBytes::default(),
            client_id: None,
        },
        BindingState::Abandoned,
        past,
    )
    .await;
    let leases = (53..=56)
        .map(|last| lab.lease(last, last, 0, 600))
        .collect();
    let adoption = lab.run(leases, &none()).await;
    assert!(adoption.skipped.is_empty(), "{:?}", adoption.skipped);
    for (change, last) in adoption.changes.iter().zip(53..) {
        assert!(change.images[0].before.is_some(), "image of .{last}");
        assert!(matches!(
            &change.batch.preconditions[0],
            tenko_store::Precondition::Version {
                expect: Some(_),
                ..
            }
        ));
        assert_eq!(lab.row(last).await.expect("row").client, guessed(last));
    }
}

/// The same client's active row is replaced; another client's, or a hold that has not
/// ended, is skipped `held_other`; the job's own row is replaced by the push.
#[tokio::test]
async fn an_active_row_is_replaced_only_for_its_own_client_or_the_jobs_own() {
    let lab = Lab::new().await;
    let later = secs(lab.now, 900);
    lab.put(57, &guessed(57), BindingState::Active, later).await;
    lab.put(58, &guessed(9), BindingState::Active, later).await;
    lab.put(
        59,
        &ClientKey {
            htype: 0,
            chaddr: HexBytes::default(),
            client_id: None,
        },
        BindingState::Abandoned,
        later,
    )
    .await;
    lab.put(61, &guessed(9), BindingState::Active, later).await;
    let leases: Vec<_> = [57, 58, 59, 61]
        .iter()
        .map(|&last| lab.lease(last, last, 0, 600))
        .collect();
    let own = BTreeSet::from([ip(61)]);
    let adoption = lab
        .adopt(&[lab.push(lab.mirror, 7, 0, leases)], &none(), &own)
        .await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [
            ("192.0.2.58".to_owned(), skip::HELD_OTHER.to_owned()),
            ("192.0.2.59".to_owned(), skip::HELD_OTHER.to_owned())
        ]
    );
    assert_eq!(lab.row(57).await.expect("row").ends, secs(lab.now, 600));
    assert_eq!(lab.row(58).await.expect("row").client, guessed(9), "left");
    assert_eq!(
        lab.row(61).await.expect("row").client,
        guessed(61),
        "the push wins"
    );
    assert_eq!(adoption.counts.leases_skipped, 2);
}

/// A Tenko reservation for another client skips the lease `reserved_other`; its own client
/// is adopted. Two clients at one address in the pushes give one hold row and `conflict`.
#[tokio::test]
async fn a_reservation_and_a_conflict_are_skipped_apart() {
    let lab = Lab::new().await;
    let partner = MirrorId::generate();
    let ours = lab.push(
        lab.mirror,
        7,
        0,
        vec![
            lab.lease(60, 0x21, 0, 600),
            lab.lease(62, 1, 0, 600),
            lab.lease(63, 3, 0, 600),
        ],
    );
    let theirs = lab.push(
        partner,
        4,
        0,
        vec![lab.lease(62, 2, 0, 900), lab.lease(63, 3, 0, 1_200)],
    );
    let adoption = lab
        .adopt(&[ours.clone(), theirs.clone()], &none(), &BTreeSet::new())
        .await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [
            ("192.0.2.60".to_owned(), skip::RESERVED_OTHER.to_owned()),
            ("192.0.2.62".to_owned(), skip::CONFLICT.to_owned())
        ]
    );
    assert!(lab.row(60).await.is_none());
    let hold = lab.row(62).await.expect("hold row");
    assert_eq!(
        (hold.state, hold.client.identity()),
        (BindingState::Abandoned, vec![0, 0])
    );
    assert_eq!(hold.ends, secs(lab.now, 900), "the later end");
    assert!(hold.adopted.is_some(), "the rollback finds it");
    let same = lab.row(63).await.expect("row");
    assert_eq!(
        (same.ends, same.adopted.expect("adopted").mirror),
        (secs(lab.now, 1_200), partner)
    );
    // The reservation's own client is adopted at its address.
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 8, 0, vec![lab.lease(60, 0x20, 0, 600)])],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert_eq!(adoption.skipped, []);
    assert_eq!(adoption.counts.leases_adopted, 1);
}

/// A duplicate address within one push follows the union rule: the same client keeps the
/// later end in one row, two clients give one hold row and `conflict`.
#[tokio::test]
async fn a_duplicate_address_within_one_push_follows_the_union_rule() {
    let lab = Lab::new().await;
    let leases = vec![
        lab.lease(70, 7, 0, 600),
        lab.lease(70, 7, 0, 1_200),
        lab.lease(71, 1, 0, 1_500),
        lab.lease(71, 2, 0, 900),
    ];
    let adoption = lab.run(leases, &none()).await;
    assert_eq!(adoption.changes.len(), 2);
    let same = lab.row(70).await.expect("row");
    assert_eq!((same.client, same.ends), (guessed(7), secs(lab.now, 1_200)));
    let hold = lab.row(71).await.expect("hold row");
    assert_eq!(
        (hold.state, hold.client.identity(), hold.ends),
        (BindingState::Abandoned, vec![0, 0], secs(lab.now, 1_500))
    );
    assert_eq!(
        codes(&adoption),
        [("192.0.2.71".to_owned(), skip::CONFLICT.to_owned())]
    );
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.leases_skipped
        ),
        (1, 1)
    );
}

/// The public check reads IPAM's name by address.
#[tokio::test]
async fn the_ipam_check_reads_the_address() {
    let lab = Lab::new().await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    assert!(ipam_named(view.as_ref(), lab.vrf, ip(20)).expect("read"));
    assert!(!ipam_named(view.as_ref(), lab.vrf, ip(60)).expect("read"));
}

/// A declined lease becomes a hold row for the decline hold time.
#[tokio::test]
async fn a_declined_lease_is_held_for_the_decline_hold() {
    let lab = Lab::new().await;
    let mut declined = lab.lease(64, 4, 0, 600);
    declined.state = IrLeaseState::Declined;
    let adoption = lab.run(vec![declined], &none()).await;
    let row = lab.row(64).await.expect("row");
    assert_eq!(
        (row.state, row.ends),
        (BindingState::Abandoned, secs(lab.now, i64::from(HOLD)))
    );
    assert_eq!(adoption.counts.leases_declined, 1);
}

/// The client's other bound row in the scope is ended in the same change, so its index
/// entry points at the adopted row.
#[tokio::test]
async fn the_same_clients_other_row_is_ended_in_the_same_change() {
    let lab = Lab::new().await;
    lab.put(80, &guessed(5), BindingState::Active, secs(lab.now, 900))
        .await;
    let adoption = lab.run(vec![lab.lease(65, 5, 0, 600)], &none()).await;
    let change = &adoption.changes[0];
    assert_eq!(change.images.len(), 2);
    assert!(change.images[1].before.is_some());
    let ended = lab.row(80).await.expect("row");
    assert_eq!((ended.state, ended.ends), (BindingState::Expired, lab.now));
    assert_eq!(lab.index(&guessed(5)).await, Some(ip(65)));
}

/// The DDNS fields per row kind: an adopted name carries the scope's policy with the zone
/// and the names in the legacy `ddns` block under Tenko's DHCID of the identity Windows'
/// DHCID names; no name carries no policy; a skipped name and an address IPAM names carry
/// DDNS off. The legacy block reads through as the names the worker sees.
#[tokio::test]
async fn each_row_kind_carries_its_ddns_fields() {
    let lab = Lab::new().await;
    let zone = ZoneId::generate();
    let forward = DnsName::new("host6.example.test").expect("name");
    let reverse = DnsName::new("66.2.0.192.in-addr.arpa").expect("name");
    // Windows wrote the DHCID of the client without option 61: that identity is taken.
    let hardware = ClientKey {
        htype: 1,
        chaddr: HexBytes(mac(6).to_vec()),
        client_id: None,
    };
    let names = BTreeMap::from([
        (
            ip(66),
            Names::Adopted {
                zone,
                forward: forward.clone(),
                reverse: Some(reverse.clone()),
                windows_dhcid: HexBytes(dhcid(&hardware, &forward)),
            },
        ),
        (ip(67), Names::Skipped),
    ]);
    let leases = vec![
        lab.lease(66, 6, 0, 600),
        lab.lease(67, 7, 0, 600),
        lab.lease(68, 8, 0, 600),
        lab.lease(20, 9, 0, 600),
    ];
    let adoption = lab.run(leases, &names).await;

    let with_name = lab.row(66).await.expect("row");
    assert_eq!(with_name.client, hardware);
    assert!(!with_name.adopted.expect("adopted").guessed);
    let policy = with_name.ddns_policy.expect("the scope's policy");
    assert_eq!((policy.enabled, policy.forward_zone), (true, Some(zone)));
    assert_eq!(
        (with_name.fqdn.as_deref(), with_name.fqdn_flags),
        (Some("host6.example.test"), Some(ClientFqdn::FLAG_S))
    );
    let id = HexBytes(dhcid(&hardware, &forward));
    assert_eq!(with_name.ddns.forward.as_ref(), Some(&forward));
    assert_eq!(with_name.ddns.reverse.as_ref(), Some(&reverse));
    assert_eq!(with_name.ddns.dhcid.as_ref(), Some(&id));
    assert_eq!(with_name.ddns.updated, Some(lab.now));
    // Pinned: the worker reads the adopted names through the legacy block.
    let through = DdnsNames::through(None, &with_name.ddns);
    assert_eq!(through.forward, [(forward.clone(), id)]);
    assert_eq!(through.ptr, Some((reverse, Some(forward))));

    let skipped = lab.row(67).await.expect("row");
    assert_eq!(
        skipped.ddns_policy.map(|policy| policy.enabled),
        Some(false)
    );
    assert_eq!(skipped.ddns, DdnsState::default());
    let plain = lab.row(68).await.expect("row");
    assert_eq!(
        (plain.ddns_policy, plain.ddns),
        (None, DdnsState::default())
    );
    // IPAM names .20 by address: DDNS off, the lease adopted, the name listed.
    let ipam = lab.row(20).await.expect("adopted");
    assert_eq!(ipam.ddns_policy.map(|policy| policy.enabled), Some(false));
    assert_eq!(
        codes(&adoption),
        [("192.0.2.20".to_owned(), skip::IPAM_NAME.to_owned())]
    );
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.names_skipped
        ),
        (4, 1)
    );
}

/// An identifier that is not a MAC address is option 61 as it is, never guessed.
#[test]
fn a_client_identifier_is_taken_as_it_is() {
    let duid = HexBytes(vec![255, 0, 0, 0, 1, 0, 1, 0, 1, 0x2b, 0x2c]);
    let (key, guessed) = identity(
        &IrClientId {
            mac: None,
            client_id: Some(duid.clone()),
        },
        None,
    );
    assert_eq!((key.client_id, guessed), (Some(duid), false));
    let typed = HexBytes([&[1][..], &mac(3)].concat());
    let (key, _) = identity(
        &IrClientId {
            mac: None,
            client_id: Some(typed),
        },
        None,
    );
    assert_eq!((key.htype, key.chaddr.0), (1, mac(3).to_vec()));
}
