//! The diff of a mirrored scope against a Tenko that already holds a scope of the network
//! (plan section 2.5): every action a row can name, the rule for server options, options of
//! a class and of a code without a definition, the case of values, the inherited lease time,
//! reservations found by address and by identity (also a client identifier held outside
//! the scope), the DDNS settings, the MAC filters, and the VRF the network is looked up in.

use std::{net::IpAddr, sync::Arc};

use ipnet::IpNet;
use tenko_core::{
    AddressId, ApiTokenId, AuthStrength, DelegationId, HostId, InterfaceId, MirrorId, PrefixId,
    Principal, RangeId, SessionId, SystemComponent, TenantId, UserId, VrfId,
    dhcp::{
        ExclusionRange, OptionOwner, OptionSet, OptionValue, Scope,
        tables::{EXCLUSIONS, OPTION_SETS, SCOPES},
    },
    ipam::{
        Address, AllocPolicy, AssignmentMode, Host, Interface, Meta, Prefix, PrefixRole, Range,
        RangeRole, Stamp, Status,
    },
    ir::{MirrorSnapshot, dhcp::IrReservation, mirror::SourceKindLabel},
    migrate::{
        Mirror, Snapshot,
        plan::TakeoverPlan,
        tables::{MIRRORS, RUN_PLANS, SNAPSHOTS},
    },
    net::{HostName, MacAddr},
    serde_util::HexBytes,
};
use tenko_ipam::tables::{
    ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES,
    INTERFACE_MACS, INTERFACES, PREFIX_CIDRS, PREFIX_RANGES, PREFIXES, RANGES, TENANT_NAMES,
    VRF_NAMES,
};
use tenko_migrate::mirror::{DiffAction, DiffKind, DiffRow, body, diff::diff};
use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");

fn stamp() -> Stamp {
    Stamp::new(
        "2026-11-01T08:00:00Z".parse().expect("time"),
        Principal::system(SystemComponent::Api),
    )
}

fn mac(last: u8) -> MacAddr {
    MacAddr::new([0x00, 0x00, 0x5e, 0x00, 0x53, last])
}

fn v4(code: u8, data: &[u8]) -> OptionValue {
    OptionValue::v4(code, data.to_vec())
}

/// Tenko's side, written straight into a store.
struct Tenko {
    batch: WriteBatch,
    tenant: TenantId,
    vrf: VrfId,
    /// The stamp of the objects written next: a person's, or a run's ([`Tenko::run`]).
    by: Stamp,
    /// The status of the addresses written next.
    status: Status,
    /// The hosts written, by their first interface.
    hosts: std::collections::BTreeMap<InterfaceId, Host>,
}

impl Tenko {
    fn new() -> Self {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), stamp().at);
        let tenant = TenantId::generate();
        let vrf = VrfId::generate();
        batch
            .put_typed(&TENANT_NAMES, &"default".to_owned(), &tenant)
            .expect("tenant");
        batch
            .put_typed(&VRF_NAMES, &(tenant, "default".to_owned()), &vrf)
            .expect("vrf");
        Self {
            batch,
            tenant,
            vrf,
            by: stamp(),
            status: Status::Active,
            hosts: std::collections::BTreeMap::new(),
        }
    }

    fn prefix(&mut self, vrf: VrfId, cidr: &str) -> Prefix {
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
            meta: Meta::new(stamp()),
        };
        self.batch
            .put_typed(&PREFIXES, &prefix.id, &prefix)
            .expect("prefix");
        self.batch
            .put_typed(&PREFIX_CIDRS, &(vrf, prefix.cidr), &prefix.id)
            .expect("index");
        prefix
    }

    fn scope(&mut self, prefix: &Prefix) {
        let scope = Scope {
            prefix: prefix.id,
            enabled: false,
            lease: None,
            authoritative: None,
            server_id: None,
            ddns: tenko_core::dhcp::DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp(),
            updated: stamp(),
        };
        self.batch
            .put_typed(&SCOPES, &prefix.id, &scope)
            .expect("scope");
    }

    fn range(&mut self, prefix: &Prefix, first: &str, last: &str) {
        let range = Range {
            id: RangeId::generate(),
            prefix: prefix.id,
            first: first.parse().expect("first"),
            last: last.parse().expect("last"),
            role: RangeRole::DhcpPool,
            lease_secs: None,
            delegated_len: None,
            status: Status::Active,
            meta: Meta::new(stamp()),
        };
        self.batch
            .put_typed(&RANGES, &range.id, &range)
            .expect("range");
        self.batch
            .put_typed(&PREFIX_RANGES, &(prefix.id, range.id), &())
            .expect("index");
    }

    fn exclusion(&mut self, prefix: &Prefix, first: &str, last: &str) {
        let id = tenko_core::dhcp::ExclusionId::generate();
        let exclusion = ExclusionRange {
            id,
            scope: prefix.id,
            first: first.parse().expect("first"),
            last: last.parse().expect("last"),
            description: None,
            created: stamp(),
        };
        self.batch
            .put_typed(&EXCLUSIONS, &(prefix.id, id), &exclusion)
            .expect("exclusion");
    }

    fn options(&mut self, owner: OptionOwner, values: Vec<OptionValue>) {
        let set = OptionSet {
            owner,
            values,
            updated: stamp(),
        };
        self.batch
            .put_typed(&OPTION_SETS, &owner, &set)
            .expect("options");
    }

    /// A host with one interface, and its address in `prefix` when given.
    fn host(
        &mut self,
        name: &str,
        mode: AssignmentMode,
        mac: Option<MacAddr>,
        client_id: Option<&str>,
        at: Option<(&Prefix, &str)>,
    ) -> InterfaceId {
        let host = Host {
            id: HostId::generate(),
            tenant: self.tenant,
            name: HostName::new(name).expect("name"),
            mode,
            lock: false,
            site: None,
            decommissioned: None,
            meta: Meta::new(self.by.clone()),
        };
        let interface = Interface {
            id: InterfaceId::generate(),
            host: host.id,
            name: "eth0".to_owned(),
            mac,
            duid: None,
            client_id: client_id
                .map(|hex| HexBytes(tenko_core::serde_util::from_hex(hex).expect("hex"))),
            windows_key: None,
            meta: Meta::new(self.by.clone()),
        };
        self.hosts.insert(interface.id, host.clone());
        self.batch.put_typed(&HOSTS, &host.id, &host).expect("host");
        self.batch
            .put_typed(&HOST_NAMES, &(host.tenant, host.name.clone()), &host.id)
            .expect("index");
        self.batch
            .put_typed(&INTERFACES, &interface.id, &interface)
            .expect("interface");
        self.batch
            .put_typed(&HOST_INTERFACES, &(host.id, interface.id), &())
            .expect("index");
        if let Some(mac) = mac {
            self.batch
                .put_typed(&INTERFACE_MACS, &(mac, interface.id), &())
                .expect("index");
        }
        if let Some((prefix, ip)) = at {
            self.address(prefix, ip, Some(interface.id));
        }
        interface.id
    }

    /// An address of `prefix`, bound to `interface` when given.
    fn address(&mut self, prefix: &Prefix, ip: &str, interface: Option<InterfaceId>) -> AddressId {
        let address = Address {
            id: AddressId::generate(),
            vrf: prefix.vrf,
            ip: ip.parse::<IpAddr>().expect("ip"),
            prefix: prefix.id,
            status: self.status,
            interface,
            dns_name: None,
            meta: Meta::new(self.by.clone()),
        };
        self.batch
            // Written directly, past the name index (ipam.address_names): this store must
            // never get a stored format record, or readers would trust the empty index.
            .put_typed(&ADDRESSES, &address.id, &address)
            .expect("address");
        self.batch
            .put_typed(&ADDRESS_IPS, &(address.vrf, address.ip), &address.id)
            .expect("index");
        if let Some(interface) = interface {
            self.batch
                .put_typed(&INTERFACE_ADDRESSES, &(interface, address.id), &())
                .expect("index");
        }
        address.id
    }

    /// Changes the host of `interface` as it is written.
    fn edit_host(&mut self, interface: InterfaceId, edit: impl FnOnce(&mut Host)) {
        let host = self.hosts.get_mut(&interface).expect("a host of the test");
        edit(host);
        self.batch.put_typed(&HOSTS, &host.id, host).expect("host");
    }

    /// A second interface of the host of `of`, named `name`.
    fn interface(&mut self, of: InterfaceId, name: &str, mac: Option<MacAddr>) -> InterfaceId {
        let host = self.hosts[&of].id;
        let interface = Interface {
            id: InterfaceId::generate(),
            host,
            name: name.to_owned(),
            mac,
            duid: None,
            client_id: None,
            windows_key: None,
            meta: Meta::new(self.by.clone()),
        };
        self.batch
            .put_typed(&INTERFACES, &interface.id, &interface)
            .expect("interface");
        self.batch
            .put_typed(&HOST_INTERFACES, &(host, interface.id), &())
            .expect("index");
        if let Some(mac) = mac {
            self.batch
                .put_typed(&INTERFACE_MACS, &(mac, interface.id), &())
                .expect("index");
        }
        interface.id
    }

    /// A run whose plan names `scopes`, and its mirror; what is written afterwards carries
    /// the run's stamp until `by` is set back.
    fn run(&mut self, scopes: &[&str]) -> MirrorId {
        let run = DelegationId::generate();
        let mut plan = tenko_auth::testing::approval::plan();
        plan["scopes"] = serde_json::json!(scopes);
        let plan: TakeoverPlan = serde_json::from_value(plan).expect("a plan");
        self.by = Stamp::new(
            stamp().at,
            Principal::User {
                id: UserId::generate(),
                session: SessionId::generate(),
                strength: AuthStrength::Passkey,
                delegation: Some(run),
            },
        );
        self.batch.put_typed(&RUN_PLANS, &run, &plan).expect("plan");
        self.mirror(None)
    }

    /// A mirror created with the stamp `by` (a run's after [`Tenko::run`]), and its stored
    /// snapshot when given.
    fn mirror(&mut self, stored: Option<MirrorSnapshot>) -> MirrorId {
        let mirror = Mirror {
            id: MirrorId::generate(),
            name: "dhcp".to_owned(),
            kind: SourceKindLabel::new(SourceKindLabel::WINDOWS_DHCP).expect("label"),
            enabled: true,
            token: ApiTokenId::generate(),
            account: UserId::generate(),
            interval_secs: 300,
            last_sequence: None,
            last_hash: None,
            leases_hash: None,
            last_push: None,
            last_change: None,
            change_reserve_full_at: None,
            stored_at: None,
            server: None,
            partner: None,
            created: self.by.clone(),
            updated: self.by.clone(),
        };
        self.batch
            .put_typed(&MIRRORS, &mirror.id, &mirror)
            .expect("mirror");
        if let Some(envelope) = stored {
            let mut stored = snapshot(envelope);
            stored.mirror = mirror.id;
            self.batch
                .put_typed(&SNAPSHOTS, &mirror.id, &stored)
                .expect("snapshot");
        }
        mirror.id
    }

    async fn store(self) -> Arc<dyn Store> {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        store.propose(self.batch).await.expect("rows");
        store
    }
}

fn snapshot(envelope: MirrorSnapshot) -> Snapshot {
    Snapshot {
        mirror: tenko_core::MirrorId::generate(),
        sequence: envelope.sequence,
        hash: HexBytes(Vec::new()),
        received: envelope.taken_at,
        envelope,
    }
}

fn fixture() -> MirrorSnapshot {
    body::decode(FIXTURE.as_bytes(), false).expect("fixture")
}

const SCOPE: &str = "192.0.2.0/24";

/// The rows of `kind`, as (item, action).
fn rows_of(rows: &[DiffRow], kind: DiffKind) -> Vec<(String, DiffAction)> {
    rows.iter()
        .filter(|row| row.kind == kind)
        .map(|row| (row.item.clone(), row.action))
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one Tenko, every kind of row")]
async fn every_row_says_what_the_prepare_would_do() {
    let mut tenko = Tenko::new();
    let vrf = tenko.vrf;
    let prefix = tenko.prefix(vrf, SCOPE);
    let elsewhere = tenko.prefix(vrf, "198.51.100.0/24");
    tenko.scope(&prefix);
    tenko.range(&prefix, "192.0.2.100", "192.0.2.199");
    tenko.exclusion(&prefix, "192.0.2.120", "192.0.2.129");
    tenko.options(
        OptionOwner::Server,
        vec![v4(6, &[192, 0, 2, 5, 192, 0, 2, 7])],
    );
    tenko.options(
        OptionOwner::Scope(prefix.id),
        vec![
            v4(3, &[192, 0, 2, 1]),
            v4(42, &[192, 0, 2, 9]),
            v4(67, b"Boot.efi"),
            v4(224, &[1, 2]),
            v4(119, b"\x04corp\x07example\x04test\x00"),
        ],
    );
    // .10: the same identity at the address, reserved, with the same option: nothing.
    let printer = tenko.host(
        "printer01",
        AssignmentMode::Reserved,
        Some(mac(0x0a)),
        None,
        Some((&prefix, "192.0.2.10")),
    );
    tenko.options(OptionOwner::Host(printer), vec![v4(3, &[192, 0, 2, 254])]);
    // .11: the address on a host with another MAC, the reservation's MAC on none.
    tenko.host(
        "other",
        AssignmentMode::Reserved,
        Some(mac(0xf1)),
        None,
        Some((&prefix, "192.0.2.11")),
    );
    // .12: the MAC on a host at an address of another network, with an option of its own.
    let nas = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        Some(mac(0x0c)),
        None,
        Some((&elsewhere, "198.51.100.250")),
    );
    tenko.options(OptionOwner::Host(nas), vec![v4(3, &[192, 0, 2, 1])]);
    // .13: the address on a host without an identity, the MAC on another host.
    tenko.host(
        "empty",
        AssignmentMode::Reserved,
        None,
        None,
        Some((&prefix, "192.0.2.13")),
    );
    tenko.host("nas02", AssignmentMode::Static, Some(mac(0x0d)), None, None);
    // .14: the identity at the address, but the host is not a reservation.
    tenko.host(
        "switch01",
        AssignmentMode::Static,
        Some(mac(0x0e)),
        None,
        Some((&prefix, "192.0.2.14")),
    );
    // .35: a client identifier of a type octet and its key, on a host of another network.
    tenko.host(
        "tv",
        AssignmentMode::Reserved,
        None,
        Some("ffff00000001000100012e5a1c4000005e005323"),
        Some((&elsewhere, "198.51.100.35")),
    );
    // .40: a reservation the mirror does not have.
    tenko.host(
        "gone",
        AssignmentMode::Reserved,
        Some(mac(0xf2)),
        None,
        Some((&prefix, "192.0.2.40")),
    );
    let store = tenko.store().await;

    let mut envelope = fixture();
    let ir = &mut envelope.dhcp.scopes[0];
    ir.options.push(tenko_core::ir::dhcp::IrOption {
        code: 224,
        vendor_class: None,
        user_class: None,
        values: vec!["0102".to_owned()],
        origin: tenko_core::ir::SourceLocation::default(),
    });
    ir.options.push(tenko_core::ir::dhcp::IrOption {
        code: 67,
        vendor_class: None,
        user_class: None,
        values: vec!["boot.efi".to_owned()],
        origin: tenko_core::ir::SourceLocation::default(),
    });
    ir.options.push(tenko_core::ir::dhcp::IrOption {
        code: 119,
        vendor_class: None,
        user_class: None,
        values: vec!["CORP.example.test".to_owned()],
        origin: tenko_core::ir::SourceLocation::default(),
    });
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let scope: IpNet = SCOPE.parse().expect("net");
    let found = diff(view.as_ref(), &snapshot(envelope.clone()), scope, 2, None).expect("diff");
    assert_eq!(found.tenko_scope, Some(prefix.id));
    assert_eq!(found.losses_open, 2);
    let rows = &found.rows;

    assert_eq!(rows_of(rows, DiffKind::Prefix), []);
    assert_eq!(rows_of(rows, DiffKind::Pool), [], "the pool agrees");
    assert_eq!(
        rows_of(rows, DiffKind::Exclusion),
        [
            ("192.0.2.100-192.0.2.109".to_owned(), DiffAction::Create),
            ("192.0.2.120-192.0.2.129".to_owned(), DiffAction::Remove),
        ]
    );
    assert_eq!(
        rows_of(rows, DiffKind::LeaseTime),
        [("lease_secs".to_owned(), DiffAction::Update)],
        "eight days against the inherited day"
    );
    let options = rows_of(rows, DiffKind::Option);
    let option = |item: &str| {
        options
            .iter()
            .find(|(found, _)| found == item)
            .map(|(_, action)| *action)
    };
    assert_eq!(
        option("server:6"),
        Some(DiffAction::Decide),
        "the server rule"
    );
    assert_eq!(option("server:15"), Some(DiffAction::Create));
    assert_eq!(option("scope:3"), None, "the router agrees");
    assert_eq!(option("scope:42"), Some(DiffAction::Update));
    assert_eq!(
        option("scope:67"),
        Some(DiffAction::Update),
        "a boot file name keeps its case"
    );
    assert_eq!(
        option("scope:119"),
        None,
        "a domain name compares without case"
    );
    assert_eq!(
        option("scope:224"),
        Some(DiffAction::Decide),
        "no definition to compare with"
    );
    assert_eq!(
        option("scope:1@Microsoft Windows 2000 Options"),
        Some(DiffAction::Decide),
        "Tenko's option sets carry no class"
    );
    assert_eq!(option("scope:6"), Some(DiffAction::Create));
    assert_eq!(
        option("192.0.2.10:3"),
        None,
        "the reservation's option agrees"
    );
    assert_eq!(
        option("192.0.2.12:3"),
        Some(DiffAction::Remove),
        "compared with the host that holds the MAC"
    );

    let reservations = rows_of(rows, DiffKind::Reservation);
    let reservation = |ip: &str| {
        reservations
            .iter()
            .find(|(found, _)| found == ip)
            .map(|(_, action)| *action)
    };
    assert_eq!(reservation("192.0.2.10"), None);
    assert_eq!(reservation("192.0.2.11"), Some(DiffAction::Decide));
    assert_eq!(reservation("192.0.2.12"), Some(DiffAction::Attach));
    assert_eq!(reservation("192.0.2.13"), Some(DiffAction::Decide));
    assert_eq!(reservation("192.0.2.14"), Some(DiffAction::Attach));
    assert_eq!(
        reservation("192.0.2.35"),
        Some(DiffAction::Attach),
        "found outside the scope"
    );
    assert_eq!(reservation("192.0.2.40"), Some(DiffAction::Remove));
    assert_eq!(
        reservations
            .iter()
            .filter(|(_, action)| *action == DiffAction::Create)
            .count(),
        30 - 6,
        "the other reservations are new"
    );
    assert_eq!(
        rows_of(rows, DiffKind::Ddns),
        [("ddns".to_owned(), DiffAction::Update)]
    );

    // The same lease time as the inherited one gives no row.
    envelope.dhcp.scopes[0].lease_secs = Some(86_400);
    let found = diff(view.as_ref(), &snapshot(envelope), scope, 0, None).expect("diff");
    assert_eq!(rows_of(&found.rows, DiffKind::LeaseTime), []);
}

#[tokio::test]
async fn the_network_is_looked_up_in_the_default_vrf() {
    let mut tenko = Tenko::new();
    let prefix = tenko.prefix(VrfId::generate(), SCOPE);
    tenko.scope(&prefix);
    let store = tenko.store().await;
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let found = diff(
        view.as_ref(),
        &snapshot(fixture()),
        SCOPE.parse().expect("net"),
        0,
        None,
    )
    .expect("diff");
    assert_eq!(
        found.tenko_scope, None,
        "a scope of another VRF is not this one"
    );
    assert_eq!(
        rows_of(&found.rows, DiffKind::Prefix),
        [(SCOPE.to_owned(), DiffAction::Create)]
    );
}

/// A view that keeps the most interface rows one read handed the diff.
struct Widest {
    inner: Arc<dyn tenko_store::ReadView>,
    rows: std::sync::atomic::AtomicUsize,
}

impl tenko_store::ReadView for Widest {
    fn revision(&self) -> tenko_core::Revision {
        self.inner.revision()
    }

    fn get(
        &self,
        table: &tenko_core::TableName,
        key: &[u8],
    ) -> Result<Option<tenko_store::Versioned>, tenko_store::StoreError> {
        self.inner.get(table, key)
    }

    fn scan(
        &self,
        table: &tenko_core::TableName,
        range: tenko_store::KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(bytes::Bytes, tenko_store::Versioned)>, tenko_store::StoreError> {
        let rows = self.inner.scan(table, range, limit, reverse)?;
        if table == INTERFACES.name() {
            self.rows
                .fetch_max(rows.len(), std::sync::atomic::Ordering::SeqCst);
        }
        Ok(rows)
    }

    fn counter(&self, counter: &tenko_core::CounterKey) -> Result<u64, tenko_store::StoreError> {
        self.inner.counter(counter)
    }
}

/// The holder of a reservation's client identifier is found behind thousands of other
/// interfaces, and the diff reads the interfaces a page at a time, however many IPAM holds.
#[tokio::test]
async fn a_diff_finds_a_client_id_holder_past_the_first_page() {
    const OTHERS: u32 = 3_000;
    let mut tenko = Tenko::new();
    for n in 0..OTHERS {
        tenko.host(
            &format!("pc{n}"),
            AssignmentMode::Dynamic,
            None,
            Some(&format!("01{n:08x}")),
            None,
        );
    }
    // Written last, so its key comes after every other interface's.
    tenko.host(
        "tv",
        AssignmentMode::Reserved,
        None,
        Some("ffff00000001000100012e5a1c4000005e005323"),
        None,
    );
    let store = tenko.store().await;
    let view = Widest {
        inner: store.read(ReadConsistency::Local).await.expect("view"),
        rows: std::sync::atomic::AtomicUsize::new(0),
    };
    let found = diff(
        &view,
        &snapshot(fixture()),
        SCOPE.parse().expect("net"),
        0,
        None,
    )
    .expect("diff");
    assert!(
        rows_of(&found.rows, DiffKind::Reservation)
            .contains(&("192.0.2.35".to_owned(), DiffAction::Attach)),
        "the holder behind the others"
    );
    let widest = view.rows.into_inner();
    println!(
        "the widest read of interfaces: {widest} rows of {}",
        OTHERS + 1
    );
    assert!(widest <= 1_024, "{widest} interfaces in one read");
}

/// The MAC filters against a Tenko scope that exists: the source's restriction updates the
/// scope's, a source entry Tenko lacks is created, Tenko's own deny entry stays, and Tenko's
/// own allow entry on a scope the source restricts is the operator's decision.
#[tokio::test]
async fn the_filters_follow_the_source_and_leave_tenkos_allow_entries_to_the_operator() {
    use tenko_core::dhcp::{Filter, FilterId, FilterKind, tables::FILTERS};
    let mut tenko = Tenko::new();
    let vrf = tenko.vrf;
    let prefix = tenko.prefix(vrf, SCOPE);
    tenko.scope(&prefix);
    for (last, kind) in [(0x30, FilterKind::Allow), (0x31, FilterKind::Deny)] {
        let filter = Filter {
            id: FilterId::generate(),
            mac: tenko_core::dhcp::MacPattern::exact(mac(last).octets()),
            kind,
            note: None,
            created: stamp(),
            updated: stamp(),
        };
        tenko
            .batch
            .put_typed(&FILTERS, &filter.id, &filter)
            .expect("filter");
    }
    let store = tenko.store().await;
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let mut envelope = fixture();
    envelope.dhcp.scopes[0].restricted = true;
    envelope.dhcp.filters.push(tenko_core::ir::dhcp::IrFilter {
        mac: tenko_core::dhcp::MacPattern::exact(mac(0x20).octets()),
        kind: FilterKind::Allow,
        description: None,
        origin: tenko_core::ir::SourceLocation::default(),
    });
    let scope = SCOPE.parse().expect("net");
    let found = diff(view.as_ref(), &snapshot(envelope), scope, 0, None).expect("diff");
    assert_eq!(
        rows_of(&found.rows, DiffKind::Filter),
        [
            ("allow 00:00:5e:00:53:20".to_owned(), DiffAction::Create),
            ("allow 00:00:5e:00:53:30".to_owned(), DiffAction::Decide),
            ("restricted".to_owned(), DiffAction::Update),
        ]
    );
}

// The reservations of the preparation (design note of 2026-12-01, section 2): one row per
// case of the collision table, the reason naming the case's number.

const OTHER: &str = "198.51.100.0/24";

fn hex(text: &str) -> HexBytes {
    HexBytes(tenko_core::serde_util::from_hex(text).expect("hex"))
}

/// A reservation of the test scope.
fn reserved(
    ip: &str,
    mac: Option<MacAddr>,
    client_id: Option<&str>,
    name: Option<&str>,
) -> IrReservation {
    IrReservation {
        ip: ip.parse().expect("ip"),
        client: tenko_core::ir::dhcp::IrClientId {
            mac,
            client_id: client_id.map(hex),
        },
        name: name.map(|name| HostName::new(name).expect("name")),
        source_name: None,
        description: None,
        bootp: false,
        options: Vec::new(),
        origin: tenko_core::ir::SourceLocation::default(),
    }
}

/// The reservation rows of each scope `(cidr, reservations)` of one snapshot of `mirror`
/// (none: a mirror no run created) against `tenko`.
/// The fixture with `scopes`, each `(cidr, reservations)`.
fn envelope_of(scopes: &[(&str, Vec<IrReservation>)]) -> MirrorSnapshot {
    let mut envelope = fixture();
    let template = envelope.dhcp.scopes[0].clone();
    envelope.dhcp.scopes = (scopes.iter())
        .map(|(cidr, reservations)| tenko_core::ir::dhcp::IrScope {
            cidr: cidr.parse().expect("net"),
            reservations: reservations.clone(),
            ..template.clone()
        })
        .collect();
    envelope
}

async fn rows_by_scope(
    tenko: Tenko,
    mirror: Option<MirrorId>,
    scopes: Vec<(&str, Vec<IrReservation>)>,
) -> Vec<Vec<DiffRow>> {
    let mut snapshot = snapshot(envelope_of(&scopes));
    snapshot.mirror = mirror.unwrap_or(snapshot.mirror);
    let store = tenko.store().await;
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let mut out = Vec::new();
    for (cidr, _) in scopes {
        let found = diff(
            view.as_ref(),
            &snapshot,
            cidr.parse().expect("net"),
            0,
            None,
        )
        .expect("diff");
        out.push(
            found
                .rows
                .into_iter()
                .filter(|row| row.kind == DiffKind::Reservation)
                .collect(),
        );
    }
    out
}

async fn rows(
    tenko: Tenko,
    mirror: Option<MirrorId>,
    reservations: Vec<IrReservation>,
) -> Vec<DiffRow> {
    rows_by_scope(tenko, mirror, vec![(SCOPE, reservations)])
        .await
        .remove(0)
}

/// The action of the row at `ip` and the case its reason names: `decide (7)`.
fn at(rows: &[DiffRow], ip: &str) -> Option<String> {
    let row = rows.iter().find(|row| row.item == ip)?;
    let case = (row.reason.as_deref())
        .and_then(|reason| reason.rsplit_once('('))
        .map(|(_, number)| format!(" ({number}"));
    Some(format!("{:?}{}", row.action, case.unwrap_or_default()).to_lowercase())
}

/// Tenko with the scope's network and scope, and the other network without a scope.
fn scoped() -> (Tenko, Prefix, Prefix) {
    let mut tenko = Tenko::new();
    let vrf = tenko.vrf;
    let prefix = tenko.prefix(vrf, SCOPE);
    tenko.scope(&prefix);
    let other = tenko.prefix(vrf, OTHER);
    (tenko, prefix, other)
}

const IP: &str = "192.0.2.10";

/// One case of the table: Tenko, the run's mirror when the case needs a run, and the
/// reservations of the scope.
#[allow(clippy::too_many_lines, reason = "one arm per case of the table")]
fn collision(case: &str) -> (Tenko, Option<MirrorId>, Vec<IrReservation>) {
    use AssignmentMode::{Reserved, Static};
    let (mut t, p, other) = scoped();
    let mut mirror = None;
    let one = vec![reserved(IP, Some(mac(1)), None, None)];
    let reservations = match case {
        "1 nothing in IPAM" => one,
        "2 an unbound address" => {
            t.address(&p, IP, None);
            one
        }
        "3 both on one interface, static" => {
            t.host("nas01", Static, Some(mac(1)), None, Some((&p, IP)));
            one
        }
        "3 both on one interface, reserved" => {
            t.host("nas01", Reserved, Some(mac(1)), None, Some((&p, IP)));
            one
        }
        "4 the identity, the address not in IPAM" => {
            t.host(
                "nas01",
                Reserved,
                Some(mac(1)),
                None,
                Some((&other, "198.51.100.20")),
            );
            one
        }
        "5 the identity reserves another address of the scope" => {
            t.host(
                "nas01",
                Reserved,
                Some(mac(1)),
                None,
                Some((&p, "192.0.2.20")),
            );
            one
        }
        "6 the address on an interface without identity" => {
            t.host("nas01", Static, None, None, Some((&p, IP)));
            one
        }
        "7 the address on an interface with another identity" => {
            t.host("nas01", Static, Some(mac(2)), None, Some((&p, IP)));
            one
        }
        "8 the identity and the address on two hosts" => {
            t.host("nas01", Static, Some(mac(1)), None, None);
            t.host("nas02", Static, None, None, Some((&p, IP)));
            one
        }
        "9 on two interfaces of one host" => {
            let eth0 = t.host("nas01", Static, Some(mac(1)), None, None);
            let eth1 = t.interface(eth0, "eth1", None);
            t.address(&p, IP, Some(eth1));
            one
        }
        "10 two holders" => {
            t.host("pc1", Static, None, Some("ff0102"), None);
            t.host("pc2", Static, None, Some("000102"), None);
            vec![reserved(IP, None, Some("0102"), None)]
        }
        "11 a locked host" => {
            let eth0 = t.host("nas01", Static, Some(mac(1)), None, None);
            t.edit_host(eth0, |host| host.lock = true);
            one
        }
        "12 reserved would reserve an address of another scope" => {
            t.scope(&other);
            t.host(
                "nas01",
                Static,
                Some(mac(1)),
                None,
                Some((&other, "198.51.100.20")),
            );
            one
        }
        "13 the MAC under another key" => {
            t.host("nas01", Static, Some(mac(1)), Some("ff0102"), None);
            one
        }
        "14 one identity twice in the scope" => {
            vec![
                reserved(IP, Some(mac(1)), None, None),
                reserved("192.0.2.11", Some(mac(1)), None, None),
            ]
        }
        "15 an IPv6 reservation" => vec![reserved("2001:db8::10", Some(mac(1)), None, None)],
        "16 the name and its fallback taken" => {
            t.host("nas01", Static, Some(mac(3)), None, None);
            t.host("dhcp-192-0-2-10", Static, Some(mac(4)), None, None);
            vec![reserved(IP, Some(mac(1)), None, Some("nas01"))]
        }
        "own: the run's host follows a new description" => {
            mirror = Some(t.run(&[SCOPE]));
            t.host("nas01", Reserved, Some(mac(1)), None, Some((&p, IP)));
            let mut changed = reserved(IP, Some(mac(1)), None, Some("nas01"));
            changed.description = Some("rack 2".to_owned());
            vec![changed]
        }
        _ => unreachable!("no such case"),
    };
    (t, mirror, reservations)
}

#[tokio::test]
async fn each_collision_case_gives_its_row() {
    let ip6 = "2001:db8::10";
    for (case, ip, expected) in [
        ("1 nothing in IPAM", IP, Some("create")),
        ("2 an unbound address", IP, Some("attach")),
        ("3 both on one interface, static", IP, Some("attach")),
        ("3 both on one interface, reserved", IP, None),
        (
            "4 the identity, the address not in IPAM",
            IP,
            Some("attach"),
        ),
        (
            "5 the identity reserves another address of the scope",
            IP,
            Some("decide (5)"),
        ),
        (
            "6 the address on an interface without identity",
            IP,
            Some("attach"),
        ),
        (
            "7 the address on an interface with another identity",
            IP,
            Some("decide (7)"),
        ),
        (
            "8 the identity and the address on two hosts",
            IP,
            Some("decide (8)"),
        ),
        ("9 on two interfaces of one host", IP, Some("decide (9)")),
        ("10 two holders", IP, Some("decide (10)")),
        ("11 a locked host", IP, Some("decide (11)")),
        (
            "12 reserved would reserve an address of another scope",
            IP,
            Some("decide (12)"),
        ),
        ("13 the MAC under another key", IP, Some("decide (13)")),
        (
            "14 one identity twice in the scope",
            IP,
            Some("decide (14)"),
        ),
        (
            "14 one identity twice in the scope",
            "192.0.2.11",
            Some("decide (14)"),
        ),
        ("15 an IPv6 reservation", ip6, Some("decide (15)")),
        (
            "16 the name and its fallback taken",
            IP,
            Some("decide (16)"),
        ),
        (
            "own: the run's host follows a new description",
            IP,
            Some("update"),
        ),
    ] {
        let (tenko, mirror, reservations) = collision(case);
        let rows = rows(tenko, mirror, reservations).await;
        assert_eq!(at(&rows, ip).as_deref(), expected, "{case}: {rows:#?}");
    }
}

/// C1: before the network has a prefix or a scope, a person's address at the reservation's IP
/// is found, so a first prepare never takes it for a new reservation.
#[tokio::test]
async fn a_persons_address_is_seen_before_the_scope_exists() {
    let mut tenko = Tenko::new();
    let vrf = tenko.vrf;
    // The address's own prefix is not the scope's network: no prefix of it exists.
    let mut elsewhere = tenko.prefix(vrf, OTHER);
    elsewhere.id = PrefixId::generate();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(2)),
        None,
        Some((&elsewhere, IP)),
    );
    let rows = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&rows, IP).as_deref(), Some("decide (7)"));
}

/// H1: an address a person made without an interface is an attach row: a new host and `eth0` bound
/// to it, its status shown before and after.
#[tokio::test]
async fn an_unbound_address_of_a_person_is_a_link_row() {
    let (mut tenko, prefix, _) = scoped();
    tenko.status = Status::Deprecated;
    tenko.address(&prefix, IP, None);
    let rows = rows(
        tenko,
        None,
        vec![reserved(IP, Some(mac(1)), None, Some("printer01"))],
    )
    .await;
    let row = rows.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(row.action, DiffAction::Attach);
    assert_eq!(
        row.tenko.as_deref(),
        Some("192.0.2.10 deprecated, on no interface")
    );
    assert_eq!(
        row.mirror.as_deref(),
        Some(
            "host printer01: mode reserved; \"eth0\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active"
        )
    );
}

#[tokio::test]
async fn two_holders_of_one_identity_are_a_decide_row() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Static, Some(mac(1)), None, None);
    tenko.host("nas02", AssignmentMode::Static, Some(mac(1)), None, None);
    let rows = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&rows, IP).as_deref(), Some("decide (10)"));
}

/// An interface with the row's MAC address and a client identifier of its own is keyed by
/// that identifier, whose key is another, so Tenko would serve another key than Windows.
#[tokio::test]
async fn an_interface_with_the_mac_but_another_key_is_a_decide_row() {
    let (mut tenko, _, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(1)),
        Some("0100005e005399"),
        None,
    );
    let rows = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&rows, IP).as_deref(), Some("decide (13)"));
}

/// M4: Windows' key of seven octets that starts with `01` is that key, not a type octet and a
/// MAC address: an interface keyed by the MAC address inside it is another client, and the
/// row is a new host.
#[tokio::test]
async fn a_seven_octet_key_starting_with_01_is_one_key() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Reserved, Some(mac(1)), None, None);
    let rows = rows(
        tenko,
        None,
        vec![reserved(IP, None, Some("0100005e005301"), None)],
    )
    .await;
    assert_eq!(at(&rows, IP).as_deref(), Some("create"));
    let row = rows.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(
        row.mirror.as_deref(),
        Some("host dhcp-192-0-2-10: windows-key 0100005e005301")
    );
}

/// The push refuses an address twice in a scope, not an identity twice: both rows of the
/// identity are the operator's.
#[tokio::test]
async fn one_identity_twice_in_a_scope_is_a_decide_row() {
    let (tenko, _, _) = scoped();
    let twice = vec![
        reserved(IP, Some(mac(1)), None, None),
        reserved("192.0.2.11", Some(mac(1)), None, None),
    ];
    let rows = rows(tenko, None, twice).await;
    assert_eq!(at(&rows, IP).as_deref(), Some("decide (14)"));
    assert_eq!(at(&rows, "192.0.2.11").as_deref(), Some("decide (14)"));
}

/// A holder of another tenant is refused, and so is one whose addresses all lie in another
/// VRF; an address of another VRF is not the reservation's address, which the preparation
/// makes in the default VRF.
#[tokio::test]
async fn a_host_outside_the_default_tenant_or_vrf_is_refused() {
    let (mut tenko, _, _) = scoped();
    let eth0 = tenko.host("nas01", AssignmentMode::Reserved, Some(mac(1)), None, None);
    tenko.edit_host(eth0, |host| host.tenant = TenantId::generate());
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (11)"));

    let (mut tenko, _, _) = scoped();
    let foreign = tenko.prefix(VrfId::generate(), SCOPE);
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        Some(mac(1)),
        None,
        Some((&foreign, "192.0.2.50")),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (11)"));

    let (mut tenko, _, _) = scoped();
    let foreign = tenko.prefix(VrfId::generate(), SCOPE);
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(2)),
        None,
        Some((&foreign, IP)),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(3)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("create"));
}

/// `reserved` applies to the whole host: an attach that would also reserve its address in a
/// network of the run's plan, which has no scope yet, is refused.
#[tokio::test]
async fn a_mode_change_that_would_reserve_an_address_of_a_planned_scope_is_refused() {
    let (mut tenko, _, other) = scoped();
    let mirror = tenko.run(&[SCOPE, OTHER]);
    tenko.by = stamp();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(1)),
        None,
        Some((&other, "198.51.100.20")),
    );
    let rows = rows(
        tenko,
        Some(mirror),
        vec![reserved(IP, Some(mac(1)), None, None)],
    )
    .await;
    assert_eq!(at(&rows, IP).as_deref(), Some("decide (12)"));
}

/// Case 14 across scopes: an attach in one scope of the run and a create of the same MAC in
/// another; whichever scope ran first, the other's row would change, so both are refused.
#[tokio::test]
async fn an_identity_in_a_link_row_of_one_scope_refuses_its_create_in_another() {
    let (mut tenko, _, other) = scoped();
    let mirror = tenko.run(&[SCOPE, OTHER]);
    tenko.by = stamp();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        None,
        None,
        Some((&other, "198.51.100.10")),
    );
    let scopes = vec![
        (SCOPE, vec![reserved(IP, Some(mac(1)), None, None)]),
        (
            OTHER,
            vec![reserved("198.51.100.10", Some(mac(1)), None, None)],
        ),
    ];
    let found = rows_by_scope(tenko, Some(mirror), scopes).await;
    assert_eq!(at(&found[0], IP).as_deref(), Some("decide (14)"));
    assert_eq!(
        at(&found[1], "198.51.100.10").as_deref(),
        Some("decide (14)")
    );
}

/// An attach row names the host and every value before (`tenko`) and after (`mirror`), and a
/// hidden character of the interface's name is written as an escape.
#[tokio::test]
async fn a_link_row_names_every_value_before_and_after_and_escapes_a_hidden_interface_name() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host("nas01", AssignmentMode::Static, None, None, None);
    let named = tenko.interface(eth0, "eth\u{202e}1", None);
    tenko.status = Status::Deprecated;
    tenko.address(&prefix, IP, Some(named));
    let mut reservation = reserved(IP, Some(mac(1)), None, Some("nas01"));
    reservation.description = Some("rack 2".to_owned());
    let rows = rows(tenko, None, vec![reservation]).await;
    let row = rows.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(row.action, DiffAction::Attach);
    assert_eq!(
        row.tenko.as_deref(),
        Some(
            "host nas01: mode static; \"eth\\u{202e}1\" mac none, client-id none; 192.0.2.10 deprecated"
        )
    );
    assert_eq!(
        row.mirror.as_deref(),
        Some(
            "host nas01: mode reserved; \"eth\\u{202e}1\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active; description \"rack 2\""
        )
    );
}

// Fix round 1 of the reservations' rows.

/// H1: the partner mirror of the run holds a reservation of the scope that this mirror lacks
/// (normal before Windows replication runs): the diff answers, with its partner rows.
#[tokio::test]
async fn two_run_mirrors_with_different_reservations_in_one_scope_answer_with_partner_rows() {
    let (mut tenko, _, _) = scoped();
    let mine = tenko.run(&[SCOPE]);
    let theirs = envelope_of(&[(
        SCOPE,
        vec![reserved("192.0.2.50", Some(mac(5)), None, None)],
    )]);
    let partner = tenko.mirror(Some(theirs.clone()));
    let mut snapshot = snapshot(envelope_of(&[(
        SCOPE,
        vec![reserved(IP, Some(mac(1)), None, None)],
    )]));
    snapshot.mirror = mine;
    let store = tenko.store().await;
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let mut partner_snapshot = self::snapshot(theirs);
    partner_snapshot.mirror = partner;
    let found = diff(
        view.as_ref(),
        &snapshot,
        SCOPE.parse().expect("net"),
        0,
        Some((partner, Some(partner_snapshot))),
    )
    .expect("diff");
    let reservations: Vec<_> = found
        .rows
        .iter()
        .filter(|r| r.kind == DiffKind::Reservation)
        .cloned()
        .collect();
    assert_eq!(at(&reservations, IP).as_deref(), Some("create"));
    assert_eq!(
        at(&reservations, "192.0.2.50"),
        None,
        "the partner's reservation is no row of this mirror"
    );
    assert!(
        rows_of(&found.rows, DiffKind::Partner)
            .iter()
            .any(|(item, _)| item == "reservation 192.0.2.50"),
        "{:#?}",
        found.rows
    );
}

/// M1: a row of Windows' key S finds a person's interface whose client identifier is a type
/// octet and S: one client, as on Windows, so an attach and no second host.
#[tokio::test]
async fn a_key_finds_a_persons_client_id_of_any_type_octet() {
    for id in ["0100005e005301", "0000005e005301", "ff00005e005301"] {
        let (mut tenko, _, _) = scoped();
        tenko.host("nas01", AssignmentMode::Static, None, Some(id), None);
        let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
        assert_eq!(at(&found, IP).as_deref(), Some("attach"), "{id}");
    }
}

/// M1 and M7: across two scopes and two mirrors of the run, one key is one client; the
/// attach in the other mirror's scope refuses both rows.
#[tokio::test]
async fn one_key_in_two_mirrors_is_refused() {
    let (mut tenko, _, other) = scoped();
    let mine = tenko.run(&[SCOPE, OTHER]);
    tenko.mirror(Some(envelope_of(&[(
        OTHER,
        vec![reserved("198.51.100.10", Some(mac(1)), None, None)],
    )])));
    tenko.by = stamp();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        None,
        None,
        Some((&other, "198.51.100.10")),
    );
    let found = rows(
        tenko,
        Some(mine),
        vec![reserved(IP, Some(mac(1)), None, None)],
    )
    .await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (14)"));
}

/// M2: a row with the interface's client identifier and another MAC address is the
/// operator's: a row with both fields is refused whatever IPAM holds.
#[tokio::test]
async fn an_attach_never_replaces_a_persons_mac_address() {
    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(1)),
        Some("ff0102"),
        Some((&prefix, IP)),
    );
    let hostile = vec![reserved(IP, Some(mac(9)), Some("ff0102"), None)];
    let found = rows(tenko, None, hostile).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (13)"));
}

/// M3: the interface that gains the identity holds another address of the scope, which
/// would become a second reservation of the client; also on a host already reserved.
#[tokio::test]
async fn an_attach_that_would_reserve_another_address_of_the_interface_is_refused() {
    for mode in [AssignmentMode::Static, AssignmentMode::Reserved] {
        let (mut tenko, prefix, _) = scoped();
        let eth0 = tenko.host("nas01", mode, None, None, Some((&prefix, IP)));
        tenko.address(&prefix, "192.0.2.11", Some(eth0));
        let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
        assert_eq!(at(&found, IP).as_deref(), Some("decide (5)"), "{mode:?}");
    }
}

/// M4: the new host of an attach to an unbound address takes its name by the rule of a
/// create: never a name another host holds, and one name for one row of the scope.
#[tokio::test]
async fn the_new_host_of_an_unbound_address_takes_a_free_name() {
    let (mut tenko, prefix, _) = scoped();
    tenko.host("dc01", AssignmentMode::Static, Some(mac(7)), None, None);
    tenko.address(&prefix, IP, None);
    tenko.address(&prefix, "192.0.2.12", None);
    let found = rows(
        tenko,
        None,
        vec![
            reserved(IP, Some(mac(1)), None, Some("dc01")),
            reserved("192.0.2.11", Some(mac(2)), None, Some("printer01")),
            reserved("192.0.2.12", Some(mac(3)), None, Some("printer01")),
        ],
    )
    .await;
    let mirror = |ip: &str| {
        found
            .iter()
            .find(|r| r.item == ip)
            .and_then(|r| r.mirror.clone())
            .unwrap_or_default()
    };
    assert!(
        mirror(IP).starts_with("host dhcp-192-0-2-10: "),
        "{}",
        mirror(IP)
    );
    assert!(
        mirror("192.0.2.11").starts_with("host printer01: "),
        "{}",
        mirror("192.0.2.11")
    );
    assert!(
        mirror("192.0.2.12").starts_with("host dhcp-192-0-2-12: "),
        "{}",
        mirror("192.0.2.12")
    );
}

/// M5: free text enters a row quoted and escaped, so it cannot pass for the row's own words.
#[tokio::test]
async fn free_text_in_an_attach_row_is_quoted_and_escaped() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host("nas01", AssignmentMode::Static, None, None, None);
    let named = tenko.interface(eth0, "a; mac 00:00:5e:00:53:09 \\u{202e}\u{202e}", None);
    tenko.address(&prefix, IP, Some(named));
    let mut reservation = reserved(IP, Some(mac(1)), None, Some("nas01"));
    reservation.description = Some("not carried: rack 2".to_owned());
    let found = rows(tenko, None, vec![reservation]).await;
    let row = found.iter().find(|r| r.item == IP).expect("a row");
    assert_eq!(
        row.mirror.as_deref(),
        Some(
            "host nas01: mode reserved; \"a; mac 00:00:5e:00:53:09 \\\\u{202e}\\u{202e}\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active; description \"not carried: rack 2\""
        )
    );
}

/// M7: a person's host that two reservations of the run would attach.
#[tokio::test]
async fn one_persons_host_attached_by_two_reservations_is_refused() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Static,
        None,
        None,
        Some((&prefix, IP)),
    );
    let eth1 = tenko.interface(eth0, "eth1", None);
    tenko.address(&prefix, "192.0.2.11", Some(eth1));
    let both = vec![
        reserved(IP, Some(mac(1)), None, None),
        reserved("192.0.2.11", Some(mac(2)), None, None),
    ];
    let found = rows(tenko, None, both).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (14)"));
    assert_eq!(at(&found, "192.0.2.11").as_deref(), Some("decide (14)"));
}

/// M7: case 11 for an unmanaged and a decommissioned holder and a locked host at the address.
#[tokio::test]
async fn an_unmanaged_decommissioned_or_locked_host_is_refused() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Unmanaged, Some(mac(1)), None, None);
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (11)"), "unmanaged");

    let (mut tenko, _, _) = scoped();
    let eth0 = tenko.host("nas01", AssignmentMode::Static, Some(mac(1)), None, None);
    tenko.edit_host(eth0, |host| {
        host.decommissioned = Some(tenko_core::ipam::Decommission {
            at: stamp().at,
            by: Principal::system(SystemComponent::Api),
            reason: None,
            kept_dns: false,
            released: Vec::new(),
        });
    });
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(
        at(&found, IP).as_deref(),
        Some("decide (11)"),
        "decommissioned"
    );

    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Static,
        None,
        None,
        Some((&prefix, IP)),
    );
    tenko.edit_host(eth0, |host| host.lock = true);
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(
        at(&found, IP).as_deref(),
        Some("decide (11)"),
        "a locked host at the address"
    );
}

/// M7: the run's own objects follow the mirror: its interface takes a new identity, its host
/// gets a new address, and its own address the mirror dropped is no second reservation.
#[tokio::test]
async fn the_runs_own_objects_follow_a_new_identity_and_a_new_address() {
    let (mut tenko, prefix, other) = scoped();
    let mirror = tenko.run(&[SCOPE]);
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        Some(mac(1)),
        None,
        Some((&prefix, IP)),
    );
    tenko.host(
        "nas02",
        AssignmentMode::Reserved,
        Some(mac(2)),
        None,
        Some((&other, "198.51.100.20")),
    );
    tenko.host(
        "nas03",
        AssignmentMode::Reserved,
        Some(mac(3)),
        None,
        Some((&prefix, "192.0.2.30")),
    );
    let found = rows(
        tenko,
        Some(mirror),
        vec![
            reserved(IP, Some(mac(9)), None, Some("nas01")),
            reserved("192.0.2.11", Some(mac(2)), None, Some("nas02")),
            reserved("192.0.2.12", Some(mac(3)), None, Some("nas03")),
        ],
    )
    .await;
    assert_eq!(at(&found, IP).as_deref(), Some("update"), "a new identity");
    assert_eq!(
        at(&found, "192.0.2.11").as_deref(),
        Some("update"),
        "a new address"
    );
    assert_eq!(
        at(&found, "192.0.2.12").as_deref(),
        Some("update"),
        "the dropped address"
    );
    assert_eq!(at(&found, "192.0.2.30").as_deref(), Some("remove"));
}

/// M7: a taken name falls back to the address, and so does a name an earlier new host of the
/// scope took.
#[tokio::test]
async fn a_taken_name_falls_back_to_the_address() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Static, Some(mac(7)), None, None);
    let found = rows(
        tenko,
        None,
        vec![
            reserved(IP, Some(mac(1)), None, Some("nas01")),
            reserved("192.0.2.11", Some(mac(2)), None, Some("printer01")),
            reserved("192.0.2.12", Some(mac(3)), None, Some("printer01")),
        ],
    )
    .await;
    let mirror = |ip: &str| {
        found
            .iter()
            .find(|r| r.item == ip)
            .and_then(|r| r.mirror.clone())
    };
    assert_eq!(
        mirror(IP).as_deref(),
        Some("host dhcp-192-0-2-10: windows-key 00005e005301")
    );
    assert_eq!(
        mirror("192.0.2.11").as_deref(),
        Some("host printer01: windows-key 00005e005302")
    );
    assert_eq!(
        mirror("192.0.2.12").as_deref(),
        Some("host dhcp-192-0-2-12: windows-key 00005e005303")
    );
}

/// M7: another run's mirror is never read: its reservation of the same client in the same
/// scope changes nothing.
#[tokio::test]
async fn another_runs_mirror_is_never_read() {
    let (mut tenko, _, _) = scoped();
    let mine = tenko.run(&[SCOPE]);
    tenko.run(&[SCOPE]);
    tenko.mirror(Some(envelope_of(&[(
        SCOPE,
        vec![reserved("192.0.2.11", Some(mac(1)), None, None)],
    )])));
    let found = rows(
        tenko,
        Some(mine),
        vec![reserved(IP, Some(mac(1)), None, None)],
    )
    .await;
    assert_eq!(at(&found, IP).as_deref(), Some("create"));
}

// Fix round 2 of the reservations' rows.

/// A: a row that names a MAC address and a client identifier `01` and another MAC address
/// names two clients; the exporter sends one field only, so such a row is forged, and it
/// must not hide a person's device behind the second MAC address.
#[tokio::test]
async fn a_row_naming_two_mac_addresses_is_refused() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Static, Some(mac(1)), None, None);
    let forged = vec![reserved(IP, Some(mac(0x99)), Some("0100005e005301"), None)];
    let found = rows(tenko, None, forged).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (13)"));
}

/// M7: a stored snapshot is not checked again when it is read, so the diff refuses a row with
/// both fields itself, and its row shows no key.
#[tokio::test]
async fn a_row_with_two_keys_is_refused() {
    let (tenko, _, _) = scoped();
    let both = vec![reserved(IP, Some(mac(1)), Some("ff0102"), None)];
    let found = rows(tenko, None, both).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (13)"));
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(row.mirror.as_deref(), Some(""));
}

/// M7: an empty key and one of 255 octets in a stored snapshot are refused; 254 octets is a
/// key.
#[tokio::test]
async fn a_key_over_the_bound_in_a_stored_snapshot_is_refused() {
    let long = |octets: usize| "ab".repeat(octets);
    for (key, expected) in [
        (String::new(), "decide (13)"),
        (long(255), "decide (13)"),
        (long(254), "create"),
    ] {
        let (tenko, _, _) = scoped();
        let found = rows(tenko, None, vec![reserved(IP, None, Some(&key), None)]).await;
        assert_eq!(at(&found, IP).as_deref(), Some(expected), "{}", key.len());
    }
}

/// D: a case 11 refusal names the host that failed the check, here the holder, not the host
/// at the address.
#[tokio::test]
async fn a_case_11_refusal_names_the_host_that_failed() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host("nas01", AssignmentMode::Static, Some(mac(1)), None, None);
    tenko.edit_host(eth0, |host| host.lock = true);
    tenko.host(
        "nas02",
        AssignmentMode::Static,
        None,
        None,
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(at(&found, IP).as_deref(), Some("decide (11)"));
    assert_eq!(row.tenko.as_deref(), Some("host nas01"));
}

/// The spread check keeps two addresses per host and scope: when the row's own address is one
/// of them, the other still refuses the attach (case 12).
#[tokio::test]
async fn the_rows_own_address_never_hides_another_scoped_address_of_the_host() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(1)),
        None,
        Some((&prefix, IP)),
    );
    tenko.address(&prefix, "192.0.2.11", Some(eth0));
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (12)"));
}

/// The spread check is read twice for one host: each row's own address is one of the two
/// kept, and the other still refuses it (case 12).
#[tokio::test]
async fn two_rows_on_one_host_each_see_the_others_address() {
    let (mut tenko, prefix, _) = scoped();
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Static,
        Some(mac(1)),
        None,
        Some((&prefix, IP)),
    );
    let eth1 = tenko.interface(eth0, "eth1", Some(mac(2)));
    tenko.address(&prefix, "192.0.2.11", Some(eth1));
    let both = vec![
        reserved(IP, Some(mac(1)), None, None),
        reserved("192.0.2.11", Some(mac(2)), None, None),
    ];
    let found = rows(tenko, None, both).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (12)"));
    assert_eq!(at(&found, "192.0.2.11").as_deref(), Some("decide (12)"));
}

/// A client identifier of seven octets whose first is not 1 names no MAC address: against a
/// person's interface keyed by that MAC address it is another client, and a new host.
#[tokio::test]
async fn a_client_id_that_is_not_01_mac_is_another_client_than_the_mac() {
    let (mut tenko, _, _) = scoped();
    tenko.host("nas01", AssignmentMode::Static, Some(mac(1)), None, None);
    let found = rows(
        tenko,
        None,
        vec![reserved(IP, None, Some("ff00005e005301"), None)],
    )
    .await;
    assert_eq!(at(&found, IP).as_deref(), Some("create"));
}

/// The mirror value of the row at `ip`.
fn mirror_at(rows: &[DiffRow], ip: &str) -> Option<String> {
    rows.iter().find(|row| row.item == ip)?.mirror.clone()
}

/// M5: an earlier build's row of the run keeps S raw as its client identifier; when it holds
/// the reservations of S in two scopes, both are converted on the same interface, never
/// refused as a row of another identity (7).
#[tokio::test]
async fn an_older_row_of_one_key_in_two_scopes_is_converted_with_both_addresses() {
    let (mut tenko, prefix, other) = scoped();
    let mirror = tenko.run(&[SCOPE, OTHER]);
    let s = "00005e00530102ab";
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some(s),
        Some((&prefix, IP)),
    );
    tenko.address(&other, "198.51.100.10", Some(eth0));
    let scopes = vec![
        (SCOPE, vec![reserved(IP, None, Some(s), Some("nas01"))]),
        (
            OTHER,
            vec![reserved("198.51.100.10", None, Some(s), Some("nas01"))],
        ),
    ];
    let found = rows_by_scope(tenko, Some(mirror), scopes).await;
    let shown = format!("host nas01: windows-key {s}");
    assert_eq!(at(&found[0], IP).as_deref(), Some("update"));
    assert_eq!(mirror_at(&found[0], IP), Some(shown.clone()));
    assert_eq!(at(&found[1], "198.51.100.10").as_deref(), Some("update"));
    assert_eq!(mirror_at(&found[1], "198.51.100.10"), Some(shown));
}

/// M5: an earlier build's row of the 7-octet S `01` and a MAC address is that key's own row,
/// never the holder of the 6-octet reservation of the MAC address in another scope: the
/// 7-octet reservation converts it to its own key, and the MAC reservation, whose address the
/// row also holds, is the operator's decision (7). No row is re-keyed to the MAC address.
#[tokio::test]
async fn an_older_row_of_01_and_a_mac_keeps_its_own_key() {
    let (mut tenko, prefix, other) = scoped();
    let mirror = tenko.run(&[SCOPE, OTHER]);
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some("0100005e005301"),
        Some((&prefix, IP)),
    );
    tenko.address(&other, "198.51.100.10", Some(eth0));
    let scopes = vec![
        (SCOPE, vec![reserved(IP, Some(mac(1)), None, Some("nas01"))]),
        (
            OTHER,
            vec![reserved(
                "198.51.100.10",
                None,
                Some("0100005e005301"),
                Some("nas01"),
            )],
        ),
    ];
    let found = rows_by_scope(tenko, Some(mirror), scopes).await;
    assert_eq!(at(&found[0], IP).as_deref(), Some("decide (7)"));
    assert_eq!(at(&found[1], "198.51.100.10").as_deref(), Some("update"));
    assert_eq!(
        mirror_at(&found[1], "198.51.100.10").as_deref(),
        Some("host nas01: windows-key 0100005e005301")
    );
}

/// A person's reserved row of a six-octet key by client identifier waits for the person,
/// with the change it asks for; by MAC address, or by a client identifier of a longer key,
/// it is kept with no row.
#[tokio::test]
async fn a_persons_client_id_row_of_a_six_octet_key_asks_for_the_mac_address() {
    for kind in ["00", "01", "ff"] {
        let (mut tenko, prefix, _) = scoped();
        let id = format!("{kind}00005e005301");
        tenko.host(
            "nas01",
            AssignmentMode::Reserved,
            None,
            Some(&id),
            Some((&prefix, IP)),
        );
        let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
        let row = found.iter().find(|row| row.item == IP).expect("a row");
        assert_eq!(at(&found, IP).as_deref(), Some("attach"), "{kind}");
        assert_eq!(
            row.reason.as_deref(),
            Some(
                "Windows also serves this client without a client identifier; replace the client identifier of the interface with MAC address 00:00:5e:00:53:01"
            )
        );
        assert_eq!(
            row.mirror.as_deref(),
            Some(
                "host nas01: mode reserved; \"eth0\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active"
            )
        );
    }
    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        Some(mac(1)),
        None,
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP), None, "a MAC row of the key is kept");
    let (mut tenko, prefix, _) = scoped();
    let longer = Some("ff00005e00530102");
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        longer,
        Some((&prefix, IP)),
    );
    let found = rows(
        tenko,
        None,
        vec![reserved(IP, None, Some("00005e00530102"), None)],
    )
    .await;
    assert_eq!(
        at(&found, IP),
        None,
        "a key of seven octets is never a chaddr"
    );
}

/// M5: the run's row of an earlier build holds S raw as its client identifier, which no client
/// presents; once a person changed its host or its address it is not converted, and never
/// kept either: a decision (7). A person's own row of a type octet and S stays kept.
#[tokio::test]
async fn an_older_raw_row_a_person_changed_is_a_decision() {
    let s = "00005e00530102ab";
    let wanted = || vec![reserved(IP, None, Some(s), Some("nas01"))];
    let (mut tenko, prefix, _) = scoped();
    let mirror = tenko.run(&[SCOPE]);
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some(s),
        Some((&prefix, IP)),
    );
    tenko.edit_host(eth0, |host| host.meta.updated = stamp());
    let found = rows(tenko, Some(mirror), wanted()).await;
    assert_eq!(
        at(&found, IP).as_deref(),
        Some("decide (7)"),
        "the host renamed"
    );

    let (mut tenko, prefix, _) = scoped();
    let mirror = tenko.run(&[SCOPE]);
    let eth0 = tenko.host("nas01", AssignmentMode::Reserved, None, Some(s), None);
    let run = std::mem::replace(&mut tenko.by, stamp());
    tenko.address(&prefix, IP, Some(eth0));
    tenko.by = run;
    let found = rows(tenko, Some(mirror), wanted()).await;
    assert_eq!(
        at(&found, IP).as_deref(),
        Some("decide (7)"),
        "the address a person's"
    );

    let (mut tenko, prefix, _) = scoped();
    let theirs = format!("ff{s}");
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some(&theirs),
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, wanted()).await;
    assert_eq!(
        at(&found, IP),
        None,
        "a person's row of a type octet and S is kept"
    );
}

/// An attach row asks only for what a person can set: a MAC address for a key of six octets
/// (case 6, the interface's identity cleared), else that the address goes, so that the
/// prepare writes its own marked row.
#[tokio::test]
async fn an_attach_row_asks_for_a_value_a_person_can_set() {
    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        None,
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(at(&found, IP).as_deref(), Some("attach"));
    let mac = "host nas01: mode reserved; \"eth0\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active";
    assert_eq!(row.mirror.as_deref(), Some(mac));

    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        None,
        Some((&prefix, IP)),
    );
    let nine = "00005e005301020304";
    let found = rows(tenko, None, vec![reserved(IP, None, Some(nine), None)]).await;
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(at(&found, IP).as_deref(), Some("attach"));
    let gone = format!(
        "host nas01: mode reserved; \"eth0\" client-id <type octet>{nine}, with the type octet the client sends (its lease shows it); 192.0.2.10 active; or delete the address, its DNS name and description with it, and the prepare writes the reservation with windows-key {nine}"
    );
    assert_eq!(row.mirror.as_deref(), Some(gone.as_str()));
}

/// The cells of `classify` with no test of their own.
#[tokio::test]
async fn the_remaining_cells_give_their_rows() {
    let s = "00005e00530102ab";
    let wanted = || vec![reserved(IP, None, Some(s), Some("nas01"))];
    // The run's raw row whose interface a person changed: no longer read as holding S raw.
    let (mut tenko, prefix, _) = scoped();
    let mirror = tenko.run(&[SCOPE]);
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some(s),
        Some((&prefix, IP)),
    );
    let mut meta = Meta::new(tenko.by.clone());
    meta.updated = stamp();
    let interface = Interface {
        id: eth0,
        host: tenko.hosts[&eth0].id,
        name: "eth0".to_owned(),
        mac: None,
        duid: None,
        client_id: Some(hex(s)),
        windows_key: None,
        meta,
    };
    tenko
        .batch
        .put_typed(&INTERFACES, &eth0, &interface)
        .expect("interface");
    let found = rows(tenko, Some(mirror), wanted()).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (7)"), "interface");
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    let raw = row.reason.as_deref().unwrap_or_default();
    assert!(
        raw.contains("delete the interface with all its addresses"),
        "{raw}"
    );

    // A raw holder at an address of another scope whose host a person changed: the raw
    // decision, never an attach to S raw; at another address of this scope it is (5).
    let (mut tenko, _, other) = scoped();
    let mirror = tenko.run(&[SCOPE]);
    let eth0 = tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some(s),
        Some((&other, "198.51.100.11")),
    );
    tenko.edit_host(eth0, |host| host.meta.updated = stamp());
    let found = rows(tenko, Some(mirror), wanted()).await;
    assert_eq!(at(&found, IP).as_deref(), Some("decide (7)"), "elsewhere");
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(row.reason.as_deref(), Some(raw));

    // A person's row of both the MAC address S and a client identifier of a type octet and S.
    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        Some(mac(1)),
        Some("0100005e005301"),
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    assert_eq!(at(&found, IP).as_deref(), Some("attach"), "both");

    // A static host of a client identifier of a type octet and S: attach (3).
    let (mut tenko, prefix, _) = scoped();
    tenko.host(
        "nas01",
        AssignmentMode::Static,
        None,
        Some(&format!("ff{s}")),
        Some((&prefix, IP)),
    );
    let found = rows(tenko, None, wanted()).await;
    assert_eq!(at(&found, IP).as_deref(), Some("attach"), "static");
}

/// An attach (4) to a person's interface keyed by a type octet and a six-octet S asks for the
/// MAC address S in place of the client identifier, which a request without option 61 misses.
#[tokio::test]
async fn an_attach_of_a_six_octet_key_shows_the_mac_address() {
    let (mut tenko, _, other) = scoped();
    let elsewhere = Some((&other, "198.51.100.11"));
    tenko.host(
        "nas01",
        AssignmentMode::Reserved,
        None,
        Some("0100005e005301"),
        elsewhere,
    );
    let found = rows(tenko, None, vec![reserved(IP, Some(mac(1)), None, None)]).await;
    let row = found.iter().find(|row| row.item == IP).expect("a row");
    assert_eq!(at(&found, IP).as_deref(), Some("attach"));
    let shown = "host nas01: mode reserved; \"eth0\" mac 00:00:5e:00:53:01, client-id none; 192.0.2.10 active";
    assert_eq!(row.mirror.as_deref(), Some(shown));
}
