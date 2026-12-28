//! WP14.2: an imported reservation keeps Windows' key on its interface
//! (`Interface::windows_key`): the one identity, the clearing rule, the bounds of the
//! planner and the carrier of a reservation.

mod common;

use common::{address, fetch, host, prefix, run, run_err, service, snapshot};
use tenko_core::{
    HostId, InterfaceId, MacAddr, PrefixId, Principal, SystemComponent, Timestamp,
    dhcp::{
        DdnsPolicy, Lease, Scope, codes as dhcp_codes,
        tables::{LEASES, SCOPES},
    },
    ipam::{AssignmentMode, Interface, Prefix, Stamp},
    serde_util::HexBytes,
};
use tenko_ipam::{
    IpamCommand, IpamResult, IpamService, PlanOptions, codes,
    command::{InterfacePatch, UpdateInterface},
    export::{ExportKind, export_csv},
    net::Family,
    reserve::{self, ReserveInput, ReserveTarget, WINDOWS_KEY_FORMAT},
};
use tenko_store::{
    MemStore, ReadConsistency, Store, WriteBatch,
    format::{self, StoredFormat},
};

/// Windows' key of a lab fixture: a client identifier without its type octet.
fn key(last: u8) -> HexBytes {
    HexBytes(vec![0x00, 0x00, 0x5e, 0x00, 0x53, last, 0x01])
}

/// Stores the data format record at `version`, as a migration's bump does.
async fn set_format(store: &MemStore, version: u32) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let expected = format::read_stored(view.as_ref())
        .expect("format")
        .map(|(_, revision)| revision);
    let mut batch = WriteBatch::for_request(&common::person());
    let record = StoredFormat {
        version,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected, &record).expect("stage");
    store.propose(batch).await.expect("the format record");
}

/// A reserved host whose interface holds Windows' key `key(1)`, in a format 11 store.
async fn marked() -> (std::sync::Arc<IpamService>, InterfaceId, HostId) {
    let (service, store) = service();
    set_format(&store, WINDOWS_KEY_FORMAT).await;
    let (mut input, interface) = host("imported01", AssignmentMode::Reserved, None);
    input.interfaces[0].windows_key = Some(key(1));
    let host = input.id.expect("id");
    run(&service, vec![IpamCommand::CreateHost(input)]).await;
    (service, interface, host)
}

fn patch(interface: InterfaceId, patch: InterfacePatch) -> IpamCommand {
    IpamCommand::UpdateInterface(UpdateInterface {
        id: interface,
        expected: None,
        patch,
    })
}

fn mac(last: u8) -> MacAddr {
    MacAddr::new([0, 0, 0x5e, 0, 0x53, last])
}

#[tokio::test]
async fn the_identity_of_a_marked_interface_is_tag_2_and_the_key() {
    let (service, interface, _) = marked().await;
    let found: Interface = fetch(&service, interface).await;
    let expected = [&[2u8][..], &key(1).0].concat();
    assert_eq!(reserve::identity(&found, Family::V4), Some(expected));
    assert_eq!(reserve::identity(&found, Family::V6), None);
}

#[tokio::test]
async fn changing_mac_or_client_id_clears_the_mark() {
    let (service, interface, _) = marked().await;
    let set_mac = InterfacePatch {
        mac: Some(Some(mac(9))),
        ..InterfacePatch::default()
    };
    run(&service, vec![patch(interface, set_mac)]).await;
    let found: Interface = fetch(&service, interface).await;
    assert_eq!((found.mac, found.windows_key), (Some(mac(9)), None));

    let (service, interface, _) = marked().await;
    let set_id = InterfacePatch {
        client_id: Some(Some(HexBytes(vec![1, 2, 3]))),
        ..InterfacePatch::default()
    };
    run(&service, vec![patch(interface, set_id)]).await;
    let found: Interface = fetch(&service, interface).await;
    assert_eq!(found.windows_key, None);
    assert!(found.client_id.is_some());
}

#[tokio::test]
async fn an_echoed_patch_keeps_the_mark() {
    let (service, interface, _) = marked().await;
    let echo = InterfacePatch {
        name: Some("eth0".to_owned()),
        mac: Some(None),
        duid: Some(None),
        client_id: Some(None),
        description: Some(Some("echoed".to_owned())),
        ..InterfacePatch::default()
    };
    run(&service, vec![patch(interface, echo)]).await;
    let found: Interface = fetch(&service, interface).await;
    assert_eq!(found.windows_key, Some(key(1)));
}

#[tokio::test]
async fn a_key_beside_a_mac_or_client_id_is_refused() {
    let (service, interface, _) = marked().await;
    // A command that sets both, on a new interface and on a stored one.
    let (mut both, _) = host(
        "both01",
        AssignmentMode::Reserved,
        Some("00:00:5e:00:53:07"),
    );
    both.interfaces[0].windows_key = Some(key(7));
    run_err(
        &service,
        vec![IpamCommand::CreateHost(both)],
        codes::VALIDATION,
    )
    .await;
    let set_both = InterfacePatch {
        mac: Some(Some(mac(8))),
        windows_key: Some(Some(key(8))),
        ..InterfacePatch::default()
    };
    run_err(
        &service,
        vec![patch(interface, set_both)],
        codes::VALIDATION,
    )
    .await;
    // The key on a stored interface that has a MAC address.
    let (person, other) = host(
        "person01",
        AssignmentMode::Reserved,
        Some("00:00:5e:00:53:09"),
    );
    run(&service, vec![IpamCommand::CreateHost(person)]).await;
    let key_only = InterfacePatch {
        windows_key: Some(Some(key(9))),
        ..InterfacePatch::default()
    };
    run_err(&service, vec![patch(other, key_only)], codes::VALIDATION).await;
}

#[tokio::test]
async fn the_mirror_updates_the_key() {
    let (service, interface, _) = marked().await;
    let new_key = InterfacePatch {
        windows_key: Some(Some(key(2))),
        ..InterfacePatch::default()
    };
    run(&service, vec![patch(interface, new_key)]).await;
    let found: Interface = fetch(&service, interface).await;
    assert_eq!(found.windows_key, Some(key(2)));
}

/// Option 61 data without its type octet: 1 to 254 octets.
#[tokio::test]
async fn a_key_holds_1_to_254_octets() {
    let (service, interface, _) = marked().await;
    let set = |len: usize| {
        let key = InterfacePatch {
            windows_key: Some(Some(HexBytes(vec![7; len]))),
            ..InterfacePatch::default()
        };
        patch(interface, key)
    };
    for len in [1, 254] {
        run(&service, vec![set(len)]).await;
    }
    for len in [0, 255] {
        run_err(&service, vec![set(len)], codes::VALIDATION).await;
    }
}

#[tokio::test]
async fn a_key_is_set_only_from_format_11_on() {
    let (service, store) = service();
    let (mut input, _) = host("imported01", AssignmentMode::Reserved, None);
    input.interfaces[0].windows_key = Some(key(1));
    let below = vec![IpamCommand::CreateHost(input)];
    run_err(&service, below.clone(), codes::VALIDATION).await;
    set_format(&store, WINDOWS_KEY_FORMAT - 1).await;
    run_err(&service, below.clone(), codes::VALIDATION).await;
    set_format(&store, WINDOWS_KEY_FORMAT).await;
    run(&service, below).await;
}

#[tokio::test]
async fn a_marked_reserved_host_needs_no_other_identifier() {
    let (service, interface, _) = marked().await;
    let net = prefix(None, "192.0.2.0/24");
    let mut at = address(None, "192.0.2.20");
    at.interface = Some(interface);
    let plan = service
        .preview(
            &[
                IpamCommand::CreatePrefix(net),
                IpamCommand::CreateAddress(at),
            ],
            &common::person(),
            &PlanOptions::default(),
            None,
        )
        .await
        .expect("plan");
    assert!(
        plan.warnings
            .iter()
            .all(|warning| warning.code != codes::WARN_RESERVATION_IDENTIFIER),
        "{:?}",
        plan.warnings
    );
}

#[tokio::test]
async fn a_changed_s_updates_the_row() {
    let (service, interface, host) = marked().await;
    let mut at = address(None, "192.0.2.20");
    at.interface = Some(interface);
    run(
        &service,
        vec![
            IpamCommand::CreatePrefix(prefix(None, "192.0.2.0/24")),
            IpamCommand::CreateAddress(at),
        ],
    )
    .await;
    let input = |windows_key| ReserveInput {
        ip: Some("192.0.2.20".parse().expect("ip")),
        host: Some(host),
        interface: Some(interface),
        windows_key: Some(windows_key),
        ..ReserveInput::default()
    };
    let view = snapshot(&service).await;
    let same =
        reserve::commands(view.as_ref(), ReserveTarget::ByValue, &input(key(1))).expect("commands");
    assert!(same.commands.is_empty(), "{:?}", same.commands);
    let changed =
        reserve::commands(view.as_ref(), ReserveTarget::ByValue, &input(key(4))).expect("commands");
    run(&service, changed.commands).await;
    let found: Interface = fetch(&service, interface).await;
    assert_eq!(found.windows_key, Some(key(4)));
    // A request body never carries the key.
    let body = serde_json::json!({ "ip": "192.0.2.20", "windows_key": "00" });
    let refused = serde_json::from_value::<ReserveInput>(body).expect_err("an unknown field");
    assert!(
        refused.to_string().contains("unknown field `windows_key`"),
        "{refused}"
    );
}

/// Fixture g's key: no option 61, so Windows keeps the `chaddr`.
const S: [u8; 6] = [0x02, 0x50, 0x4c, 0x00, 0x01, 0x14];

/// 192.0.2.0/24 with its DHCP scope, in a format 11 store.
async fn scoped() -> (std::sync::Arc<IpamService>, MemStore, PrefixId) {
    let (service, store) = service();
    set_format(&store, WINDOWS_KEY_FORMAT).await;
    let net = prefix(None, "192.0.2.0/24");
    let id = net.id.expect("id");
    run(&service, vec![IpamCommand::CreatePrefix(net)]).await;
    let now = Timestamp::now();
    let stamp = Stamp::new(now, Principal::system(SystemComponent::Dhcp));
    let scope = Scope {
        v6: None,
        prefix: id,
        enabled: true,
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: DdnsPolicy::default(),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        created: stamp.clone(),
        updated: stamp,
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    batch.put_typed(&SCOPES, &id, &scope).expect("scope");
    store.propose(batch).await.expect("commit");
    (service, store, id)
}

/// Reserves `ip` with the identity of `input`, for a new host `name` unless `input` names a
/// host: the plan's warning codes and the host, once it is applied.
async fn reserve_new(
    service: &IpamService,
    ip: &str,
    name: &str,
    input: ReserveInput,
) -> IpamResult<(Vec<String>, HostId)> {
    let input = ReserveInput {
        ip: Some(ip.parse().expect("ip")),
        new_host: input.host.is_none().then(|| name.parse().expect("name")),
        ..input
    };
    let view = snapshot(service).await;
    let reservation = reserve::commands(view.as_ref(), ReserveTarget::ByValue, &input)?;
    let options = PlanOptions {
        reservation: vec![reservation.check],
        ..PlanOptions::default()
    };
    let cx = common::person();
    let plan = service
        .preview(&reservation.commands, &cx, &options, None)
        .await?;
    service
        .execute(&reservation.commands, &cx, &options)
        .await?;
    let codes = plan.warnings.into_iter().map(|w| w.code).collect();
    Ok((codes, reservation.host))
}

fn by_key(key: &[u8]) -> ReserveInput {
    ReserveInput {
        windows_key: Some(HexBytes(key.to_vec())),
        ..ReserveInput::default()
    }
}

fn by_client_id(id: &[u8]) -> ReserveInput {
    ReserveInput {
        client_id: Some(Some(HexBytes(id.to_vec()))),
        ..ReserveInput::default()
    }
}

fn by_mac(octets: [u8; 6]) -> ReserveInput {
    ReserveInput {
        mac: Some(MacAddr::new(octets)),
        ..ReserveInput::default()
    }
}

#[tokio::test]
async fn a_windows_row_and_another_hosts_row_of_the_same_s_collide() {
    // The refusal names the holder and the refused new host.
    let conflict = |result: IpamResult<(Vec<String>, HostId)>, holder: HostId| {
        let error = result.expect_err("a conflict");
        assert!(error.is(dhcp_codes::RESERVATION_CONFLICT), "{error:?}");
        let hosts = &error.coded().params["hosts"];
        assert_eq!(hosts.split(',').count(), 2, "{hosts}");
        assert!(hosts.contains(&holder.to_string()), "{hosts}");
    };
    // The imported row first: a person's MAC row of S, `01`+S or `ff`+S on another host.
    let (service, ..) = scoped().await;
    let (_, imported) = reserve_new(&service, "192.0.2.10", "imported01", by_key(&S))
        .await
        .expect("the imported row");
    let p1 = |input| reserve_new(&service, "192.0.2.11", "p1", input);
    conflict(p1(by_mac(S)).await, imported);
    for t in [0x01, 0xff] {
        conflict(p1(by_client_id(&[&[t][..], &S].concat())).await, imported);
    }
    // The person's row first.
    let (service, ..) = scoped().await;
    let (_, p1) = reserve_new(&service, "192.0.2.11", "p1", by_mac(S))
        .await
        .expect("the MAC row");
    let imported = reserve_new(&service, "192.0.2.10", "imported01", by_key(&S)).await;
    conflict(imported, p1);
}

#[tokio::test]
async fn a_windows_row_and_a_row_of_the_same_s_on_its_own_host_are_accepted() {
    let (service, ..) = scoped().await;
    let (_, host) = reserve_new(&service, "192.0.2.10", "imported01", by_key(&S))
        .await
        .expect("the imported row");
    let second = ReserveInput {
        host: Some(host),
        new_interface: Some("eth1".to_owned()),
        ..by_mac(S)
    };
    reserve_new(&service, "192.0.2.11", "imported01", second)
        .await
        .expect("the host's own second row");
}

#[tokio::test]
async fn two_exact_rows_differing_in_t_do_not() {
    let (service, ..) = scoped().await;
    let x = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
    reserve_new(&service, "192.0.2.10", "a", by_mac(x))
        .await
        .expect("a MAC row of X");
    for (ip, name, t) in [("192.0.2.11", "b", 0x01), ("192.0.2.12", "c", 0x00)] {
        let id = [&[t][..], &x].concat();
        reserve_new(&service, ip, name, by_client_id(&id))
            .await
            .expect("another client");
    }
}

#[tokio::test]
async fn a_windows_rows_own_lease_raises_no_leased_warning() {
    let (service, store, scope) = scoped().await;
    let vrf = fetch::<Prefix>(&service, scope).await.vrf;
    let lease_at = |addr: &str, chaddr: &str, client_id: &str| {
        let now = Timestamp::now();
        let ends = now
            .checked_add(std::time::Duration::from_secs(86_400))
            .expect("a time");
        let lease: Lease = serde_json::from_value(serde_json::json!({
            "addr": addr, "vrf": vrf, "scope": scope, "state": "active", "cltt": now,
            "ends": ends, "node": 1,
            "client": { "htype": 1, "chaddr": chaddr, "client_id": client_id }
        }))
        .expect("a lease");
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
        batch
            .put_typed(&LEASES, &(lease.vrf, lease.addr), &lease)
            .expect("lease");
        batch
    };
    // The client in another type octet and with another `chaddr` is the reservation's own.
    let own = lease_at("192.0.2.10", "00005e005301", "ff02504c000114");
    store.propose(own).await.expect("commit");
    let (warnings, _) = reserve_new(&service, "192.0.2.10", "imported01", by_key(&S))
        .await
        .expect("reserved");
    assert!(
        !warnings
            .iter()
            .any(|code| code == dhcp_codes::RESERVATION_LEASED),
        "{warnings:?}"
    );
    // A client whose key only begins with the reservation's is another one.
    let foreign = lease_at("192.0.2.12", "00005e005302", "0102504c00011401");
    store.propose(foreign).await.expect("commit");
    let (warnings, _) = reserve_new(&service, "192.0.2.12", "imported02", by_key(&S[..5]))
        .await
        .expect("reserved");
    assert!(
        warnings
            .iter()
            .any(|code| code == dhcp_codes::RESERVATION_LEASED),
        "{warnings:?}"
    );
}

/// T4: a row a takeover adopted has no hardware address; it is the device's own all the same.
#[tokio::test]
async fn an_adopted_rows_own_reservation_raises_no_leased_warning() {
    let (service, store, scope) = scoped().await;
    let vrf = fetch::<Prefix>(&service, scope).await.vrf;
    let now = Timestamp::now();
    let ends = now.checked_add(std::time::Duration::from_secs(86_400));
    let lease: Lease = serde_json::from_value(serde_json::json!({
        "addr": "192.0.2.10", "vrf": vrf, "scope": scope, "state": "active", "cltt": now,
        "ends": ends.expect("a time"), "node": 1,
        "client": { "htype": 0, "chaddr": "", "client_id": "0102504c000114" },
        "adopted": { "mirror": tenko_core::MirrorId::generate(), "sequence": 1, "guessed": true }
    }))
    .expect("a lease");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    (batch.put_typed(&LEASES, &(vrf, lease.addr), &lease)).expect("a row");
    store.propose(batch).await.expect("commit");
    let (warnings, _) = reserve_new(&service, "192.0.2.10", "adopted01", by_mac(S))
        .await
        .expect("reserved");
    assert_eq!(warnings, Vec::<String>::new());
}

/// `addresses.csv` carries Windows' key in its last column, octets in hexadecimal; the
/// client identifier column before it stays empty.
#[tokio::test]
async fn the_export_carries_the_key_in_the_last_column() {
    let (service, interface, _) = marked().await;
    let mut bound = address(None, "192.0.2.10");
    bound.interface = Some(interface);
    run(
        &service,
        vec![
            IpamCommand::CreatePrefix(prefix(None, "192.0.2.0/24")),
            IpamCommand::CreateAddress(bound),
        ],
    )
    .await;
    let file = export_csv(snapshot(&service).await, ExportKind::Addresses).expect("export");
    let text = String::from_utf8(file).expect("UTF-8");
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert!(lines[0].ends_with(",tags,client_id,windows_key"), "{text}");
    assert!(
        lines[1].ends_with(",imported01,eth0,,,,,,00:00:5e:00:53:01:01"),
        "{text}"
    );
}
