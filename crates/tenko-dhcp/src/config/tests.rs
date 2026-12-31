//! The configuration service on an in-memory store: the scope's link to its prefix and the
//! deletion rule on IPAM's side, the cascade of a scope's deletion, the option types, the
//! in-use rules, the utilization and the effective options of a reserved client.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use tenko_core::{
    NodeId, ObjectRef, PrefixId, RangeId, Revision, Timestamp,
    dhcp::{
        BindingState, ClientKey, Condition, DdnsState, FilterKind, Join, Lease, LeaseTimes,
        MacPattern, Match, OptionData, OptionKind, OptionOwner, OptionSpace, PolicyAction, Term,
        codes,
        tables::{EXCLUSIONS, LEASES, OPTION_SETS, POOLS, SCOPES},
    },
    ipam::{AssignmentMode, PrefixRole, RangeRole},
    serde_util::HexBytes,
};
use tenko_ipam::{IpamCommand, IpamService, PlanOptions, command::PrefixInput};
use tenko_store::{ReadConsistency, ReadViewExt, Store, WriteBatch};

use super::{
    ConfigService,
    classes::NewPolicy,
    effective::{ClientFacts, ImageMatcher, NoMatcher},
    options::{NewOptionDef, OptionInput},
    pools::PoolChange,
    scopes::{NewScope, ScopeChange},
    testkit::{Ipam, address, cx, host, interface, ip, prefix, principal, range, stamp, store},
};

fn new_scope(prefix: PrefixId) -> NewScope {
    NewScope {
        prefix,
        enabled: None,
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: None,
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
    }
}

/// A network 192.0.2.0/24 with a pool .100-.199, an infrastructure range .1-.9, a reserved
/// host at .150 (inside the pool, MAC ...:01), a static server at .160 and a dynamic laptop
/// at .170.
struct World {
    store: Arc<dyn Store>,
    service: Arc<ConfigService>,
    prefix: PrefixId,
    pool: RangeId,
    reserved_interface: tenko_core::InterfaceId,
}

async fn world() -> World {
    let store = store();
    let service = ConfigService::with_direct_jobs(Arc::clone(&store));
    let vrf = tenko_core::VrfId::generate();
    let network = prefix(vrf, "192.0.2.0/24", PrefixRole::Network);
    let pool = range(
        network.id,
        "192.0.2.100",
        "192.0.2.199",
        RangeRole::DhcpPool,
    );
    let infra = range(
        network.id,
        "192.0.2.1",
        "192.0.2.9",
        RangeRole::Infrastructure,
    );
    let printer = host("printer", AssignmentMode::Reserved);
    let server = host("server", AssignmentMode::Static);
    let laptop = host("laptop", AssignmentMode::Dynamic);
    let printer_if = interface(printer.id, Some(1), None);
    let server_if = interface(server.id, Some(2), None);
    let laptop_if = interface(laptop.id, Some(3), None);
    let ipam = Ipam {
        addresses: vec![
            address(&network, "192.0.2.150", Some(printer_if.id)),
            address(&network, "192.0.2.160", Some(server_if.id)),
            address(&network, "192.0.2.170", Some(laptop_if.id)),
        ],
        prefixes: vec![network.clone()],
        ranges: vec![pool.clone(), infra],
        hosts: vec![printer, server, laptop],
        interfaces: vec![printer_if.clone(), server_if, laptop_if],
    };
    ipam.write(&store).await;
    default_vrf(&store, vrf).await;
    World {
        store,
        service,
        prefix: network.id,
        pool: pool.id,
        reserved_interface: printer_if.id,
    }
}

/// Names `vrf` the default VRF of the default tenant, as IPAM's name indexes do: the
/// takeover rows are all of the default VRF, so a row holds only a scope there.
async fn default_vrf(store: &Arc<dyn Store>, vrf: tenko_core::VrfId) {
    use tenko_ipam::tables::{TENANT_NAMES, VRF_NAMES};
    let tenant = tenko_core::TenantId::generate();
    let name = "default".to_owned();
    let mut batch = WriteBatch::new(principal(), stamp().at);
    batch
        .put_typed(&TENANT_NAMES, &name, &tenant)
        .expect("tenant name");
    batch
        .put_typed(&VRF_NAMES, &(tenant, name.clone()), &vrf)
        .expect("VRF name");
    store.propose(batch).await.expect("the default VRF");
}

fn lease(
    prefix: PrefixId,
    vrf: tenko_core::VrfId,
    addr: Ipv4Addr,
    state: BindingState,
    last: u8,
) -> Lease {
    let now = Timestamp::now();
    Lease {
        addr,
        vrf,
        scope: prefix,
        client: ClientKey {
            htype: 1,
            chaddr: HexBytes(vec![0, 0, 0x5e, 0, 0x53, last]),
            client_id: None,
        },
        state,
        cltt: now,
        ends: "2099-01-01T00:00:00Z".parse().expect("time"),
        tstp: None,
        tsfp: None,
        atsfp: None,
        node: NodeId(1),
        share: None,
        hostname: None,
        fqdn: None,
        fqdn_flags: None,
        ddns_policy: None,
        ddns: DdnsState::default(),
        fingerprint: None,
        relay: None,
        observed_at: None,
        granted: None,
        adopted: None,
    }
}

#[tokio::test]
async fn a_scope_serves_a_network_once_and_not_a_supernet() {
    let world = world().await;
    // A caller without the DHCP right over every network creates no scope that serves.
    let error = world
        .service
        .create_scope(&cx(), new_scope(world.prefix), false)
        .await
        .expect_err("limited");
    assert!(error.is("auth.out_of_scope"), "{error:?}");
    let (scope, written) = world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("create");
    assert!(scope.enabled);
    assert!(written.revision > Revision::ZERO);
    let error = world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect_err("twice");
    assert!(error.is(codes::SCOPE_EXISTS), "{error:?}");

    let supernet = prefix(
        tenko_core::VrfId::generate(),
        "198.51.100.0/24",
        PrefixRole::Supernet,
    );
    Ipam {
        prefixes: vec![supernet.clone()],
        ..Ipam::default()
    }
    .write(&world.store)
    .await;
    let error = world
        .service
        .create_scope(&cx(), new_scope(supernet.id), true)
        .await
        .expect_err("supernet");
    assert!(error.is(codes::SCOPE_NOT_NETWORK), "{error:?}");
    let error = world
        .service
        .create_scope(&cx(), new_scope(PrefixId::generate()), true)
        .await
        .expect_err("missing");
    assert!(error.is("ipam.not_found"), "{error:?}");
}

/// A scope and its exclusions are one write: one revision holds them with an audit record
/// each, and an exclusion outside the prefix leaves neither.
#[tokio::test]
async fn a_scope_and_its_exclusions_are_written_in_one_batch() {
    let world = world().await;
    let ranges = [
        (ip("192.0.2.120"), ip("192.0.2.129")),
        (ip("192.0.2.140"), ip("192.0.2.140")),
    ];
    let outside = [ranges[0], (ip("192.0.2.250"), ip("198.51.100.1"))];
    let error = world
        .service
        .create_scope_with(&cx(), new_scope(world.prefix), &outside, true)
        .await
        .expect_err("outside the prefix");
    assert!(error.is(codes::EXCLUSION_INVALID), "{error:?}");
    let view = world.service.view(None).await.expect("view");
    assert!(
        view.get_typed(&SCOPES, &world.prefix)
            .expect("read")
            .is_none()
    );
    let (_, written) = world
        .service
        .create_scope_with(&cx(), new_scope(world.prefix), &ranges, true)
        .await
        .expect("created");
    let view = world
        .service
        .view(Some(written.revision))
        .await
        .expect("view");
    let found: Vec<_> = ConfigService::exclusions(view.as_ref(), world.prefix)
        .expect("exclusions")
        .into_iter()
        .map(|row| ((row.exclusion.first, row.exclusion.last), row.revision))
        .collect();
    assert_eq!(found, ranges.map(|range| (range, written.revision)));
    let audited = view
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .filter(|(_, record, _)| record.revision == written.revision)
        .map(|(_, record, _)| record.draft.action.as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        audited,
        [
            "dhcp.scope.create",
            "dhcp.exclusion.create",
            "dhcp.exclusion.create"
        ]
    );
}

#[tokio::test]
async fn ipam_refuses_to_delete_a_prefix_a_scope_serves() {
    let store = store();
    let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("IPAM");
    let service = ConfigService::with_direct_jobs(Arc::clone(&store));
    let id = PrefixId::generate();
    let input = PrefixInput {
        id: Some(id),
        vrf: None,
        cidr: "192.0.2.0/24".parse().expect("cidr"),
        role: None,
        status: None,
        vlan: None,
        site: None,
        alarm: None,
        alloc: None,
        dns_reverse: None,
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    };
    ipam.execute(
        &[IpamCommand::CreatePrefix(input)],
        &cx(),
        &PlanOptions::default(),
    )
    .await
    .expect("prefix");
    service
        .create_scope(&cx(), new_scope(id), true)
        .await
        .expect("scope");
    let delete = IpamCommand::Delete {
        object: ObjectRef::from(id),
        expected: None,
        cascade: true,
    };
    let error = ipam
        .execute(
            std::slice::from_ref(&delete),
            &cx(),
            &PlanOptions::default(),
        )
        .await
        .expect_err("refused");
    assert_eq!(error.code_str(), codes::SCOPE_ATTACHED);
    assert_eq!(tenko_core::Coded::http_status(&error), 409);

    service
        .delete_scope(&cx(), id, None)
        .await
        .expect("scope deleted");
    ipam.execute(&[delete], &cx(), &PlanOptions::default())
        .await
        .expect("the prefix goes once the scope is gone");
}

#[tokio::test]
async fn deleting_a_scope_takes_its_exclusions_pool_settings_policies_and_option_sets() {
    let world = world().await;
    let service = &world.service;
    service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let (exclusion, _) = service
        .create_exclusion(
            &cx(),
            world.prefix,
            ip("192.0.2.120"),
            ip("192.0.2.129"),
            None,
        )
        .await
        .expect("exclusion");
    service
        .set_pool(
            &cx(),
            world.pool,
            PoolChange {
                classes: Vec::new(),
                lease: Some(LeaseTimes::fixed(600)),
            },
            None,
        )
        .await
        .expect("pool");
    let (policy, _) = service
        .create_policy(
            &cx(),
            NewPolicy {
                name: "uefi".to_owned(),
                scope: Some(world.prefix),
                order: None,
                enabled: None,
                condition: Condition {
                    join: Join::And,
                    terms: vec![Term::Match(Match::Architecture { code: 7 })],
                },
                action: PolicyAction::default(),
                description: None,
            },
        )
        .await
        .expect("policy");
    let dns = OptionInput {
        space: OptionSpace::dhcp4(),
        code: 6,
        data: None,
        typed: Some(OptionData::Ipv4 {
            values: vec![Ipv4Addr::new(192, 0, 2, 53)],
        }),
    };
    for owner in [
        OptionOwner::Scope(world.prefix),
        OptionOwner::Pool(world.pool),
        OptionOwner::Policy(policy.id),
    ] {
        service
            .set_option_set(&cx(), owner, vec![dns.clone()], None, true)
            .await
            .expect("options");
    }
    let written = service
        .delete_scope(&cx(), world.prefix, None)
        .await
        .expect("delete");
    let view = service.view(Some(written.revision)).await.expect("view");
    assert!(
        view.get_typed(&SCOPES, &world.prefix)
            .expect("read")
            .is_none()
    );
    assert!(
        view.get_typed(&EXCLUSIONS, &(world.prefix, exclusion.id))
            .expect("read")
            .is_none()
    );
    assert!(view.get_typed(&POOLS, &world.pool).expect("read").is_none());
    assert!(ConfigService::policy(view.as_ref(), policy.id).is_err());
    for owner in [
        OptionOwner::Scope(world.prefix),
        OptionOwner::Pool(world.pool),
        OptionOwner::Policy(policy.id),
    ] {
        assert!(
            view.get_typed(&OPTION_SETS, &owner)
                .expect("read")
                .is_none()
        );
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one write of each refusal, read top to bottom"
)]
async fn option_values_are_typed_and_checked_against_their_definition() {
    let world = world().await;
    let service = &world.service;
    // A server-managed code and an unknown code are refused.
    let raw = |code: u16, data: Vec<u8>| OptionInput {
        space: OptionSpace::dhcp4(),
        code,
        data: Some(data),
        typed: None,
    };
    let error = service
        .set_option_set(
            &cx(),
            OptionOwner::Server,
            vec![raw(51, vec![0, 0, 1, 0])],
            None,
            true,
        )
        .await
        .expect_err("managed");
    assert!(error.is(codes::OPTION_CODE_RESERVED), "{error:?}");
    let error = service
        .set_option_set(
            &cx(),
            OptionOwner::Server,
            vec![raw(230, vec![1])],
            None,
            true,
        )
        .await
        .expect_err("unknown");
    assert!(error.is(codes::OPTION_UNKNOWN), "{error:?}");
    // A definition for a catalog code is refused; a site-specific one is accepted.
    let def = |code: u16| NewOptionDef {
        space: OptionSpace::dhcp4(),
        code,
        name: "site-flag".to_owned(),
        kind: OptionKind::U16,
        array: false,
        vendor_class: None,
        description: None,
    };
    let error = service
        .create_option_def(&cx(), def(6))
        .await
        .expect_err("catalog");
    assert!(error.is(codes::OPTION_CODE_RESERVED), "{error:?}");
    let (custom, _) = service
        .create_option_def(&cx(), def(230))
        .await
        .expect("define");
    let error = service
        .create_option_def(&cx(), def(230))
        .await
        .expect_err("twice");
    assert!(error.is(codes::OPTION_DEF_EXISTS), "{error:?}");
    // Wire data of the wrong length is invalid; typed data is encoded.
    let error = service
        .set_option_set(
            &cx(),
            OptionOwner::Server,
            vec![raw(230, vec![1])],
            None,
            true,
        )
        .await
        .expect_err("short");
    assert!(error.is(codes::OPTION_INVALID), "{error:?}");
    let (set, _) = service
        .set_option_set(
            &cx(),
            OptionOwner::Server,
            vec![OptionInput {
                space: OptionSpace::dhcp4(),
                code: 230,
                data: None,
                typed: Some(OptionData::Unsigned(vec![513])),
            }],
            None,
            true,
        )
        .await
        .expect("typed");
    assert_eq!(set.values[0].data.0, vec![2, 1]);
    // A used definition keeps its type and is not deleted.
    let error = service
        .update_option_def(
            &cx(),
            custom.id,
            super::options::OptionDefChange {
                kind: Some(OptionKind::U32),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("in use");
    assert!(error.is(codes::OPTION_DEF_IN_USE), "{error:?}");
    let error = service
        .delete_option_def(&cx(), custom.id, None)
        .await
        .expect_err("in use");
    assert!(error.is(codes::OPTION_DEF_IN_USE), "{error:?}");
    service
        .delete_option_set(&cx(), OptionOwner::Server, None, true)
        .await
        .expect("clear");
    service
        .delete_option_def(&cx(), custom.id, None)
        .await
        .expect("unused now");
}

#[tokio::test]
async fn a_class_in_use_stays_and_names_are_unique() {
    let world = world().await;
    let service = &world.service;
    let matches = vec![Match::VendorClass {
        value: "PXEClient".to_owned(),
        prefix: true,
    }];
    let (class, _) = service
        .create_class(&cx(), "pxe".to_owned(), matches.clone(), None)
        .await
        .expect("class");
    let error = service
        .create_class(&cx(), "pxe".to_owned(), matches, None)
        .await
        .expect_err("taken");
    assert!(error.is(codes::CLASS_INVALID), "{error:?}");
    let mut scope = new_scope(world.prefix);
    scope.classes = vec![class.id];
    service
        .create_scope(&cx(), scope, true)
        .await
        .expect("scope");
    let error = service
        .delete_class(&cx(), class.id, None)
        .await
        .expect_err("in use");
    assert!(error.is(codes::CLASS_IN_USE), "{error:?}");
    assert_eq!(
        error.coded().params["by"],
        format!("scope:{}", world.prefix)
    );
    service
        .update_scope(
            &cx(),
            world.prefix,
            ScopeChange {
                classes: Some(Vec::new()),
                ..ScopeChange::default()
            },
            None,
            true,
        )
        .await
        .expect("drop the class");
    service
        .delete_class(&cx(), class.id, None)
        .await
        .expect("unused now");
    // A filter pattern is unique.
    let pattern = MacPattern::new("00:00:5e:00:53:*").expect("pattern");
    service
        .create_filter(&cx(), pattern, FilterKind::Deny, None)
        .await
        .expect("filter");
    let error = service
        .create_filter(&cx(), pattern, FilterKind::Allow, None)
        .await
        .expect_err("twice");
    assert!(error.is(codes::FILTER_EXISTS), "{error:?}");
}

#[tokio::test]
async fn a_policy_range_outside_its_scope_is_refused() {
    let world = world().await;
    world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let error = world
        .service
        .create_policy(
            &cx(),
            NewPolicy {
                name: "far".to_owned(),
                scope: Some(world.prefix),
                order: None,
                enabled: None,
                condition: Condition {
                    join: Join::Or,
                    terms: vec![Term::Match(Match::Architecture { code: 0 })],
                },
                action: PolicyAction {
                    range: Some(tenko_core::dhcp::AddressRange {
                        first: ip("203.0.113.1"),
                        last: ip("203.0.113.9"),
                    }),
                    ..PolicyAction::default()
                },
                description: None,
            },
        )
        .await
        .expect_err("outside");
    assert!(error.is(codes::POOL_OUTSIDE), "{error:?}");
}

#[tokio::test]
async fn a_stale_if_match_is_answered_with_412() {
    let world = world().await;
    let (_, written) = world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let change = ScopeChange {
        enabled: Some(false),
        ..ScopeChange::default()
    };
    let error = world
        .service
        .update_scope(
            &cx(),
            world.prefix,
            change.clone(),
            Some(Revision(written.revision.0 + 99)),
            true,
        )
        .await
        .expect_err("stale");
    assert_eq!(error.coded().status, 412);
    world
        .service
        .update_scope(&cx(), world.prefix, change, Some(written.revision), true)
        .await
        .expect("current");
}

#[tokio::test]
async fn the_utilization_counts_dynamic_reserved_leased_and_abandoned_addresses() {
    let world = world().await;
    world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    world
        .service
        .create_exclusion(
            &cx(),
            world.prefix,
            ip("192.0.2.190"),
            ip("192.0.2.199"),
            None,
        )
        .await
        .expect("exclusion");
    let view = world.service.view(None).await.expect("view");
    let row = ConfigService::scope(view.as_ref(), world.prefix).expect("row");
    let vrf = row.prefix.vrf;
    let mut batch = WriteBatch::new(principal(), stamp().at);
    for (addr, state, last) in [
        (Ipv4Addr::new(192, 0, 2, 100), BindingState::Active, 10),
        (Ipv4Addr::new(192, 0, 2, 101), BindingState::Active, 11),
        (Ipv4Addr::new(192, 0, 2, 102), BindingState::Abandoned, 12),
        (Ipv4Addr::new(192, 0, 2, 103), BindingState::Expired, 13),
    ] {
        batch
            .put_typed(
                &LEASES,
                &(vrf, addr),
                &lease(world.prefix, vrf, addr, state, last),
            )
            .expect("lease");
    }
    world.store.propose(batch).await.expect("leases");
    let view = world.service.view(None).await.expect("view");
    let figures =
        ConfigService::utilization(view.as_ref(), world.prefix, Timestamp::now()).expect("figures");
    // 100 pool addresses, 10 excluded, .160 is a static server: 89 dynamic, and the
    // reserved .150 is held for its client.
    assert_eq!(figures.pool_size, 89);
    assert_eq!(figures.reserved, 1);
    assert_eq!(figures.leased, 2);
    assert_eq!(figures.abandoned, 1);
    assert_eq!(figures.free, 85);
    let row = ConfigService::scope(view.as_ref(), world.prefix).expect("row");
    assert_eq!((row.pools, row.leases), (1, 2));
    let pools = ConfigService::pools(view.as_ref(), Some(world.prefix)).expect("pools");
    assert_eq!(pools.len(), 1);
    assert_eq!((pools[0].size, pools[0].leased), (88, 2));
}

#[tokio::test]
async fn a_reserved_client_gets_its_host_options_over_the_scope_and_server() {
    let world = world().await;
    let service = &world.service;
    service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let typed = |code: u16, last: u8| OptionInput {
        space: OptionSpace::dhcp4(),
        code,
        data: None,
        typed: Some(OptionData::Ipv4 {
            values: vec![Ipv4Addr::new(192, 0, 2, last)],
        }),
    };
    service
        .set_option_set(
            &cx(),
            OptionOwner::Server,
            vec![typed(6, 53), typed(42, 123)],
            None,
            true,
        )
        .await
        .expect("server");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Scope(world.prefix),
            vec![typed(3, 1), typed(6, 54)],
            None,
            true,
        )
        .await
        .expect("scope");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Host(world.reserved_interface),
            vec![typed(6, 55)],
            None,
            true,
        )
        .await
        .expect("host");
    let view = service.view(None).await.expect("view");
    let reserved = ConfigService::effective_options(
        view.as_ref(),
        world.prefix,
        &ClientFacts {
            mac: Some([0, 0, 0x5e, 0, 0x53, 1]),
            ..ClientFacts::default()
        },
        &NoMatcher,
    )
    .expect("effective");
    assert_eq!(reserved.reservation, Some(world.reserved_interface));
    let summary: Vec<(u16, OptionOwner)> = reserved
        .options
        .iter()
        .map(|entry| (entry.value.code, entry.owner))
        .collect();
    assert_eq!(
        summary,
        vec![
            (6, OptionOwner::Host(world.reserved_interface)),
            (42, OptionOwner::Server),
            (3, OptionOwner::Scope(world.prefix)),
        ]
    );
    let stranger = ConfigService::effective_options(
        view.as_ref(),
        world.prefix,
        &ClientFacts {
            mac: Some([0, 0, 0x5e, 0, 0x53, 0x77]),
            ..ClientFacts::default()
        },
        &NoMatcher,
    )
    .expect("effective");
    assert_eq!(stranger.reservation, None);
    assert_eq!(stranger.options[0].owner, OptionOwner::Scope(world.prefix));
    assert_eq!(stranger.options[0].value.data.0, vec![192, 0, 2, 54]);
}

// WP14.2: the effective view finds a reservation by Windows' key as the engine does.
/// A reservation by Windows' key S is the client's for option 61 of any type octet with S,
/// and for a client known by its MAC address S alone; option 61 of another key with MAC S
/// is another client.
#[tokio::test]
async fn effective_options_find_a_marked_reservation() {
    const KEY: [u8; 6] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
    let world = world().await;
    world
        .service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let view = world
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let mut marked: tenko_core::ipam::Interface = view
        .get_typed(&tenko_ipam::tables::INTERFACES, &world.reserved_interface)
        .expect("read")
        .expect("the interface")
        .0;
    marked.mac = None;
    marked.windows_key = Some(HexBytes(KEY.to_vec()));
    Ipam {
        prefixes: Vec::new(),
        ranges: Vec::new(),
        hosts: Vec::new(),
        interfaces: vec![marked],
        addresses: Vec::new(),
    }
    .write(&world.store)
    .await;
    let view = world.service.view(None).await.expect("view");
    let found = |mac: Option<[u8; 6]>, client_id: Option<Vec<u8>>| {
        ConfigService::effective_options(
            view.as_ref(),
            world.prefix,
            &ClientFacts {
                mac,
                client_id,
                ..ClientFacts::default()
            },
            &NoMatcher,
        )
        .expect("effective")
        .reservation
    };
    let own = Some(world.reserved_interface);
    assert_eq!(found(None, Some([&[0xff][..], &KEY].concat())), own);
    assert_eq!(found(Some([2; 6]), Some([&[1][..], &KEY].concat())), own);
    assert_eq!(found(Some(KEY), None), own);
    assert_eq!(found(Some(KEY), Some(vec![1, 9, 9, 9])), None);
}

// WP8.4: the effective view through the compiled matcher of the image.
#[tokio::test]
async fn the_effective_view_shows_the_policies_a_client_matches() {
    let world = world().await;
    let service = &world.service;
    service
        .create_scope(&cx(), new_scope(world.prefix), true)
        .await
        .expect("scope");
    let (class, _) = service
        .create_class(
            &cx(),
            "uefi".to_owned(),
            vec![Match::Architecture { code: 7 }],
            None,
        )
        .await
        .expect("class");
    let (policy, _) = service
        .create_policy(
            &cx(),
            NewPolicy {
                name: "uefi-boot".to_owned(),
                scope: Some(world.prefix),
                order: None,
                enabled: None,
                condition: Condition {
                    join: Join::Or,
                    terms: vec![Term::Class(class.id)],
                },
                action: PolicyAction::default(),
                description: None,
            },
        )
        .await
        .expect("policy");
    let text = |code: u16, value: &str| OptionInput {
        space: OptionSpace::dhcp4(),
        code,
        data: None,
        typed: Some(OptionData::Text(value.to_owned())),
    };
    service
        .set_option_set(
            &cx(),
            OptionOwner::Scope(world.prefix),
            vec![text(67, "undionly.kpxe")],
            None,
            true,
        )
        .await
        .expect("scope options");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Policy(policy.id),
            vec![text(67, "ipxe.efi")],
            None,
            true,
        )
        .await
        .expect("policy options");
    let view = service.view(None).await.expect("view");
    let uefi = ConfigService::effective_options(
        view.as_ref(),
        world.prefix,
        &ClientFacts {
            mac: Some([0, 0, 0x5e, 0, 0x53, 0x71]),
            architecture: Some(7),
            ..ClientFacts::default()
        },
        &ImageMatcher,
    )
    .expect("effective");
    assert_eq!(uefi.classes, vec![class.id]);
    assert_eq!(uefi.policies, vec![policy.id]);
    assert_eq!(uefi.options[0].owner, OptionOwner::Policy(policy.id));
    assert_eq!(uefi.options[0].value.data.0, b"ipxe.efi".to_vec());
    let bios = ConfigService::effective_options(
        view.as_ref(),
        world.prefix,
        &ClientFacts {
            architecture: Some(0),
            ..ClientFacts::default()
        },
        &ImageMatcher,
    )
    .expect("effective");
    assert!(bios.classes.is_empty() && bios.policies.is_empty());
    assert_eq!(bios.options[0].owner, OptionOwner::Scope(world.prefix));
}

/// The Slice 8 follow-ups: under the Hardened profile a DDNS setting of `replace` is refused
/// at the write (scope, server settings, policy) with `dhcp.ddns.invalid` naming the
/// field; `protect` passes, and Home takes `replace`.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one write of each kind, read top to bottom"
)]
async fn hardened_refuses_replace_at_the_write() {
    use tenko_core::dhcp::{DdnsConflict, DdnsPolicy};

    use crate::ddns::DdnsProfile;

    let replace = DdnsPolicy {
        enabled: true,
        conflict: DdnsConflict::Replace,
        ..DdnsPolicy::default()
    };
    let protect = DdnsPolicy {
        enabled: true,
        ..DdnsPolicy::default()
    };
    let refused = |error: &super::ConfigError, field: &str| {
        assert!(error.is(codes::DDNS_INVALID), "{error:?}");
        assert_eq!(
            error.coded().params.get("field").map(String::as_str),
            Some(field),
            "{error:?}"
        );
    };
    let policy = |ddns: DdnsPolicy| NewPolicy {
        name: "tv".to_owned(),
        scope: None,
        order: None,
        enabled: None,
        condition: Condition {
            join: Join::Or,
            terms: vec![Term::Match(Match::Architecture { code: 0 })],
        },
        action: PolicyAction {
            ddns: Some(ddns),
            ..PolicyAction::default()
        },
        description: None,
    };

    let world = world().await;
    world
        .service
        .set_profile(Arc::new(|_: &dyn tenko_store::ReadView| {
            DdnsProfile::HARDENED
        }));
    let error = world
        .service
        .create_scope(
            &cx(),
            NewScope {
                ddns: Some(replace.clone()),
                ..new_scope(world.prefix)
            },
            true,
        )
        .await
        .expect_err("replace under Hardened");
    refused(&error, "ddns.conflict");
    let view = world.service.view(None).await.expect("view");
    let error = world
        .service
        .refuse_replace(view.as_ref(), Some(&replace), "ddns")
        .expect_err("replace under Hardened, before a write");
    refused(&error, "ddns.conflict");
    world
        .service
        .refuse_replace(view.as_ref(), Some(&protect), "ddns")
        .expect("protect");
    world
        .service
        .create_scope(
            &cx(),
            NewScope {
                ddns: Some(protect.clone()),
                ..new_scope(world.prefix)
            },
            true,
        )
        .await
        .expect("protect");
    let error = world
        .service
        .update_scope(
            &cx(),
            world.prefix,
            ScopeChange {
                ddns: Some(replace.clone()),
                ..ScopeChange::default()
            },
            None,
            true,
        )
        .await
        .expect_err("replace under Hardened");
    refused(&error, "ddns.conflict");
    let error = world
        .service
        .update_settings(
            &cx(),
            super::settings::SettingsChange {
                ddns: Some(replace.clone()),
                ..super::settings::SettingsChange::default()
            },
            None,
        )
        .await
        .expect_err("replace under Hardened");
    refused(&error, "ddns.conflict");
    let error = world
        .service
        .create_policy(&cx(), policy(replace.clone()))
        .await
        .expect_err("replace under Hardened");
    refused(&error, "action.ddns.conflict");
    let (created, _) = world
        .service
        .create_policy(&cx(), policy(protect))
        .await
        .expect("protect");
    let error = world
        .service
        .update_policy(
            &cx(),
            created.id,
            super::classes::PolicyChange {
                action: Some(PolicyAction {
                    ddns: Some(replace.clone()),
                    ..PolicyAction::default()
                }),
                ..super::classes::PolicyChange::default()
            },
            None,
        )
        .await
        .expect_err("replace under Hardened");
    refused(&error, "action.ddns.conflict");

    // Under Home the same write passes.
    let home = self::world().await;
    home.service
        .set_profile(Arc::new(|_: &dyn tenko_store::ReadView| DdnsProfile::HOME));
    home.service
        .create_scope(
            &cx(),
            NewScope {
                ddns: Some(replace),
                ..new_scope(home.prefix)
            },
            true,
        )
        .await
        .expect("replace under Home");
}

async fn trusted_relays(world: &World) -> Option<Vec<tenko_core::dhcp::TrustedRelay>> {
    let view = world.service.view(None).await.expect("view");
    ConfigService::settings(view.as_ref())
        .expect("settings")
        .settings
        .trusted_relays
}

/// `relay=link+link`, or `relay` with every link of its family.
fn relay(text: &str) -> tenko_core::dhcp::TrustedRelay {
    if text.contains('=') {
        text.parse().expect("a trusted relay")
    } else {
        tenko_core::dhcp::TrustedRelay::any_link(text.parse().expect("a relay prefix"))
    }
}

fn relays(list: &[&str]) -> Vec<tenko_core::dhcp::TrustedRelay> {
    list.iter().map(|text| relay(text)).collect()
}

#[tokio::test]
async fn the_trusted_relays_are_kept_sorted_cleared_on_request_and_checked() {
    use super::settings::SettingsChange;
    let world = self::world().await;
    assert_eq!(trusted_relays(&world).await, None);
    world
        .service
        .update_settings(
            &cx(),
            SettingsChange {
                trusted_relays: Some(relays(&[
                    "198.51.100.1/32=203.0.113.0/24+198.51.100.0/24+203.0.113.0/24",
                    "192.0.2.1/32=192.0.2.0/24",
                ])),
                ..SettingsChange::default()
            },
            None,
        )
        .await
        .expect("a list");
    assert_eq!(
        trusted_relays(&world).await,
        Some(relays(&[
            "192.0.2.1/32=192.0.2.0/24",
            "198.51.100.1/32=198.51.100.0/24+203.0.113.0/24",
        ]))
    );
    // A change that does not name the list keeps it (an older client cannot cut relays off).
    world
        .service
        .update_settings(
            &cx(),
            SettingsChange {
                authoritative: Some(false),
                ..SettingsChange::default()
            },
            None,
        )
        .await
        .expect("another field");
    assert_eq!(trusted_relays(&world).await.map(|list| list.len()), Some(2));
    for (change, field) in [
        (
            SettingsChange {
                trusted_relays: Some(relays(&["192.0.2.1/24=192.0.2.0/24"])),
                ..SettingsChange::default()
            },
            "trusted_relays",
        ),
        (
            SettingsChange {
                trusted_relays: Some(vec![tenko_core::dhcp::TrustedRelay {
                    relay: "192.0.2.1/32".parse().expect("a prefix"),
                    links: Vec::new(),
                }]),
                ..SettingsChange::default()
            },
            "needs 1 to 64 links",
        ),
        (
            SettingsChange {
                trusted_relays: Some(relays(&[
                    "192.0.2.1/32=10.0.0.0/8",
                    "192.0.2.1/32=172.16.0.0/12",
                ])),
                ..SettingsChange::default()
            },
            "listed twice",
        ),
        (
            SettingsChange {
                trusted_relays: Some(Vec::new()),
                clear_trusted_relays: true,
                ..SettingsChange::default()
            },
            "clear_trusted_relays",
        ),
    ] {
        let error = world
            .service
            .update_settings(&cx(), change, None)
            .await
            .expect_err("refused");
        let text = format!("{error:?}");
        assert!(text.contains(field), "{text}");
    }
    world
        .service
        .update_settings(
            &cx(),
            SettingsChange {
                clear_trusted_relays: true,
                ..SettingsChange::default()
            },
            None,
        )
        .await
        .expect("cleared");
    assert_eq!(trusted_relays(&world).await, None);
}

#[tokio::test]
async fn a_new_relay_for_every_link_is_written_only_explicitly_and_never_under_hardened() {
    use super::settings::SettingsChange;
    let set = |list: &[&str]| SettingsChange {
        trusted_relays: Some(relays(list)),
        ..SettingsChange::default()
    };
    // Outside Hardened, every link is a choice the operator writes out. The service reads
    // the profile at each write; `switched` is the switch to Hardened later on.
    let home = self::world().await;
    let switched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let profile = Arc::clone(&switched);
    home.service
        .set_profile(Arc::new(move |_: &dyn tenko_store::ReadView| {
            if profile.load(std::sync::atomic::Ordering::Relaxed) {
                crate::ddns::DdnsProfile::HARDENED
            } else {
                crate::ddns::DdnsProfile::HOME
            }
        }));
    home.service
        .update_settings(&cx(), set(&["192.0.2.1/32=0.0.0.0/0"]), None)
        .await
        .expect("every link, written out, under Home");
    assert!(trusted_relays(&home).await.expect("a list")[0].is_any_link());
    // Under Hardened a new relay for every link is refused with a code of its own; a bound
    // one, and the link-local prefix of lightweight relays, are not.
    let hardened = self::world().await;
    hardened
        .service
        .set_profile(Arc::new(|_: &dyn tenko_store::ReadView| {
            crate::ddns::DdnsProfile::HARDENED
        }));
    let lists: [&[&str]; 3] = [
        &["192.0.2.1/32=0.0.0.0/0"],
        &["2001:db8::1/128=2001:db8::/32+::/0"],
        &["192.0.2.1/32=0.0.0.0/1+128.0.0.0/1"],
    ];
    for list in lists {
        let error = hardened
            .service
            .update_settings(&cx(), set(list), None)
            .await
            .expect_err("refused under Hardened");
        let text = format!("{error:?}");
        assert!(text.contains("dhcp.settings.relay_any_link"), "{text}");
    }
    assert_eq!(trusted_relays(&hardened).await, None);
    hardened
        .service
        .update_settings(
            &cx(),
            set(&["192.0.2.1/32=198.51.100.0/24", "fe80::/10=::/0"]),
            None,
        )
        .await
        .expect("bound relays, and the link-local prefix of lightweight relays");
    // A relay the store holds for every link (an entry from before links existed, or from
    // before the switch to Hardened) can be saved again unchanged beside a change; a second
    // relay for every link is still refused.
    switched.store(true, std::sync::atomic::Ordering::Relaxed);
    home.service
        .update_settings(
            &cx(),
            set(&["192.0.2.1/32=0.0.0.0/0", "192.0.2.2/32=198.51.100.0/24"]),
            None,
        )
        .await
        .expect("the stored relay for every link is kept");
    let error = home
        .service
        .update_settings(
            &cx(),
            set(&["192.0.2.1/32=0.0.0.0/0", "192.0.2.3/32=0.0.0.0/0"]),
            None,
        )
        .await
        .expect_err("a second one is new");
    assert!(
        format!("{error:?}").contains("relay 192.0.2.3/32"),
        "{error:?}"
    );
    home.service
        .update_settings(&cx(), set(&["192.0.2.1/32=198.51.100.0/24"]), None)
        .await
        .expect("bound at last");
    let error = home
        .service
        .update_settings(&cx(), set(&["192.0.2.1/32=0.0.0.0/0"]), None)
        .await
        .expect_err("once bound, every link is new again");
    assert!(
        format!("{error:?}").contains("dhcp.settings.relay_any_link"),
        "{error:?}"
    );
}

// --- The takeover guards of a scope write (rows H1-H11 of the takeover start contract) ---
//
// | Row | Given | Action | Expected |
// |---|---|---|---|
// | H1 | an open job (queued, waiting, rolling back) of kind takeover or revert on the prefix | `scope_held` | `job`; `open_job_on` names it |
// | H1 | the same job final, or of another kind, or on another prefix | `scope_held` | none |
// | H2 | no open job; governing row silencing / reverted / done / rolled back / none | `scope_held` | `silencing` / `reverted` / none / none / none |
// | H3 | done, then reverted (row A); a later row B silencing, then rolled back | `scope_held` | `reverted` (row B ignored) |
// | H3 | a rolled-back row beside a newer row of the same scope | `governing_row` | the newer row |
// | H3b | reverted at the lower revision, done at the higher with an earlier `at` | `scope_held` | none: the higher revision governs |
// | H4-H8 | held by a job (either kind) or a silencing row | every guarded write | 409 `migrate.takeover.running`, `reason`, `scope`; store revision unchanged |
// | H4-H8 | not held; held, then the job final and its row done | the same writes | accepted |
// | H4 | a job lands between the write's read and its commit, with a change that makes it stale | `update_scope` | the retry plans in a new view and is refused |
// | H9 | reverted | `update_scope` setting `enabled` or `authoritative` true | 409 |
// | H9b | reverted | `update_scope` setting neither true; H5-H8 writes | accepted |
// | H10 | held (job, silencing, reverted) on a prefix without a scope | `create_scope`, enabled or not | 409 |
// | H11 | held (job, silencing, reverted) | `delete_scope` | 409 |
//
// Job records and takeover rows are written directly: tenko-dhcp cannot build a takeover
// job's spec (`job::spec` lives in tenko-migrate, whose own test covers that form).
mod takeover_guards {
    use std::{
        sync::{Arc, Mutex, PoisonError},
        time::Duration,
    };

    use ipnet::IpNet;
    use tenko_core::{
        JobId, MessageKey, MirrorId, ObjectRef, PrefixId, Revision, TakeoverId, UserId,
        dhcp::{
            Condition, ExclusionId, Join, LeaseTimes, Match, OptionData, OptionOwner, OptionSpace,
            PolicyAction, PolicyId, Term, tables::SCOPES,
        },
        migrate::{
            Takeover, TakeoverCounts, TakeoverState,
            codes::TAKEOVER_RUNNING,
            jobs::{HOLDING, RESTORE, REVERT, TAKEOVER},
            tables::TAKEOVERS,
        },
    };
    use tenko_jobs::{
        Job, JobKind, JobSpec, JobState,
        tables::{BY_STATE, BY_TARGET, JOBS},
    };
    use tenko_store::{
        ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
        ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
    };

    use super::{
        super::{
            ConfigError, ConfigService,
            classes::{NewPolicy, PolicyChange},
            governing_row, open_job_on,
            options::OptionInput,
            pools::PoolChange,
            scope_held,
            scopes::{NewScope, ScopeChange},
            testkit::{cx, ip, principal, stamp, store},
        },
        World, new_scope, world,
    };
    use tenko_ipam::{
        Applied, IpamCommand, IpamError, IpamService, PlanOptions,
        command::{PrefixInput, PrefixPatch, UpdatePrefix, VrfInput},
        tables::{PREFIX_CIDRS, PREFIXES},
    };

    const CIDR: &str = "192.0.2.0/24";
    const OTHER: &str = "198.51.100.0/24";

    fn cidr() -> IpNet {
        CIDR.parse().expect("cidr")
    }

    fn job_record(id: JobId, kind: &'static str, targets: Vec<ObjectRef>, state: JobState) -> Job {
        Job {
            id,
            spec: JobSpec {
                kind: JobKind::from_static(kind),
                title: MessageKey::from_static("jobs.test.title"),
                targets,
                steps: Vec::new(),
                timeout: Duration::from_secs(3_600),
                group: None,
                group_limit: None,
                idempotency: None,
                node: None,
            },
            state,
            steps: Vec::new(),
            created: stamp(),
            started: None,
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        }
    }

    /// Stages a job record as a submission and its transitions leave it: the record, its
    /// state row and its target rows.
    fn stage_job(batch: &mut WriteBatch, job: &Job) {
        batch.put_typed(&JOBS, &job.id, job).expect("job");
        batch
            .put_typed(&BY_STATE, &(job.state, job.id), &())
            .expect("state");
        for target in &job.spec.targets {
            batch
                .put_typed(&BY_TARGET, &(*target, job.id), &())
                .expect("target");
        }
    }

    /// A job record of `kind` targeting `targets`, in `state`.
    async fn put_job(
        store: &Arc<dyn Store>,
        kind: &'static str,
        targets: Vec<ObjectRef>,
        state: JobState,
    ) -> JobId {
        let id = JobId::generate();
        let mut batch = WriteBatch::new(principal(), stamp().at);
        stage_job(&mut batch, &job_record(id, kind, targets, state));
        store.propose(batch).await.expect("the job");
        id
    }

    /// Moves the job `id` to `state`, as a transition does.
    async fn set_job(store: &Arc<dyn Store>, id: JobId, state: JobState) {
        let view = view(store).await;
        let (mut job, _) = view.get_typed(&JOBS, &id).expect("read").expect("the job");
        let mut batch = WriteBatch::new(principal(), stamp().at);
        batch.delete_typed(&BY_STATE, &(job.state, id));
        job.state = state;
        batch.put_typed(&JOBS, &id, &job).expect("job");
        batch
            .put_typed(&BY_STATE, &(state, id), &())
            .expect("state");
        store.propose(batch).await.expect("the state");
    }

    /// Writes the takeover row of the job `job` for `scope` in `state`, reached at `at`;
    /// answers its store revision.
    async fn put_row(
        store: &Arc<dyn Store>,
        scope: IpNet,
        job: JobId,
        state: TakeoverState,
        at: &str,
    ) -> Revision {
        let row = Takeover {
            id: TakeoverId::for_job(job),
            mirror: MirrorId::generate(),
            scope,
            sequence: 1,
            state,
            counts: TakeoverCounts::default(),
            partner: None,
            job,
            at: at.parse().expect("time"),
            by: UserId::generate(),
            run: None,
            silencing_at: None,
            restore: std::collections::BTreeMap::new(),
            committed_at: None,
            final_seq: std::collections::BTreeMap::new(),
        };
        let mut batch = WriteBatch::new(principal(), stamp().at);
        batch.put_typed(&TAKEOVERS, &row.id, &row).expect("row");
        store.propose(batch).await.expect("the row").revision
    }

    async fn view(store: &Arc<dyn Store>) -> Arc<dyn ReadView> {
        store.read(ReadConsistency::Local).await.expect("view")
    }

    async fn held(world: &World) -> Option<&'static str> {
        let view = view(&world.store).await;
        scope_held(view.as_ref(), world.prefix, cidr()).expect("scope_held")
    }

    /// The governing row of the scope as (job, state, revision).
    async fn governing(world: &World) -> Option<(JobId, TakeoverState, Revision)> {
        let view = view(&world.store).await;
        let row = governing_row(view.as_ref(), cidr()).expect("governing_row");
        row.map(|(row, revision)| (row.job, row.state, revision))
    }

    fn revision(store: &Arc<dyn Store>) -> Revision {
        store.status().revision
    }

    fn mine(world: &World) -> Vec<ObjectRef> {
        vec![ObjectRef::from(world.prefix)]
    }

    /// What holds the scope in a test.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Hold {
        /// An open (waiting) job of the kind, targeting the prefix and a zone.
        Job(&'static str),
        /// A `Silencing` row whose job is final (the stuck row of the known gaps).
        Silencing,
        /// A `Reverted` row whose job succeeded.
        Reverted,
    }

    impl Hold {
        /// The holds every write of rows H4-H8 refuses.
        const GUARDED: [Self; 4] = [
            Self::Job(TAKEOVER),
            Self::Job(REVERT),
            Self::Job(RESTORE),
            Self::Silencing,
        ];
        const EVERY: [Self; 5] = [
            Self::Job(TAKEOVER),
            Self::Job(REVERT),
            Self::Job(RESTORE),
            Self::Silencing,
            Self::Reverted,
        ];

        fn reason(self) -> &'static str {
            match self {
                Self::Job(_) => "job",
                Self::Silencing => "silencing",
                Self::Reverted => "reverted",
            }
        }

        /// Holds the scope of `world`; answers the hold's job.
        async fn apply(self, world: &World) -> JobId {
            let targets = vec![
                ObjectRef::from(world.prefix),
                ObjectRef::from(tenko_core::dns::ZoneId::generate()),
            ];
            let at = "2026-12-01T12:00:00Z";
            let (state, row) = match self {
                Self::Job(kind) => {
                    return put_job(&world.store, kind, targets, JobState::Waiting).await;
                }
                Self::Silencing => (JobState::Failed, TakeoverState::Silencing),
                Self::Reverted => (JobState::Succeeded, TakeoverState::Reverted),
            };
            let job = put_job(&world.store, TAKEOVER, targets, state).await;
            put_row(&world.store, cidr(), job, row, at).await;
            job
        }

        /// Ends the hold as a committed takeover leaves it: the job succeeded and its row
        /// `Done`.
        async fn release(self, world: &World, job: JobId) {
            set_job(&world.store, job, JobState::Succeeded).await;
            let at = "2026-12-01T12:10:00Z";
            put_row(&world.store, cidr(), job, TakeoverState::Done, at).await;
        }
    }

    /// The refusal of a held scope: 409 `migrate.takeover.running` with the reason and the
    /// scope's network.
    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(result: Result<T, ConfigError>, hold: Hold, what: &str) {
        let error = result.expect_err(what);
        let coded = error.coded();
        assert_eq!(
            (coded.code.as_ref(), coded.status),
            (TAKEOVER_RUNNING, 409),
            "{what} under {hold:?}: {error:?}"
        );
        assert_eq!(
            coded.params.get("reason").map(String::as_str),
            Some(hold.reason()),
            "{what} under {hold:?}"
        );
        assert_eq!(
            coded.params.get("scope").map(String::as_str),
            Some(CIDR),
            "{what} under {hold:?}"
        );
    }

    #[track_caller]
    fn accepted(result: Result<(), ConfigError>, what: &str) {
        if let Err(error) = result {
            panic!("{what} refused: {error:?}");
        }
    }

    fn policy(name: &str, scope: Option<PrefixId>) -> NewPolicy {
        NewPolicy {
            name: name.to_owned(),
            scope,
            order: None,
            enabled: None,
            condition: Condition {
                join: Join::And,
                terms: vec![Term::Match(Match::Architecture { code: 7 })],
            },
            action: PolicyAction::default(),
            description: None,
        }
    }

    fn option(code: u16) -> OptionInput {
        OptionInput {
            space: OptionSpace::dhcp4(),
            code,
            data: None,
            typed: Some(OptionData::Ipv4 {
                values: vec![std::net::Ipv4Addr::new(192, 0, 2, 1)],
            }),
        }
    }

    fn described(text: &str) -> ScopeChange {
        ScopeChange {
            description: Some(text.to_owned()),
            ..ScopeChange::default()
        }
    }

    /// A world whose scope has an exclusion, pool settings, a policy and option sets of the
    /// scope, of the pool and of the policy: something for every guarded write to change or
    /// delete.
    struct Scoped {
        world: World,
        exclusion: ExclusionId,
        policy: PolicyId,
    }

    async fn scoped() -> Scoped {
        scoped_in(world().await).await
    }

    /// [`scoped`] on the store of `world`.
    async fn scoped_in(world: World) -> Scoped {
        let service = &world.service;
        service
            .create_scope(&cx(), new_scope(world.prefix), true)
            .await
            .expect("scope");
        let (exclusion, _) = service
            .create_exclusion(
                &cx(),
                world.prefix,
                ip("192.0.2.120"),
                ip("192.0.2.129"),
                None,
            )
            .await
            .expect("exclusion");
        let pool = PoolChange {
            classes: Vec::new(),
            lease: Some(LeaseTimes::fixed(600)),
        };
        service
            .set_pool(&cx(), world.pool, pool, None)
            .await
            .expect("pool");
        let (policy, _) = service
            .create_policy(&cx(), policy("uefi", Some(world.prefix)))
            .await
            .expect("policy");
        for owner in [
            OptionOwner::Scope(world.prefix),
            OptionOwner::Pool(world.pool),
            OptionOwner::Policy(policy.id),
        ] {
            service
                .set_option_set(&cx(), owner, vec![option(3)], None, true)
                .await
                .expect("options");
        }
        Scoped {
            world,
            exclusion: exclusion.id,
            policy: policy.id,
        }
    }

    /// Every write of rows H4-H8 on the scope of `s` (an `update_scope` that sets neither
    /// `enabled` nor `authoritative` true), each answered as `check` says. The deletions run
    /// last, so that each write before them finds its object.
    async fn every_guarded_write(s: &Scoped, check: impl Fn(Result<(), ConfigError>, &str)) {
        let service = &s.world.service;
        let (prefix, pool) = (s.world.prefix, s.world.pool);
        for (what, change) in [
            ("update_scope description", described("changed")),
            (
                "update_scope lease",
                ScopeChange {
                    lease: Some(LeaseTimes::fixed(1_200)),
                    ..ScopeChange::default()
                },
            ),
            (
                "update_scope enabled false",
                ScopeChange {
                    enabled: Some(false),
                    ..ScopeChange::default()
                },
            ),
        ] {
            let result = service
                .update_scope(&cx(), prefix, change, None, true)
                .await;
            check(result.map(|_| ()), what);
        }
        let result = service
            .create_exclusion(&cx(), prefix, ip("192.0.2.140"), ip("192.0.2.149"), None)
            .await;
        check(result.map(|_| ()), "create_exclusion");
        let change = PoolChange {
            classes: Vec::new(),
            lease: Some(LeaseTimes::fixed(900)),
        };
        let result = service.set_pool(&cx(), pool, change, None).await;
        check(result.map(|_| ()), "set_pool");
        for (what, owner) in [
            ("set_option_set scope", OptionOwner::Scope(prefix)),
            ("set_option_set pool", OptionOwner::Pool(pool)),
        ] {
            let inputs = vec![option(3), option(6)];
            let result = service
                .set_option_set(&cx(), owner, inputs, None, true)
                .await;
            check(result.map(|_| ()), what);
        }
        let result = service
            .create_policy(&cx(), policy("pxe", Some(prefix)))
            .await;
        check(result.map(|_| ()), "create_policy");
        let change = PolicyChange {
            description: Some("changed".to_owned()),
            ..PolicyChange::default()
        };
        let result = service.update_policy(&cx(), s.policy, change, None).await;
        check(result.map(|_| ()), "update_policy");
        let result = service
            .delete_exclusion(&cx(), prefix, s.exclusion, None)
            .await;
        check(result.map(|_| ()), "delete_exclusion");
        for (what, owner) in [
            ("delete_option_set scope", OptionOwner::Scope(prefix)),
            ("delete_option_set pool", OptionOwner::Pool(pool)),
        ] {
            let result = service.delete_option_set(&cx(), owner, None, true).await;
            check(result.map(|_| ()), what);
        }
        let result = service.delete_pool(&cx(), pool, None).await;
        check(result.map(|_| ()), "delete_pool");
        let result = service.delete_policy(&cx(), s.policy, None).await;
        check(result.map(|_| ()), "delete_policy");
    }

    // --- H1: the open job ---

    #[tokio::test]
    async fn an_open_takeover_revert_or_restore_job_on_the_prefix_holds_the_scope_as_job() {
        for kind in HOLDING {
            for state in [JobState::Queued, JobState::Waiting, JobState::RollingBack] {
                let world = world().await;
                // A revert job stores no parameters: matched by kind and targets only.
                let targets = vec![
                    ObjectRef::from(world.prefix),
                    ObjectRef::from(tenko_core::dns::ZoneId::generate()),
                ];
                let job = put_job(&world.store, kind, targets, state).await;
                assert_eq!(held(&world).await, Some("job"), "{kind} {state:?}");
                let view = view(&world.store).await;
                let found = open_job_on(view.as_ref(), world.prefix).expect("read");
                assert_eq!(found, Some(job), "{kind} {state:?}");
            }
        }
    }

    /// Regression guard, green on the inert shape: a final job, a job of another kind and a
    /// job on another prefix hold nothing.
    #[tokio::test]
    async fn a_final_job_another_kind_or_another_prefix_does_not_hold_the_scope() {
        let world = world().await;
        for state in [
            JobState::Succeeded,
            JobState::Failed,
            JobState::RolledBack,
            JobState::Canceled,
        ] {
            put_job(&world.store, TAKEOVER, mine(&world), state).await;
            put_job(&world.store, REVERT, mine(&world), state).await;
        }
        put_job(&world.store, "dhcp.edit", mine(&world), JobState::Waiting).await;
        let elsewhere = vec![ObjectRef::from(PrefixId::generate())];
        put_job(&world.store, TAKEOVER, elsewhere, JobState::Waiting).await;
        assert_eq!(held(&world).await, None);
        let view = view(&world.store).await;
        assert_eq!(
            open_job_on(view.as_ref(), world.prefix).expect("read"),
            None
        );
    }

    // --- H2, H3, H3b: the governing row ---

    #[tokio::test]
    async fn without_an_open_job_the_governing_row_decides() {
        for (state, expected) in [
            (TakeoverState::Silencing, Some("silencing")),
            (TakeoverState::Reverted, Some("reverted")),
            (TakeoverState::Done, None),
            (TakeoverState::RolledBack, None),
        ] {
            let world = world().await;
            let job = put_job(&world.store, TAKEOVER, mine(&world), JobState::Succeeded).await;
            let at = "2026-12-01T12:00:00Z";
            let written = put_row(&world.store, cidr(), job, state, at).await;
            assert_eq!(held(&world).await, expected, "{state:?}");
            let row = (state != TakeoverState::RolledBack).then_some((job, state, written));
            assert_eq!(governing(&world).await, row, "{state:?}");
        }
        let world = world().await;
        assert_eq!(held(&world).await, None, "no row");
        assert_eq!(governing(&world).await, None, "no row");
    }

    /// An open job answers `job` before any row: a job waiting beside its own `Silencing`
    /// row.
    #[tokio::test]
    async fn an_open_job_answers_job_before_its_silencing_row() {
        let world = world().await;
        let job = put_job(&world.store, TAKEOVER, mine(&world), JobState::Waiting).await;
        let at = "2026-12-01T12:00:00Z";
        put_row(&world.store, cidr(), job, TakeoverState::Silencing, at).await;
        assert_eq!(held(&world).await, Some("job"));
    }

    /// Rows of another scope never govern this one.
    #[tokio::test]
    async fn a_row_of_another_scope_does_not_govern() {
        let world = world().await;
        let other: IpNet = OTHER.parse().expect("cidr");
        let at = "2026-12-01T12:00:00Z";
        let job = JobId::generate();
        put_row(&world.store, other, job, TakeoverState::Silencing, at).await;
        assert_eq!(governing(&world).await, None);
        assert_eq!(held(&world).await, None);
        let view = view(&world.store).await;
        let found = governing_row(view.as_ref(), other).expect("read");
        assert_eq!(found.map(|(row, _)| row.job), Some(job));
    }

    /// The first read's sequence: window 1 done, its revert turns row A `Reverted`; window 2
    /// notices (row B `Silencing`) and is canceled (row B `RolledBack`). Row B is ignored
    /// and row A governs.
    #[tokio::test]
    async fn a_rolled_back_later_window_leaves_the_revert_governing() {
        let world = world().await;
        let first = put_job(&world.store, TAKEOVER, mine(&world), JobState::Succeeded).await;
        let row = |job, state, at| put_row(&world.store, cidr(), job, state, at);
        row(first, TakeoverState::Done, "2026-12-01T12:00:00Z").await;
        put_job(&world.store, REVERT, mine(&world), JobState::Succeeded).await;
        let a = row(first, TakeoverState::Reverted, "2026-12-01T13:00:00Z").await;
        let second = put_job(&world.store, TAKEOVER, mine(&world), JobState::Waiting).await;
        row(second, TakeoverState::Silencing, "2026-12-01T14:00:00Z").await;
        set_job(&world.store, second, JobState::Canceled).await;
        row(second, TakeoverState::RolledBack, "2026-12-01T14:05:00Z").await;
        assert_eq!(held(&world).await, Some("reverted"));
        let governing = governing(&world).await;
        assert_eq!(governing, Some((first, TakeoverState::Reverted, a)));
    }

    /// A `RolledBack` row beside a newer row of the same scope: the newer row governs, here
    /// with an `at` earlier than the rolled-back row's.
    #[tokio::test]
    async fn a_rolled_back_row_beside_a_newer_row_leaves_the_newer_governing() {
        let world = world().await;
        let old = put_job(&world.store, TAKEOVER, mine(&world), JobState::RolledBack).await;
        let at = "2026-12-01T12:00:00Z";
        put_row(&world.store, cidr(), old, TakeoverState::RolledBack, at).await;
        let new = put_job(&world.store, TAKEOVER, mine(&world), JobState::Failed).await;
        let at = "2026-12-01T11:00:00Z";
        let newer = put_row(&world.store, cidr(), new, TakeoverState::Silencing, at).await;
        assert_eq!(held(&world).await, Some("silencing"));
        let governing = governing(&world).await;
        assert_eq!(governing, Some((new, TakeoverState::Silencing, newer)));
    }

    /// H3b: `Reverted` at the lower revision, a later window's `Done` at the higher revision
    /// with an earlier `at` (the clock stepped back): the higher revision governs.
    #[tokio::test]
    async fn the_highest_revision_governs_never_the_time() {
        let world = world().await;
        let first = put_job(&world.store, TAKEOVER, mine(&world), JobState::Succeeded).await;
        let at = "2026-12-01T13:00:00Z";
        let lower = put_row(&world.store, cidr(), first, TakeoverState::Reverted, at).await;
        let second = put_job(&world.store, TAKEOVER, mine(&world), JobState::Succeeded).await;
        let at = "2026-12-01T09:00:00Z";
        let higher = put_row(&world.store, cidr(), second, TakeoverState::Done, at).await;
        assert!(higher > lower);
        assert_eq!(held(&world).await, None);
        let governing = governing(&world).await;
        assert_eq!(governing, Some((second, TakeoverState::Done, higher)));
    }

    // --- H4-H8: the guarded writes ---

    #[tokio::test]
    async fn every_write_of_a_held_scope_is_refused_and_writes_nothing() {
        for hold in Hold::GUARDED {
            let s = scoped().await;
            hold.apply(&s.world).await;
            let before = revision(&s.world.store);
            every_guarded_write(&s, |result, what| assert_refused(result, hold, what)).await;
            assert_eq!(
                revision(&s.world.store),
                before,
                "{hold:?}: nothing written"
            );
        }
    }

    /// The neighbor: a scope not held, beside rows and jobs of another scope. Regression
    /// guard, green on the inert shape.
    #[tokio::test]
    async fn every_write_of_a_scope_not_held_is_accepted() {
        let s = scoped().await;
        let other: IpNet = OTHER.parse().expect("cidr");
        let elsewhere = vec![ObjectRef::from(PrefixId::generate())];
        let job = put_job(&s.world.store, TAKEOVER, elsewhere, JobState::Waiting).await;
        let at = "2026-12-01T12:00:00Z";
        put_row(&s.world.store, other, job, TakeoverState::Silencing, at).await;
        every_guarded_write(&s, accepted).await;
    }

    /// The neighbor: the same writes once the job is final and its row `Done`. Regression
    /// guard, green on the inert shape.
    #[tokio::test]
    async fn every_write_is_accepted_once_the_job_is_final_and_its_row_done() {
        for hold in Hold::GUARDED {
            let s = scoped().await;
            let job = hold.apply(&s.world).await;
            hold.release(&s.world, job).await;
            assert_eq!(held(&s.world).await, None, "{hold:?}");
            every_guarded_write(&s, accepted).await;
        }
    }

    /// A store that, once armed, lands another write just before its next proposal: the
    /// write a test lands between a writer's read and its commit. It keeps every batch
    /// proposed through it, the landed ones left out.
    #[derive(Default)]
    struct Between {
        inner: MemStore,
        next: Mutex<Option<WriteBatch>>,
        proposed: Mutex<Vec<WriteBatch>>,
    }

    impl Between {
        fn arm(&self, batch: WriteBatch) {
            *self.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(batch);
        }

        /// The batches proposed through the store since the last call.
        fn take_proposed(&self) -> Vec<WriteBatch> {
            std::mem::take(&mut self.proposed.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    #[async_trait::async_trait]
    impl Store for Between {
        async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
            let other = self
                .next
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(other) = other {
                self.inner.propose(other).await.expect("the other write");
            }
            (self.proposed.lock().unwrap_or_else(PoisonError::into_inner)).push(batch.clone());
            self.inner.propose(batch).await
        }

        async fn read(
            &self,
            consistency: ReadConsistency,
        ) -> Result<Arc<dyn ReadView>, StoreError> {
            self.inner.read(consistency).await
        }

        fn watch(
            &self,
            from: Option<Revision>,
            filter: WatchFilter,
        ) -> Result<ChangeStream, StoreError> {
            self.inner.watch(from, filter)
        }

        fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
            self.inner.register_index(index)
        }

        fn status(&self) -> StoreStatus {
            self.inner.status()
        }

        fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
            self.inner.leadership()
        }
    }

    /// "In the writer's own view": a job of the scope lands between the write's read and its
    /// commit together with a rewrite of the scope row, so the write is stale and plans
    /// again; the new plan reads the job and refuses, and the scope stays as it was.
    #[tokio::test]
    async fn a_job_landing_before_a_stale_write_refuses_its_retry() {
        let (world, between) = between_world().await;
        world
            .service
            .create_scope(&cx(), new_scope(world.prefix), true)
            .await
            .expect("scope");
        let read = view(&world.store).await;
        let (scope, _) = read
            .get_typed(&SCOPES, &world.prefix)
            .expect("read")
            .expect("the scope");
        drop(read);
        between.arm(start_batch(&world).await);
        let raced = world
            .service
            .update_scope(&cx(), world.prefix, described("raced"), None, true)
            .await;
        assert_refused(raced, Hold::Job(TAKEOVER), "update_scope raced by a job");
        let read = view(&world.store).await;
        let (after, _) = read
            .get_typed(&SCOPES, &world.prefix)
            .expect("read")
            .expect("the scope");
        assert_eq!(after, scope, "the scope is unchanged");
    }

    /// The world's IPAM rows copied into a store that lands an armed write before its next
    /// proposal, with a configuration service over it.
    async fn between_world() -> (World, Arc<Between>) {
        let base = world().await;
        let between = Arc::new(Between::default());
        // The world's IPAM rows, copied into the wrapped store.
        let source = view(&base.store).await;
        let mut copy = WriteBatch::new(principal(), stamp().at);
        for table in [
            tenko_ipam::tables::PREFIXES.name(),
            tenko_ipam::tables::RANGES.name(),
            tenko_ipam::tables::PREFIX_RANGES.name(),
            tenko_ipam::tables::TENANT_NAMES.name(),
            tenko_ipam::tables::VRF_NAMES.name(),
        ] {
            for (key, value) in source
                .scan(table, KeyRange::all(), usize::MAX, false)
                .expect("read")
            {
                copy.put(table.clone(), key, value.value);
            }
        }
        between.propose(copy).await.expect("copied");
        let store: Arc<dyn Store> = between.clone();
        let world = World {
            service: ConfigService::with_direct_jobs(Arc::clone(&store)),
            store,
            prefix: base.prefix,
            pool: base.pool,
            reserved_interface: base.reserved_interface,
        };
        (world, between)
    }

    /// What a takeover start commits for the world's scope: its queued job and the scope
    /// row written again unchanged.
    async fn start_batch(world: &World) -> WriteBatch {
        let mut batch = scope_write(world).await;
        let job = job_record(JobId::generate(), TAKEOVER, mine(world), JobState::Queued);
        stage_job(&mut batch, &job);
        batch
    }

    /// A write of the world's scope row alone, unchanged: what a person's scope write does
    /// to the row that the writes below expect.
    async fn scope_write(world: &World) -> WriteBatch {
        let read = view(&world.store).await;
        let (scope, _) = (read.get_typed(&SCOPES, &world.prefix))
            .expect("read")
            .expect("the scope");
        let mut batch = WriteBatch::new(principal(), stamp().at);
        (batch.put_typed(&SCOPES, &world.prefix, &scope)).expect("scope");
        batch
    }

    /// The pool settings, option sets and policies as stored.
    async fn config_rows(
        store: &Arc<dyn Store>,
    ) -> Vec<(tenko_store::TableName, bytes::Bytes, bytes::Bytes)> {
        use tenko_core::dhcp::tables::{OPTION_SETS, POLICIES, POOLS};
        let read = view(store).await;
        let mut rows = Vec::new();
        for table in [POOLS.name(), OPTION_SETS.name(), POLICIES.name()] {
            let found = read.scan(table, KeyRange::all(), usize::MAX, false);
            for (key, value) in found.expect("read") {
                rows.push((table.clone(), key, value.value));
            }
        }
        rows
    }

    /// Whether `batch` expects a version of the scope row of `prefix`.
    fn expects_scope(batch: &WriteBatch, prefix: PrefixId) -> bool {
        let key = SCOPES.key(&prefix);
        batch.preconditions.iter().any(|precondition| {
            matches!(precondition, tenko_store::Precondition::Version { table, key: found, .. }
                if table == SCOPES.name() && found[..] == key[..])
        })
    }

    /// A scoped world (see [`scoped`]) on a store that lands an armed write.
    async fn raced_scoped() -> (Scoped, Arc<Between>) {
        let (world, between) = between_world().await;
        let scoped = scoped_in(world).await;
        between.take_proposed();
        (scoped, between)
    }

    /// The writes of a scope's objects that judged the hold in one view and committed in a
    /// batch that did not expect the scope row.
    #[derive(Debug, Clone, Copy)]
    enum Write {
        DeletePool,
        SetPoolOptions,
        DeleteScopeOptions,
        DeletePoolOptions,
        DeletePolicy,
        SetPolicyOptions,
        DeletePolicyOptions,
    }

    impl Write {
        /// Every write, in an order in which each finds its object.
        const EVERY: [Self; 7] = [
            Self::DeletePool,
            Self::SetPoolOptions,
            Self::DeleteScopeOptions,
            Self::DeletePoolOptions,
            Self::SetPolicyOptions,
            Self::DeletePolicyOptions,
            Self::DeletePolicy,
        ];

        /// The option set the write changes, if it writes one.
        fn owner(self, s: &Scoped) -> Option<OptionOwner> {
            match self {
                Self::SetPoolOptions | Self::DeletePoolOptions => {
                    Some(OptionOwner::Pool(s.world.pool))
                }
                Self::DeleteScopeOptions => Some(OptionOwner::Scope(s.world.prefix)),
                Self::SetPolicyOptions | Self::DeletePolicyOptions => {
                    Some(OptionOwner::Policy(s.policy))
                }
                Self::DeletePool | Self::DeletePolicy => None,
            }
        }

        /// The revision of the row the write names in its `If-Match`.
        async fn own(self, s: &Scoped) -> Revision {
            use tenko_core::dhcp::tables::{OPTION_SETS, POLICIES, POOLS};
            let read = view(&s.world.store).await;
            let found = match (self, self.owner(s)) {
                (_, Some(owner)) => read
                    .get_typed(&OPTION_SETS, &owner)
                    .expect("read")
                    .map(|(_, at)| at),
                (Self::DeletePool, None) => read
                    .get_typed(&POOLS, &s.world.pool)
                    .expect("read")
                    .map(|(_, at)| at),
                _ => read
                    .get_typed(&POLICIES, &s.policy)
                    .expect("read")
                    .map(|(_, at)| at),
            };
            found.expect("the write's own row")
        }

        async fn run(self, s: &Scoped, expect: Option<Revision>) -> Result<(), ConfigError> {
            let service = &s.world.service;
            let options = vec![option(3), option(6)];
            match (self, self.owner(s)) {
                (Self::DeletePool, _) => service
                    .delete_pool(&cx(), s.world.pool, expect)
                    .await
                    .map(|_| ()),
                (Self::DeletePolicy, _) => service
                    .delete_policy(&cx(), s.policy, expect)
                    .await
                    .map(|_| ()),
                (Self::SetPoolOptions | Self::SetPolicyOptions, Some(owner)) => service
                    .set_option_set(&cx(), owner, options, expect, true)
                    .await
                    .map(|_| ()),
                (_, Some(owner)) => service
                    .delete_option_set(&cx(), owner, expect, true)
                    .await
                    .map(|_| ()),
                (_, None) => unreachable!("every option write has an owner"),
            }
        }
    }

    /// Each of `writes`, on a fresh scoped world, planned before a takeover start that
    /// commits before the write does: the write is stale, plans again, is refused as a held
    /// scope's write is (the open job), and leaves the pool settings, option sets and
    /// policies as they were.
    async fn refused_after_a_start(writes: &[Write]) {
        for write in writes {
            let (s, between) = raced_scoped().await;
            let before = config_rows(&s.world.store).await;
            between.arm(start_batch(&s.world).await);
            let what = format!("{write:?}");
            assert_refused(write.run(&s, None).await, Hold::Job(TAKEOVER), &what);
            assert_eq!(
                config_rows(&s.world.store).await,
                before,
                "{what}: nothing changed"
            );
            assert_eq!(
                between.take_proposed().len(),
                1,
                "{what}: one stale proposal"
            );
        }
    }

    #[tokio::test]
    async fn a_pool_deletion_planned_before_a_start_is_refused_after_it() {
        refused_after_a_start(&[Write::DeletePool]).await;
    }

    #[tokio::test]
    async fn a_pool_option_set_planned_before_a_start_is_refused_after_it() {
        refused_after_a_start(&[Write::SetPoolOptions]).await;
    }

    #[tokio::test]
    async fn clearing_scope_or_pool_options_planned_before_a_start_is_refused_after_it() {
        refused_after_a_start(&[Write::DeleteScopeOptions, Write::DeletePoolOptions]).await;
    }

    #[tokio::test]
    async fn a_scope_policy_deletion_planned_before_a_start_is_refused_after_it() {
        refused_after_a_start(&[Write::DeletePolicy]).await;
    }

    #[tokio::test]
    async fn a_scope_policy_option_set_planned_before_a_start_is_refused_after_it() {
        refused_after_a_start(&[Write::SetPolicyOptions, Write::DeletePolicyOptions]).await;
    }

    /// The option set of a policy of a held scope is held as the policy is: set and cleared,
    /// both refused, and nothing written.
    #[tokio::test]
    async fn a_held_scope_keeps_the_option_set_of_its_policy() {
        for hold in Hold::GUARDED {
            let s = scoped().await;
            hold.apply(&s.world).await;
            let before = revision(&s.world.store);
            for write in [Write::SetPolicyOptions, Write::DeletePolicyOptions] {
                let what = format!("{write:?}");
                assert_refused(write.run(&s, None).await, hold, &what);
            }
            assert_eq!(
                revision(&s.world.store),
                before,
                "{hold:?}: nothing written"
            );
        }
    }

    /// Without any takeover each write is accepted and does what it did, and its batch
    /// expects the scope's row.
    #[tokio::test]
    async fn without_a_takeover_each_write_is_accepted_and_expects_the_scope_row() {
        let (s, between) = raced_scoped().await;
        for write in Write::EVERY {
            write
                .run(&s, None)
                .await
                .unwrap_or_else(|error| panic!("{write:?}: {error:?}"));
        }
        let proposed = between.take_proposed();
        assert_eq!(proposed.len(), Write::EVERY.len(), "one batch each");
        for batch in &proposed {
            assert!(expects_scope(batch, s.world.prefix), "{batch:?}");
        }
        assert_eq!(
            config_rows(&s.world.store).await,
            Vec::new(),
            "everything removed"
        );
    }

    /// A person's write of the scope row, no takeover anywhere, lands between a write's plan
    /// and its commit: the write is stale, plans again and is written.
    #[tokio::test]
    async fn a_scope_row_write_between_plan_and_commit_makes_a_write_plan_again() {
        for write in Write::EVERY {
            let (s, between) = raced_scoped().await;
            let before = config_rows(&s.world.store).await;
            between.arm(scope_write(&s.world).await);
            write
                .run(&s, None)
                .await
                .unwrap_or_else(|error| panic!("{write:?}: {error:?}"));
            assert_eq!(
                between.take_proposed().len(),
                2,
                "{write:?}: stale, then written"
            );
            assert_ne!(
                config_rows(&s.world.store).await,
                before,
                "{write:?}: written"
            );
        }
    }

    /// An `If-Match` that names the write's own row, which the start does not change: the
    /// write overtaken by a start is refused with 409, not 412.
    #[tokio::test]
    async fn an_if_match_on_the_own_row_gets_the_hold_refusal_after_a_start() {
        for write in Write::EVERY {
            let (s, between) = raced_scoped().await;
            let own = write.own(&s).await;
            between.arm(start_batch(&s.world).await);
            let what = format!("{write:?} with If-Match");
            assert_refused(write.run(&s, Some(own)).await, Hold::Job(TAKEOVER), &what);
        }
    }

    /// Option sets above the scope and of a policy of no scope are not held: written beside
    /// a held scope, without a read of the scope row in their batches.
    #[tokio::test]
    async fn option_sets_above_the_scope_are_written_beside_a_held_scope() {
        let (s, between) = raced_scoped().await;
        Hold::Job(TAKEOVER).apply(&s.world).await;
        let service = &s.world.service;
        let (global, _) = (service.create_policy(&cx(), policy("global", None)).await)
            .expect("a policy of no scope");
        for owner in [OptionOwner::Server, OptionOwner::Policy(global.id)] {
            (service
                .set_option_set(&cx(), owner, vec![option(3)], None, true)
                .await)
                .unwrap_or_else(|error| panic!("set {owner:?}: {error:?}"));
            (service.delete_option_set(&cx(), owner, None, true).await)
                .unwrap_or_else(|error| panic!("clear {owner:?}: {error:?}"));
        }
        let proposed = between.take_proposed();
        assert_eq!(
            proposed.len(),
            6,
            "the hold's job, the policy, two writes each"
        );
        for batch in &proposed {
            assert!(!expects_scope(batch, s.world.prefix), "{batch:?}");
        }
    }

    // --- H9, H9b: a reverted scope ---

    #[tokio::test]
    async fn a_reverted_scope_is_not_switched_on_again() {
        for change in [
            ScopeChange {
                enabled: Some(true),
                ..ScopeChange::default()
            },
            ScopeChange {
                authoritative: Some(true),
                ..ScopeChange::default()
            },
            ScopeChange {
                enabled: Some(true),
                description: Some("both".to_owned()),
                ..ScopeChange::default()
            },
        ] {
            let s = scoped().await;
            let off = ScopeChange {
                enabled: Some(false),
                authoritative: Some(false),
                ..ScopeChange::default()
            };
            s.world
                .service
                .update_scope(&cx(), s.world.prefix, off, None, true)
                .await
                .expect("switched off, as a revert leaves it");
            Hold::Reverted.apply(&s.world).await;
            let before = revision(&s.world.store);
            let what = format!("{change:?}");
            let result = s
                .world
                .service
                .update_scope(&cx(), s.world.prefix, change, None, true)
                .await;
            assert_refused(result, Hold::Reverted, &what);
            assert_eq!(revision(&s.world.store), before, "nothing written");
        }
    }

    #[tokio::test]
    async fn a_reverted_scope_takes_every_other_write() {
        let s = scoped().await;
        Hold::Reverted.apply(&s.world).await;
        assert_eq!(held(&s.world).await, Some("reverted"));
        every_guarded_write(&s, accepted).await;
        let change = ScopeChange {
            authoritative: Some(false),
            description: Some("off".to_owned()),
            ..ScopeChange::default()
        };
        s.world
            .service
            .update_scope(&cx(), s.world.prefix, change, None, true)
            .await
            .expect("neither set true");
    }

    // --- H10, H11: creation and deletion ---

    #[tokio::test]
    async fn a_held_prefix_gets_no_new_scope() {
        for hold in Hold::EVERY {
            for enabled in [None, Some(false), Some(true)] {
                let world = world().await;
                hold.apply(&world).await;
                let before = revision(&world.store);
                let new = NewScope {
                    enabled,
                    ..new_scope(world.prefix)
                };
                let result = world.service.create_scope(&cx(), new, true).await;
                assert_refused(result, hold, &format!("create_scope enabled {enabled:?}"));
                assert_eq!(revision(&world.store), before, "{hold:?}: nothing written");
            }
        }
    }

    /// The neighbor of H10. Regression guard, green on the inert shape.
    #[tokio::test]
    async fn a_prefix_gets_a_scope_when_not_held_or_once_released() {
        let world = world().await;
        world
            .service
            .create_scope(&cx(), new_scope(world.prefix), true)
            .await
            .expect("not held");
        for hold in Hold::GUARDED {
            let world = super::world().await;
            let job = hold.apply(&world).await;
            hold.release(&world, job).await;
            let result = world
                .service
                .create_scope(&cx(), new_scope(world.prefix), true)
                .await;
            accepted(result.map(|_| ()), &format!("{hold:?} released"));
        }
    }

    #[tokio::test]
    async fn a_held_scope_is_not_deleted() {
        for hold in Hold::EVERY {
            let s = scoped().await;
            hold.apply(&s.world).await;
            let before = revision(&s.world.store);
            let result = s
                .world
                .service
                .delete_scope(&cx(), s.world.prefix, None)
                .await;
            assert_refused(result, hold, "delete_scope");
            assert_eq!(
                revision(&s.world.store),
                before,
                "{hold:?}: nothing written"
            );
        }
    }

    /// The neighbor of H11. Regression guard, green on the inert shape.
    #[tokio::test]
    async fn a_scope_is_deleted_when_not_held_or_once_released() {
        let s = scoped().await;
        let result = s
            .world
            .service
            .delete_scope(&cx(), s.world.prefix, None)
            .await;
        accepted(result.map(|_| ()), "not held");
        for hold in Hold::GUARDED {
            let s = scoped().await;
            let job = hold.apply(&s.world).await;
            hold.release(&s.world, job).await;
            let result = s
                .world
                .service
                .delete_scope(&cx(), s.world.prefix, None)
                .await;
            accepted(result.map(|_| ()), &format!("{hold:?} released"));
        }
    }

    // --- H15-H16b: IPAM changes the network of a prefix ---

    /// IPAM and the configuration service on one store, with the prefix of `CIDR` that IPAM
    /// created. It holds no range or address, so that IPAM can move it anywhere; the world's
    /// pool and interface are ids of nothing.
    struct Renumbering {
        world: World,
        ipam: Arc<IpamService>,
    }

    fn other() -> IpNet {
        OTHER.parse().expect("cidr")
    }

    /// The prefix of `CIDR` on `store`, in the default VRF or, with `own_vrf`, in a VRF of
    /// its own; with its DHCP scope when `scoped`.
    async fn renumbering_on(store: Arc<dyn Store>, own_vrf: bool, scoped: bool) -> Renumbering {
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("IPAM");
        let vrf = own_vrf.then(tenko_core::VrfId::generate);
        if let Some(id) = vrf {
            let input = VrfInput {
                id: Some(id),
                tenant: None,
                name: "lab".to_owned(),
                rd: None,
                tags: std::collections::BTreeSet::new(),
                custom: std::collections::BTreeMap::new(),
                description: None,
            };
            let commands = [IpamCommand::CreateVrf(input)];
            (ipam
                .execute(&commands, &cx(), &PlanOptions::default())
                .await)
                .expect("the VRF");
        }
        let prefix = PrefixId::generate();
        let input = PrefixInput {
            id: Some(prefix),
            vrf,
            cidr: cidr(),
            role: None,
            status: None,
            vlan: None,
            site: None,
            alarm: None,
            alloc: None,
            dns_reverse: None,
            tags: std::collections::BTreeSet::new(),
            custom: std::collections::BTreeMap::new(),
            description: None,
        };
        let commands = [IpamCommand::CreatePrefix(input)];
        (ipam
            .execute(&commands, &cx(), &PlanOptions::default())
            .await)
            .expect("the prefix");
        let service = ConfigService::with_direct_jobs(Arc::clone(&store));
        if scoped {
            (service.create_scope(&cx(), new_scope(prefix), true).await).expect("the scope");
        }
        let world = World {
            store,
            service,
            prefix,
            pool: tenko_core::RangeId::generate(),
            reserved_interface: tenko_core::InterfaceId::generate(),
        };
        Renumbering { world, ipam }
    }

    async fn renumbering(own_vrf: bool, scoped: bool) -> Renumbering {
        renumbering_on(store(), own_vrf, scoped).await
    }

    impl Renumbering {
        async fn update(&self, patch: PrefixPatch) -> Result<Applied, IpamError> {
            let update = UpdatePrefix {
                id: self.world.prefix,
                expected: None,
                patch,
            };
            let commands = [IpamCommand::UpdatePrefix(update)];
            self.ipam
                .execute(&commands, &cx(), &PlanOptions::default())
                .await
        }

        /// IPAM moves the prefix from `CIDR` to `OTHER`.
        async fn renumber(&self) -> Result<Applied, IpamError> {
            let patch = PrefixPatch {
                cidr: Some(other()),
                ..PrefixPatch::default()
            };
            self.update(patch).await
        }

        /// The prefix's network and the prefix its index row names at (VRF, network).
        async fn place(&self) -> (IpNet, Option<PrefixId>) {
            let view = view(&self.world.store).await;
            let (row, _) = (view.get_typed(&PREFIXES, &self.world.prefix))
                .expect("read")
                .expect("the prefix");
            let indexed = view.get_typed(&PREFIX_CIDRS, &(row.vrf, row.cidr));
            (row.cidr, indexed.expect("read").map(|(id, _)| id))
        }

        async fn scope(&self) -> Option<(tenko_core::dhcp::Scope, Revision)> {
            let view = view(&self.world.store).await;
            view.get_typed(&SCOPES, &self.world.prefix).expect("read")
        }
    }

    /// The refusal of a renumber of a held scope: 409 `migrate.takeover.running` with the
    /// reason and the old network.
    #[track_caller]
    fn assert_renumber_refused(result: Result<Applied, IpamError>, hold: Hold) {
        let error = result.expect_err("the renumber of a held scope");
        let coded = error.coded();
        assert_eq!(
            (coded.code.as_ref(), coded.status),
            (TAKEOVER_RUNNING, 409),
            "{hold:?}: {error:?}"
        );
        assert_eq!(
            coded.params.get("reason").map(String::as_str),
            Some(hold.reason()),
            "{hold:?}"
        );
        assert_eq!(
            coded.params.get("scope").map(String::as_str),
            Some(CIDR),
            "{hold:?}"
        );
    }

    /// H15: under each hold (an open takeover or revert job, a `Silencing` row, a `Reverted`
    /// row) IPAM does not move the prefix of the scope.
    #[tokio::test]
    async fn a_held_prefix_is_not_renumbered_and_nothing_is_written() {
        for hold in Hold::EVERY {
            let r = renumbering(false, true).await;
            hold.apply(&r.world).await;
            let scope = r.scope().await;
            let before = revision(&r.world.store);
            assert_renumber_refused(r.renumber().await, hold);
            assert_eq!(
                revision(&r.world.store),
                before,
                "{hold:?}: nothing written"
            );
            let place = (cidr(), Some(r.world.prefix));
            assert_eq!(r.place().await, place, "{hold:?}: the prefix stays");
            assert_eq!(r.scope().await, scope, "{hold:?}: the scope stays");
        }
    }

    /// H15b: a change of a held prefix that keeps its network, also one that names the same
    /// network. Regression guard, green before the renumber guard.
    #[tokio::test]
    async fn a_held_prefix_takes_a_change_that_keeps_its_network() {
        for hold in Hold::EVERY {
            let r = renumbering(false, true).await;
            hold.apply(&r.world).await;
            for patch in [
                PrefixPatch {
                    description: Some(Some("changed".to_owned())),
                    ..PrefixPatch::default()
                },
                PrefixPatch {
                    cidr: Some(cidr()),
                    description: Some(Some("the same network".to_owned())),
                    ..PrefixPatch::default()
                },
            ] {
                let what = format!("{hold:?} {patch:?}");
                r.update(patch)
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
            }
            let place = (cidr(), Some(r.world.prefix));
            assert_eq!(r.place().await, place, "{hold:?}");
        }
    }

    /// H16: a renumber of a scope nothing holds is accepted and rewrites the scope row in its
    /// batch, unchanged, so that a window or a person that judged the old revision is refused.
    #[tokio::test]
    async fn a_renumber_gives_the_scope_a_new_revision_and_the_same_content() {
        let r = renumbering(false, true).await;
        let (scope, old) = r.scope().await.expect("the scope");
        r.renumber().await.expect("not held");
        assert_eq!(r.place().await, (other(), Some(r.world.prefix)));
        let (after, new) = r.scope().await.expect("the scope");
        assert_eq!(after, scope, "the content is unchanged");
        assert!(new > old, "a new revision: {new:?} after {old:?}");
        // A window's commit that expects the revision its window judged.
        let mut batch = WriteBatch::new(principal(), stamp().at);
        batch.expect_typed(&SCOPES, &r.world.prefix, Some(old));
        batch
            .put_typed(&SCOPES, &r.world.prefix, &scope)
            .expect("scope");
        let committed = r.world.store.propose(batch).await;
        assert!(
            matches!(committed, Err(StoreError::PreconditionFailed(_))),
            "{committed:?}"
        );
        // A person's write with the old revision in `If-Match`.
        let stale = (r.world.service)
            .update_scope(&cx(), r.world.prefix, described("stale"), Some(old), true)
            .await;
        assert_eq!(stale.expect_err("stale").coded().status, 412);
        assert_eq!(r.scope().await, Some((scope, new)), "nothing written");
    }

    /// H16b: a prefix without a scope gets none. Regression guard, green before the
    /// renumber rewrite.
    #[tokio::test]
    async fn a_renumber_of_a_prefix_without_a_scope_writes_no_scope() {
        let r = renumbering(false, false).await;
        r.renumber().await.expect("renumbered");
        assert_eq!(r.place().await, (other(), Some(r.world.prefix)));
        assert_eq!(r.scope().await, None);
    }

    /// A job lands between IPAM's read and its commit together with a write of the scope row,
    /// so the renumber, which expects the scope's revision (H16), is stale and plans again;
    /// the new plan reads the job and refuses (H15). A job that lands alone changes no row
    /// the renumber expects and does not stop it: the known gap of a person's scope write.
    #[tokio::test]
    async fn a_job_landing_with_a_scope_write_before_a_renumber_refuses_its_retry() {
        let between = Arc::new(Between::default());
        let r = renumbering_on(between.clone(), false, true).await;
        let (scope, _) = r.scope().await.expect("the scope");
        let mut other = WriteBatch::new(principal(), stamp().at);
        other
            .put_typed(&SCOPES, &r.world.prefix, &scope)
            .expect("scope");
        let job = job_record(
            JobId::generate(),
            TAKEOVER,
            mine(&r.world),
            JobState::Queued,
        );
        stage_job(&mut other, &job);
        between.arm(other);
        assert_renumber_refused(r.renumber().await, Hold::Job(TAKEOVER));
        assert_eq!(r.place().await, (cidr(), Some(r.world.prefix)));
    }

    // --- IPAM's writes of a held scope's DHCP pools ---

    fn at(last: u8) -> std::net::IpAddr {
        std::net::Ipv4Addr::new(192, 0, 2, last).into()
    }

    fn create_range(
        prefix: PrefixId,
        id: tenko_core::RangeId,
        role: tenko_core::ipam::RangeRole,
        (first, last): (u8, u8),
    ) -> IpamCommand {
        IpamCommand::CreateRange(tenko_ipam::command::RangeInput {
            id: Some(id),
            prefix,
            first: at(first),
            last: at(last),
            role,
            status: None,
            lease_secs: None,
            delegated_len: None,
            tags: std::collections::BTreeSet::new(),
            custom: std::collections::BTreeMap::new(),
            description: None,
        })
    }

    fn update_range(
        id: tenko_core::RangeId,
        patch: tenko_ipam::command::RangePatch,
    ) -> IpamCommand {
        IpamCommand::UpdateRange(tenko_ipam::command::UpdateRange {
            id,
            expected: None,
            patch,
        })
    }

    fn lease_of(secs: u32) -> tenko_ipam::command::RangePatch {
        tenko_ipam::command::RangePatch {
            lease_secs: Some(Some(secs)),
            ..tenko_ipam::command::RangePatch::default()
        }
    }

    fn role_of(role: tenko_core::ipam::RangeRole) -> tenko_ipam::command::RangePatch {
        tenko_ipam::command::RangePatch {
            role: Some(role),
            ..tenko_ipam::command::RangePatch::default()
        }
    }

    fn delete_range(id: tenko_core::RangeId) -> IpamCommand {
        IpamCommand::Delete {
            object: id.into(),
            expected: None,
            cascade: false,
        }
    }

    fn restore_range(id: tenko_core::RangeId) -> IpamCommand {
        IpamCommand::Restore {
            object: id.into(),
            expected: None,
        }
    }

    impl Renumbering {
        /// IPAM creates a range of `role` over `.first` to `.last` of the network.
        async fn range(
            &self,
            role: tenko_core::ipam::RangeRole,
            span: (u8, u8),
        ) -> tenko_core::RangeId {
            let id = tenko_core::RangeId::generate();
            self.run(&[create_range(self.world.prefix, id, role, span)])
                .await;
            id
        }

        async fn execute(&self, command: IpamCommand) -> Result<Applied, IpamError> {
            (self.ipam)
                .execute(&[command], &cx(), &PlanOptions::default())
                .await
        }

        /// Whether the plan of `command` expects the scope row.
        async fn plan_expects_scope(&self, command: IpamCommand) -> bool {
            let view = view(&self.world.store).await;
            let plan = (self.ipam)
                .plan(view.as_ref(), &cx(), &PlanOptions::default(), &[command])
                .expect("a plan");
            let key = SCOPES.key(&self.world.prefix);
            plan.preconditions.iter().any(|precondition| {
                matches!(precondition, tenko_store::Precondition::Version { table, key: found, .. }
                    if table == SCOPES.name() && found[..] == key[..])
            })
        }

        async fn range_row(
            &self,
            id: tenko_core::RangeId,
        ) -> Option<(tenko_core::ipam::Range, Revision)> {
            let view = view(&self.world.store).await;
            (view.get_typed(&tenko_ipam::tables::RANGES, &id)).expect("read")
        }
    }

    /// IPAM's refusal of a write of a held scope's DHCP pool: 409
    /// `migrate.takeover.running` with the reason and the scope's network, as the renumber's.
    #[track_caller]
    fn assert_pool_refused(result: Result<Applied, IpamError>, hold: Hold, what: &str) {
        let error = result.expect_err(what);
        let coded = error.coded();
        assert_eq!(
            (coded.code.as_ref(), coded.status),
            (TAKEOVER_RUNNING, 409),
            "{what} under {hold:?}: {error:?}"
        );
        assert_eq!(
            coded.params.get("reason").map(String::as_str),
            Some(hold.reason()),
            "{what} under {hold:?}"
        );
        assert_eq!(
            coded.params.get("scope").map(String::as_str),
            Some(CIDR),
            "{what} under {hold:?}"
        );
    }

    /// An open job or a `Silencing` row keeps the scope's DHCP pools in IPAM: creating,
    /// changing, deleting and restoring a pool, and a role changed to or from a pool, are
    /// refused, and nothing is written.
    #[tokio::test]
    async fn a_held_scope_keeps_its_dhcp_pools_in_ipam() {
        use tenko_core::ipam::RangeRole::{DhcpPool, Infrastructure};
        for hold in Hold::GUARDED {
            let r = renumbering(false, true).await;
            let pool = r.range(DhcpPool, (100, 199)).await;
            let gone = r.range(DhcpPool, (200, 209)).await;
            r.run(&[delete_range(gone)]).await;
            let infra = r.range(Infrastructure, (1, 9)).await;
            hold.apply(&r.world).await;
            let before = revision(&r.world.store);
            let fresh = tenko_core::RangeId::generate();
            for (what, command) in [
                (
                    "create",
                    create_range(r.world.prefix, fresh, DhcpPool, (210, 219)),
                ),
                ("update", update_range(pool, lease_of(600))),
                ("delete", delete_range(pool)),
                ("restore", restore_range(gone)),
                ("role to a pool", update_range(infra, role_of(DhcpPool))),
                (
                    "role from a pool",
                    update_range(pool, role_of(Infrastructure)),
                ),
            ] {
                assert_pool_refused(r.execute(command).await, hold, what);
            }
            assert_eq!(
                revision(&r.world.store),
                before,
                "{hold:?}: nothing written"
            );
        }
    }

    /// A start lands between the plan and the commit of a pool's change: the change is
    /// stale, plans again and is refused, and the range stays as it was.
    #[tokio::test]
    async fn a_pool_change_planned_before_a_start_is_refused_after_it() {
        let between = Arc::new(Between::default());
        let r = renumbering_on(between.clone(), false, true).await;
        let pool = r
            .range(tenko_core::ipam::RangeRole::DhcpPool, (100, 199))
            .await;
        let before = r.range_row(pool).await;
        between.arm(start_batch(&r.world).await);
        let result = r.execute(update_range(pool, lease_of(600))).await;
        assert_pool_refused(result, Hold::Job(TAKEOVER), "update_range");
        assert_eq!(r.range_row(pool).await, before, "the range is unchanged");
    }

    /// Without a takeover a pool's writes are accepted and their plans expect the scope row;
    /// a range of another role in a held scope is written as before, and its plans read no
    /// scope row; a `Reverted` row holds no pool, as it holds no pool's settings.
    #[tokio::test]
    async fn pools_nothing_holds_and_other_ranges_are_written_as_before() {
        use tenko_core::ipam::RangeRole::{DhcpPool, Infrastructure};
        let r = renumbering(false, true).await;
        let fresh = tenko_core::RangeId::generate();
        let create = create_range(r.world.prefix, fresh, DhcpPool, (100, 199));
        assert!(
            r.plan_expects_scope(create.clone()).await,
            "a pool's creation"
        );
        r.run(&[create]).await;
        for command in [
            update_range(fresh, lease_of(600)),
            delete_range(fresh),
            restore_range(fresh),
        ] {
            assert!(r.plan_expects_scope(command.clone()).await, "{command:?}");
            r.run(&[command]).await;
        }
        for hold in Hold::EVERY {
            let r = renumbering(false, true).await;
            hold.apply(&r.world).await;
            let infra = tenko_core::RangeId::generate();
            for command in [
                create_range(r.world.prefix, infra, Infrastructure, (1, 9)),
                update_range(infra, role_of(tenko_core::ipam::RangeRole::Reserved)),
                delete_range(infra),
                restore_range(infra),
            ] {
                let what = format!("{hold:?} {command:?}");
                assert!(!r.plan_expects_scope(command.clone()).await, "{what}");
                r.execute(command)
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
            }
        }
        let r = renumbering(false, true).await;
        let pool = r.range(DhcpPool, (100, 199)).await;
        Hold::Reverted.apply(&r.world).await;
        (r.execute(update_range(pool, lease_of(600))).await).expect("a pool under a revert");
    }

    // --- H17: the job rule decodes only the jobs of its own target ---

    /// An open job of another object whose record does not decode, beside a scope nothing
    /// holds: every guarded write of the scope and its deletion are accepted.
    #[tokio::test]
    async fn an_undecodable_open_job_of_another_object_stops_no_write() {
        let s = scoped().await;
        let id = JobId::generate();
        let elsewhere = ObjectRef::from(PrefixId::generate());
        let mut batch = WriteBatch::new(principal(), stamp().at);
        batch.put(JOBS.name().clone(), JOBS.key(&id), &b"\xffnot a job"[..]);
        batch
            .put_typed(&BY_STATE, &(JobState::Waiting, id), &())
            .expect("state");
        batch
            .put_typed(&BY_TARGET, &(elsewhere, id), &())
            .expect("target");
        s.world.store.propose(batch).await.expect("the record");
        every_guarded_write(&s, accepted).await;
        let deleted = s
            .world
            .service
            .delete_scope(&cx(), s.world.prefix, None)
            .await;
        accepted(deleted.map(|_| ()), "delete_scope");
    }

    // --- H20: a scope outside the default VRF ---

    /// Every takeover row is of the default VRF: a `Silencing` or `Reverted` row of the same
    /// network does not hold a scope of another VRF while the default VRF has its own
    /// prefix of that network, the one the row means.
    #[tokio::test]
    async fn a_row_does_not_hold_a_scope_outside_the_default_vrf() {
        for hold in [Hold::Silencing, Hold::Reverted] {
            let r = renumbering(true, true).await;
            r.network_in_default_vrf(cidr()).await;
            row_of_another_prefix(&r.world, hold).await;
            assert_eq!(held(&r.world).await, None, "{hold:?}");
            let service = &r.world.service;
            let update =
                (service.update_scope(&cx(), r.world.prefix, described("x"), None, true)).await;
            accepted(update.map(|_| ()), &format!("{hold:?} update_scope"));
            let deleted = service.delete_scope(&cx(), r.world.prefix, None).await;
            accepted(deleted.map(|_| ()), &format!("{hold:?} delete_scope"));
        }
    }

    /// An open job holds a scope of another VRF by its prefix id. Regression guard, green
    /// before the VRF rule.
    #[tokio::test]
    async fn an_open_job_holds_a_scope_outside_the_default_vrf() {
        for kind in [TAKEOVER, REVERT] {
            let r = renumbering(true, true).await;
            Hold::Job(kind).apply(&r.world).await;
            assert_eq!(held(&r.world).await, Some("job"), "{kind}");
            let service = &r.world.service;
            let update =
                (service.update_scope(&cx(), r.world.prefix, described("x"), None, true)).await;
            assert_refused(update, Hold::Job(kind), "update_scope");
        }
    }

    // --- H20b, H20c: which network a row means when the default VRF cannot tell ---

    impl Renumbering {
        async fn run(&self, commands: &[IpamCommand]) {
            (self.ipam)
                .execute(commands, &cx(), &PlanOptions::default())
                .await
                .unwrap_or_else(|error| panic!("{commands:?}: {error:?}"));
        }

        /// IPAM creates a prefix of `cidr` in the default VRF (created on first use).
        async fn network_in_default_vrf(&self, cidr: IpNet) {
            let input = PrefixInput {
                id: None,
                vrf: None,
                cidr,
                role: None,
                status: None,
                vlan: None,
                site: None,
                alarm: None,
                alloc: None,
                dns_reverse: None,
                tags: std::collections::BTreeSet::new(),
                custom: std::collections::BTreeMap::new(),
                description: None,
            };
            self.run(&[IpamCommand::CreatePrefix(input)]).await;
        }

        /// The VRF of the world's prefix and the VRF the names call the default.
        async fn vrfs(&self) -> (tenko_core::VrfId, Option<tenko_core::VrfId>) {
            let view = view(&self.world.store).await;
            let (row, _) = (view.get_typed(&PREFIXES, &self.world.prefix))
                .expect("read")
                .expect("the prefix");
            let default = tenko_ipam::takeover::default_vrf(view.as_ref()).expect("read");
            (row.vrf, default)
        }

        /// Switches the scope off, as a revert leaves it, so that switching it on is a change.
        async fn switch_off(&self) {
            let off = ScopeChange {
                enabled: Some(false),
                authoritative: Some(false),
                ..ScopeChange::default()
            };
            (self.world.service)
                .update_scope(&cx(), self.world.prefix, off, None, true)
                .await
                .expect("switched off");
        }

        /// The scope is held for `hold`'s reason: `scope_held`, a guarded scope write (any
        /// write under `Silencing`), switching the scope on, and IPAM's renumbering are
        /// refused, and nothing is written.
        async fn assert_held(&self, hold: Hold, what: &str) {
            assert_eq!(held(&self.world).await, Some(hold.reason()), "{what}");
            let service = &self.world.service;
            let before = revision(&self.world.store);
            if hold == Hold::Silencing {
                let update = service
                    .update_scope(&cx(), self.world.prefix, described("x"), None, true)
                    .await;
                assert_refused(update, hold, &format!("{what}: update_scope"));
            }
            let on = ScopeChange {
                enabled: Some(true),
                ..ScopeChange::default()
            };
            let enabled = service
                .update_scope(&cx(), self.world.prefix, on, None, true)
                .await;
            assert_refused(enabled, hold, &format!("{what}: enabled"));
            assert_renumber_refused(self.renumber().await, hold);
            assert_eq!(
                revision(&self.world.store),
                before,
                "{what}: nothing written"
            );
        }
    }

    /// H20b: a row holds a scope of another VRF when the default VRF has no prefix of the
    /// row's network, or when no VRF is the default: which network the row means cannot be
    /// told, so it holds.
    #[tokio::test]
    async fn a_row_holds_a_scope_outside_the_default_vrf_when_the_default_vrf_lacks_its_network() {
        for hold in [Hold::Silencing, Hold::Reverted] {
            for default_has_another in [false, true] {
                let what =
                    format!("{hold:?}, a default VRF with another network: {default_has_another}");
                let r = renumbering(true, true).await;
                if default_has_another {
                    r.network_in_default_vrf(other()).await;
                }
                let (vrf, default) = r.vrfs().await;
                assert_eq!(
                    default.is_some(),
                    default_has_another,
                    "{what}: the fixture"
                );
                assert_ne!(Some(vrf), default, "{what}: the fixture");
                r.switch_off().await;
                hold.apply(&r.world).await;
                r.assert_held(hold, &what).await;
            }
        }
    }

    /// What a person renames through IPAM in H20c.
    #[derive(Debug, Clone, Copy)]
    enum Rename {
        Vrf,
        Tenant,
    }

    /// H20c: a scope of the default VRF held by a row stays held after a person renames that
    /// VRF or its tenant through IPAM, also once a server start has created a new, empty
    /// default tenant and VRF.
    #[tokio::test]
    async fn a_held_scope_stays_held_after_its_vrf_or_tenant_is_renamed() {
        for hold in [Hold::Silencing, Hold::Reverted] {
            for rename in [Rename::Vrf, Rename::Tenant] {
                for new_default in [false, true] {
                    let what = format!("{hold:?}, {rename:?} renamed, new default: {new_default}");
                    let r = renumbering(false, true).await;
                    let (vrf, default) = r.vrfs().await;
                    assert_eq!(default, Some(vrf), "{what}: the fixture");
                    r.switch_off().await;
                    hold.apply(&r.world).await;
                    r.assert_held(hold, &format!("{what}, before")).await;
                    let command = match rename {
                        Rename::Vrf => IpamCommand::UpdateVrf(tenko_ipam::command::UpdateVrf {
                            id: vrf,
                            expected: None,
                            patch: tenko_ipam::command::VrfPatch {
                                name: Some("corp".to_owned()),
                                ..tenko_ipam::command::VrfPatch::default()
                            },
                        }),
                        Rename::Tenant => {
                            let view = view(&r.world.store).await;
                            let (tenant, _) = (view.get_typed(
                                &tenko_ipam::tables::TENANT_NAMES,
                                &"default".to_owned(),
                            ))
                            .expect("read")
                            .expect("the default tenant");
                            IpamCommand::UpdateTenant(tenko_ipam::command::UpdateTenant {
                                id: tenant,
                                expected: None,
                                patch: tenko_ipam::command::TenantPatch {
                                    name: Some("corp".to_owned()),
                                    ..tenko_ipam::command::TenantPatch::default()
                                },
                            })
                        }
                    };
                    r.run(&[command]).await;
                    if new_default {
                        (r.ipam.ensure_defaults(&cx()).await).expect("the defaults");
                    }
                    let (after, default) = r.vrfs().await;
                    assert_eq!(after, vrf, "{what}: the prefix stays in its VRF");
                    assert_eq!(default.is_some(), new_default, "{what}: the fixture");
                    assert_ne!(default, Some(vrf), "{what}: the fixture");
                    r.assert_held(hold, &what).await;
                }
            }
        }
    }

    // --- H17b: the job rule's reads do not grow with the object's finished jobs ---

    /// A view that counts what is read through it: one per get, and per scan one plus the
    /// rows it answers.
    struct Counted {
        inner: Arc<dyn ReadView>,
        rows: std::sync::atomic::AtomicUsize,
    }

    impl Counted {
        fn add(&self, rows: usize) {
            (self.rows).fetch_add(rows, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl ReadView for Counted {
        fn revision(&self) -> Revision {
            self.inner.revision()
        }

        fn get(
            &self,
            table: &tenko_store::TableName,
            key: &[u8],
        ) -> Result<Option<tenko_store::Versioned>, StoreError> {
            self.add(1);
            self.inner.get(table, key)
        }

        fn scan(
            &self,
            table: &tenko_store::TableName,
            range: KeyRange,
            limit: usize,
            reverse: bool,
        ) -> Result<Vec<(bytes::Bytes, tenko_store::Versioned)>, StoreError> {
            let rows = self.inner.scan(table, range, limit, reverse)?;
            self.add(1 + rows.len());
            Ok(rows)
        }

        fn counter(&self, counter: &tenko_store::CounterKey) -> Result<u64, StoreError> {
            self.add(1);
            self.inner.counter(counter)
        }
    }

    /// The rows `scope_held` of the world's scope reads, and its answer.
    async fn reads_of_the_hold(world: &World) -> (usize, Option<&'static str>) {
        let counted = Counted {
            inner: view(&world.store).await,
            rows: std::sync::atomic::AtomicUsize::new(0),
        };
        let held = scope_held(&counted, world.prefix, cidr()).expect("scope_held");
        (counted.rows.into_inner(), held)
    }

    /// H17b: with 1,000 finished takeover and revert jobs on the prefix and none open, the
    /// job rule reads as many rows as with none.
    #[tokio::test]
    async fn the_job_rule_reads_the_same_rows_after_a_thousand_finished_jobs() {
        let world = world().await;
        let none = reads_of_the_hold(&world).await;
        assert_eq!(none.1, None, "nothing holds the scope");
        let finals: Vec<JobState> = (JobState::ALL.into_iter())
            .filter(|state| state.is_terminal())
            .collect();
        for chunk in 0..10 {
            let mut batch = WriteBatch::new(principal(), stamp().at);
            for n in 0..100 {
                let index = chunk * 100 + n;
                let kind = if index % 2 == 0 { TAKEOVER } else { REVERT };
                let state = finals[index % finals.len()];
                let job = job_record(JobId::generate(), kind, mine(&world), state);
                stage_job(&mut batch, &job);
            }
            world.store.propose(batch).await.expect("the jobs");
        }
        let thousand = reads_of_the_hold(&world).await;
        assert_eq!(thousand.1, None, "a finished job holds nothing");
        assert_eq!(
            thousand.0, none.0,
            "rows read with 1,000 finished jobs on the prefix, against none"
        );
    }

    // --- H20d: the prefix the governing row's own job targeted ---

    impl Renumbering {
        /// IPAM creates the VRF `name` in the default tenant and a prefix of `cidr` in it;
        /// answers the VRF.
        async fn network_in_vrf(&self, name: &str, cidr: IpNet) -> tenko_core::VrfId {
            let id = tenko_core::VrfId::generate();
            let vrf = VrfInput {
                id: Some(id),
                tenant: None,
                name: name.to_owned(),
                rd: None,
                tags: std::collections::BTreeSet::new(),
                custom: std::collections::BTreeMap::new(),
                description: None,
            };
            self.run(&[IpamCommand::CreateVrf(vrf)]).await;
            let prefix = PrefixInput {
                id: None,
                vrf: Some(id),
                cidr,
                role: None,
                status: None,
                vlan: None,
                site: None,
                alarm: None,
                alloc: None,
                dns_reverse: None,
                tags: std::collections::BTreeSet::new(),
                custom: std::collections::BTreeMap::new(),
                description: None,
            };
            self.run(&[IpamCommand::CreatePrefix(prefix)]).await;
            id
        }

        /// A person renames the VRF `id` to `name` through IPAM.
        async fn rename_vrf(&self, id: tenko_core::VrfId, name: &str) {
            let update = tenko_ipam::command::UpdateVrf {
                id,
                expected: None,
                patch: tenko_ipam::command::VrfPatch {
                    name: Some(name.to_owned()),
                    ..tenko_ipam::command::VrfPatch::default()
                },
            };
            self.run(&[IpamCommand::UpdateVrf(update)]).await;
        }

        /// Whether the VRF the names call the default has a prefix of `cidr` of its own.
        async fn default_has(&self, cidr: IpNet) -> bool {
            let (_, default) = self.vrfs().await;
            let Some(default) = default else {
                return false;
            };
            let view = view(&self.world.store).await;
            (view.get_typed(&PREFIX_CIDRS, &(default, cidr)))
                .expect("read")
                .is_some()
        }
    }

    /// How the default VRF comes to have a prefix of a held scope's network in H20d.
    #[derive(Debug, Clone, Copy)]
    enum WayIn {
        /// The default VRF is renamed, a new default is created and gets the network.
        NewDefault,
        /// The default VRF is renamed, and another VRF that has the network is renamed to
        /// the default.
        RenamedToDefault,
    }

    /// H20d: a row holds the scope whose prefix its own job targeted, whatever VRF the
    /// prefix is in now and whatever prefixes the default VRF has.
    #[tokio::test]
    async fn a_row_holds_the_prefix_its_own_job_targeted_whatever_the_default_vrf_has() {
        for hold in [Hold::Silencing, Hold::Reverted] {
            for way in [WayIn::NewDefault, WayIn::RenamedToDefault] {
                let what = format!("{hold:?}, {way:?}");
                let r = renumbering(false, true).await;
                let (vrf, default) = r.vrfs().await;
                assert_eq!(default, Some(vrf), "{what}: the fixture");
                r.switch_off().await;
                hold.apply(&r.world).await;
                r.assert_held(hold, &format!("{what}, before")).await;
                r.rename_vrf(vrf, "corp").await;
                match way {
                    WayIn::NewDefault => {
                        (r.ipam.ensure_defaults(&cx()).await).expect("the defaults");
                        r.network_in_default_vrf(cidr()).await;
                    }
                    WayIn::RenamedToDefault => {
                        let lab = r.network_in_vrf("lab", cidr()).await;
                        r.rename_vrf(lab, "default").await;
                        assert_eq!(r.vrfs().await.1, Some(lab), "{what}: the fixture");
                    }
                }
                let (after, default) = r.vrfs().await;
                assert_eq!(after, vrf, "{what}: the prefix stays in its VRF");
                assert!(
                    default.is_some() && default != Some(vrf),
                    "{what}: the fixture"
                );
                assert!(r.default_has(cidr()).await, "{what}: the fixture");
                r.assert_held(hold, &what).await;
            }
        }
    }

    // --- H20, H20b: a row whose job targeted another prefix ---

    /// A `Silencing` or `Reverted` row of `CIDR` whose job targeted another prefix only.
    async fn row_of_another_prefix(world: &World, hold: Hold) {
        let (job_state, row_state) = match hold {
            Hold::Silencing => (JobState::Failed, TakeoverState::Silencing),
            Hold::Reverted => (JobState::Succeeded, TakeoverState::Reverted),
            Hold::Job(_) => unreachable!("a row's hold"),
        };
        let targets = vec![ObjectRef::from(PrefixId::generate())];
        let job = put_job(&world.store, TAKEOVER, targets, job_state).await;
        put_row(&world.store, cidr(), job, row_state, "2026-12-01T12:00:00Z").await;
    }

    /// Without the row's own job on the prefix, the row holds a scope of the default VRF
    /// (as every row is of it), and a scope of another VRF when no VRF is the default or the
    /// default VRF has no prefix of the network (H20b); it does not hold a scope of another
    /// VRF while the default VRF has its own prefix of the network (H20).
    #[tokio::test]
    async fn a_row_whose_job_targeted_another_prefix_holds_by_the_default_vrf() {
        // (the prefix in a VRF of its own, the network the default VRF gets, held)
        let cases = [
            (false, None, true),
            (true, None, true),
            (true, Some(other()), true),
            (true, Some(cidr()), false),
        ];
        for hold in [Hold::Silencing, Hold::Reverted] {
            for (own_vrf, network, holds) in cases {
                let what = format!("{hold:?}, own VRF {own_vrf}, default VRF gets {network:?}");
                let r = renumbering(own_vrf, true).await;
                if let Some(network) = network {
                    r.network_in_default_vrf(network).await;
                }
                let (vrf, default) = r.vrfs().await;
                assert_eq!(default == Some(vrf), !own_vrf, "{what}: the fixture");
                assert_eq!(
                    default.is_some(),
                    !own_vrf || network.is_some(),
                    "{what}: the fixture"
                );
                r.switch_off().await;
                row_of_another_prefix(&r.world, hold).await;
                if holds {
                    r.assert_held(hold, &what).await;
                } else {
                    assert_eq!(held(&r.world).await, None, "{what}");
                }
            }
        }
    }

    // --- A7: switching on a scope that overlaps the network of an open job ---

    /// The id of the default VRF's prefix of `cidr` on the store of `r`.
    async fn default_prefix(r: &Renumbering, cidr: IpNet) -> PrefixId {
        let view = view(&r.world.store).await;
        let default = tenko_ipam::takeover::default_vrf(view.as_ref())
            .expect("read")
            .expect("the default VRF");
        let found = view.get_typed(&PREFIX_CIDRS, &(default, cidr));
        found.expect("read").expect("the prefix").0
    }

    /// The refusal of a switch-on at `scope`: 409 `migrate.takeover.running`, `reason` `job`,
    /// `scope` the network written.
    #[track_caller]
    fn assert_overlap(coded: &tenko_core::CodedError, scope: &str, what: &str) {
        assert_eq!(
            (coded.code.as_ref(), coded.status),
            (TAKEOVER_RUNNING, 409),
            "{what}: {coded:?}"
        );
        let reason = coded.params.get("reason").map(String::as_str);
        let written = coded.params.get("scope").map(String::as_str);
        assert_eq!((reason, written), (Some("job"), Some(scope)), "{what}");
        assert_eq!(coded.params.len(), 2, "{what}: {:?}", coded.params);
    }

    /// A7: an open job of each holding kind on the default VRF's prefix of `CIDR`; the prefix
    /// of `CIDR` in another VRF gets no scope switched on, and its scope is not switched from
    /// off to on; nothing written. A scope created off, a change that leaves an off scope off,
    /// a change of a scope already on, and every write once the job is final: accepted.
    #[tokio::test]
    async fn a_switch_on_over_the_network_of_an_open_job_is_refused() {
        for kind in HOLDING {
            let store = store();
            let held = renumbering_on(Arc::clone(&store), false, false).await;
            let job = put_job(&store, kind, mine(&held.world), JobState::Waiting).await;
            let r = renumbering_on(store, true, false).await;
            let service = &r.world.service;
            let before = revision(&r.world.store);
            for enabled in [None, Some(true)] {
                let new = NewScope {
                    enabled,
                    ..new_scope(r.world.prefix)
                };
                let error = service
                    .create_scope(&cx(), new, true)
                    .await
                    .expect_err(kind);
                assert_overlap(error.coded(), CIDR, &format!("{kind} create {enabled:?}"));
            }
            assert_eq!(revision(&r.world.store), before, "{kind}: nothing written");
            let off = NewScope {
                enabled: Some(false),
                ..new_scope(r.world.prefix)
            };
            service
                .create_scope(&cx(), off, true)
                .await
                .expect("created off");
            let on = || ScopeChange {
                enabled: Some(true),
                ..ScopeChange::default()
            };
            let before = revision(&r.world.store);
            let error = service
                .update_scope(&cx(), r.world.prefix, on(), None, true)
                .await;
            assert_overlap(error.expect_err(kind).coded(), CIDR, kind);
            assert_eq!(revision(&r.world.store), before, "{kind}: nothing written");
            let changed = described("still off");
            (service
                .update_scope(&cx(), r.world.prefix, changed, None, true)
                .await)
                .expect("off");
            set_job(&r.world.store, job, JobState::Succeeded).await;
            (service
                .update_scope(&cx(), r.world.prefix, on(), None, true)
                .await)
                .expect("final");
            let job = put_job(&r.world.store, kind, mine(&held.world), JobState::Waiting).await;
            let again = ScopeChange {
                description: Some("on".to_owned()),
                ..on()
            };
            (service
                .update_scope(&cx(), r.world.prefix, again, None, true)
                .await)
                .expect("on");
            set_job(&r.world.store, job, JobState::Succeeded).await;
        }
    }

    /// H17 for A7: an open job of another object whose record does not decode stops no
    /// switch-on, also beside a job prefix of the same network.
    #[tokio::test]
    async fn an_undecodable_open_job_of_another_object_stops_no_switch_on() {
        let store = store();
        let held = renumbering_on(Arc::clone(&store), false, false).await;
        let id = JobId::generate();
        let mut batch = WriteBatch::new(principal(), stamp().at);
        batch.put(JOBS.name().clone(), JOBS.key(&id), &b"\xffnot a job"[..]);
        let state = (JobState::Waiting, id);
        batch.put_typed(&BY_STATE, &state, &()).expect("state");
        let elsewhere = (ObjectRef::from(PrefixId::generate()), id);
        batch
            .put_typed(&BY_TARGET, &elsewhere, &())
            .expect("target");
        store.propose(batch).await.expect("the record");
        let r = renumbering_on(store, true, false).await;
        drop(held);
        let created = r
            .world
            .service
            .create_scope(&cx(), new_scope(r.world.prefix), true)
            .await;
        accepted(created.map(|_| ()), "create_scope on");
    }

    /// A7, IPAM: a prefix of another VRF whose scope is on is not moved to a network that
    /// overlaps an open job's network (judged at the target, not at the old network), and
    /// nothing is written; a move elsewhere, or with the scope off, is accepted.
    #[tokio::test]
    async fn a_scope_on_does_not_move_over_the_network_of_an_open_job() {
        let store = store();
        let r = renumbering_on(Arc::clone(&store), true, true).await;
        r.network_in_default_vrf(other()).await;
        let target = default_prefix(&r, other()).await;
        put_job(
            &store,
            TAKEOVER,
            vec![ObjectRef::from(target)],
            JobState::Waiting,
        )
        .await;
        let inner: IpNet = "198.51.100.128/25".parse().expect("cidr");
        let before = revision(&store);
        let moved = |cidr| PrefixPatch {
            cidr: Some(cidr),
            ..PrefixPatch::default()
        };
        let error = r
            .update(moved(inner))
            .await
            .expect_err("over the job's network");
        assert_overlap(error.coded(), "198.51.100.128/25", "move");
        assert_eq!(
            error.coded().title,
            "A takeover holds a network that overlaps the prefix's new network"
        );
        assert_eq!(revision(&store), before, "nothing written");
        assert_eq!(
            r.place().await,
            (cidr(), Some(r.world.prefix)),
            "the prefix stays"
        );
        let away: IpNet = "203.0.113.0/24".parse().expect("cidr");
        r.update(moved(away)).await.expect("elsewhere");
        r.switch_off().await;
        r.update(moved(inner)).await.expect("the scope off");
    }
}

// --- The networks Tenko answers, in every VRF (the shared question of the takeover steps) ---
//
// | Row | Given | Action | Expected |
// |---|---|---|---|
// | Q1 | two VRFs: scopes on and off, a deleted prefix, a supernet, an IPv6 network | `served` | the scopes of the image `build` makes, no other |
// | Q2 | a /24 = N, a /25 inside and a /23 around N on, in another VRF than N's own scope | `others`, `inside` | `others` all three, `inside` the /24 and the /25; never N's own |
// | Q3 | the same scopes off, their prefixes deleted, or IPv6 | `others` | none |
mod answer_set {
    use std::{collections::BTreeSet, sync::Arc};

    use ipnet::IpNet;
    use tenko_core::{
        PrefixId, VrfId,
        dhcp::{DdnsPolicy, Scope, tables::SCOPES},
        ipam::{Prefix, PrefixRole},
    };
    use tenko_ipam::takeover::{answering, served};
    use tenko_store::{ReadConsistency, ReadView, Store, StoreError, WriteBatch};

    use super::super::{
        image, load,
        testkit::{Ipam, meta, prefix, principal, stamp, store},
    };

    /// The scopes that answer addresses of `n`: equal, inside or around.
    fn others(
        view: &dyn ReadView,
        n: IpNet,
        own: Option<PrefixId>,
    ) -> Result<Vec<PrefixId>, StoreError> {
        Ok(answering(&served(view)?, n, own, true))
    }

    /// The scopes that win addresses of `n` over a scope of `n`: equal or inside.
    fn inside(
        view: &dyn ReadView,
        n: IpNet,
        own: Option<PrefixId>,
    ) -> Result<Vec<PrefixId>, StoreError> {
        Ok(answering(&served(view)?, n, own, false))
    }

    fn scope(prefix: PrefixId, enabled: bool) -> Scope {
        Scope {
            prefix,
            enabled,
            lease: None,
            authoritative: None,
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp(),
            updated: stamp(),
        }
    }

    /// Writes each prefix and, beside it, its scope on or off.
    async fn seed(store: &Arc<dyn Store>, rows: &[(&Prefix, bool)]) {
        let prefixes = rows.iter().map(|(prefix, _)| (*prefix).clone()).collect();
        Ipam {
            prefixes,
            ..Ipam::default()
        }
        .write(store)
        .await;
        let mut batch = WriteBatch::new(principal(), stamp().at);
        for (prefix, enabled) in rows {
            let row = scope(prefix.id, *enabled);
            batch.put_typed(&SCOPES, &prefix.id, &row).expect("scope");
        }
        store.propose(batch).await.expect("the scopes");
    }

    async fn view(store: &Arc<dyn Store>) -> Arc<dyn ReadView> {
        store.read(ReadConsistency::Local).await.expect("view")
    }

    fn net(text: &str) -> IpNet {
        text.parse().expect("cidr")
    }

    fn set(ids: Vec<PrefixId>) -> BTreeSet<PrefixId> {
        ids.into_iter().collect()
    }

    /// Q1: the question's gate is the image's.
    #[tokio::test]
    async fn served_is_the_set_of_scopes_the_image_holds() {
        let store = store();
        let (a, b) = (VrfId::generate(), VrfId::generate());
        let own = prefix(a, "192.0.2.0/24", PrefixRole::Network);
        let inner = prefix(b, "192.0.2.0/25", PrefixRole::Network);
        let off = prefix(b, "192.0.2.0/23", PrefixRole::Network);
        let mut deleted = prefix(a, "198.51.100.0/24", PrefixRole::Network);
        deleted.meta = meta(true);
        let supernet = prefix(b, "203.0.113.0/24", PrefixRole::Supernet);
        let v6 = prefix(b, "2001:db8::/64", PrefixRole::Network);
        let rows = [
            (&own, true),
            (&inner, true),
            (&off, false),
            (&deleted, true),
            (&supernet, true),
            (&v6, true),
        ];
        seed(&store, &rows).await;
        let view = view(&store).await;
        let data = load::data(view.as_ref(), false).expect("data");
        let built = image::build(&data);
        let imaged: BTreeSet<PrefixId> = built.image.scopes().iter().map(|s| s.prefix).collect();
        let asked = served(view.as_ref()).expect("served");
        let asked_ids: BTreeSet<PrefixId> = asked.iter().map(|(id, _)| *id).collect();
        assert_eq!(asked_ids, imaged, "the question is the image's gate");
        assert_eq!(asked_ids, set(vec![own.id, inner.id]), "the fixture");
        assert!(
            asked.iter().all(|(id, cidr)| {
                built
                    .image
                    .scopes()
                    .iter()
                    .any(|s| s.prefix == *id && IpNet::V4(s.network) == *cidr)
            }),
            "each network is the image's: {asked:?}"
        );
    }

    /// Q2, Q3.
    #[tokio::test]
    async fn others_and_inside_take_every_vrf_and_leave_out_the_own_scope() {
        let store = store();
        let (a, b) = (VrfId::generate(), VrfId::generate());
        let own = prefix(a, "192.0.2.0/24", PrefixRole::Network);
        let equal = prefix(b, "192.0.2.0/24", PrefixRole::Network);
        let inner = prefix(b, "192.0.2.128/25", PrefixRole::Network);
        let around = prefix(VrfId::generate(), "192.0.2.0/23", PrefixRole::Network);
        let beside = prefix(b, "198.51.100.0/24", PrefixRole::Network);
        seed(
            &store,
            &[
                (&own, true),
                (&equal, true),
                (&inner, true),
                (&around, true),
                (&beside, true),
            ],
        )
        .await;
        let n = net("192.0.2.0/24");
        let read = view(&store).await;
        assert_eq!(
            set(others(read.as_ref(), n, Some(own.id)).expect("others")),
            set(vec![equal.id, inner.id, around.id])
        );
        assert_eq!(
            set(inside(read.as_ref(), n, Some(own.id)).expect("inside")),
            set(vec![equal.id, inner.id])
        );
        assert_eq!(
            set(others(read.as_ref(), n, None).expect("others")),
            set(vec![own.id, equal.id, inner.id, around.id]),
            "no own scope"
        );
        // Q3: off, deleted, IPv6.
        let store = super::super::testkit::store();
        let mut gone = prefix(b, "192.0.2.0/25", PrefixRole::Network);
        gone.meta = meta(true);
        let v6 = prefix(b, "2001:db8::/64", PrefixRole::Network);
        seed(
            &store,
            &[(&own, false), (&equal, false), (&gone, true), (&v6, true)],
        )
        .await;
        let read = view(&store).await;
        let none: Vec<PrefixId> = Vec::new();
        assert_eq!(
            others(read.as_ref(), n, Some(own.id)).expect("others"),
            none
        );
        let v6net = net("2001:db8::/48");
        let found = others(read.as_ref(), v6net, None).expect("others");
        assert_eq!(found, none, "IPv4 only");
    }
}
