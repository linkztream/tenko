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
    let network = prefix(
        tenko_core::VrfId::generate(),
        "192.0.2.0/24",
        PrefixRole::Network,
    );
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
    World {
        store,
        service,
        prefix: network.id,
        pool: pool.id,
        reserved_interface: printer_if.id,
    }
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
    let (scope, written) = world
        .service
        .create_scope(&cx(), new_scope(world.prefix))
        .await
        .expect("create");
    assert!(scope.enabled);
    assert!(written.revision > Revision::ZERO);
    let error = world
        .service
        .create_scope(&cx(), new_scope(world.prefix))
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
        .create_scope(&cx(), new_scope(supernet.id))
        .await
        .expect_err("supernet");
    assert!(error.is(codes::SCOPE_NOT_NETWORK), "{error:?}");
    let error = world
        .service
        .create_scope(&cx(), new_scope(PrefixId::generate()))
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
        .create_scope_with(&cx(), new_scope(world.prefix), &outside)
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
        .create_scope_with(&cx(), new_scope(world.prefix), &ranges)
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
        .create_scope(&cx(), new_scope(id))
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
        .create_scope(&cx(), new_scope(world.prefix))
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
            .set_option_set(&cx(), owner, vec![dns.clone()], None)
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
        )
        .await
        .expect_err("managed");
    assert!(error.is(codes::OPTION_CODE_RESERVED), "{error:?}");
    let error = service
        .set_option_set(&cx(), OptionOwner::Server, vec![raw(230, vec![1])], None)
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
        .set_option_set(&cx(), OptionOwner::Server, vec![raw(230, vec![1])], None)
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
        .delete_option_set(&cx(), OptionOwner::Server, None)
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
    service.create_scope(&cx(), scope).await.expect("scope");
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
        .create_scope(&cx(), new_scope(world.prefix))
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
        .create_scope(&cx(), new_scope(world.prefix))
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
        )
        .await
        .expect_err("stale");
    assert_eq!(error.coded().status, 412);
    world
        .service
        .update_scope(&cx(), world.prefix, change, Some(written.revision))
        .await
        .expect("current");
}

#[tokio::test]
async fn the_utilization_counts_dynamic_reserved_leased_and_abandoned_addresses() {
    let world = world().await;
    world
        .service
        .create_scope(&cx(), new_scope(world.prefix))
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
        .create_scope(&cx(), new_scope(world.prefix))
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
        )
        .await
        .expect("server");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Scope(world.prefix),
            vec![typed(3, 1), typed(6, 54)],
            None,
        )
        .await
        .expect("scope");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Host(world.reserved_interface),
            vec![typed(6, 55)],
            None,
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
        .create_scope(&cx(), new_scope(world.prefix))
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
        .create_scope(&cx(), new_scope(world.prefix))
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
        )
        .await
        .expect("scope options");
    service
        .set_option_set(
            &cx(),
            OptionOwner::Policy(policy.id),
            vec![text(67, "ipxe.efi")],
            None,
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
