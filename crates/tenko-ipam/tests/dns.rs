//! The link from IPAM to DNS (WP4.4): the planner over a store with IPAM intent and zones,
//! and the actuator writing through the zone service.

mod common;

use std::sync::Arc;

use common::{address, fetch, person, prefix, run, supernet, vrf};
use tenko_core::{
    RequestCtx, SystemComponent,
    cluster::LEADER_EPOCH,
    dns::{
        DnsName, Origin, RecordData, Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneId, ZoneKind,
    },
    ipam::{AssignmentMode, DnsReverse, Host, Interface, Status},
    net::Fqdn,
};
use tenko_dns::zone::{
    NewZone, ZoneConfig, ZoneService,
    records::{Change, Op},
};
use tenko_ipam::{
    IpamCommand, IpamService,
    command::{AddressPatch, PrefixPatch, UpdateAddress, UpdatePrefix},
    dns::{
        DnsActuator, DnsFinding, DnsPlan, OrphanRule, PlanOptions, RecordChange,
        moves::MovedAddress,
        plan::{self, chunks},
    },
};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt, Store};

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn fqdn(text: &str) -> Fqdn {
    Fqdn::new(text).expect("fqdn")
}

struct Lab {
    ipam: Arc<IpamService>,
    zones: Arc<ZoneService>,
    actuator: DnsActuator,
    store: MemStore,
}

async fn lab() -> Lab {
    let store = MemStore::default();
    let dyn_store = Arc::new(store.clone()) as Arc<dyn Store>;
    let ipam = IpamService::with_direct_jobs(Arc::clone(&dyn_store)).expect("ipam");
    ipam.ensure_defaults(&RequestCtx::system(SystemComponent::Ipam))
        .await
        .expect("defaults");
    let zones = ZoneService::with_direct_jobs(dyn_store, None, ZoneConfig::default());
    let actuator = DnsActuator::new(Arc::clone(&zones));
    Lab {
        ipam,
        zones,
        actuator,
        store,
    }
}

fn zone(apex: &str, servers: &str) -> NewZone {
    NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(name(servers), name("hostmaster.example.test")),
        name_servers: vec![name(servers)],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    }
}

impl Lab {
    async fn zone(&self, apex: &str) -> ZoneId {
        self.zones
            .create(&person(), zone(apex, "ns1.example.test"))
            .await
            .expect("zone")
            .zone
            .id
    }

    async fn plan(&self) -> DnsPlan {
        self.plan_with(&PlanOptions::default()).await
    }

    async fn plan_with(&self, options: &PlanOptions) -> DnsPlan {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        plan::plan(view.as_ref(), options).expect("plan")
    }

    async fn named(&self, ip: &str, dns: &str) -> tenko_core::AddressId {
        let mut input = address(None, ip);
        input.dns_name = Some(fqdn(dns));
        let id = input.id.expect("id");
        run(&self.ipam, vec![IpamCommand::CreateAddress(input)]).await;
        id
    }

    async fn network(&self, cidr: &str) -> tenko_core::PrefixId {
        let input = prefix(None, cidr);
        let id = input.id.expect("id");
        run(&self.ipam, vec![IpamCommand::CreatePrefix(input)]).await;
        id
    }

    async fn rrsets(&self, apex: &str) -> Vec<(String, Rtype, Origin, Vec<RecordData>)> {
        let view = self.zones.view(None).await.expect("view");
        let row = ZoneService::zone_by_name(view.as_ref(), &name(apex))
            .expect("zones")
            .expect("zone");
        ZoneService::rrsets(
            view.as_ref(),
            &row.zone,
            &tenko_dns::zone::RrSetFilter::scope(ScopeName::DEFAULT),
            None,
            usize::MAX,
        )
        .expect("rrsets")
        .0
        .into_iter()
        .map(|(rrset, _)| rrset)
        .filter(|rrset| {
            !matches!(rrset.rtype, Rtype::SOA | Rtype::NS) || rrset.name != row.zone.name
        })
        .map(|rrset| {
            let records = rrset.records().expect("records");
            (rrset.name.to_string(), rrset.rtype, rrset.origin, records)
        })
        .collect()
    }
}

fn change_names(plan: &DnsPlan, apex: &str) -> Vec<(String, Rtype, usize)> {
    plan.batches
        .iter()
        .filter(|batch| batch.name == name(apex))
        .flat_map(|batch| &batch.changes)
        .map(|change| (change.name.to_string(), change.rtype, change.after.len()))
        .collect()
}

#[tokio::test]
async fn names_get_records_and_the_prefix_its_reverse_zone() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let net = lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    lab.named("192.0.2.11", "host-a.example.test").await;
    lab.named("192.0.2.12", "printer.elsewhere.test").await;
    let mut planned_input = address(None, "192.0.2.13");
    planned_input.dns_name = Some(fqdn("later.example.test"));
    planned_input.status = Some(Status::Planned);
    run(&lab.ipam, vec![IpamCommand::CreateAddress(planned_input)]).await;

    let plan = lab.plan().await;
    assert_eq!(plan.create.len(), 1);
    assert_eq!(plan.create[0].name, name("2.0.192.in-addr.arpa"));
    assert_eq!(plan.create[0].prefix, net);
    assert_eq!(plan.create[0].source, name("example.test"));
    assert_eq!(plan.create[0].name_servers, [name("ns1.example.test")]);
    // Two addresses with one name are one RRset; a planned address gets nothing.
    assert_eq!(
        change_names(&plan, "example.test"),
        [("host-a.example.test".to_owned(), Rtype::A, 2)]
    );
    let no_zone = plan.findings.iter().find_map(|finding| match finding {
        DnsFinding::NoZone { names } => Some(names.keys().cloned().collect::<Vec<_>>()),
        _ => None,
    });
    assert_eq!(no_zone, Some(vec![fqdn("printer.elsewhere.test")]));

    // Once the reverse zone exists (made here by hand), the PTRs go there, the name
    // without a zone included, and the zone is adopted for the prefix.
    let reverse = lab.zone("2.0.192.in-addr.arpa").await;
    let plan = lab.plan().await;
    assert_eq!(plan.create.len(), 0);
    assert_eq!(plan.adopt.len(), 1);
    assert_eq!(plan.adopt[0].zone, reverse);
    assert_eq!(
        change_names(&plan, "2.0.192.in-addr.arpa"),
        [
            ("10.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1),
            ("11.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1),
            ("12.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1),
        ]
    );
}

#[tokio::test]
async fn the_reverse_setting_decides_and_ipv6_prefixes_use_nibbles() {
    let lab = lab().await;
    // Without a forward zone, a prefix gets no reverse zone by default.
    let v4 = lab.network("198.51.100.0/24").await;
    lab.network("2001:db8:1::/48").await;
    assert_eq!(lab.plan().await.create.len(), 0);

    lab.zone("example.test").await;
    let names: Vec<String> = lab
        .plan()
        .await
        .create
        .iter()
        .map(|create| create.name.to_string())
        .collect();
    assert_eq!(
        names,
        [
            "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "100.51.198.in-addr.arpa"
        ]
    );

    // `off` on the IPv4 prefix leaves only the IPv6 zone.
    run(
        &lab.ipam,
        vec![IpamCommand::UpdatePrefix(UpdatePrefix {
            id: v4,
            expected: None,
            patch: PrefixPatch {
                dns_reverse: Some(Some(DnsReverse::Off)),
                ..PrefixPatch::default()
            },
        })],
    )
    .await;
    let names: Vec<String> = lab
        .plan()
        .await
        .create
        .iter()
        .map(|create| create.name.to_string())
        .collect();
    assert_eq!(names, ["1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"]);
}

/// `off` in the create holds from the start: whether the tenant's forward zone is there before
/// the network or comes later, no run makes the reverse zone.
#[tokio::test]
async fn a_network_created_with_off_gets_no_reverse_zone() {
    for zone_first in [true, false] {
        let lab = lab().await;
        if zone_first {
            lab.zone("example.test").await;
        }
        let input = serde_json::json!({ "cidr": "192.0.2.0/24", "dns_reverse": "off" });
        let input = serde_json::from_value(input).expect("input");
        run(&lab.ipam, vec![IpamCommand::CreatePrefix(input)]).await;
        lab.network("198.51.100.0/24").await;
        if !zone_first {
            lab.zone("example.test").await;
        }
        actuate(&lab).await;
        let view = lab.zones.view(None).await.expect("view");
        let made = ["2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa"].map(|apex| {
            ZoneService::zone_by_name(view.as_ref(), &name(apex))
                .expect("zones")
                .is_some()
        });
        assert_eq!(made, [false, true], "the forward zone first: {zone_first}");
    }
}

#[tokio::test]
async fn a_small_network_in_a_served_parent_gets_the_rfc_2317_glue() {
    let lab = lab().await;
    lab.zone("example.test").await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    lab.zone("2.0.192.in-addr.arpa").await;

    let plan = lab.plan().await;
    assert_eq!(
        plan.create
            .iter()
            .map(|c| c.name.to_string())
            .collect::<Vec<_>>(),
        ["64/26.2.0.192.in-addr.arpa"]
    );
    // The glue is planned with the zone's name servers already, the PTR once it exists.
    lab.zone("64/26.2.0.192.in-addr.arpa").await;
    let plan = lab.plan().await;
    let parent = change_names(&plan, "2.0.192.in-addr.arpa");
    assert_eq!(parent.len(), 65, "one NS set and 64 CNAMEs");
    assert!(parent.contains(&("64/26.2.0.192.in-addr.arpa".to_owned(), Rtype::NS, 1)));
    assert!(parent.contains(&("64.2.0.192.in-addr.arpa".to_owned(), Rtype::CNAME, 1)));
    assert!(parent.contains(&("127.2.0.192.in-addr.arpa".to_owned(), Rtype::CNAME, 1)));
    assert_eq!(
        change_names(&plan, "64/26.2.0.192.in-addr.arpa"),
        [("70.64/26.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1)]
    );
    let cname = plan
        .batches
        .iter()
        .flat_map(|batch| &batch.changes)
        .find(|change| change.name == name("70.2.0.192.in-addr.arpa"))
        .expect("cname");
    assert_eq!(
        cname.after,
        [RecordData::Cname {
            target: name("70.64/26.2.0.192.in-addr.arpa")
        }]
    );
}

#[tokio::test]
async fn a_small_network_without_its_parent_lists_the_delegation() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let net = lab.network("198.51.100.128/25").await;
    lab.zone("128/25.100.51.198.in-addr.arpa").await;
    let plan = lab.plan().await;
    let lines = plan.findings.iter().find_map(|finding| match finding {
        DnsFinding::Delegation {
            prefix,
            parent,
            lines,
            ..
        } => {
            assert_eq!(*prefix, net);
            assert_eq!(parent, &name("100.51.198.in-addr.arpa"));
            Some(lines.clone())
        }
        _ => None,
    });
    assert_eq!(
        lines.expect("delegation"),
        [
            "128/25.100.51.198.in-addr.arpa. IN NS ns1.example.test.",
            "$GENERATE 128-255 $.100.51.198.in-addr.arpa. IN CNAME $.128/25.100.51.198.in-addr.arpa."
        ]
    );
}

#[tokio::test]
async fn another_origin_keeps_its_rrset_and_a_delegated_name_has_no_zone() {
    let lab = lab().await;
    let forward = lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    lab.named("192.0.2.20", "a.lab.example.test").await;
    let change = |name_: &str, rtype, records| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(name_),
        rtype,
        ttl: Some(300),
        records,
        take_over: false,
        origin: Origin::Manual,
    };
    lab.zones
        .change_records(
            &person(),
            forward,
            &[
                change(
                    "host-a.example.test",
                    Rtype::A,
                    vec![RecordData::A {
                        address: "192.0.2.99".parse().expect("ip"),
                    }],
                ),
                change(
                    "lab.example.test",
                    Rtype::NS,
                    vec![RecordData::Ns {
                        host: name("ns.lab.example.test"),
                    }],
                ),
            ],
            false,
        )
        .await
        .expect("manual records");
    let plan = lab.plan().await;
    assert_eq!(change_names(&plan, "example.test").len(), 0);
    assert!(plan.findings.iter().any(|finding| matches!(
        finding,
        DnsFinding::Held { name: owner, origin: Origin::Manual, .. } if owner == &name("host-a.example.test")
    )));
    assert!(plan.findings.iter().any(|finding| matches!(
        finding,
        DnsFinding::NoZone { names } if names.contains_key(&fqdn("a.lab.example.test"))
    )));
}

#[tokio::test]
async fn the_actuator_writes_ipam_records_once_and_removes_orphans() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    let a = lab.named("192.0.2.10", "host-a.example.test").await;
    lab.named("192.0.2.11", "host-b.example.test").await;
    let cx = RequestCtx::system(SystemComponent::Reconciler);

    // The dry run writes nothing.
    let dry = lab
        .actuator
        .dry_run(&PlanOptions::default())
        .await
        .expect("dry run");
    assert!(!dry.is_empty());
    assert_eq!(lab.rrsets("example.test").await.len(), 0);

    let report = lab
        .actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("run");
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.zones_created, 1);
    assert_eq!(report.rrsets_changed, 4);
    let forward = lab.rrsets("example.test").await;
    assert_eq!(forward.len(), 2);
    assert!(
        forward
            .iter()
            .all(|(_, _, origin, _)| *origin == Origin::Ipam)
    );
    let reverse = lab.rrsets("2.0.192.in-addr.arpa").await;
    assert_eq!(
        reverse
            .iter()
            .map(|(owner, rtype, _, records)| (owner.clone(), *rtype, records.clone()))
            .collect::<Vec<_>>(),
        [
            (
                "10.2.0.192.in-addr.arpa".to_owned(),
                Rtype::PTR,
                vec![RecordData::Ptr {
                    target: name("host-a.example.test")
                }]
            ),
            (
                "11.2.0.192.in-addr.arpa".to_owned(),
                Rtype::PTR,
                vec![RecordData::Ptr {
                    target: name("host-b.example.test")
                }]
            ),
        ]
    );

    // Idempotent: a second run plans and writes nothing.
    assert!(lab.plan().await.is_empty(), "a second run plans nothing");
    let again = lab
        .actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("again");
    assert_eq!(again.rrsets_changed, 0);
    assert_eq!(again.batches, 0);

    // The name goes: with `propose` the records stay and are listed, with `remove` they go.
    run(
        &lab.ipam,
        vec![IpamCommand::UpdateAddress(UpdateAddress {
            id: a,
            expected: None,
            patch: AddressPatch {
                dns_name: Some(None),
                ..AddressPatch::default()
            },
        })],
    )
    .await;
    let propose = PlanOptions {
        orphans: OrphanRule::Propose,
        ..PlanOptions::default()
    };
    let plan = lab.plan_with(&propose).await;
    assert_eq!(plan.batches.len(), 0);
    assert_eq!(
        plan.findings
            .iter()
            .filter(|finding| matches!(finding, DnsFinding::Orphaned { .. }))
            .count(),
        2
    );
    let report = lab
        .actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("orphans");
    assert_eq!(report.rrsets_changed, 2);
    assert_eq!(lab.rrsets("example.test").await.len(), 1);
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await.len(), 1);
}

/// The DNS index answers a name from the longest served zone of any kind, so IPAM writes a
/// name only where a primary zone answers for it; a record written into the parent before
/// the child zone existed is removed as an orphan.
#[tokio::test]
async fn a_name_under_a_child_zone_of_another_kind_is_not_written_into_the_parent() {
    for kind in [
        ZoneKind::Secondary,
        ZoneKind::Forward,
        ZoneKind::Stub,
        ZoneKind::Rpz,
    ] {
        let lab = lab().await;
        let parent = lab.zone("example.test").await;
        lab.network("192.0.2.0/24").await;
        lab.named("192.0.2.10", "x.sub.example.test").await;
        let cx = RequestCtx::system(SystemComponent::Reconciler);
        let report = lab
            .actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        assert_eq!(lab.rrsets("example.test").await.len(), 1, "{kind:?}");
        // A person's record in the child's subtree is not IPAM's to remove.
        manual(
            &lab,
            parent,
            "y.sub.example.test",
            Rtype::A,
            a_record("192.0.2.99"),
        )
        .await;

        lab.zones
            .create(&person(), child_zone("sub.example.test", kind))
            .await
            .expect("child zone");

        let plan = lab.plan().await;
        assert_eq!(
            change_names(&plan, "example.test"),
            [("x.sub.example.test".to_owned(), Rtype::A, 0)],
            "{kind:?}: the hidden record in the parent goes"
        );
        let answered = plan.findings.iter().find_map(|finding| match finding {
            DnsFinding::NotPrimary { zone, names } => {
                Some((zone.clone(), names.keys().cloned().collect::<Vec<_>>()))
            }
            _ => None,
        });
        assert_eq!(
            answered,
            Some((name("sub.example.test"), vec![fqdn("x.sub.example.test")])),
            "{kind:?}"
        );
        lab.actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        let left: Vec<String> = lab
            .rrsets("example.test")
            .await
            .into_iter()
            .map(|(owner, ..)| owner)
            .collect();
        assert_eq!(left, ["y.sub.example.test"], "{kind:?}");
        assert!(lab.plan().await.batches.is_empty(), "{kind:?}");
    }
}

/// A child zone of another kind, served (a secondary, stub or forward zone of a source, or
/// a local RPZ zone).
fn child_zone(apex: &str, kind: ZoneKind) -> NewZone {
    let mut child = zone(apex, "ns1.example.test");
    child.kind = kind;
    if kind != ZoneKind::Rpz {
        child.name_servers = Vec::new();
        child.source = Some(tenko_core::dns::SecondarySource {
            primaries: vec![tenko_core::dns::PrimaryServer {
                address: "192.0.2.53".parse().expect("ip"),
                port: 53,
                key: None,
                xot: false,
                tls_name: None,
            }],
        });
    }
    child
}

fn a_record(ip: &str) -> RecordData {
    RecordData::A {
        address: ip.parse().expect("ip"),
    }
}

/// Writes a person's RRset.
async fn manual(lab: &Lab, zone: ZoneId, owner: &str, rtype: Rtype, data: RecordData) {
    let change = Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype,
        ttl: Some(300),
        records: vec![data],
        take_over: false,
        origin: Origin::Manual,
    };
    lab.zones
        .change_records(&person(), zone, &[change], false)
        .await
        .expect("manual record");
}

/// A takeover's decision row says to delete a person's address: its DNS name and the
/// records IPAM made from it go, and a record written by hand at the same name stays.
#[tokio::test]
async fn deleting_an_address_removes_the_records_ipam_made_and_keeps_a_hand_written_one() {
    let lab = lab().await;
    let zone = lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    let gone = lab.named("192.0.2.10", "nas01.example.test").await;
    let note = RecordData::Txt {
        strings: vec![tenko_core::dns::TextBytes(b"rack 4".to_vec())],
    };
    manual(&lab, zone, "nas01.example.test", Rtype::TXT, note.clone()).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(lab.rrsets("example.test").await.len(), 2);
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await.len(), 1);

    run(&lab.ipam, vec![delete(gone.into())]).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(
        lab.rrsets("example.test").await,
        [(
            "nas01.example.test".to_owned(),
            Rtype::TXT,
            Origin::Manual,
            vec![note]
        )]
    );
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await, []);
}

/// The twin for a bound address: deleting it removes the records IPAM made, and its host
/// and interface stay.
#[tokio::test]
async fn deleting_a_bound_address_keeps_its_host_and_interface() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    let (host, interface) = common::host("nas01", AssignmentMode::Static, None);
    let host_id = host.id.expect("id");
    let mut input = address(None, "192.0.2.10");
    input.interface = Some(interface);
    input.dns_name = Some(fqdn("nas01.example.test"));
    let gone = input.id.expect("id");
    let commands = vec![
        IpamCommand::CreateHost(host),
        IpamCommand::CreateAddress(input),
    ];
    run(&lab.ipam, commands).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(lab.rrsets("example.test").await.len(), 1);

    run(&lab.ipam, vec![delete(gone.into())]).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(lab.rrsets("example.test").await, []);
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await, []);
    let host: Host = fetch(&lab.ipam, host_id).await;
    let eth0: Interface = fetch(&lab.ipam, interface).await;
    assert!(!host.meta.is_deleted(), "the host stays");
    assert!(!eth0.meta.is_deleted(), "the interface stays");
}

/// An unserved secondary (a takeover run's copy) answers nothing, so the parent still
/// answers its names and IPAM writes them there.
#[tokio::test]
async fn a_name_under_an_unserved_secondary_is_written_into_the_parent() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.10", "x.sub.example.test").await;
    lab.zones
        .create_unserved(
            &person(),
            child_zone("sub.example.test", ZoneKind::Secondary),
        )
        .await
        .expect("unserved child");
    let plan = lab.plan().await;
    assert_eq!(
        change_names(&plan, "example.test"),
        [("x.sub.example.test".to_owned(), Rtype::A, 1)]
    );
    assert!(
        !plan
            .findings
            .iter()
            .any(|finding| matches!(finding, DnsFinding::NotPrimary { .. }))
    );
}

/// A root zone of another kind (forward everything) answers as no zone does: a name in no
/// other zone is a name without a zone, not one of the root zone's.
#[tokio::test]
async fn a_root_forward_zone_counts_as_no_zone() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.10", "printer.elsewhere.test").await;
    lab.zones
        .create(&person(), child_zone(".", ZoneKind::Forward))
        .await
        .expect("root forward zone");
    let plan = lab.plan().await;
    assert!(
        plan.findings.iter().any(|finding| matches!(
            finding,
            DnsFinding::NoZone { names } if names.contains_key(&fqdn("printer.elsewhere.test"))
        )),
        "{:?}",
        plan.findings
    );
    assert!(
        !plan
            .findings
            .iter()
            .any(|finding| matches!(finding, DnsFinding::NotPrimary { .. }))
    );
}

/// A reverse zone whose prefix is `off` or deleted is no longer kept: it takes no new PTR,
/// keeps those of live addresses, and loses those of deleted ones.
#[tokio::test]
async fn a_frozen_reverse_zone_drops_the_ptr_of_a_deleted_address() {
    for off in [true, false] {
        let lab = lab().await;
        lab.zone("example.test").await;
        let net = lab.network("192.0.2.0/24").await;
        let gone = lab.named("192.0.2.10", "host-a.example.test").await;
        lab.named("192.0.2.11", "host-b.example.test").await;
        let cx = RequestCtx::system(SystemComponent::Reconciler);
        lab.actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await.len(), 2);

        let delete = |object: tenko_core::ObjectRef| IpamCommand::Delete {
            object,
            expected: None,
            cascade: true,
        };
        if off {
            let patch = PrefixPatch {
                dns_reverse: Some(Some(DnsReverse::Off)),
                ..PrefixPatch::default()
            };
            let update = UpdatePrefix {
                id: net,
                expected: None,
                patch,
            };
            run(&lab.ipam, vec![IpamCommand::UpdatePrefix(update)]).await;
            run(&lab.ipam, vec![delete(gone.into())]).await;
            lab.named("192.0.2.12", "host-c.example.test").await;
        } else {
            run(&lab.ipam, vec![delete(net.into())]).await;
        }
        let plan = lab.plan().await;
        assert!(
            plan.findings
                .iter()
                .any(|finding| matches!(finding, DnsFinding::ReverseOrphaned { .. })),
            "off: {off}"
        );
        lab.actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        let left: Vec<String> = lab
            .rrsets("2.0.192.in-addr.arpa")
            .await
            .into_iter()
            .map(|(owner, ..)| owner)
            .collect();
        let kept: &[&str] = if off {
            &["11.2.0.192.in-addr.arpa"]
        } else {
            &[]
        };
        assert_eq!(left, kept, "off: {off}");
        assert!(lab.plan().await.batches.is_empty(), "off: {off}");
    }
}

/// One PTR RRset names the addresses of two VRFs at one address; in a frozen zone, the
/// deleted one's name leaves the set and the other's stays.
#[tokio::test]
async fn a_frozen_zone_takes_a_name_out_of_a_shared_ptr() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    let first = lab.network("192.0.2.0/24").await;
    let second_input = prefix(Some(other_id), "192.0.2.0/24");
    let second = second_input.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreatePrefix(second_input)]).await;
    let gone = lab.named("192.0.2.10", "host-a.example.test").await;
    let mut kept = address(Some(other_id), "192.0.2.10");
    kept.dns_name = Some(fqdn("host-b.example.test"));
    run(&lab.ipam, vec![IpamCommand::CreateAddress(kept)]).await;
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    lab.actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("run");
    let ptr = |sets: Vec<(String, Rtype, Origin, Vec<RecordData>)>| {
        sets.into_iter()
            .find(|(owner, ..)| owner == "10.2.0.192.in-addr.arpa")
            .map(|(.., records)| records.len())
    };
    assert_eq!(ptr(lab.rrsets("2.0.192.in-addr.arpa").await), Some(2));

    off(&lab, first).await;
    off(&lab, second).await;
    run(&lab.ipam, vec![delete(gone.into())]).await;
    lab.actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("run");
    let sets = lab.rrsets("2.0.192.in-addr.arpa").await;
    let records = sets
        .iter()
        .find(|(owner, ..)| owner == "10.2.0.192.in-addr.arpa")
        .map(|(.., records)| records.clone());
    assert_eq!(
        records,
        Some(vec![RecordData::Ptr {
            target: name("host-b.example.test")
        }])
    );
}

fn delete(object: tenko_core::ObjectRef) -> IpamCommand {
    IpamCommand::Delete {
        object,
        expected: None,
        cascade: true,
    }
}

async fn reverse(lab: &Lab, prefix: tenko_core::PrefixId, setting: DnsReverse) {
    let patch = PrefixPatch {
        dns_reverse: Some(Some(setting)),
        ..PrefixPatch::default()
    };
    let update = UpdatePrefix {
        id: prefix,
        expected: None,
        patch,
    };
    run(&lab.ipam, vec![IpamCommand::UpdatePrefix(update)]).await;
}

async fn off(lab: &Lab, prefix: tenko_core::PrefixId) {
    reverse(lab, prefix, DnsReverse::Off).await;
}

/// A frozen plain reverse zone with an RFC 2317 zone created inside it later takes no
/// glue, and the delegation is listed. Its plain PTR at an address of the block stays, and
/// the block gets none: the frozen parent answers the address's reverse name.
#[tokio::test]
async fn a_frozen_parent_of_a_later_classless_zone_is_left_as_it_was() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let net = lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    lab.actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("run");
    let before = lab.rrsets("2.0.192.in-addr.arpa").await;
    assert_eq!(before.len(), 1);

    run(&lab.ipam, vec![delete(net.into())]).await;
    lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    let report = lab
        .actuator
        .run(&cx, &PlanOptions::default(), None)
        .await
        .expect("run");
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await, before);
    assert_eq!(lab.rrsets("64/26.2.0.192.in-addr.arpa").await, Vec::new());
    let plan = lab.plan().await;
    assert!(
        plan.findings.iter().any(|finding| matches!(
            finding,
            DnsFinding::Delegation { parent, .. } if *parent == name("2.0.192.in-addr.arpa")
        )),
        "{:?}",
        plan.findings
    );
    assert_eq!(plan.batches, Vec::new());
}

/// An actuator run fenced with an epoch another member has moved past writes no record.
/// The reverse zone it creates is not fenced: a zone creation takes no fence yet.
#[tokio::test]
async fn a_run_fenced_with_an_old_epoch_writes_no_record() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let old = view.counter(&LEADER_EPOCH).expect("epoch");
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    let mut office = tenko_store::WriteBatch::for_request(&cx);
    office.bump(LEADER_EPOCH);
    lab.store
        .propose(office)
        .await
        .expect("another member takes office");

    let report = lab
        .actuator
        .run(&cx, &PlanOptions::default(), Some(old))
        .await
        .expect("run");
    assert_eq!(report.rrsets_changed, 0);
    assert!(
        !report.failures.is_empty()
            && report
                .failures
                .iter()
                .all(|failure| failure.code == "sys.store.precondition_failed"),
        "{:?}",
        report.failures
    );
    assert_eq!(lab.rrsets("example.test").await.len(), 0);
    assert_eq!(lab.rrsets("2.0.192.in-addr.arpa").await.len(), 0);

    let report = lab
        .actuator
        .run(&cx, &PlanOptions::default(), Some(old + 1))
        .await
        .expect("run");
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(lab.rrsets("example.test").await.len(), 1);
}

/// The move preview's DNS part names a zone (an automatic step) only where the planner
/// writes the name: not for a name under a child zone of another kind.
#[tokio::test]
async fn the_move_preview_names_no_zone_for_a_name_under_a_child_zone_of_another_kind() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.network("192.0.2.0/24").await;
    let hidden = lab.named("192.0.2.10", "x.sub.example.test").await;
    let shown = lab.named("192.0.2.11", "host-a.example.test").await;
    lab.zones
        .create(
            &person(),
            child_zone("sub.example.test", ZoneKind::Secondary),
        )
        .await
        .expect("child zone");
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let moved: Vec<MovedAddress> = [(hidden, "192.0.2.20"), (shown, "192.0.2.21")]
        .into_iter()
        .map(|(id, to)| {
            let (old, _) = view
                .get_typed(&tenko_ipam::tables::ADDRESSES, &id)
                .expect("read")
                .expect("address");
            MovedAddress {
                old,
                new_id: tenko_core::AddressId::generate(),
                new_ip: to.parse().expect("ip"),
            }
        })
        .collect();
    let changes = tenko_ipam::dns::moves::preview(view.as_ref(), &moved).expect("preview");
    assert_eq!(changes[0].zone, None);
    assert_eq!(changes[1].zone, Some(name("example.test")));
}

#[test]
fn chunks_keep_the_changes_of_one_owner_together() {
    let change = |owner: &str, delete: bool| RecordChange {
        name: name(owner),
        rtype: Rtype::A,
        before: Vec::new(),
        after: if delete {
            Vec::new()
        } else {
            vec![RecordData::A {
                address: "192.0.2.1".parse().expect("ip"),
            }]
        },
        addresses: Vec::new(),
    };
    let mut changes: Vec<RecordChange> = (0..plan::MAX_CHANGES - 1)
        .map(|index| change(&format!("h{index}.example.test"), false))
        .collect();
    changes.push(change("last.example.test", true));
    changes.push(change("last.example.test", false));
    changes.push(change("z.example.test", false));
    let parts = chunks(&changes);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].len(), plan::MAX_CHANGES - 1);
    assert_eq!(parts[1].len(), 3);
    assert_eq!(chunks(&[]).len(), 0);
}

// ----- where a PTR goes (`tenko_dns::placement`) ------------------------------------------

/// A lab with the forward zone, a network `192.0.2.0/24` whose reverse setting is `off`
/// and the reverse zone `2.0.192.in-addr.arpa` made by a person, so that IPAM writes into
/// it and creates nothing.
async fn person_reverse_lab() -> (Lab, ZoneId) {
    let lab = lab().await;
    lab.zone("example.test").await;
    let net = lab.network("192.0.2.0/24").await;
    off(&lab, net).await;
    let parent = lab.zone("2.0.192.in-addr.arpa").await;
    (lab, parent)
}

/// The reasons of the plan's `PtrRefused` findings, by address.
fn refused(plan: &DnsPlan) -> Vec<(String, String)> {
    plan.findings
        .iter()
        .filter_map(|finding| match finding {
            DnsFinding::PtrRefused { ip, reason, .. } => Some((ip.to_string(), reason.clone())),
            _ => None,
        })
        .collect()
}

async fn actuate(lab: &Lab) -> Vec<String> {
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    let mut failures = Vec::new();
    for _ in 0..2 {
        let report = lab
            .actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        failures.extend(
            report
                .failures
                .into_iter()
                .map(|f| format!("{}: {}", f.zone, f.code)),
        );
    }
    failures
}

/// The positive pair of the refusals below: a plain reverse zone takes the PTR at the
/// plain name, as before.
#[tokio::test]
async fn ipam_ptr_in_plain_zone_unchanged() {
    let (lab, _) = person_reverse_lab().await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    let plan = lab.plan().await;
    assert_eq!(
        change_names(&plan, "2.0.192.in-addr.arpa"),
        [("10.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1)]
    );
    assert_eq!(refused(&plan), Vec::new());
}

/// A delegation at or above the reverse name inside the zone sends the query elsewhere:
/// no PTR there, and a finding.
#[tokio::test]
async fn ipam_ptr_below_in_zone_delegation_refused() {
    let (lab, parent) = person_reverse_lab().await;
    manual(
        &lab,
        parent,
        "10.2.0.192.in-addr.arpa",
        Rtype::NS,
        RecordData::Ns {
            host: name("ns1.example.test"),
        },
    )
    .await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    let plan = lab.plan().await;
    assert_eq!(change_names(&plan, "2.0.192.in-addr.arpa"), Vec::new());
    let reasons = refused(&plan);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(
        reasons[0]
            .1
            .contains("delegation or DNAME at 10.2.0.192.in-addr.arpa")
    );
}

/// A DNAME at the apex of the reverse zone redirects every name below it.
#[tokio::test]
async fn dname_at_reverse_apex_refuses_ptr() {
    let (lab, parent) = person_reverse_lab().await;
    manual(
        &lab,
        parent,
        "2.0.192.in-addr.arpa",
        Rtype::DNAME,
        RecordData::Dname {
            target: name("2.0.192.reverse.example.test"),
        },
    )
    .await;
    lab.named("192.0.2.10", "host-a.example.test").await;
    let plan = lab.plan().await;
    assert_eq!(change_names(&plan, "2.0.192.in-addr.arpa"), Vec::new());
    assert_eq!(refused(&plan).len(), 1, "{:?}", plan.findings);
}

/// An RFC 2317 zone the parent's names do not lead to (no CNAME there) takes no PTR: the
/// parent answers the plain name, so the PTR goes there.
#[tokio::test]
async fn block_without_glue_under_tenko_parent_places_plain() {
    let (lab, _) = person_reverse_lab().await;
    lab.zone("64/26.2.0.192.in-addr.arpa").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    let plan = lab.plan().await;
    assert_eq!(
        change_names(&plan, "2.0.192.in-addr.arpa"),
        [("70.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR, 1)]
    );
    assert_eq!(
        change_names(&plan, "64/26.2.0.192.in-addr.arpa"),
        Vec::new()
    );
}

/// A CNAME at the address's name in the block, where its PTR would stand, is a refusal: the
/// PTR is not written, and the other PTRs of the zone's batch are.
#[tokio::test]
async fn cname_at_block_target_refused_and_chunk_writes() {
    let lab = lab().await;
    lab.zone("example.test").await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa").await;
    lab.network("192.0.2.64/26").await;
    let block = lab.zone("64/26.2.0.192.in-addr.arpa").await;
    manual(
        &lab,
        block,
        "70.64/26.2.0.192.in-addr.arpa",
        Rtype::CNAME,
        RecordData::Cname {
            target: name("elsewhere.example.test"),
        },
    )
    .await;
    lab.named("192.0.2.70", "cam.example.test").await;
    lab.named("192.0.2.71", "door.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let owners: Vec<(String, Rtype)> = lab
        .rrsets("64/26.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, rtype, ..)| (owner, rtype))
        .collect();
    assert_eq!(
        owners,
        [
            ("70.64/26.2.0.192.in-addr.arpa".to_owned(), Rtype::CNAME),
            ("71.64/26.2.0.192.in-addr.arpa".to_owned(), Rtype::PTR),
        ]
    );
    let reasons = refused(&lab.plan().await);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert_eq!(reasons[0].0, "192.0.2.70");
}

/// An RFC 2317 zone no longer kept loses the PTR of a deleted address, as a plain one does.
#[tokio::test]
async fn deleted_address_ptr_leaves_frozen_block_zone() {
    let lab = lab().await;
    lab.zone("example.test").await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa").await;
    let net = lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    let gone = lab.named("192.0.2.71", "door.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(lab.rrsets("64/26.2.0.192.in-addr.arpa").await.len(), 2);

    off(&lab, net).await;
    run(&lab.ipam, vec![delete(gone.into())]).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let block: Vec<String> = lab
        .rrsets("64/26.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, ..)| owner)
        .collect();
    assert!(
        !block.contains(&"71.64/26.2.0.192.in-addr.arpa".to_owned()),
        "{block:?}"
    );
    assert_eq!(lab.plan().await.batches, Vec::new());
}

/// A block comes under a parent that holds the address's plain PTR: one run writes the
/// CNAME in place of the plain PTR and the PTR in the block, and no batch fails.
#[tokio::test]
async fn a_new_block_replaces_a_plain_ptr_in_one_run() {
    let (lab, _) = person_reverse_lab().await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(prefix(
            Some(other_id),
            "192.0.2.64/26",
        ))],
    )
    .await;
    lab.zone("64/26.2.0.192.in-addr.arpa").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let at_plain: Vec<Rtype> = lab
        .rrsets("2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .filter(|(owner, ..)| owner == "70.2.0.192.in-addr.arpa")
        .map(|(_, rtype, ..)| rtype)
        .collect();
    assert_eq!(at_plain, [Rtype::CNAME]);
    let block: Vec<String> = lab
        .rrsets("64/26.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, ..)| owner)
        .collect();
    assert_eq!(block, ["70.64/26.2.0.192.in-addr.arpa"]);
}

/// A narrower block comes under a block that has the address's PTR: the run that re-points
/// the parent's CNAME keeps the PTR the stored CNAME still leads to, and the next run
/// deletes it, so the name answers between the two zones' batches.
#[tokio::test]
async fn a_repointed_glue_keeps_the_old_ptr_for_one_run() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa").await;
    lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let wide = async || {
        lab.rrsets("64/26.2.0.192.in-addr.arpa")
            .await
            .iter()
            .any(|(owner, ..)| owner == "70.64/26.2.0.192.in-addr.arpa")
    };
    assert!(wide().await);

    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(prefix(
            Some(other_id),
            "192.0.2.64/27",
        ))],
    )
    .await;
    lab.zone("64/27.2.0.192.in-addr.arpa").await;
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    let once = async || {
        let report = lab
            .actuator
            .run(&cx, &PlanOptions::default(), None)
            .await
            .expect("run");
        assert!(report.failures.is_empty(), "{:?}", report.failures);
    };
    once().await;
    assert!(wide().await, "the run that re-points keeps the old PTR");
    let narrow: Vec<String> = lab
        .rrsets("64/27.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, ..)| owner)
        .collect();
    assert_eq!(narrow, ["70.64/27.2.0.192.in-addr.arpa"]);
    once().await;
    assert!(!wide().await, "the next run deletes it");
}

/// The parent and the block both no longer kept, with IPAM's glue stored: the PTR of a
/// live address stays in the block, and the CNAME it stands behind stays in the parent.
#[tokio::test]
async fn frozen_parent_keeps_the_glue_a_live_ptr_stands_behind() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    let parent_input = prefix(Some(other_id), "192.0.2.0/24");
    let parent = parent_input.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreatePrefix(parent_input)]).await;
    let block = lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let glue = |sets: &[(String, Rtype, Origin, Vec<RecordData>)]| {
        sets.iter()
            .any(|(owner, rtype, ..)| owner == "70.2.0.192.in-addr.arpa" && *rtype == Rtype::CNAME)
    };
    assert!(glue(&lab.rrsets("2.0.192.in-addr.arpa").await));

    off(&lab, parent).await;
    off(&lab, block).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert!(glue(&lab.rrsets("2.0.192.in-addr.arpa").await));
    let owners: Vec<String> = lab
        .rrsets("64/26.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, ..)| owner)
        .collect();
    assert_eq!(owners, ["70.64/26.2.0.192.in-addr.arpa"]);
}

/// A live address renamed after its block froze: the old name goes from the block, and
/// the frozen block takes nothing new.
#[tokio::test]
async fn a_renamed_address_in_a_frozen_block_loses_its_old_name() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let net = lab.network("192.0.2.64/26").await;
    let cam = lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    off(&lab, net).await;
    run(
        &lab.ipam,
        vec![IpamCommand::UpdateAddress(UpdateAddress {
            id: cam,
            expected: None,
            patch: AddressPatch {
                dns_name: Some(Some(fqdn("door.example.test"))),
                ..AddressPatch::default()
            },
        })],
    )
    .await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert_eq!(lab.rrsets("64/26.2.0.192.in-addr.arpa").await, Vec::new());
}

/// A block no longer kept whose parent Tenko does not serve (none, or a forward zone): the
/// outside parent's CNAMEs still lead there, so the PTR of a live address stays, and the
/// PTR of a deleted one goes.
#[tokio::test]
async fn frozen_block_under_an_outside_parent_keeps_live_ptrs() {
    for forward_parent in [false, true] {
        let lab = lab().await;
        lab.zone("example.test").await;
        if forward_parent {
            lab.zones
                .create(
                    &person(),
                    child_zone("2.0.192.in-addr.arpa", ZoneKind::Forward),
                )
                .await
                .expect("forward parent");
        }
        let net = lab.network("192.0.2.64/26").await;
        lab.named("192.0.2.70", "cam.example.test").await;
        let gone = lab.named("192.0.2.71", "door.example.test").await;
        assert_eq!(actuate(&lab).await, Vec::<String>::new());
        assert_eq!(lab.rrsets("64/26.2.0.192.in-addr.arpa").await.len(), 2);

        off(&lab, net).await;
        run(&lab.ipam, vec![delete(gone.into())]).await;
        assert_eq!(actuate(&lab).await, Vec::<String>::new());
        let block: Vec<(String, Vec<RecordData>)> = lab
            .rrsets("64/26.2.0.192.in-addr.arpa")
            .await
            .into_iter()
            .map(|(owner, _, _, records)| (owner, records))
            .collect();
        assert_eq!(
            block,
            [(
                "70.64/26.2.0.192.in-addr.arpa".to_owned(),
                vec![RecordData::Ptr {
                    target: name("cam.example.test")
                }]
            )],
            "forward parent: {forward_parent}"
        );
    }
}

/// Overlapping managed blocks under a parent Tenko keeps: one CNAME per address, into the
/// most specific block, and the parent's batch writes (a CNAME of two records failed it).
#[tokio::test]
async fn overlapping_blocks_want_one_glue_target() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa").await;
    lab.network("192.0.2.64/26").await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(prefix(
            Some(other_id),
            "192.0.2.64/27",
        ))],
    )
    .await;
    lab.named("192.0.2.70", "cam.example.test").await;
    lab.named("192.0.2.100", "door.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let parent = lab.rrsets("2.0.192.in-addr.arpa").await;
    let cname = |owner: &str| {
        parent
            .iter()
            .find(|(name, rtype, ..)| name == owner && *rtype == Rtype::CNAME)
            .map(|(.., records)| records.clone())
    };
    let target = |text: &str| Some(vec![RecordData::Cname { target: name(text) }]);
    assert_eq!(
        cname("70.2.0.192.in-addr.arpa"),
        target("70.64/27.2.0.192.in-addr.arpa")
    );
    assert_eq!(
        cname("100.2.0.192.in-addr.arpa"),
        target("100.64/26.2.0.192.in-addr.arpa")
    );
    let ptrs = |sets: Vec<(String, Rtype, Origin, Vec<RecordData>)>| -> Vec<String> {
        sets.into_iter()
            .filter(|(_, rtype, ..)| *rtype == Rtype::PTR)
            .map(|(owner, ..)| owner)
            .collect()
    };
    assert_eq!(
        ptrs(lab.rrsets("64/27.2.0.192.in-addr.arpa").await),
        ["70.64/27.2.0.192.in-addr.arpa"]
    );
    assert_eq!(
        ptrs(lab.rrsets("64/26.2.0.192.in-addr.arpa").await),
        ["100.64/26.2.0.192.in-addr.arpa"]
    );
}

/// Two kept RFC 2317 zones hold the address and no zone answers its plain name: the PTR
/// written before stays, and a finding asks a person to choose. A frozen zone beside a kept
/// one does not count: the kept one takes the PTR.
#[tokio::test]
async fn two_kept_blocks_hold_stored_ptrs_and_a_frozen_one_does_not_count() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let wide = |sets: Vec<(String, Rtype, Origin, Vec<RecordData>)>| {
        sets.iter()
            .any(|(owner, ..)| owner == "70.64/26.2.0.192.in-addr.arpa")
    };
    assert!(wide(lab.rrsets("64/26.2.0.192.in-addr.arpa").await));

    let narrow_input = prefix(Some(other_id), "192.0.2.64/27");
    let narrow = narrow_input.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreatePrefix(narrow_input)]).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert!(wide(lab.rrsets("64/26.2.0.192.in-addr.arpa").await));
    assert_eq!(lab.rrsets("64/27.2.0.192.in-addr.arpa").await, Vec::new());
    let reasons = refused(&lab.plan().await);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].1.contains("no zone answers its reverse name"));

    off(&lab, narrow).await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    assert!(wide(lab.rrsets("64/26.2.0.192.in-addr.arpa").await));
    assert_eq!(refused(&lab.plan().await), Vec::new());
}

/// A forward parent sends the client to the block through the outside parent's CNAME: the
/// PTR goes to the one kept block that holds the address.
#[tokio::test]
async fn forward_parent_places_ptr_in_block() {
    let lab = lab().await;
    lab.zone("example.test").await;
    lab.zones
        .create(
            &person(),
            child_zone("2.0.192.in-addr.arpa", ZoneKind::Forward),
        )
        .await
        .expect("forward parent");
    lab.network("192.0.2.64/26").await;
    lab.named("192.0.2.70", "cam.example.test").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    let block: Vec<String> = lab
        .rrsets("64/26.2.0.192.in-addr.arpa")
        .await
        .into_iter()
        .map(|(owner, ..)| owner)
        .collect();
    assert_eq!(block, ["70.64/26.2.0.192.in-addr.arpa"]);
}

/// The frozen set DDNS reads with the slim loader is the set the planner's full load
/// freezes (its `ReverseOrphaned` findings), so a change to what decides it cannot split
/// them.
#[tokio::test]
async fn the_slim_frozen_set_equals_the_planners() {
    let lab = lab().await;
    lab.zone("example.test").await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;
    let off_net = lab.network("192.0.2.0/24").await;
    lab.network("198.51.100.0/24").await;
    let gone_input = prefix(Some(other_id), "203.0.113.0/24");
    let gone = gone_input.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreatePrefix(gone_input)]).await;
    lab.network("2001:db8:1::/64").await;
    assert_eq!(actuate(&lab).await, Vec::<String>::new());
    off(&lab, off_net).await;
    run(&lab.ipam, vec![delete(gone.into())]).await;

    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let slim = plan::frozen_zones(view.as_ref()).expect("frozen");
    let full: std::collections::BTreeSet<ZoneId> = lab
        .plan()
        .await
        .findings
        .iter()
        .filter_map(|finding| match finding {
            DnsFinding::ReverseOrphaned { zone, .. } => Some(*zone),
            _ => None,
        })
        .collect();
    assert_eq!(full.len(), 2, "{full:?}");
    assert_eq!(slim, full);
}
