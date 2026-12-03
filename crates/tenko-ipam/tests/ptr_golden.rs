//! Every record the DNS engine answered before the placement rule (`tenko_dns::placement`)
//! answers the same after it, in each kind of deployment the rule meets, except the moves
//! each set lists; every live named address answers its name.
//!
//! - Set A (`fixtures/ptr_golden.json`): a plain IPv6 zone, a frozen one, RFC 2317 blocks
//!   with IPAM's glue, a frozen block, overlapping blocks, a secondary parent with
//!   transferred glue, and glue of the origin `ad` (a takeover flip's).
//! - Set B (`fixtures/ptr_golden_b.json`): a frozen block under a parent outside Tenko, a
//!   frozen parent with a frozen block and its stored glue, a plain IPv4 zone of IPAM's,
//!   one address in two VRFs, and addresses `planned` and `deprecated`.
//!
//! Each fixture holds the rows the planner before the rule wrote, recorded once with that
//! planner; the test runs today's planner on them, as an upgrade does: first with the
//! reconciler's `dns_actuator` off (nothing changes), then with the orphan rule `propose`
//! (nothing is deleted), then as configured by default.

mod common;

use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use common::{address, person, prefix, run, supernet, vrf};
use serde::{Deserialize, Serialize};
use tenko_core::{
    AddressId, PrefixId, RequestCtx, SystemComponent, Timestamp, VrfId,
    dns::{
        DnsName, Origin, Rdata, RecordData, RrSet, Rtype, ScopeName, SerialPolicy, SoaDefaults,
        ZoneId, ZoneKind, tables::RRSETS,
    },
    ipam::{DnsReverse, Stamp, Status},
    net::Fqdn,
};
use tenko_dns::{
    Index, Lookup,
    index::{Chain, DefaultScopes},
    store_feed::read_image,
    tree::ZoneIndex,
    zone::{
        NewZone, RrSetFilter, ZoneConfig, ZoneService,
        records::{Change, Op},
    },
};
use tenko_ipam::{
    IpamCommand, IpamService,
    command::{PrefixPatch, UpdatePrefix},
    dns::{DnsActuator, OrphanRule, PlanOptions, reverse},
    reconcile::{Reconciler, ReconcilerConfig},
};
use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

/// A named address: its IP, its name (empty: deleted before the last run), what it stands
/// for, whether it is in the other VRF, and its status.
type Named = (&'static str, &'static str, &'static str, bool, Status);

const A: Set = Set {
    fixture: "ptr_golden.json",
    named: &[
        (
            "2001:db8:1::10",
            "v6.example.test",
            "plain IPv6 zone",
            false,
            Status::Active,
        ),
        (
            "2001:db8:2::10",
            "v6-frozen.example.test",
            "frozen plain zone",
            false,
            Status::Active,
        ),
        (
            "192.0.2.70",
            "block.example.test",
            "block with IPAM glue",
            false,
            Status::Active,
        ),
        (
            "192.0.2.130",
            "frozen-block.example.test",
            "frozen block",
            false,
            Status::Active,
        ),
        (
            "192.0.2.200",
            "ad.example.test",
            "glue of origin ad",
            false,
            Status::Active,
        ),
        (
            "198.51.100.10",
            "overlap-a.example.test",
            "overlapping blocks, /26",
            false,
            Status::Active,
        ),
        (
            "198.51.100.40",
            "overlap-c.example.test",
            "overlapping blocks, /26 only",
            false,
            Status::Active,
        ),
        (
            "203.0.113.70",
            "secondary.example.test",
            "secondary parent",
            false,
            Status::Active,
        ),
        (
            "2001:db8:2::11",
            "",
            "frozen plain zone, deleted",
            false,
            Status::Active,
        ),
        (
            "192.0.2.131",
            "",
            "frozen block, deleted",
            false,
            Status::Active,
        ),
        (
            "198.51.100.20",
            "overlap-b.example.test",
            "overlapping blocks, /27",
            true,
            Status::Active,
        ),
    ],
    // The overlapping blocks' PTRs move to the most specific block (the parent's CNAMEs
    // now write), and a deleted address's PTR in a frozen block goes: these answer nothing.
    moved: &[
        "10.0/26.100.51.198.in-addr.arpa",
        "20.0/26.100.51.198.in-addr.arpa",
        "131.128/26.2.0.192.in-addr.arpa",
    ],
};

const B: Set = Set {
    fixture: "ptr_golden_b.json",
    named: &[
        (
            "192.0.2.70",
            "outside.example.test",
            "frozen block, parent outside",
            false,
            Status::Active,
        ),
        (
            "192.0.2.71",
            "",
            "frozen block, parent outside, deleted",
            false,
            Status::Active,
        ),
        (
            "198.51.100.70",
            "both.example.test",
            "frozen parent and frozen block",
            false,
            Status::Active,
        ),
        (
            "203.0.113.10",
            "plain4.example.test",
            "plain IPv4 zone",
            false,
            Status::Active,
        ),
        (
            "203.0.113.20",
            "two-a.example.test",
            "one address in two VRFs",
            false,
            Status::Active,
        ),
        (
            "203.0.113.20",
            "two-b.example.test",
            "one address in two VRFs",
            true,
            Status::Active,
        ),
        (
            "203.0.113.30",
            "planned.example.test",
            "planned",
            false,
            Status::Planned,
        ),
        (
            "203.0.113.31",
            "deprecated.example.test",
            "deprecated",
            false,
            Status::Deprecated,
        ),
    ],
    // A deleted address's PTR in a frozen block goes (the planner before kept the zone
    // out of its diff): it answers nothing.
    moved: &["71.64/26.2.0.192.in-addr.arpa"],
};

/// One set of deployments: its fixture, its named addresses, and the owners whose
/// answers change on purpose.
struct Set {
    fixture: &'static str,
    named: &'static [Named],
    moved: &'static [&'static str],
}

/// What the planner before the rule left: the rows below the apexes.
#[derive(Debug, Serialize, Deserialize)]
struct Golden {
    /// Every RRset other than an apex SOA or NS set, with its zone's apex.
    rows: Vec<(DnsName, RrSet)>,
}

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn new_zone(apex: &str, kind: ZoneKind, reverse_of: Option<PrefixId>) -> NewZone {
    let servers = name("ns1.example.test");
    let mut zone = NewZone {
        name: name(apex),
        kind,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(servers.clone(), name("hostmaster.example.test")),
        name_servers: vec![servers],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of,
        catalog: false,
    };
    if kind == ZoneKind::Secondary {
        zone.name_servers = Vec::new();
        zone.source = Some(tenko_core::dns::SecondarySource {
            primaries: vec![tenko_core::dns::PrimaryServer {
                address: "192.0.2.53".parse().expect("ip"),
                port: 53,
                key: None,
                xot: false,
                tls_name: None,
            }],
        });
    }
    zone
}

struct Lab {
    ipam: Arc<IpamService>,
    zones: Arc<ZoneService>,
    actuator: DnsActuator,
    store: MemStore,
    apexes: BTreeMap<DnsName, ZoneId>,
    other: VrfId,
}

/// The answer to each `(name, type)`: the records in presentation form.
type Answers = BTreeMap<(DnsName, Rtype), Vec<String>>;

impl Lab {
    async fn new() -> Self {
        let store = MemStore::default();
        let dyn_store = Arc::new(store.clone()) as Arc<dyn Store>;
        let ipam = IpamService::with_direct_jobs(Arc::clone(&dyn_store)).expect("ipam");
        ipam.ensure_defaults(&RequestCtx::system(SystemComponent::Ipam))
            .await
            .expect("defaults");
        let zones = ZoneService::with_direct_jobs(dyn_store, None, ZoneConfig::default());
        let actuator = DnsActuator::new(Arc::clone(&zones));
        let other = vrf("other");
        let other_id = other.id.expect("id");
        run(&ipam, vec![IpamCommand::CreateVrf(other)]).await;
        let mut lab = Lab {
            ipam,
            zones,
            actuator,
            store,
            apexes: BTreeMap::new(),
            other: other_id,
        };
        lab.zone("example.test", ZoneKind::Primary, None).await;
        lab
    }

    async fn zone(&mut self, apex: &str, kind: ZoneKind, reverse_of: Option<PrefixId>) {
        let id = self
            .zones
            .create(&person(), new_zone(apex, kind, reverse_of))
            .await
            .expect("zone")
            .zone
            .id;
        self.apexes.insert(name(apex), id);
    }

    /// A network prefix and, unless `zone` is false, its reverse zone, made by hand as the
    /// actuator would.
    async fn network(&mut self, other: bool, cidr: &str, zone: bool) -> PrefixId {
        let input = prefix(other.then_some(self.other), cidr);
        let id = input.id.expect("id");
        run(&self.ipam, vec![IpamCommand::CreatePrefix(input)]).await;
        if zone {
            let apex = reverse::zones_for(cidr.parse().expect("cidr"))[0]
                .name()
                .to_string();
            self.zone(&apex, ZoneKind::Primary, Some(id)).await;
        }
        id
    }

    /// The set's named addresses; the ids of those deleted before the last run.
    async fn named(&self, set: &Set) -> Vec<AddressId> {
        let mut deleted = Vec::new();
        for &(ip, dns, _, other, status) in set.named {
            let mut input = address(other.then_some(self.other), ip);
            let dns = if dns.is_empty() {
                "deleted.example.test"
            } else {
                dns
            };
            input.dns_name = Some(Fqdn::new(dns).expect("fqdn"));
            input.status = Some(status);
            let id = input.id.expect("id");
            run(&self.ipam, vec![IpamCommand::CreateAddress(input)]).await;
            if dns == "deleted.example.test" {
                deleted.push(id);
            }
        }
        deleted
    }

    async fn reverse(&self, prefix: PrefixId, setting: DnsReverse) {
        let patch = PrefixPatch {
            dns_reverse: Some(Some(setting)),
            ..PrefixPatch::default()
        };
        let update = UpdatePrefix {
            id: prefix,
            expected: None,
            patch,
        };
        run(&self.ipam, vec![IpamCommand::UpdatePrefix(update)]).await;
    }

    async fn delete(&self, ids: Vec<AddressId>) {
        for id in ids {
            let delete = IpamCommand::Delete {
                object: id.into(),
                expected: None,
                cascade: true,
            };
            run(&self.ipam, vec![delete]).await;
        }
    }

    /// Writes rows as they stand, without the zone service's rules (a transfer's, a flip's).
    async fn put(&self, rows: &[RrSet]) {
        let cx = RequestCtx::system(SystemComponent::Dns);
        let mut batch = WriteBatch::for_request(&cx);
        for rrset in rows {
            batch
                .put_typed(&RRSETS, &rrset.key(), rrset)
                .expect("stage");
        }
        self.store.propose(batch).await.expect("put");
    }

    /// The RFC 2317 CNAMEs a takeover flip (`ad`) and a transfer left in set A.
    async fn put_glue(&self) {
        let cx = RequestCtx::system(SystemComponent::Dns);
        let glue = |apex: &str, owner: &str, target: &str, origin: Origin| RrSet {
            zone: self.apexes[&name(apex)],
            scope: ScopeName::DEFAULT,
            name: name(owner),
            rtype: Rtype::CNAME,
            ttl: 3600,
            rdata: vec![Rdata::from_data(&RecordData::Cname {
                target: name(target),
            })],
            origin,
            key: None,
            principal: None,
            updated: Stamp::new(cx.now, cx.principal.clone()),
        };
        self.put(&[
            glue(
                "2.0.192.in-addr.arpa",
                "200.2.0.192.in-addr.arpa",
                "200.192/26.2.0.192.in-addr.arpa",
                Origin::Ad,
            ),
            glue(
                "113.0.203.in-addr.arpa",
                "70.113.0.203.in-addr.arpa",
                "70.64/26.113.0.203.in-addr.arpa",
                Origin::Transfer,
            ),
        ])
        .await;
    }

    /// Runs the actuator twice, so a second pass sees the first one's rows; the failures.
    async fn actuate(&self, orphans: OrphanRule) -> Vec<String> {
        let cx = RequestCtx::system(SystemComponent::Reconciler);
        let options = PlanOptions {
            orphans,
            ..PlanOptions::default()
        };
        let mut failures = Vec::new();
        for _ in 0..2 {
            let report = self.actuator.run(&cx, &options, None).await.expect("run");
            failures.extend(
                report
                    .failures
                    .iter()
                    .map(|f| format!("{}: {}", f.zone, f.code)),
            );
        }
        failures
    }

    async fn rows(&self) -> Vec<(DnsName, RrSet)> {
        let view = self.zones.view(None).await.expect("view");
        let mut rows = Vec::new();
        for (apex, id) in &self.apexes {
            let zone = ZoneService::zone_by_name(view.as_ref(), apex)
                .expect("zones")
                .expect("zone")
                .zone;
            assert_eq!(zone.id, *id);
            let (sets, _) = ZoneService::rrsets(
                view.as_ref(),
                &zone,
                &RrSetFilter::scope(ScopeName::DEFAULT),
                None,
                usize::MAX,
            )
            .expect("rrsets");
            rows.extend(
                sets.into_iter()
                    .map(|(rrset, _)| rrset)
                    .filter(|rrset| {
                        &rrset.name != apex || !matches!(rrset.rtype, Rtype::SOA | Rtype::NS)
                    })
                    .map(|rrset| (apex.clone(), rrset)),
            );
        }
        rows
    }

    /// What the engine answers for each of `keys`.
    async fn answers(&self, keys: impl IntoIterator<Item = (DnsName, Rtype)>) -> Answers {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let index = ZoneIndex::build(&read_image(view.as_ref()).expect("image"));
        keys.into_iter()
            .map(|(owner, rtype)| {
                let mut chain = Chain::default();
                let lookup = index.resolve(&DefaultScopes, &owner.to_wire(), rtype, &mut chain);
                let records = match lookup {
                    Lookup::Answer { rrset, .. } => rrset
                        .rdata
                        .iter()
                        .map(|rdata| match rdata.decode(rtype) {
                            Ok(RecordData::Ptr { target }) => target.to_string(),
                            other => format!("{other:?}"),
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                ((owner, rtype), records)
            })
            .collect()
    }

    /// The PTR the engine answers for each named address's reverse name.
    async fn ptrs(&self, set: &Set) -> Answers {
        self.answers(set.named.iter().map(|(ip, ..)| {
            let ip: IpAddr = ip.parse().expect("ip");
            (name(&tenko_net::reverse::ptr_name(ip)), Rtype::PTR)
        }))
        .await
    }
}

/// Set A's intent and zones; with `actuate`, the planner writes the rows as it goes (a run
/// before the second phase, which freezes zones and deletes addresses).
async fn build_a(actuate: bool) -> Lab {
    let mut lab = Lab::new().await;
    lab.network(false, "2001:db8:1::/64", true).await;
    let v6_frozen = lab.network(false, "2001:db8:2::/64", true).await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.network(false, "192.0.2.64/26", true).await;
    let frozen_block = lab.network(false, "192.0.2.128/26", true).await;
    // A block a person keeps, with glue a takeover flip left as `ad`.
    let ad = lab.network(false, "192.0.2.192/26", false).await;
    lab.reverse(ad, DnsReverse::Off).await;
    lab.zone("192/26.2.0.192.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.zone("100.51.198.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.network(false, "198.51.100.0/26", true).await;
    lab.network(true, "198.51.100.0/27", true).await;
    lab.zone("113.0.203.in-addr.arpa", ZoneKind::Secondary, None)
        .await;
    lab.network(false, "203.0.113.64/26", true).await;
    let deleted = lab.named(&A).await;
    if actuate {
        lab.put_glue().await;
        lab.actuate(OrphanRule::Remove).await;
    }
    lab.reverse(v6_frozen, DnsReverse::Off).await;
    lab.reverse(frozen_block, DnsReverse::Off).await;
    lab.delete(deleted).await;
    lab
}

/// Set B's intent and zones, as [`build_a`].
async fn build_b(actuate: bool) -> Lab {
    let mut lab = Lab::new().await;
    // No zone of Tenko holds 2.0.192.in-addr.arpa: the provider's parent delegates the
    // block.
    let outside = lab.network(false, "192.0.2.64/26", true).await;
    let parent = lab.network(true, "198.51.100.0/24", true).await;
    let block = lab.network(false, "198.51.100.64/26", true).await;
    lab.network(false, "203.0.113.0/24", true).await;
    lab.network(true, "203.0.113.0/24", false).await;
    let deleted = lab.named(&B).await;
    if actuate {
        lab.actuate(OrphanRule::Remove).await;
    }
    lab.reverse(outside, DnsReverse::Off).await;
    lab.reverse(parent, DnsReverse::Off).await;
    lab.reverse(block, DnsReverse::Off).await;
    lab.delete(deleted).await;
    lab
}

/// Loads the set's golden rows into `lab`: IPAM's through the zone service, as the
/// actuator wrote them (their counters come with them), the others as they stand.
async fn load(lab: &Lab, set: &Set) {
    let path = format!(
        "{}/tests/fixtures/{}",
        env!("CARGO_MANIFEST_DIR"),
        set.fixture
    );
    let golden: Golden =
        serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("json");
    let mut ipam: BTreeMap<ZoneId, Vec<Change>> = BTreeMap::new();
    let mut others = Vec::new();
    for (apex, mut rrset) in golden.rows {
        rrset.zone = lab.apexes[&apex];
        if rrset.origin == Origin::Ipam {
            ipam.entry(rrset.zone).or_default().push(Change {
                op: Op::Set,
                scope: rrset.scope.clone(),
                name: rrset.name.clone(),
                rtype: rrset.rtype,
                ttl: Some(rrset.ttl),
                records: rrset.records().expect("records"),
                take_over: false,
                origin: Origin::Ipam,
            });
        } else {
            others.push(rrset);
        }
    }
    lab.put(&others).await;
    let cx = RequestCtx::system(SystemComponent::Reconciler);
    for (zone, changes) in ipam {
        lab.zones
            .change_records(&cx, zone, &changes, false)
            .await
            .expect("ipam rows");
    }
}

/// The keys of `rows`.
fn keys(rows: &[(DnsName, RrSet)]) -> Vec<(DnsName, Rtype)> {
    rows.iter()
        .map(|(_, rrset)| (rrset.name.clone(), rrset.rtype))
        .collect()
}

async fn check(lab: Lab, set: &Set) {
    load(&lab, set).await;
    let stored = lab.rows().await;
    let before = lab.answers(keys(&stored)).await;
    let ptrs_before = lab.ptrs(set).await;

    // The reconciler with `dns_actuator` off writes no record.
    let config = ReconcilerConfig {
        dns_actuator: false,
        ..ReconcilerConfig::default()
    };
    let reconciler = Reconciler::new(Arc::clone(&lab.ipam), config).expect("reconciler");
    reconciler.set_dns(Arc::new(DnsActuator::new(Arc::clone(&lab.zones))));
    reconciler
        .reconcile(Timestamp::now())
        .await
        .expect("reconcile");
    assert_eq!(lab.rows().await, stored, "dns_actuator off writes nothing");

    // The orphan rule `propose` deletes nothing.
    assert_eq!(lab.actuate(OrphanRule::Propose).await, Vec::<String>::new());
    let proposed = keys(&lab.rows().await);
    for key in keys(&stored) {
        assert!(proposed.contains(&key), "{key:?} deleted under propose");
    }

    assert_eq!(lab.actuate(OrphanRule::Remove).await, Vec::<String>::new());
    let after = lab.answers(keys(&stored)).await;
    for moved in set.moved {
        let key = (name(moved), Rtype::PTR);
        assert!(!before[&key].is_empty(), "{moved} answered before");
    }
    for (key, answer) in &before {
        if set.moved.contains(&key.0.as_str()) {
            assert_eq!(after[key], Vec::<String>::new(), "{key:?} answers nothing");
        } else {
            assert_eq!(&after[key], answer, "{key:?} answers as before");
        }
    }
    let ptrs_after = lab.ptrs(set).await;
    for &(ip, dns, deployment, _, status) in set.named {
        let ip: IpAddr = ip.parse().expect("ip");
        let key = (name(&tenko_net::reverse::ptr_name(ip)), Rtype::PTR);
        let answer = &ptrs_after[&key];
        if deployment.contains("parent outside") {
            // No zone of Tenko answers the plain name: the block's own row, compared above,
            // is what the outside parent's CNAME leads to.
            continue;
        }
        if dns.is_empty() || status == Status::Planned {
            assert!(
                !answer.iter().any(|target| target == dns),
                "{deployment}: {ip}"
            );
        } else {
            assert!(
                answer.iter().any(|target| target == dns),
                "{deployment}: {ip} {answer:?}"
            );
            let old = &ptrs_before[&key];
            assert!(
                old.is_empty() || old == answer,
                "{deployment}: {ip} answers as before"
            );
        }
    }
}

#[tokio::test]
async fn upgraded_rfc2317_datadir_answers_every_ptr() {
    check(build_a(false).await, &A).await;
}

#[tokio::test]
async fn upgraded_datadir_answers_frozen_outside_blocks_vrfs_and_statuses() {
    check(build_b(false).await, &B).await;
}
