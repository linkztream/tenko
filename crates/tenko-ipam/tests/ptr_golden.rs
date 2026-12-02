//! Every PTR the DNS engine answered before the placement rule (`tenko_dns::placement`)
//! still answers after it, in each kind of deployment the rule meets: a plain reverse zone,
//! a frozen one, RFC 2317 blocks with IPAM's glue, a frozen block, overlapping blocks, a
//! secondary parent with transferred glue, and glue of the origin `ad` (a takeover flip's).
//!
//! The rows are the planner's from before the rule: `fixtures/ptr_golden.json` was written
//! once by that planner (`TENKO_PTR_GOLDEN=write`) and is never written again, so the test
//! runs today's planner on yesterday's rows, as an upgrade does.

mod common;

use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use common::{address, person, prefix, run, supernet, vrf};
use serde::{Deserialize, Serialize};
use tenko_core::{
    AddressId, PrefixId, RequestCtx, SystemComponent, VrfId,
    dns::{
        DnsName, Origin, Rdata, RecordData, RrSet, Rtype, ScopeName, SerialPolicy, SoaDefaults,
        ZoneId, ZoneKind, tables::RRSETS,
    },
    ipam::{DnsReverse, Stamp},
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
    dns::{DnsActuator, PlanOptions, reverse},
};
use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/ptr_golden.json"
);

/// The named addresses, with the deployment each stands for.
const NAMED: [(&str, &str, &str); 11] = [
    ("2001:db8:1::10", "v6.example.test", "plain IPv6 zone"),
    (
        "2001:db8:2::10",
        "v6-frozen.example.test",
        "frozen plain zone",
    ),
    ("192.0.2.70", "block.example.test", "block with IPAM glue"),
    ("192.0.2.130", "frozen-block.example.test", "frozen block"),
    ("192.0.2.200", "ad.example.test", "glue of origin ad"),
    (
        "198.51.100.10",
        "overlap-a.example.test",
        "overlapping blocks, /26",
    ),
    (
        "198.51.100.40",
        "overlap-c.example.test",
        "overlapping blocks, /26 only",
    ),
    ("203.0.113.70", "secondary.example.test", "secondary parent"),
    // Deleted before the last run: gone from every answer.
    ("2001:db8:2::11", "", "frozen plain zone, deleted"),
    ("192.0.2.131", "", "frozen block, deleted"),
    // In the other VRF.
    (
        "198.51.100.20",
        "overlap-b.example.test",
        "overlapping blocks, /27",
    ),
];

/// What the planner left: the rows below the apexes, and the engine's PTR answers.
#[derive(Debug, Serialize, Deserialize)]
struct Golden {
    /// Every RRset other than an apex SOA or NS set, with its zone's apex.
    rows: Vec<(DnsName, RrSet)>,
    /// The PTR targets the engine answers for each address of [`NAMED`].
    answers: BTreeMap<String, Vec<String>>,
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
}

impl Lab {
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

    /// A network prefix and its reverse zone, made by hand as the actuator would.
    async fn network(&mut self, vrf: Option<VrfId>, cidr: &str) -> PrefixId {
        let input = prefix(vrf, cidr);
        let id = input.id.expect("id");
        run(&self.ipam, vec![IpamCommand::CreatePrefix(input)]).await;
        let zone = reverse::zones_for(cidr.parse().expect("cidr"))[0]
            .name()
            .to_string();
        self.zone(&zone, ZoneKind::Primary, Some(id)).await;
        id
    }

    async fn named(&self, vrf: Option<VrfId>, ip: &str, dns: &str) -> AddressId {
        let mut input = address(vrf, ip);
        input.dns_name = Some(Fqdn::new(dns).expect("fqdn"));
        let id = input.id.expect("id");
        run(&self.ipam, vec![IpamCommand::CreateAddress(input)]).await;
        id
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

    /// The RFC 2317 CNAMEs a takeover flip (`ad`) and a transfer left, as they stand.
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
    async fn actuate(&self) -> Vec<String> {
        let cx = RequestCtx::system(SystemComponent::Reconciler);
        let mut failures = Vec::new();
        for _ in 0..2 {
            let report = self
                .actuator
                .run(&cx, &PlanOptions::default(), None)
                .await
                .expect("run");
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

    /// The PTR targets the engine answers for each address of [`NAMED`].
    async fn answers(&self) -> BTreeMap<String, Vec<String>> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let index = ZoneIndex::build(&read_image(view.as_ref()).expect("image"));
        NAMED
            .iter()
            .map(|(ip, ..)| {
                let ip: IpAddr = ip.parse().expect("ip");
                let owner = DnsName::new(&tenko_net::reverse::ptr_name(ip)).expect("owner");
                let mut chain = Chain::default();
                let lookup =
                    index.resolve(&DefaultScopes, &owner.to_wire(), Rtype::PTR, &mut chain);
                let targets = match lookup {
                    Lookup::Answer { rrset, .. } => rrset
                        .rdata
                        .iter()
                        .map(|rdata| match rdata.decode(Rtype::PTR) {
                            Ok(RecordData::Ptr { target }) => target.to_string(),
                            other => format!("{other:?}"),
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                (ip.to_string(), targets)
            })
            .collect()
    }
}

/// The intent and the zones of every deployment; with `actuate`, the planner before the
/// rule writes the rows as it went (a run before the second phase, which freezes zones).
async fn build(actuate: bool) -> Lab {
    let store = MemStore::default();
    let dyn_store = Arc::new(store.clone()) as Arc<dyn Store>;
    let ipam = IpamService::with_direct_jobs(Arc::clone(&dyn_store)).expect("ipam");
    ipam.ensure_defaults(&RequestCtx::system(SystemComponent::Ipam))
        .await
        .expect("defaults");
    let zones = ZoneService::with_direct_jobs(dyn_store, None, ZoneConfig::default());
    let actuator = DnsActuator::new(Arc::clone(&zones));
    let mut lab = Lab {
        ipam,
        zones,
        actuator,
        store,
        apexes: BTreeMap::new(),
    };
    lab.zone("example.test", ZoneKind::Primary, None).await;
    let other = vrf("other");
    let other_id = other.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreateVrf(other)]).await;

    lab.network(None, "2001:db8:1::/64").await;
    let v6_frozen = lab.network(None, "2001:db8:2::/64").await;
    run(
        &lab.ipam,
        vec![IpamCommand::CreatePrefix(supernet(None, "192.0.2.0/24"))],
    )
    .await;
    lab.zone("2.0.192.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.network(None, "192.0.2.64/26").await;
    let frozen_block = lab.network(None, "192.0.2.128/26").await;
    // A block a person keeps, with glue a takeover flip left as `ad`.
    let ad_net = prefix(None, "192.0.2.192/26");
    let ad_id = ad_net.id.expect("id");
    run(&lab.ipam, vec![IpamCommand::CreatePrefix(ad_net)]).await;
    lab.reverse(ad_id, DnsReverse::Off).await;
    lab.zone("192/26.2.0.192.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.zone("100.51.198.in-addr.arpa", ZoneKind::Primary, None)
        .await;
    lab.network(None, "198.51.100.0/26").await;
    lab.network(Some(other_id), "198.51.100.0/27").await;
    lab.zone("113.0.203.in-addr.arpa", ZoneKind::Secondary, None)
        .await;
    lab.network(None, "203.0.113.64/26").await;

    let mut deleted = Vec::new();
    for (ip, dns, _) in NAMED {
        let vrf = (ip == "198.51.100.20").then_some(other_id);
        let dns = if dns.is_empty() {
            "deleted.example.test"
        } else {
            dns
        };
        let id = lab.named(vrf, ip, dns).await;
        if dns == "deleted.example.test" {
            deleted.push(id);
        }
    }
    if actuate {
        lab.put_glue().await;
        lab.actuate().await;
    }

    lab.reverse(v6_frozen, DnsReverse::Off).await;
    lab.reverse(frozen_block, DnsReverse::Off).await;
    for id in deleted {
        let delete = IpamCommand::Delete {
            object: id.into(),
            expected: None,
            cascade: true,
        };
        run(&lab.ipam, vec![delete]).await;
    }
    lab
}

#[tokio::test]
async fn upgraded_rfc2317_datadir_answers_every_ptr() {
    if std::env::var("TENKO_PTR_GOLDEN").as_deref() == Ok("write") {
        let lab = build(true).await;
        lab.actuate().await;
        let golden = Golden {
            rows: lab.rows().await,
            answers: lab.answers().await,
        };
        let text = serde_json::to_string_pretty(&golden).expect("json");
        std::fs::write(FIXTURE, text + "\n").expect("write the fixture");
    }
    let golden: Golden =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("fixture")).expect("json");
    let lab = build(false).await;
    // IPAM's rows through the zone service, as the actuator wrote them (its counters come
    // with them); the others as a transfer or a flip left them.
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
    assert_eq!(
        lab.answers().await,
        golden.answers,
        "the rows answer as they did"
    );

    assert_eq!(
        lab.actuate().await,
        Vec::<String>::new(),
        "every batch writes"
    );
    let after = lab.answers().await;
    for (ip, dns, deployment) in NAMED {
        let before = &golden.answers[ip];
        if dns.is_empty() {
            assert_eq!(
                after[ip],
                Vec::<String>::new(),
                "{deployment}: {ip} answers nothing"
            );
        } else {
            assert!(
                before.is_empty() || &after[ip] == before,
                "{deployment}: {ip} answers as before"
            );
            assert_eq!(after[ip], [dns], "{deployment}: {ip} answers its name");
        }
    }
}
