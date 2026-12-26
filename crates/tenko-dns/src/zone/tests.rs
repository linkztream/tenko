//! Tests of the zone service over an in-memory store, with the jobs run in place.

use std::{fmt::Write as _, sync::Arc};

use tenko_core::cluster::LEADER_EPOCH;
use tenko_core::{
    RequestCtx, Revision, SystemComponent,
    dns::{
        AclEntry, DnsName, Origin, Rdata, RecordData, RrSet, RrSetKey, Rtype, ScopeName,
        SerialPolicy, SoaDefaults, TextBytes, TsigAlgorithm, ZoneKind, codes, tables::RRSETS,
    },
    ipam::Stamp,
    serde_util::HexBytes,
};
use tenko_store::{KeyRange, MemStore, ReadConsistency, ReadViewExt, Store, WriteBatch};
use tenko_vault::MemVault;

use super::{
    NewZone, ZoneConfig, ZoneService,
    acl::NewAcl,
    import::{ImportRequest, report_of},
    journal::{self, JournalLimits},
    keys::NewKey,
    records::{Change, Op},
};

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn service_with(config: ZoneConfig) -> (Arc<ZoneService>, Arc<MemStore>) {
    let store = Arc::new(MemStore::default());
    let vault = Arc::new(MemVault::with_store(Arc::clone(&store)));
    let service = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        Some(vault as Arc<dyn tenko_vault::Vault>),
        config,
    );
    (service, store)
}

fn new_service() -> (Arc<ZoneService>, Arc<MemStore>) {
    service_with(ZoneConfig::default())
}

fn new_zone(apex: &str) -> NewZone {
    NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(
            name(&format!("ns1.{apex}")),
            name(&format!("hostmaster.{apex}")),
        ),
        name_servers: vec![name(&format!("ns1.{apex}"))],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    }
}

fn a(owner: &str, addresses: &[&str]) -> Change {
    Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: Rtype::A,
        ttl: Some(300),
        records: addresses
            .iter()
            .map(|address| RecordData::A {
                address: address.parse().expect("address"),
            })
            .collect(),
        take_over: false,
        origin: Origin::Manual,
    }
}

async fn summary(service: &ZoneService, zone: tenko_core::dns::ZoneId) -> super::ZoneSummary {
    let view = service.view(None).await.expect("view");
    let row = ZoneService::zone(view.as_ref(), zone).expect("zone");
    ZoneService::summary(view.as_ref(), &row.zone).expect("summary")
}

#[tokio::test]
async fn a_primary_zone_starts_with_its_soa_and_ns() {
    let (service, _) = new_service();
    let created = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create");
    let summary = summary(&service, created.zone.id).await;
    assert_eq!(summary.soa_serial, 1);
    assert_eq!(summary.rrsets, 2);
    assert_eq!(summary.origins, vec![(Origin::Manual, 2)]);

    let error = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect_err("a second zone of the name");
    assert!(error.is(codes::ZONE_EXISTS), "{error:?}");

    let mut secondary = new_zone("example.test");
    secondary.kind = ZoneKind::Secondary;
    secondary.name = name("other.test");
    let error = service
        .create(&cx(), secondary.clone())
        .await
        .expect_err("no source");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
}

#[tokio::test]
async fn a_batch_writes_the_records_the_serial_and_a_journal_entry() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let changes = vec![a("www.example.test", &["192.0.2.10", "192.0.2.11"])];

    let dry = service
        .change_records(&cx(), zone.id, &changes, true)
        .await
        .expect("dry run");
    assert!(dry.dry_run && dry.written.is_none());
    assert_eq!(dry.diff.len(), 1);
    assert_eq!(dry.serial(), Some(2));
    assert_eq!(
        summary(&service, zone.id).await.rrsets,
        2,
        "a dry run writes nothing"
    );

    let done = service
        .change_records(&cx(), zone.id, &changes, false)
        .await
        .expect("write");
    assert!(done.written.is_some());
    assert_eq!(done.serial(), Some(2));
    let after = summary(&service, zone.id).await;
    assert_eq!((after.soa_serial, after.rrsets), (2, 3));

    let view = service.view(None).await.expect("view");
    let entries =
        journal::list(view.as_ref(), zone.id, &ScopeName::DEFAULT, None, 10).expect("journal");
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0].from_serial, entries[0].to_serial), (1, 2));
    assert_eq!(entries[0].removed[0].rtype, Rtype::SOA);
    assert_eq!(entries[0].added[0].rtype, Rtype::SOA);
    assert_eq!(entries[0].added.len(), 3);

    // The same batch again changes nothing and moves no serial.
    let again = service
        .change_records(&cx(), zone.id, &changes, false)
        .await
        .expect("again");
    assert!(again.diff.is_empty() && again.written.is_none());
    assert_eq!(summary(&service, zone.id).await.soa_serial, 2);
}

#[tokio::test]
async fn the_rules_between_rrsets_hold() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("www.example.test", &["192.0.2.10"])],
            false,
        )
        .await
        .expect("A");
    let cname = Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name("www.example.test"),
        rtype: Rtype::CNAME,
        ttl: None,
        records: vec![RecordData::Cname {
            target: name("web.example.test"),
        }],
        take_over: false,
        origin: Origin::Manual,
    };
    let error = service
        .change_records(&cx(), zone.id, std::slice::from_ref(&cname), false)
        .await
        .expect_err("CNAME beside A");
    assert!(error.is(codes::RECORD_CONFLICT), "{error:?}");

    // Deleting the A set in the same batch makes room for the CNAME.
    let delete = Change {
        op: Op::Delete,
        records: Vec::new(),
        ..a("www.example.test", &[])
    };
    service
        .change_records(&cx(), zone.id, &[delete, cname], false)
        .await
        .expect("swap");

    let soa = Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name("example.test"),
        rtype: Rtype::SOA,
        ttl: None,
        records: Vec::new(),
        take_over: false,
        origin: Origin::Manual,
    };
    let error = service
        .change_records(&cx(), zone.id, &[soa], false)
        .await
        .expect_err("SOA");
    assert!(error.is(codes::RECORD_INVALID), "{error:?}");

    let outside = a("www.other.test", &["192.0.2.1"]);
    let error = service
        .change_records(&cx(), zone.id, &[outside], false)
        .await
        .expect_err("outside");
    assert!(error.is(codes::RECORD_INVALID), "{error:?}");

    let ns_delete = Change {
        op: Op::Delete,
        scope: ScopeName::DEFAULT,
        name: name("example.test"),
        rtype: Rtype::NS,
        ttl: None,
        records: Vec::new(),
        take_over: false,
        origin: Origin::Manual,
    };
    let error = service
        .change_records(&cx(), zone.id, &[ns_delete], false)
        .await
        .expect_err("apex NS");
    assert!(error.is(codes::RECORD_INVALID), "{error:?}");
}

#[tokio::test]
async fn another_origin_needs_a_take_over() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let ipam = RrSet {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: name("host.example.test"),
        rtype: Rtype::A,
        ttl: 600,
        rdata: vec![Rdata::from_data(&RecordData::A {
            address: "192.0.2.20".parse().expect("address"),
        })],
        origin: Origin::Ipam,
        key: None,
        principal: None,
        updated: Stamp::new(cx().now, cx().principal),
    };
    let mut batch = WriteBatch::for_request(&cx());
    super::stage_put(&mut batch, None, &ipam).expect("stage");
    store.propose(batch).await.expect("ipam write");
    assert_eq!(
        summary(&service, zone.id).await.origins,
        vec![(Origin::Manual, 2), (Origin::Ipam, 1)]
    );

    let change = a("host.example.test", &["192.0.2.21"]);
    let error = service
        .change_records(&cx(), zone.id, std::slice::from_ref(&change), false)
        .await
        .expect_err("origin");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");
    assert_eq!(
        error.coded().params.get("origin").map(String::as_str),
        Some("ipam")
    );

    let take_over = Change {
        take_over: true,
        origin: Origin::Manual,
        ..change
    };
    let done = service
        .change_records(&cx(), zone.id, &[take_over], false)
        .await
        .expect("take over");
    assert_eq!(
        done.diff[0].after.as_ref().map(|rrset| rrset.origin),
        Some(Origin::Manual)
    );
    assert_eq!(
        summary(&service, zone.id).await.origins,
        vec![(Origin::Manual, 3)]
    );
}

/// The DHCID record type (RFC 4701), by which a DHCP writer holds a name.
const DHCID: Rtype = Rtype(49);

fn dhcp(owner: &str, record: RecordData) -> Change {
    Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: record.rtype(),
        ttl: Some(300),
        records: vec![record],
        take_over: false,
        origin: Origin::Dhcp,
    }
}

fn dhcid(owner: &str, last: u8) -> Change {
    dhcp(
        owner,
        RecordData::Unknown {
            rtype: DHCID,
            data: HexBytes(vec![0, 2, 1, last]),
        },
    )
}

fn aaaa(last: u8) -> RecordData {
    RecordData::Aaaa {
        address: format!("2001:db8::{last}").parse().expect("address"),
    }
}

/// A DHCP writer adds nothing beside data of another origin at a name it does not hold
/// (RFC 4703 section 5, ADR 0020 point 2), whatever the type: no `dhcp` AAAA beside a
/// `manual` A, no `dhcp` A beside a `manual` TXT. A name the writer holds (a `dhcp`
/// DHCID stands there) stays its to update; `ipam` data gives way only where the zone
/// lets dynamic writers replace it; a removal of its own records is never held up.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the cases of one rule, read top to bottom"
)]
async fn a_dhcp_writer_adds_nothing_beside_another_origin_at_a_name_it_does_not_hold() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let refused = |error: super::ZoneError, origin: &str| {
        assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");
        assert_eq!(
            error.coded().params.get("origin").map(String::as_str),
            Some(origin)
        );
    };

    // A manual A at the name: a dhcp AAAA (with its DHCID) is refused.
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("nas.example.test", &["192.0.2.9"])],
            false,
        )
        .await
        .expect("manual A");
    let error = service
        .change_records(
            &cx(),
            zone.id,
            &[
                dhcp("nas.example.test", aaaa(9)),
                dhcid("nas.example.test", 1),
            ],
            false,
        )
        .await
        .expect_err("a dhcp AAAA beside a manual A");
    refused(error, "manual");

    // A manual TXT at the name: a dhcp A is refused.
    service
        .change_records(
            &cx(),
            zone.id,
            &[Change {
                op: Op::Set,
                scope: ScopeName::DEFAULT,
                name: name("printer.example.test"),
                rtype: Rtype::TXT,
                ttl: Some(300),
                records: vec![RecordData::Txt {
                    strings: vec![TextBytes(b"model=1".to_vec())],
                }],
                take_over: false,
                origin: Origin::Manual,
            }],
            false,
        )
        .await
        .expect("manual TXT");
    let error = service
        .change_records(
            &cx(),
            zone.id,
            &[
                dhcp(
                    "printer.example.test",
                    RecordData::A {
                        address: "192.0.2.10".parse().expect("address"),
                    },
                ),
                dhcid("printer.example.test", 2),
            ],
            false,
        )
        .await
        .expect_err("a dhcp A beside a manual TXT");
    refused(error, "manual");

    // A name the writer holds: manual data added beside it later does not stop its updates,
    // and it removes its own records beside that data.
    service
        .change_records(
            &cx(),
            zone.id,
            &[
                dhcp(
                    "laptop.example.test",
                    RecordData::A {
                        address: "192.0.2.11".parse().expect("address"),
                    },
                ),
                dhcid("laptop.example.test", 3),
            ],
            false,
        )
        .await
        .expect("the dhcp name");
    service
        .change_records(
            &cx(),
            zone.id,
            &[Change {
                op: Op::Set,
                scope: ScopeName::DEFAULT,
                name: name("laptop.example.test"),
                rtype: Rtype::TXT,
                ttl: Some(300),
                records: vec![RecordData::Txt {
                    strings: vec![TextBytes(b"asset=7".to_vec())],
                }],
                take_over: false,
                origin: Origin::Manual,
            }],
            false,
        )
        .await
        .expect("a manual TXT beside the dhcp name");
    service
        .change_records(
            &cx(),
            zone.id,
            &[dhcp("laptop.example.test", aaaa(11))],
            false,
        )
        .await
        .expect("the holder adds its AAAA");
    service
        .change_records(
            &cx(),
            zone.id,
            &[
                Change {
                    op: Op::Delete,
                    records: Vec::new(),
                    ..dhcp("laptop.example.test", aaaa(11))
                },
                Change {
                    op: Op::Delete,
                    records: Vec::new(),
                    ..dhcp(
                        "laptop.example.test",
                        RecordData::A {
                            address: "192.0.2.11".parse().expect("address"),
                        },
                    )
                },
                Change {
                    op: Op::Delete,
                    records: Vec::new(),
                    ..dhcid("laptop.example.test", 3)
                },
            ],
            false,
        )
        .await
        .expect("the holder removes its records");

    // An ipam A at the name: a dhcp AAAA is refused until the zone lets dynamic writers
    // replace ipam data.
    let ipam = RrSet {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: name("server.example.test"),
        rtype: Rtype::A,
        ttl: 600,
        rdata: vec![Rdata::from_data(&RecordData::A {
            address: "192.0.2.20".parse().expect("address"),
        })],
        origin: Origin::Ipam,
        key: None,
        principal: None,
        updated: Stamp::new(cx().now, cx().principal),
    };
    let mut batch = WriteBatch::for_request(&cx());
    super::stage_put(&mut batch, None, &ipam).expect("stage");
    store.propose(batch).await.expect("ipam write");
    let changes = [
        dhcp("server.example.test", aaaa(20)),
        dhcid("server.example.test", 4),
    ];
    let error = service
        .change_records(&cx(), zone.id, &changes, false)
        .await
        .expect_err("a dhcp AAAA beside an ipam A");
    refused(error, "ipam");
    service
        .update(
            &cx(),
            zone.id,
            super::ZoneChange {
                update: Some(tenko_core::dns::UpdatePolicy {
                    may_replace_ipam: true,
                    ..tenko_core::dns::UpdatePolicy::default()
                }),
                ..super::ZoneChange::default()
            },
            None,
        )
        .await
        .expect("the zone lets dynamic writers replace ipam data");
    service
        .change_records(&cx(), zone.id, &changes, false)
        .await
        .expect("the dhcp AAAA where the zone allows it");
}

#[tokio::test]
async fn the_journal_stays_within_its_bound() {
    let (service, _) = service_with(ZoneConfig {
        journal: JournalLimits {
            entries: 5,
            days: 30,
            ..JournalLimits::default()
        },
        ..ZoneConfig::default()
    });
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    for round in 0..40u8 {
        let address = format!("192.0.2.{}", round + 1);
        service
            .change_records(
                &cx(),
                zone.id,
                &[a("churn.example.test", &[&address])],
                false,
            )
            .await
            .expect("change");
    }
    let view = service.view(None).await.expect("view");
    let entries =
        journal::list(view.as_ref(), zone.id, &ScopeName::DEFAULT, None, 100).expect("journal");
    assert_eq!(entries.len(), 5);
    assert_eq!(
        journal::count(view.as_ref(), zone.id, &ScopeName::DEFAULT).expect("count"),
        5
    );
    assert_eq!(entries[0].to_serial, 41, "newest first");
    assert_eq!(entries[4].to_serial, 37);
}

/// The journal entries per scope and their bytes, as stored, and the bytes row.
async fn journal_of(store: &dyn Store, zone: tenko_core::dns::ZoneId) -> (usize, u64, Option<u64>) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let range = KeyRange::prefix(tenko_core::codec::key::encode_key(&zone));
    let entries = view
        .scan(
            tenko_core::dns::tables::JOURNAL.name(),
            range,
            usize::MAX,
            false,
        )
        .expect("entries");
    let bytes = entries
        .iter()
        .map(|(_, stored)| stored.value.len() as u64)
        .sum();
    let row = view
        .get_typed(
            &tenko_core::dns::tables::JOURNAL_BYTES,
            &(zone, ScopeName::DEFAULT),
        )
        .expect("row")
        .map(|(bytes, _)| bytes);
    (entries.len(), bytes, row)
}

/// A zone whose journal outgrew a smaller bound (a node upgraded with the journals an earlier
/// version let grow) on a Raft store below its disk margin: a change is refused for disk
/// room, and the zone service trims the journal alone, to the bound, its row exact.
#[tokio::test]
async fn below_the_disk_margin_a_refused_change_trims_the_journal() {
    use tenko_core::testing::wait_until_async;
    use tenko_store::{
        Pressure,
        raft::{RaftStore, RaftStoreConfig},
        test_hooks::FREE_BYTES,
    };
    let mut config = RaftStoreConfig::new("unused");
    config.fsync_probe_samples = 0;
    let raft = Arc::new(RaftStore::open_temp(config).await.expect("open"));
    let store: Arc<dyn Store> = raft.clone();
    let open = |journal| {
        ZoneService::with_direct_jobs(
            Arc::clone(&store),
            None,
            ZoneConfig {
                journal,
                ..ZoneConfig::default()
            },
        )
    };
    let wide = open(JournalLimits::default());
    let zone = wide
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    for round in 0..10u8 {
        let address = format!("192.0.2.{}", round + 1);
        wide.change_records(
            &cx(),
            zone.id,
            &[a("churn.example.test", &[&address])],
            false,
        )
        .await
        .expect("change");
    }
    let (entries, bytes, _) = journal_of(store.as_ref(), zone.id).await;
    assert_eq!(entries, 10, "one entry a change");
    let narrow = open(JournalLimits {
        bytes: bytes / 4,
        ..JournalLimits::default()
    });
    let reserve = raft.safety().expect("safety").reserve_bytes;
    std::fs::write(
        raft.config().data_dir.join(FREE_BYTES),
        (reserve / 2 * 3).to_string(),
    )
    .expect("the free space");
    wait_until_async("the store at its margin", async || {
        raft.safety().expect("safety").pressure == Pressure::Margin
    })
    .await;
    let keyed = cx().with_idempotency(tenko_core::IdempotencyKey::new("retry").expect("key"));
    let change = [a("churn.example.test", &["192.0.2.99"])];
    let error = narrow
        .change_records(&keyed, zone.id, &change, false)
        .await
        .expect_err("refused for disk room");
    assert!(error.is(tenko_store::StoreError::DISK_RESERVE), "{error:?}");
    let (entries, held, row) = journal_of(store.as_ref(), zone.id).await;
    assert!(
        entries < 10 && held <= bytes / 4,
        "{entries} entries, {held} bytes"
    );
    assert_eq!(row, Some(held));
    // The trim carried no key, so the client's retry under its own key is a new write.
    std::fs::write(
        raft.config().data_dir.join(FREE_BYTES),
        (reserve * 100).to_string(),
    )
    .expect("the free space");
    wait_until_async("the store with room again", async || {
        raft.safety().expect("safety").pressure == Pressure::Normal
    })
    .await;
    narrow
        .change_records(&keyed, zone.id, &change, false)
        .await
        .expect("the same keyed change passes once there is room");
}

/// The journal of a zone deleted while a write still appended to it goes with the zone's
/// other rows.
#[tokio::test]
async fn the_journal_of_a_deleted_zone_goes_with_its_orphans() {
    let (service, store) = new_service();
    let orphan = tenko_core::dns::ZoneId::generate();
    let entry = tenko_core::dns::JournalEntry {
        zone: orphan,
        scope: ScopeName::DEFAULT,
        from_serial: 1,
        to_serial: 2,
        revision: tenko_core::Revision(1),
        at: tenko_core::Timestamp::now(),
        removed: Vec::new(),
        added: Vec::new(),
    };
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    journal::stage_append(&mut batch, view.as_ref(), JournalLimits::default(), &entry)
        .expect("append");
    store.propose(batch).await.expect("written");
    assert_eq!(journal_of(store.as_ref(), orphan).await.0, 1);
    assert_eq!(service.purge_orphans().await.expect("purge"), 1);
    assert_eq!(journal_of(store.as_ref(), orphan).await, (0, 0, None));
}

/// A large static zone imported into a journal bounded at 64 KiB: its one entry, larger than
/// the bound, is the journal; the next change drops it; the bytes row is the stored bytes
/// throughout.
#[tokio::test]
async fn a_large_import_entry_stays_alone_in_a_journal_bounded_by_bytes() {
    let (service, store) = service_with(ZoneConfig {
        journal: JournalLimits {
            bytes: 64 * 1024,
            ..JournalLimits::default()
        },
        ..ZoneConfig::default()
    });
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let held = async || {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let row = view
            .get_typed(
                &tenko_core::dns::tables::JOURNAL_BYTES,
                &(zone.id, ScopeName::DEFAULT),
            )
            .expect("row")
            .map(|(bytes, _)| bytes);
        let entries =
            journal::list(view.as_ref(), zone.id, &ScopeName::DEFAULT, None, 100).expect("journal");
        let stored: u64 = view
            .scan(
                tenko_core::dns::tables::JOURNAL.name(),
                KeyRange::all(),
                usize::MAX,
                false,
            )
            .expect("entries")
            .iter()
            .map(|(_, stored)| stored.value.len() as u64)
            .sum();
        assert_eq!(row, Some(stored));
        entries
            .iter()
            .map(|entry| entry.added.len())
            .collect::<Vec<_>>()
    };
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: "$ORIGIN example.test.\n$TTL 300\n$GENERATE 1-5000 host-$ IN A 198.51.100.1\n"
            .to_owned(),
        replace: false,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    service.start_import(&cx(), request).await.expect("import");
    assert_eq!(held().await, vec![5_001], "the import's entry alone");
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("www.example.test", &["192.0.2.10"])],
            false,
        )
        .await
        .expect("change");
    assert_eq!(held().await, vec![2], "the change's entry alone");
}

const ZONE_FILE: &str = "$ORIGIN example.test.
$TTL 300
@ IN SOA ns1.example.test. hostmaster.example.test. 2026101705 3600 900 604800 300
@ IN NS ns1.example.test.
ns1 IN A 192.0.2.254
www 600 IN A 192.0.2.10
www 600 IN A 192.0.2.11
mail IN MX 10 mx.example.test.
txt IN TXT \"hello world\" \"second\"
alias IN CNAME www
$GENERATE 1-3 host-$ IN A 198.51.100.$
chaos CH TXT \"not served\"
outside.other.test. IN A 192.0.2.99
";

#[tokio::test]
async fn an_import_previews_writes_and_exports_byte_stable() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: ZONE_FILE.to_owned(),
        replace: false,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    let preview = service
        .preview_import(&cx(), &request)
        .await
        .expect("preview");
    assert!(preview.dry_run);
    assert_eq!(preview.added, 8, "{preview:?}");
    assert_eq!(preview.replaced, 1, "the apex NS");
    assert_eq!(preview.lost, 2);
    assert_eq!(preview.types.get(&Rtype::A), Some(&6));
    assert_eq!(preview.types.get(&Rtype::SOA), Some(&1));
    assert_eq!(
        summary(&service, zone.id).await.rrsets,
        2,
        "a preview writes nothing"
    );

    let (job, _) = service.start_import(&cx(), request).await.expect("import");
    let direct = service.direct_jobs().expect("direct jobs");
    let report = report_of(&direct.job(job).expect("job")).expect("report");
    assert!(!report.dry_run);
    assert_eq!(report.added, 8);
    assert_eq!(
        report.serial,
        Some(2_026_101_705),
        "the newer file serial is kept"
    );
    assert!(report.revision.is_some());

    let first = service
        .export(&cx(), zone.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    let expected = "$ORIGIN example.test.
$TTL 300
@ 300 IN SOA ns1.example.test. hostmaster.example.test. 2026101705 3600 900 604800 300
@ 300 IN NS ns1.example.test.
alias 300 IN CNAME www.example.test.
host-1 300 IN A 198.51.100.1
host-2 300 IN A 198.51.100.2
host-3 300 IN A 198.51.100.3
mail 300 IN MX 10 mx.example.test.
ns1 300 IN A 192.0.2.254
txt 300 IN TXT \"hello world\" \"second\"
www 600 IN A 192.0.2.10
www 600 IN A 192.0.2.11
";
    assert_eq!(first.text, expected);

    // The export imported into a fresh zone exports to the same bytes.
    let (other, _) = new_service();
    let zone2 = other
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let (job, _) = other
        .start_import(
            &cx(),
            ImportRequest {
                zone: zone2.id,
                scope: ScopeName::DEFAULT,
                text: first.text.clone(),
                replace: true,
                dialect: crate::zone::zonefile::Dialect::Rfc1035,
                claim: crate::zone::import::ClaimRequest::default(),
            },
        )
        .await
        .expect("import the export");
    let report =
        report_of(&other.direct_jobs().expect("direct").job(job).expect("job")).expect("report");
    assert_eq!(report.lost, 0, "{report:?}");
    let second = other
        .export(&cx(), zone2.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    assert_eq!(second.text, first.text);
}

#[tokio::test]
async fn replace_removes_what_the_file_does_not_hold() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("old.example.test", &["192.0.2.1"])],
            false,
        )
        .await
        .expect("old");
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: "new 300 IN A 192.0.2.2\n".to_owned(),
        replace: true,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    let preview = service
        .preview_import(&cx(), &request)
        .await
        .expect("preview");
    assert_eq!((preview.added, preview.removed), (1, 1), "{preview:?}");
    let (job, _) = service.start_import(&cx(), request).await.expect("import");
    let report = report_of(
        &service
            .direct_jobs()
            .expect("direct")
            .job(job)
            .expect("job"),
    )
    .expect("report");
    assert_eq!((report.added, report.removed), (1, 1));
    let file = service
        .export(&cx(), zone.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    assert!(file.text.contains("new 300 IN A 192.0.2.2"));
    assert!(!file.text.contains("old"));
    assert!(
        file.text.contains("@ 3600 IN NS ns1.example.test."),
        "the apex NS stays:\n{}",
        file.text
    );
    assert_eq!(
        file.serial, 4,
        "one serial step for the batch, one for the chunk, one for the purge"
    );
}

#[tokio::test]
async fn a_large_import_runs_in_chunks() {
    let (service, store) = service_with(ZoneConfig {
        import_chunk: 7,
        ..ZoneConfig::default()
    });
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let mut text = String::from("$ORIGIN example.test.\n$TTL 300\n");
    for n in 0..50 {
        let _ = writeln!(text, "h{n} IN A 192.0.2.{}", n % 250 + 1);
    }
    // A name listed again later is merged into what the import wrote.
    text.push_str("h3 IN A 192.0.2.200\n");
    let entries = async || {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        journal::count(view.as_ref(), zone.id, &ScopeName::DEFAULT).expect("count")
    };
    let before = entries().await;
    let (job, preview) = service
        .start_import(
            &cx(),
            ImportRequest {
                zone: zone.id,
                scope: ScopeName::DEFAULT,
                text,
                replace: false,
                dialect: crate::zone::zonefile::Dialect::Rfc1035,
                claim: crate::zone::import::ClaimRequest::default(),
            },
        )
        .await
        .expect("import");
    assert_eq!(
        preview.added, 50,
        "the preview counts the repeated name once, as the import does"
    );
    let job = service
        .direct_jobs()
        .expect("direct")
        .job(job)
        .expect("job");
    assert_eq!(job.steps.len(), 9, "8 chunks and the finish step");
    let report = report_of(&job).expect("report");
    assert_eq!(report.added, 50);
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let h3 = view
        .get_typed(
            &RRSETS,
            &tenko_core::dns::RrSetKey {
                zone: zone.id,
                scope: ScopeName::DEFAULT,
                name: name("h3.example.test"),
                rtype: Rtype::A,
            },
        )
        .expect("read")
        .expect("h3");
    assert_eq!(h3.0.rdata.len(), 2);
    assert_eq!(
        entries().await - before,
        8,
        "each chunk takes its own serial step"
    );
}

#[tokio::test]
async fn include_is_refused_with_its_line() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: "www IN A 192.0.2.1\n\n$INCLUDE other.zone\n".to_owned(),
        replace: false,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    let error = service
        .preview_import(&cx(), &request)
        .await
        .expect_err("include");
    assert!(error.is(codes::ZONE_FILE_INVALID), "{error:?}");
    assert_eq!(
        error.coded().params.get("line").map(String::as_str),
        Some("3")
    );

    let request = ImportRequest {
        text: "www IN A 192.0.2.1\nbad IN A not-an-address\n".to_owned(),
        ..request
    };
    let error = service
        .preview_import(&cx(), &request)
        .await
        .expect_err("syntax");
    assert!(error.is(codes::ZONE_FILE_INVALID), "{error:?}");
    assert_eq!(
        error.coded().params.get("line").map(String::as_str),
        Some("2")
    );
}

#[tokio::test]
async fn deleting_a_zone_removes_its_records() {
    let (service, store) = service_with(ZoneConfig {
        import_chunk: 2,
        ..ZoneConfig::default()
    });
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    service
        .change_records(
            &cx(),
            zone.id,
            &[
                a("a.example.test", &["192.0.2.1"]),
                a("b.example.test", &["192.0.2.2"]),
                a("c.example.test", &["192.0.2.3"]),
            ],
            false,
        )
        .await
        .expect("records");
    service.delete(&cx(), zone.id, None).await.expect("delete");
    let view = store.read(ReadConsistency::Local).await.expect("view");
    assert_eq!(
        view.scan(RRSETS.name(), KeyRange::all(), 10, false)
            .expect("scan")
            .len(),
        0
    );
    let error = ZoneService::zone(view.as_ref(), zone.id).expect_err("gone");
    assert!(error.is(codes::ZONE_NOT_FOUND));
}

#[tokio::test]
async fn an_access_list_in_use_stays() {
    let (service, _) = new_service();
    let (acl, _) = service
        .create_acl(
            &cx(),
            NewAcl {
                name: "secondaries".to_owned(),
                entries: vec![AclEntry::Prefix {
                    prefix: "192.0.2.0/24".parse().expect("prefix"),
                    deny: false,
                }],
                description: None,
            },
        )
        .await
        .expect("acl");
    let mut zone = new_zone("example.test");
    zone.transfer.allow = vec![acl.id];
    let zone = service.create(&cx(), zone).await.expect("zone").zone;
    let error = service
        .delete_acl(&cx(), acl.id, None)
        .await
        .expect_err("in use");
    assert!(error.is(codes::ACL_IN_USE), "{error:?}");
    let view = service.view(None).await.expect("view");
    assert_eq!(
        ZoneService::acl(view.as_ref(), acl.id)
            .expect("acl")
            .used_by,
        vec!["zone:example.test".to_owned()]
    );
    drop(view);
    service
        .delete(&cx(), zone.id, None)
        .await
        .expect("zone gone");
    service
        .delete_acl(&cx(), acl.id, None)
        .await
        .expect("acl gone");

    let error = service
        .create(&cx(), {
            let mut zone = new_zone("example.test");
            zone.update.allowed = vec![acl.id];
            zone
        })
        .await
        .expect_err("unknown acl");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
}

#[tokio::test]
async fn tsig_keys_keep_their_secret_in_the_vault() {
    let (service, _) = new_service();
    let created = service
        .create_key(
            &cx(),
            NewKey {
                name: name("transfer.example.test"),
                algorithm: TsigAlgorithm::HmacSha256,
                secret: None,
                description: None,
            },
        )
        .await
        .expect("key");
    let secret = super::encoding::base64_decode(created.secret.as_str()).expect("base64");
    assert_eq!(secret.len(), 32);
    let error = service
        .create_key(
            &cx(),
            NewKey {
                name: name("transfer.example.test"),
                algorithm: TsigAlgorithm::HmacSha256,
                secret: Some("c2VjcmV0c2VjcmV0c2VjcmV0".to_owned()),
                description: None,
            },
        )
        .await
        .expect_err("exists");
    assert!(error.is(codes::KEY_EXISTS), "{error:?}");
    let imported = service
        .create_key(
            &cx(),
            NewKey {
                name: name("update.example.test"),
                algorithm: TsigAlgorithm::HmacSha1,
                secret: Some("c2VjcmV0c2VjcmV0c2VjcmV0".to_owned()),
                description: Some("for the old server".to_owned()),
            },
        )
        .await
        .expect("import");
    assert_eq!(imported.secret.as_str(), "c2VjcmV0c2VjcmV0c2VjcmV0");
    let view = service.view(None).await.expect("view");
    assert_eq!(ZoneService::keys(view.as_ref()).expect("keys").len(), 2);
    drop(view);
    service
        .delete_key(&cx(), &name("update.example.test"))
        .await
        .expect("delete");
    let error = service
        .delete_key(&cx(), &name("update.example.test"))
        .await
        .expect_err("gone");
    assert!(error.is(codes::KEY_NOT_FOUND));
}

/// The import and export of a large zone file named by `TENKO_ZONE_FILE` (a file of the
/// `example.test` zone, such as `phase2-dns zonegen --records 1000000`), over the
/// in-memory store, with the times printed: `cargo test -p tenko-dns --release --lib
/// zone::tests::a_large_zone_file_round_trips -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "needs TENKO_ZONE_FILE; a measurement, not a check"]
async fn a_large_zone_file_round_trips() {
    let path = std::env::var("TENKO_ZONE_FILE").expect("TENKO_ZONE_FILE");
    let text = std::fs::read_to_string(&path).expect("zone file");
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let started = std::time::Instant::now();
    let (job, preview) = service
        .start_import(
            &cx(),
            ImportRequest {
                zone: zone.id,
                scope: ScopeName::DEFAULT,
                text,
                replace: true,
                dialect: crate::zone::zonefile::Dialect::Rfc1035,
                claim: crate::zone::import::ClaimRequest::default(),
            },
        )
        .await
        .expect("import");
    let imported = started.elapsed();
    let report = report_of(
        &service
            .direct_jobs()
            .expect("direct")
            .job(job)
            .expect("job"),
    )
    .expect("report");
    let started = std::time::Instant::now();
    let first = service
        .export(&cx(), zone.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    let exported = started.elapsed();
    println!(
        "import {imported:?} (preview added {}, report added {}, lost {}), export {exported:?} ({} RRsets, {} bytes)",
        preview.added,
        report.added,
        report.lost,
        first.rrsets,
        first.text.len()
    );
    let (other, _) = new_service();
    let zone2 = other
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let started = std::time::Instant::now();
    other
        .start_import(
            &cx(),
            ImportRequest {
                zone: zone2.id,
                scope: ScopeName::DEFAULT,
                text: first.text.clone(),
                replace: true,
                dialect: crate::zone::zonefile::Dialect::Rfc1035,
                claim: crate::zone::import::ClaimRequest::default(),
            },
        )
        .await
        .expect("import the export");
    let second = other
        .export(&cx(), zone2.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    println!("second round trip {:?}", started.elapsed());
    assert!(
        second.text == first.text,
        "the export imported again exports to the same bytes"
    );
}

#[tokio::test]
async fn importing_an_export_into_its_own_zone_changes_nothing() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    service
        .change_records(
            &cx(),
            zone.id,
            &[
                a("www.example.test", &["192.0.2.10"]),
                a("old.example.test", &["192.0.2.1"]),
            ],
            false,
        )
        .await
        .expect("records");
    let first = service
        .export(&cx(), zone.id, &ScopeName::DEFAULT)
        .await
        .expect("export");
    for replace in [false, true] {
        let request = ImportRequest {
            zone: zone.id,
            scope: ScopeName::DEFAULT,
            text: first.text.clone(),
            replace,
            dialect: crate::zone::zonefile::Dialect::Rfc1035,
            claim: crate::zone::import::ClaimRequest::default(),
        };
        let preview = service
            .preview_import(&cx(), &request)
            .await
            .expect("preview");
        assert_eq!(
            (preview.added, preview.replaced, preview.removed),
            (0, 0, 0),
            "{preview:?}"
        );
        let (job, _) = service.start_import(&cx(), request).await.expect("import");
        let report = report_of(
            &service
                .direct_jobs()
                .expect("direct")
                .job(job)
                .expect("job"),
        )
        .expect("report");
        assert_eq!(
            (report.added, report.replaced, report.removed),
            (0, 0, 0),
            "{report:?}"
        );
        assert_eq!(report.serial, Some(first.serial), "the serial stays");
        let again = service
            .export(&cx(), zone.id, &ScopeName::DEFAULT)
            .await
            .expect("export");
        assert_eq!(again.text, first.text);
    }
}

fn audit_actions(view: &dyn tenko_store::ReadView) -> Vec<String> {
    view.scan_typed(
        &tenko_store::tables::AUDIT,
        KeyRange::all(),
        usize::MAX,
        false,
    )
    .expect("audit")
    .into_iter()
    .map(|(_, record, _)| record.draft.action.as_str().to_owned())
    .collect()
}

#[tokio::test]
async fn a_writer_of_another_origin_writes_its_own_rrsets_and_needs_take_over_for_others() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let ipam = Change {
        origin: Origin::Ipam,
        ..a("host.example.test", &["192.0.2.20"])
    };
    let done = service
        .change_records(&cx(), zone.id, std::slice::from_ref(&ipam), false)
        .await
        .expect("ipam write");
    assert_eq!(
        done.diff[0].after.as_ref().map(|rrset| rrset.origin),
        Some(Origin::Ipam)
    );
    // The same writer replaces its own RRset without take_over.
    let replace = Change {
        origin: Origin::Ipam,
        ..a("host.example.test", &["192.0.2.21"])
    };
    service
        .change_records(&cx(), zone.id, &[replace], false)
        .await
        .expect("ipam replace");
    let view = service.view(None).await.expect("view");
    let actions = audit_actions(view.as_ref());
    assert_eq!(
        actions
            .iter()
            .filter(|action| action.as_str() == "dns.record.actuate")
            .count(),
        2,
        "{actions:?}"
    );
    assert!(!actions.iter().any(|action| action == "dns.record.change"));

    // A manual RRset is not the actuator's: refused, then taken over.
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("www.example.test", &["192.0.2.30"])],
            false,
        )
        .await
        .expect("manual write");
    let over = Change {
        origin: Origin::Ipam,
        ..a("www.example.test", &["192.0.2.31"])
    };
    let error = service
        .change_records(&cx(), zone.id, std::slice::from_ref(&over), false)
        .await
        .expect_err("origin");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");
    assert_eq!(
        error.coded().params.get("origin").map(String::as_str),
        Some("manual")
    );
    let taken = Change {
        take_over: true,
        ..over
    };
    let done = service
        .change_records(&cx(), zone.id, &[taken], false)
        .await
        .expect("take over");
    assert_eq!(
        done.diff[0].after.as_ref().map(|rrset| rrset.origin),
        Some(Origin::Ipam)
    );
    assert_eq!(
        summary(&service, zone.id).await.origins,
        vec![(Origin::Manual, 2), (Origin::Ipam, 2)]
    );
}

#[tokio::test]
async fn a_zone_carries_the_prefix_whose_reverse_zone_it_is() {
    let (service, _) = new_service();
    let prefix = tenko_core::PrefixId::generate();
    let created = service
        .create(
            &cx(),
            NewZone {
                reverse_of: Some(prefix),
                catalog: false,
                ..new_zone("2.0.192.in-addr.arpa")
            },
        )
        .await
        .expect("create")
        .zone;
    assert_eq!(created.reverse_of, Some(prefix));
    // A forward zone cannot belong to a prefix.
    let error = service
        .create(
            &cx(),
            NewZone {
                reverse_of: Some(prefix),
                catalog: false,
                ..new_zone("example.test")
            },
        )
        .await
        .expect_err("forward zone");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");

    let other = tenko_core::PrefixId::generate();
    let adopted = service
        .update(
            &cx(),
            created.id,
            super::ZoneChange {
                reverse_of: Some(Some(other)),
                ..super::ZoneChange::default()
            },
            None,
        )
        .await
        .expect("adopt");
    assert_eq!(adopted.zone.reverse_of, Some(other));
    let cleared = service
        .update(
            &cx(),
            created.id,
            super::ZoneChange {
                reverse_of: Some(None),
                ..super::ZoneChange::default()
            },
            None,
        )
        .await
        .expect("clear");
    assert_eq!(cleared.zone.reverse_of, None);
}

// WP13.0: the rules of a Kerberos entry are checked when a list is written.
#[tokio::test]
async fn a_kerberos_entry_with_a_bad_pattern_is_refused() {
    let (service, _) = new_service();
    let realm = tenko_core::dns::Realm::new("CORP.EXAMPLE.TEST").expect("realm");
    let error = service
        .create_acl(
            &cx(),
            NewAcl {
                name: "ad-corp".to_owned(),
                entries: vec![AclEntry::Kerberos {
                    realm: realm.clone(),
                    principal: Some("alex@CORP.EXAMPLE.TEST".to_owned()),
                    from: None,
                    deny: false,
                }],
                description: None,
            },
        )
        .await
        .expect_err("a pattern names no realm");
    assert!(
        error.is(tenko_core::error::codes::INVALID_VALUE),
        "{error:?}"
    );
    let (acl, _) = service
        .create_acl(
            &cx(),
            NewAcl {
                name: "ad-corp".to_owned(),
                entries: vec![AclEntry::Kerberos {
                    realm,
                    principal: Some("*$".to_owned()),
                    from: Some("192.0.2.0/24".parse().expect("prefix")),
                    deny: false,
                }],
                description: None,
            },
        )
        .await
        .expect("a computer-account entry");
    assert_eq!(acl.entries.len(), 1);
}

/// A view that refuses every read of the journal and its bytes row.
struct NoJournal(Arc<dyn tenko_store::ReadView>);

impl NoJournal {
    fn refuse(table: &tenko_core::TableName) -> Result<(), tenko_store::StoreError> {
        let journal = [
            tenko_core::dns::tables::JOURNAL.name(),
            tenko_core::dns::tables::JOURNAL_BYTES.name(),
        ];
        if journal.contains(&table) {
            return Err(tenko_store::StoreError::Storage(format!("{table} read")));
        }
        Ok(())
    }
}

impl tenko_store::ReadView for NoJournal {
    fn revision(&self) -> tenko_core::Revision {
        self.0.revision()
    }

    fn get(
        &self,
        table: &tenko_core::TableName,
        key: &[u8],
    ) -> Result<Option<tenko_store::Versioned>, tenko_store::StoreError> {
        Self::refuse(table)?;
        self.0.get(table, key)
    }

    fn scan(
        &self,
        table: &tenko_core::TableName,
        range: KeyRange,
        limit: usize,
        reverse: bool,
    ) -> Result<Vec<(bytes::Bytes, tenko_store::Versioned)>, tenko_store::StoreError> {
        Self::refuse(table)?;
        self.0.scan(table, range, limit, reverse)
    }

    fn counter(&self, counter: &tenko_core::CounterKey) -> Result<u64, tenko_store::StoreError> {
        self.0.counter(counter)
    }
}

/// The check of a change reads the zone's records only, never its journal, so the name
/// update parts are checked on the view their set is planned against at no journal cost.
#[tokio::test]
async fn the_check_of_a_change_reads_no_journal() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    service
        .change_records(
            &cx(),
            zone.id,
            &[a("host.example.test", &["192.0.2.1"])],
            false,
        )
        .await
        .expect("a journal to stay away from");
    let view = NoJournal(store.read(ReadConsistency::Local).await.expect("view"));
    let change = [a("host.example.test", &["192.0.2.2"])];
    super::records::check(&view, &zone, &change, &cx(), 10_000).expect("checked");
    // The view does refuse: the whole plan, which appends, fails on its journal read.
    let error = super::records::plan(
        &view,
        &zone,
        &change,
        &cx(),
        JournalLimits::default(),
        10_000,
    )
    .err()
    .expect("the plan reads the journal");
    assert!(format!("{error:?}").contains("dns.journal"), "{error:?}");
}

/// A DHCP set fenced to a term that has ended fails at once with 412, which is never
/// planned again.
#[tokio::test]
async fn a_fenced_dhcp_set_of_an_ended_term_fails_at_once() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let mut bump = WriteBatch::new(cx().principal, tenko_core::Timestamp::now());
    bump.bump(tenko_core::cluster::LEADER_EPOCH);
    store
        .propose(bump)
        .await
        .expect("another member takes office");
    let mut change = a("host.example.test", &["192.0.2.1"]);
    change.origin = Origin::Dhcp;
    let error = service
        .change_dhcp_names(
            &RequestCtx::system(SystemComponent::Dhcp),
            zone.id,
            &[vec![change]],
            true,
            Some(0),
            &mut |_, _, _| Ok(()),
        )
        .await
        .expect_err("fenced");
    assert_eq!(
        (&*error.coded().code, error.coded().status),
        (tenko_store::StoreError::PRECONDITION_FAILED, 412)
    );
}

/// A DHCP change of the A record at `owner`.
fn dhcp_a(owner: &str, address: &str) -> Vec<Change> {
    let mut change = a(owner, &[address]);
    change.origin = Origin::Dhcp;
    vec![change]
}

/// Whether the zone holds an A record at `owner`.
async fn has_a(store: &MemStore, zone: tenko_core::dns::ZoneId, owner: &str) -> bool {
    let key = tenko_core::dns::RrSetKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: Rtype::A,
    };
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.get_typed(&RRSETS, &key).expect("read").is_some()
}

/// The DHCP writer's hook runs on every attempt with that attempt's view: a late write to
/// its row between the first plan and its commit makes that attempt stale, the second
/// attempt stages on the newer row, and the hook's row commits with the set.
#[tokio::test(flavor = "multi_thread")]
async fn the_dhcp_hook_stages_on_the_view_of_each_attempt() {
    use tenko_core::dhcp::{DdnsNames, tables::DDNS_NAMES};
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let key = (
        tenko_core::VrfId::generate(),
        std::net::IpAddr::from([192, 0, 2, 1]),
    );
    let row = |n: u8| DdnsNames {
        last_error: Some(n.to_string()),
        ..DdnsNames::default()
    };
    let put = async |store: &MemStore, value: DdnsNames| {
        let mut batch = WriteBatch::new(cx().principal, tenko_core::Timestamp::now());
        batch.put_typed(&DDNS_NAMES, &key, &value).expect("row");
        store.propose(batch).await.expect("put");
    };
    put(&store, row(1)).await;
    let mut seen = Vec::new();
    service
        .change_dhcp_names(
            &RequestCtx::system(SystemComponent::Dhcp),
            zone.id,
            &[dhcp_a("host.example.test", "192.0.2.1")],
            true,
            None,
            &mut |view, _, batch| {
                let (held, revision) = view.get_typed(&DDNS_NAMES, &key)?.expect("the row");
                if seen.is_empty() {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(put(&store, row(2)));
                    });
                }
                seen.push(held.last_error);
                batch.expect_typed(&DDNS_NAMES, &key, Some(revision));
                batch.put_typed(&DDNS_NAMES, &key, &row(3))?;
                Ok(())
            },
        )
        .await
        .expect("written on the second attempt");
    assert_eq!(seen, [Some("1".to_owned()), Some("2".to_owned())]);
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let (held, _) = view
        .get_typed(&DDNS_NAMES, &key)
        .expect("read")
        .expect("row");
    assert_eq!(held, row(3));
    assert!(has_a(&store, zone.id, "host.example.test").await);
}

/// The hook gets the positions of the parts the zone refused, and its error fails the whole
/// set.
#[tokio::test]
async fn the_dhcp_hook_sees_the_refused_parts_and_its_error_fails_the_set() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let dhcp = RequestCtx::system(SystemComponent::Dhcp);
    let mut seen = Vec::new();
    service
        .change_dhcp_names(
            &dhcp,
            zone.id,
            &[
                vec![a("manual.example.test", &["192.0.2.9"])],
                dhcp_a("d.example.test", "192.0.2.1"),
            ],
            true,
            None,
            &mut |_, refused, _| {
                seen.push(refused.to_vec());
                Ok(())
            },
        )
        .await
        .expect("written");
    assert_eq!(seen, [vec![0]]);
    assert!(has_a(&store, zone.id, "d.example.test").await);
    let error = service
        .change_dhcp_names(
            &dhcp,
            zone.id,
            &[dhcp_a("e.example.test", "192.0.2.2")],
            true,
            None,
            &mut |_, _, _| Err(tenko_store::StoreError::Codec("a row".to_owned()).into()),
        )
        .await
        .expect_err("the hook's error");
    assert_eq!(&*error.coded().code, tenko_store::StoreError::CODEC);
    assert!(!has_a(&store, zone.id, "e.example.test").await);
}

/// A fenced batch of a writer that lost its office writes nothing and fails at once with
/// 412, through the job engine as through the stand-in of the tests.
#[tokio::test]
async fn a_fenced_batch_after_a_new_leader_took_office_writes_nothing() {
    for engine in [false, true] {
        let store = Arc::new(MemStore::default());
        let shared = Arc::clone(&store) as Arc<dyn Store>;
        let service = if engine {
            let staging = Arc::new(super::import::ImportStaging::default());
            let config = tenko_jobs::EngineConfig::default();
            let mut jobs = tenko_jobs::JobEngine::new(Arc::clone(&shared), config);
            for handler in super::step_handlers(&staging) {
                jobs.register(handler);
            }
            ZoneService::new(shared, Arc::new(jobs), None, staging, ZoneConfig::default())
        } else {
            ZoneService::with_direct_jobs(shared, None, ZoneConfig::default())
        };
        let zone = service
            .create(&cx(), new_zone("example.test"))
            .await
            .expect("zone")
            .zone;
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let old = view.counter(&LEADER_EPOCH).expect("epoch");
        let mut office = WriteBatch::for_request(&cx());
        office.bump(LEADER_EPOCH);
        store
            .propose(office)
            .await
            .expect("another member takes office");

        let changes = [a("www.example.test", &["192.0.2.10"])];
        let error = service
            .change_records_fenced(&cx(), zone.id, &changes, Some(old))
            .await
            .expect_err("fenced out");
        let coded = error.coded();
        assert_eq!(
            (coded.code.as_ref(), coded.status),
            ("sys.store.precondition_failed", 412),
            "engine: {engine}"
        );
        assert_eq!(
            summary(&service, zone.id).await.rrsets,
            2,
            "engine: {engine}"
        );
        service
            .change_records_fenced(&cx(), zone.id, &changes, Some(old + 1))
            .await
            .expect("the current epoch writes");
    }
}

// ----- the zone set and staging into a caller's batch ------------------------------------

async fn zone_set(store: &MemStore) -> u64 {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.counter(&super::zone_set()).expect("counter")
}

fn ns(owner: &str, host: &str) -> Change {
    Change {
        rtype: Rtype::NS,
        records: vec![RecordData::Ns { host: name(host) }],
        ..a(owner, &[])
    }
}

fn stage_on(
    service: &ZoneService,
    view: &dyn tenko_store::ReadView,
    zone: tenko_core::dns::ZoneId,
    changes: &[Change],
    batch: &mut WriteBatch,
) -> (Vec<super::records::Diff>, Vec<super::records::SerialStep>) {
    service
        .stage_records(view, zone, changes, &cx(), batch)
        .expect("staged")
}

/// The zone set moves with what answers: zones, their kind and scopes, and NS data; an
/// address record leaves it as it is. `served` changes only in a flip, the step tested here.
#[tokio::test]
async fn the_zone_set_moves_with_zones_scopes_kinds_and_ns_only() {
    let (service, store) = new_service();
    let mut last = zone_set(&store).await;
    let mut moved = async |what: &str| {
        let now = zone_set(&store).await;
        assert_eq!(now != last, !what.starts_with("no:"), "{what}");
        last = now;
    };
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    moved("a zone create").await;
    let write = |changes: Vec<Change>| {
        let service = Arc::clone(&service);
        async move {
            service
                .change_records(&cx(), zone.id, &changes, false)
                .await
                .expect("write");
        }
    };
    write(vec![a("www.example.test", &["192.0.2.1"])]).await;
    moved("no: an A record").await;
    write(vec![ns("sub.example.test", "ns1.sub.example.test")]).await;
    moved("a delegation NS").await;
    write(vec![ns("example.test", "ns2.example.test")]).await;
    moved("an apex NS (the accepted over-bump)").await;
    let removal = Change {
        op: Op::Delete,
        records: Vec::new(),
        ..ns("sub.example.test", "ns1.sub.example.test")
    };
    write(vec![removal]).await;
    moved("a delegation removed").await;

    let server = tenko_core::dns::PrimaryServer {
        address: "192.0.2.53".parse().expect("address"),
        port: 53,
        key: None,
        xot: false,
        tls_name: None,
    };
    // A forward zone holds no records, so only the update's own bump moves a scope change.
    let mut scoped = new_zone("two.test");
    scoped.kind = ZoneKind::Forward;
    scoped.name_servers = Vec::new();
    scoped.source = Some(tenko_core::dns::SecondarySource {
        primaries: vec![server.clone()],
    });
    scoped.scopes = vec![tenko_core::dns::ZoneScope {
        name: ScopeName::new("inside").expect("scope"),
        description: None,
        publish: None,
    }];
    let two = service.create(&cx(), scoped).await.expect("create").zone;
    moved("a second zone").await;
    let only_default = super::ZoneChange {
        scopes: Some(vec![tenko_core::dns::ZoneScope::default_scope()]),
        ..super::ZoneChange::default()
    };
    service
        .update(&cx(), two.id, only_default, None)
        .await
        .expect("a scope removed");
    moved("a scope removal on a zone without data").await;
    let description = super::ZoneChange {
        description: Some("lab".to_owned()),
        ..super::ZoneChange::default()
    };
    service
        .update(&cx(), two.id, description, None)
        .await
        .expect("a description");
    moved("no: a description").await;

    let flip = tenko_core::dns::ZoneFlip::Secondary {
        primaries: vec![server],
    };
    service
        .flip(&cx(), zone.id, &flip, None)
        .await
        .expect("the flip");
    moved("a flip (kind, served)").await;
    service.delete(&cx(), two.id, None).await.expect("delete");
    moved("a zone delete").await;
}

/// Two services on one store share no lock: the batch planned second on the same view is
/// stale, and its service plans it again. This passes without any lock by design: the
/// preconditions, not a lock, keep the writes correct.
#[tokio::test]
async fn two_services_one_store_cannot_both_commit_one_view() {
    let (first, store) = new_service();
    let second = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    let zone = first
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let one = [a("one.example.test", &["192.0.2.1"])];
    let two = [a("two.example.test", &["192.0.2.2"])];
    let (view_one, view_two) = (
        first.view(None).await.expect("view"),
        second.view(None).await.expect("view"),
    );
    assert_eq!(view_one.revision(), view_two.revision());
    let (mut batch_one, mut batch_two) = (
        WriteBatch::for_request(&cx()),
        WriteBatch::for_request(&cx()),
    );
    stage_on(&first, view_one.as_ref(), zone.id, &one, &mut batch_one);
    stage_on(&second, view_two.as_ref(), zone.id, &two, &mut batch_two);
    store.propose(batch_one).await.expect("the first commits");
    store
        .propose(batch_two)
        .await
        .expect_err("the second, planned on the same view, is stale");
    second
        .change_records(&cx(), zone.id, &two, false)
        .await
        .expect("the second service plans again");
    let summary = summary(&first, zone.id).await;
    assert_eq!((summary.rrsets, summary.soa_serial), (4, 3));
}

/// A records change staged into a caller's batch commits with the caller's rows or not at
/// all; an empty diff stages nothing, and the service then writes nothing.
#[tokio::test]
async fn stage_records_commits_with_the_callers_rows_and_an_empty_diff_writes_nothing() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let caller = tenko_core::CounterKey::new("dns.test_caller");
    let host = [a("host.example.test", &["192.0.2.7"])];
    let view = service.view(None).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let (diff, serials) = stage_on(&service, view.as_ref(), zone.id, &host, &mut batch);
    assert_eq!((diff.len(), serials.len()), (1, 1));
    batch.bump(caller.clone());
    let mut refused = batch.clone();
    refused.expect_counter(caller.clone(), 5);
    store
        .propose(refused)
        .await
        .expect_err("the caller's precondition fails");
    let view = service.view(None).await.expect("view");
    assert_eq!(view.counter(&caller).expect("counter"), 0);
    assert_eq!(
        summary(&service, zone.id).await.rrsets,
        2,
        "nothing written"
    );
    store.propose(batch).await.expect("both commit");
    let view = service.view(None).await.expect("view");
    assert_eq!(view.counter(&caller).expect("counter"), 1);
    assert_eq!(summary(&service, zone.id).await.rrsets, 3);

    let mut again = WriteBatch::for_request(&cx());
    let (diff, serials) = stage_on(&service, view.as_ref(), zone.id, &host, &mut again);
    assert!(diff.is_empty() && serials.is_empty());
    assert!(again.mutations.is_empty() && again.preconditions.is_empty() && again.audit.is_empty());
    let outcome = service
        .change_records(&cx(), zone.id, &host, false)
        .await
        .expect("no change");
    assert!(outcome.written.is_none(), "no revision, no job");
}

/// A second change of one zone staged into the same batch is refused: it would step the
/// serial from the same SOA and write its journal entry over the first one's.
#[tokio::test]
async fn stage_records_refuses_a_second_change_of_one_zone_in_one_batch() {
    let (service, _) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let view = service.view(None).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let first = [a("one.example.test", &["192.0.2.1"])];
    stage_on(&service, view.as_ref(), zone.id, &first, &mut batch);
    let staged = batch.clone();
    let second = [a("two.example.test", &["192.0.2.2"])];
    let error = service
        .stage_records(view.as_ref(), zone.id, &second, &cx(), &mut batch)
        .expect_err("a second staging of the zone");
    assert_eq!(error.coded().code, "sys.internal");
    assert_eq!(batch, staged, "the refused staging adds nothing");
}

/// The zone row is read from the caller's view, not taken from the caller: SOA values
/// changed after the caller last read the zone are kept by the staged serial step.
#[tokio::test]
async fn stage_records_reads_the_zone_from_the_view() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let mut soa = zone.soa.clone();
    soa.rname = name("dns-admin.example.test");
    let change = super::ZoneChange {
        soa: Some(soa),
        ..super::ZoneChange::default()
    };
    service
        .update(&cx(), zone.id, change, None)
        .await
        .expect("the SOA values change");
    let view = service.view(None).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let host = [a("host.example.test", &["192.0.2.7"])];
    stage_on(&service, view.as_ref(), zone.id, &host, &mut batch);
    store.propose(batch).await.expect("commit");
    let view = service.view(None).await.expect("view");
    let key = tenko_core::dns::RrSetKey {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: name("example.test"),
        rtype: Rtype::SOA,
    };
    let (rrset, _) = view.get_typed(&RRSETS, &key).expect("read").expect("SOA");
    assert!(
        matches!(super::soa_data(&rrset), Some(RecordData::Soa { rname, .. }) if rname == name("dns-admin.example.test")),
        "{rrset:?}"
    );
}

/// Another write, run while a batch is in flight.
pub(super) type Other = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// What runs before a batch proposed through an [`Interloper`] commits.
type Hook = Box<dyn FnMut(&WriteBatch) -> Option<Other> + Send>;

/// A store that runs other writes on the store under it just before batches proposed
/// through it commit, counts the batches that write a zone row and records, for each batch
/// that writes RRsets, whether it carries the leader fence.
pub(super) struct Interloper {
    inner: Arc<MemStore>,
    hook: std::sync::Mutex<Hook>,
    zone_writes: std::sync::atomic::AtomicUsize,
    pub(super) fenced: std::sync::Mutex<Vec<bool>>,
}

impl Interloper {
    /// Commits `other` just before the first batch that `arm` takes.
    pub(super) fn new(
        inner: &Arc<MemStore>,
        other: WriteBatch,
        arm: fn(&WriteBatch) -> bool,
    ) -> Arc<Self> {
        let store = Arc::clone(inner);
        Self::once(
            inner,
            arm,
            Box::pin(async move {
                store.propose(other).await.expect("the other write");
            }),
        )
    }

    /// Runs `other` just before the first batch that `arm` takes.
    pub(super) fn once(
        inner: &Arc<MemStore>,
        arm: fn(&WriteBatch) -> bool,
        other: Other,
    ) -> Arc<Self> {
        let mut other = Some(other);
        Self::with_hook(
            inner,
            move |batch| if arm(batch) { other.take() } else { None },
        )
    }

    /// Runs what `hook` gives just before each batch.
    pub(super) fn with_hook(
        inner: &Arc<MemStore>,
        hook: impl FnMut(&WriteBatch) -> Option<Other> + Send + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(inner),
            hook: std::sync::Mutex::new(Box::new(hook)),
            zone_writes: std::sync::atomic::AtomicUsize::new(0),
            fenced: std::sync::Mutex::new(Vec::new()),
        })
    }
}

/// A records write through `service`, to run while another write is in flight.
pub(super) fn change_later(
    service: &Arc<ZoneService>,
    zone: tenko_core::dns::ZoneId,
    change: Change,
) -> Other {
    let service = Arc::clone(service);
    Box::pin(async move {
        service
            .change_records(&cx(), zone, &[change], false)
            .await
            .expect("the other write");
    })
}

/// Whether a batch puts a row into `table`.
pub(super) fn puts_into(batch: &WriteBatch, table: &tenko_core::TableName) -> bool {
    batch
        .mutations
        .iter()
        .any(|m| matches!(m, tenko_store::Mutation::Put { table: t, .. } if t == table))
}

#[async_trait::async_trait]
impl Store for Interloper {
    async fn propose(
        &self,
        batch: WriteBatch,
    ) -> Result<tenko_store::Committed, tenko_store::StoreError> {
        let other = (self.hook.lock().expect("hook"))(&batch);
        if let Some(other) = other {
            other.await;
        }
        if puts_a_zone(&batch) {
            self.zone_writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        if puts_into(&batch, RRSETS.name()) || deletes_an_rrset(&batch) {
            let fenced = batch.preconditions.iter().any(|p| {
                matches!(p, tenko_store::Precondition::Counter { counter, .. } if *counter == LEADER_EPOCH)
            });
            self.fenced.lock().expect("fenced").push(fenced);
        }
        self.inner.propose(batch).await
    }

    async fn read(
        &self,
        consistency: ReadConsistency,
    ) -> Result<Arc<dyn tenko_store::ReadView>, tenko_store::StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<tenko_core::Revision>,
        filter: tenko_store::WatchFilter,
    ) -> Result<tenko_store::ChangeStream, tenko_store::StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(
        &self,
        index: Arc<dyn tenko_store::DerivedIndex>,
    ) -> Result<(), tenko_store::StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> tenko_store::StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

/// A delegation written between a zone create's plan and its commit moves the zone set:
/// the create is stale, plans once more, and both writes stand.
#[tokio::test]
async fn a_zone_create_beside_an_ns_write_plans_again_and_both_commit() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let view = service.view(None).await.expect("view");
    let mut delegation = WriteBatch::for_request(&cx());
    let delegate = [ns("sub.example.test", "ns1.sub.example.test")];
    stage_on(&service, view.as_ref(), zone.id, &delegate, &mut delegation);
    let interloper = Interloper::new(&store, delegation, |_| true);
    let creating = ZoneService::with_direct_jobs(
        Arc::clone(&interloper) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    // The counters are process-wide: nextest runs each test in a process of its own.
    let (retries, exhausted) = (super::WRITE_RETRIES.get(), super::WRITE_EXHAUSTED.get());
    creating
        .create(&cx(), new_zone("other.test"))
        .await
        .expect("the create plans again and commits");
    assert_eq!(super::WRITE_RETRIES.get() - retries, 1, "one plan again");
    assert_eq!(super::WRITE_EXHAUSTED.get(), exhausted, "nothing exhausted");
    assert_eq!(
        interloper
            .zone_writes
            .load(std::sync::atomic::Ordering::SeqCst),
        2,
        "one stale attempt, one commit"
    );
    let view = service.view(None).await.expect("view");
    assert_eq!(ZoneService::zones(view.as_ref()).expect("zones").len(), 2);
    assert_eq!(
        summary(&service, zone.id).await.rrsets,
        3,
        "the delegation stands"
    );
}

fn scope(text: &str) -> ScopeName {
    ScopeName::new(text).expect("scope")
}

fn scopes(names: &[&str]) -> super::ZoneChange {
    let list = names
        .iter()
        .map(|text| tenko_core::dns::ZoneScope {
            name: scope(text),
            description: None,
            publish: None,
        })
        .collect();
    super::ZoneChange {
        scopes: Some(list),
        ..super::ZoneChange::default()
    }
}

async fn rows_in(store: &MemStore, zone: tenko_core::dns::ZoneId, scope: &ScopeName) -> Vec<RrSet> {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let range = super::rrset_range(zone, Some(scope), None);
    view.scan_typed(&RRSETS, range, usize::MAX, false)
        .expect("scan")
        .into_iter()
        .map(|(_, rrset, _)| rrset)
        .collect()
}

pub(super) fn puts_a_zone(batch: &WriteBatch) -> bool {
    puts_into(batch, tenko_core::dns::tables::ZONES.name())
}

pub(super) fn deletes_an_rrset(batch: &WriteBatch) -> bool {
    batch
        .mutations
        .iter()
        .any(|m| matches!(m, tenko_store::Mutation::Delete { table, .. } if table == RRSETS.name()))
}

/// A records write in a scope that commits between the plan of the scope's removal and its
/// commit moves the scope's SOA: the removal plans again and deletes that row too.
#[tokio::test]
async fn removing_a_scope_leaves_no_row_written_meanwhile() {
    let (service, store) = new_service();
    let mut new = new_zone("example.test");
    new.scopes = scopes(&["inside"]).scopes.expect("scopes");
    let zone = service.create(&cx(), new).await.expect("create").zone;
    let view = service.view(None).await.expect("view");
    let mut write = WriteBatch::for_request(&cx());
    let inside = Change {
        scope: scope("inside"),
        ..a("www.example.test", &["192.0.2.1"])
    };
    stage_on(&service, view.as_ref(), zone.id, &[inside], &mut write);
    let interloper = Interloper::new(&store, write, puts_a_zone);
    let removing = ZoneService::with_direct_jobs(
        Arc::clone(&interloper) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    removing
        .update(&cx(), zone.id, scopes(&["default"]), None)
        .await
        .expect("the removal plans again and commits");
    let left = rows_in(&store, zone.id, &scope("inside")).await;
    assert!(left.is_empty(), "rows left in the removed scope: {left:?}");
}

/// The purge of a `replace` import keeps a row another writer changed after the purge read
/// it, and counts and journals each row it deletes once.
#[tokio::test]
async fn import_purge_keeps_a_row_changed_after_its_scan() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let old = [
        a("old1.example.test", &["192.0.2.1"]),
        a("old2.example.test", &["192.0.2.2"]),
    ];
    service
        .change_records(&cx(), zone.id, &old, false)
        .await
        .expect("old");
    let write = a("old1.example.test", &["192.0.2.9"]);
    let write = change_later(&service, zone.id, write);
    let interloper = Interloper::once(&store, deletes_an_rrset, write);
    let importing = ZoneService::with_direct_jobs(
        Arc::clone(&interloper) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: "new 300 IN A 192.0.2.3\n".to_owned(),
        replace: true,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    let (job, _) = importing
        .start_import(&cx(), request)
        .await
        .expect("import");
    let jobs = importing.direct_jobs().expect("direct");
    let report = report_of(&jobs.job(job).expect("job")).expect("report");
    assert_eq!((report.added, report.removed), (1, 1), "{report:?}");
    let names: Vec<DnsName> = rows_in(&store, zone.id, &ScopeName::DEFAULT)
        .await
        .into_iter()
        .filter(|rrset| rrset.rtype == Rtype::A)
        .map(|rrset| rrset.name)
        .collect();
    let kept = [name("new.example.test"), name("old1.example.test")];
    assert_eq!(names, kept, "old1 changed after the scan stays");
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let entry = journal::list(view.as_ref(), zone.id, &ScopeName::DEFAULT, None, 1)
        .expect("journal")
        .pop()
        .expect("the import's entry");
    let removed = entry
        .removed
        .iter()
        .filter(|record| record.name == name("old2.example.test"))
        .count();
    assert_eq!(removed, 1, "{entry:?}");
}

/// Rows left in a scope the zone no longer lists do not block adding it again: the SOA and
/// the apex NS are written over them and the rest goes, owner rows included.
#[tokio::test]
async fn scope_add_over_leftovers() {
    let (service, store) = new_service();
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let mut leftovers = rows_in(&store, zone.id, &ScopeName::DEFAULT).await;
    let mut stray = leftovers[0].clone();
    stray.name = name("www.example.test");
    stray.rtype = Rtype::A;
    stray.rdata = vec![Rdata::from_data(&RecordData::A {
        address: "192.0.2.1".parse().expect("address"),
    })];
    leftovers.push(stray);
    let mut plant = WriteBatch::for_request(&cx());
    for rrset in &mut leftovers {
        rrset.scope = scope("inside");
        plant
            .put_typed(&RRSETS, &rrset.key(), &*rrset)
            .expect("stage");
    }
    let owner_key = tenko_core::dns::NameOwnerKey {
        zone: zone.id,
        scope: scope("inside"),
        name: name("www.example.test"),
    };
    let owner = tenko_core::dns::NameOwner {
        sid: None,
        principal: tenko_core::dns::PrincipalName::new(
            vec!["pc$".to_owned()],
            tenko_core::dns::Realm::new("EXAMPLE.TEST").expect("realm"),
        )
        .expect("principal"),
        since: tenko_core::Timestamp::now(),
        hold_until: None,
        how: tenko_core::dns::OwnerSource::Assigned,
    };
    let owners = &tenko_core::dns::tables::NAME_OWNERS;
    plant.put_typed(owners, &owner_key, &owner).expect("stage");
    store.propose(plant).await.expect("plant");
    service
        .update(&cx(), zone.id, scopes(&["default", "inside"]), None)
        .await
        .expect("the add commits");
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let left = view.get_typed(owners, &owner_key).expect("read");
    assert!(left.is_none(), "the leftover owner goes: {left:?}");
    let mut types: Vec<Rtype> = rows_in(&store, zone.id, &scope("inside"))
        .await
        .iter()
        .map(|rrset| rrset.rtype)
        .collect();
    types.sort();
    assert_eq!(
        types,
        [Rtype::NS, Rtype::SOA],
        "only the scope's own apex stands"
    );
    let write = Change {
        scope: scope("inside"),
        ..a("www.example.test", &["192.0.2.2"])
    };
    service
        .change_records(&cx(), zone.id, &[write], false)
        .await
        .expect("the scope takes writes");
}

/// An old RRset of another key than the new one is refused, in a release build too: its
/// expectation would name the wrong row.
#[test]
fn stage_put_refuses_an_old_rrset_of_another_key() {
    let new = RrSet {
        zone: tenko_core::dns::ZoneId::generate(),
        scope: ScopeName::DEFAULT,
        name: name("www.example.test"),
        rtype: Rtype::A,
        ttl: 300,
        rdata: Vec::new(),
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: Stamp::new(cx().now, cx().principal),
    };
    let old = RrSet {
        scope: scope("inside"),
        ..new.clone()
    };
    let mut batch = WriteBatch::for_request(&cx());
    let error = super::stage_put(&mut batch, Some((&old, tenko_core::Revision(1))), &new)
        .expect_err("another key");
    assert_eq!(error.coded().code, "sys.internal");
    assert!(batch.is_empty(), "nothing staged");
}

/// The second batch of an import's purge, not the first.
fn second_purge_batch(batch: &WriteBatch) -> bool {
    static SEEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    deletes_an_rrset(batch) && SEEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
}

/// A purge over pages: the second page is stale once, read again, and every row is counted
/// and journaled once, none skipped.
#[tokio::test]
async fn import_purge_reads_a_stale_later_page_again() {
    let (service, store) = service_with(ZoneConfig {
        import_chunk: 2,
        ..ZoneConfig::default()
    });
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let old: Vec<Change> = ["a1", "a2", "b1", "b2"]
        .iter()
        .map(|owner| a(&format!("{owner}.example.test"), &["192.0.2.1"]))
        .collect();
    service
        .change_records(&cx(), zone.id, &old, false)
        .await
        .expect("old");
    let write = change_later(&service, zone.id, a("b1.example.test", &["192.0.2.9"]));
    let interloper = Interloper::once(&store, second_purge_batch, write);
    let importing = ZoneService::with_direct_jobs(
        Arc::clone(&interloper) as Arc<dyn Store>,
        None,
        ZoneConfig {
            import_chunk: 2,
            ..ZoneConfig::default()
        },
    );
    let request = ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: "new 300 IN A 192.0.2.3\n".to_owned(),
        replace: true,
        dialect: crate::zone::zonefile::Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    };
    let (job, _) = importing
        .start_import(&cx(), request)
        .await
        .expect("import");
    let jobs = importing.direct_jobs().expect("direct");
    let report = report_of(&jobs.job(job).expect("job")).expect("report");
    assert_eq!(report.removed, 3, "{report:?}");
    let names: Vec<DnsName> = rows_in(&store, zone.id, &ScopeName::DEFAULT)
        .await
        .into_iter()
        .filter(|rrset| rrset.rtype == Rtype::A)
        .map(|rrset| rrset.name)
        .collect();
    let kept = [name("b1.example.test"), name("new.example.test")];
    assert_eq!(names, kept, "b1 changed after the scan stays");
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let entries = journal::list(
        view.as_ref(),
        zone.id,
        &ScopeName::DEFAULT,
        None,
        usize::MAX,
    )
    .expect("journal");
    // The purge's pages: each its own entry, adding nothing but the SOA.
    let mut removed: Vec<String> = entries
        .iter()
        .filter(|entry| entry.added.iter().all(|record| record.rtype == Rtype::SOA))
        .flat_map(|entry| &entry.removed)
        .filter(|record| record.rtype == Rtype::A)
        .map(|record| record.name.to_string())
        .collect();
    removed.sort();
    let expected: Vec<String> = ["a1", "a2", "b2"]
        .iter()
        .map(|owner| name(&format!("{owner}.example.test")).to_string())
        .collect();
    assert_eq!(removed, expected, "{entries:?}");
}

/// A delegation written while a flip to primary is planned moves the zone set the flip read:
/// the flip plans once more and both writes stand.
#[tokio::test]
async fn a_flip_beside_an_ns_write_plans_again_and_both_commit() {
    let (service, store) = new_service();
    let parent = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone;
    let mut copy = new_zone("copy.test");
    copy.kind = ZoneKind::Secondary;
    copy.name_servers = Vec::new();
    copy.source = Some(tenko_core::dns::SecondarySource {
        primaries: vec![tenko_core::dns::PrimaryServer {
            address: "192.0.2.53".parse().expect("address"),
            port: 53,
            key: None,
            xot: false,
            tls_name: None,
        }],
    });
    let copy = service.create(&cx(), copy).await.expect("create").zone;
    let at = cx().now;
    let soa = RrSet {
        zone: copy.id,
        scope: ScopeName::DEFAULT,
        name: name("copy.test"),
        rtype: Rtype::SOA,
        ttl: 3600,
        rdata: vec![Rdata::from_data(&RecordData::Soa {
            mname: name("ns1.copy.test"),
            rname: name("hostmaster.copy.test"),
            serial: 1,
            refresh: 900,
            retry: 600,
            expire: 86_400,
            minimum: 3600,
        })],
        origin: Origin::Transfer,
        key: None,
        principal: None,
        updated: Stamp::new(at, cx().principal),
    };
    let stamp = tenko_core::dns::TransferStamp {
        zone: copy.id,
        serial: 1,
        refreshed: at,
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch.put_typed(&RRSETS, &soa.key(), &soa).expect("stage");
    let transfers = &tenko_core::dns::tables::TRANSFER_STATE;
    batch.put_typed(transfers, &copy.id, &stamp).expect("stage");
    store.propose(batch).await.expect("copy");
    let view = service.view(None).await.expect("view");
    let mut delegation = WriteBatch::for_request(&cx());
    let delegate = [ns("sub.example.test", "ns1.sub.example.test")];
    stage_on(
        &service,
        view.as_ref(),
        parent.id,
        &delegate,
        &mut delegation,
    );
    let interloper = Interloper::new(&store, delegation, puts_a_zone);
    let flipping = ZoneService::with_direct_jobs(
        Arc::clone(&interloper) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    let flip = tenko_core::dns::ZoneFlip::Primary {
        soa: SoaDefaults::new(name("ns1.copy.test"), name("hostmaster.copy.test")),
        ns: vec![name("ns1.copy.test")],
    };
    // The counters are process-wide: nextest runs each test in a process of its own.
    let retries = super::WRITE_RETRIES.get();
    flipping
        .flip(&cx(), copy.id, &flip, None)
        .await
        .expect("the flip plans again and commits");
    assert_eq!(super::WRITE_RETRIES.get() - retries, 1, "one plan again");
    assert_eq!(
        summary(&service, parent.id).await.rrsets,
        3,
        "the delegation stands"
    );
}

// ----- record changes at a known revision ------------------------------------------------

const WWW: &str = "www.example.test";

/// The key of the A set at `owner` in `scope`.
fn a_key(zone: tenko_core::dns::ZoneId, scope: &ScopeName, owner: &str) -> RrSetKey {
    RrSetKey {
        zone,
        scope: scope.clone(),
        name: name(owner),
        rtype: Rtype::A,
    }
}

/// The RRset at `key` and the revision it stands at, `ZERO` when there is none.
async fn standing(store: &MemStore, key: &RrSetKey) -> (Option<RrSet>, Revision) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    match view.get_typed(&RRSETS, key).expect("read") {
        Some((rrset, revision)) => (Some(rrset), revision),
        None => (None, Revision::ZERO),
    }
}

async fn revision_of(store: &MemStore, key: &RrSetKey) -> Revision {
    standing(store, key).await.1
}

/// The addresses of the A set at `key`, sorted; empty when there is none.
async fn addresses(store: &MemStore, key: &RrSetKey) -> Vec<String> {
    let rrset = standing(store, key).await.0;
    let mut addresses: Vec<String> = rrset
        .iter()
        .flat_map(|rrset| &rrset.rdata)
        .map(|rdata| match rdata.decode(Rtype::A).expect("data") {
            RecordData::A { address } => address.to_string(),
            other => panic!("not an A record: {other:?}"),
        })
        .collect();
    addresses.sort();
    addresses
}

async fn store_revision(store: &MemStore) -> Revision {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.revision()
}

/// A zone `example.test` with the scope `inside`, in which `www` A holds 192.0.2.80 and .81
/// in the default scope, with the key of that set.
async fn zone_with_www(service: &ZoneService) -> (tenko_core::dns::ZoneId, RrSetKey) {
    let mut new = new_zone("example.test");
    new.scopes = scopes(&["inside"]).scopes.expect("scopes");
    let zone = service.create(&cx(), new).await.expect("create").zone.id;
    set_www(service, zone, &["192.0.2.80", "192.0.2.81"]).await;
    (zone, a_key(zone, &ScopeName::DEFAULT, WWW))
}

async fn set_www(service: &ZoneService, zone: tenko_core::dns::ZoneId, addresses: &[&str]) {
    service
        .change_records(&cx(), zone, &[a(WWW, addresses)], false)
        .await
        .expect("www");
}

/// The service that writes through `store`, whose reads and commits another may interleave.
fn service_over(store: &Arc<Interloper>) -> Arc<ZoneService> {
    ZoneService::with_direct_jobs(
        Arc::clone(store) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    )
}

fn puts_an_rrset(batch: &WriteBatch) -> bool {
    puts_into(batch, RRSETS.name())
}

/// 409 `dns.record.changed` with the scope, the name and the type of the A set at `key`.
#[track_caller]
fn assert_changed(error: &super::ZoneError, key: &RrSetKey) {
    assert!(error.is(codes::RECORD_CHANGED), "{error:?}");
    let coded = error.coded();
    assert_eq!(coded.status, 409, "{error:?}");
    let param = |of: &str| coded.params.get(of).cloned();
    assert_eq!(
        (param("scope"), param("name"), param("type")),
        (
            Some(key.scope.to_string()),
            Some(key.name.to_string()),
            Some("A".to_owned())
        ),
        "{error:?}"
    );
}

/// At the right revision the change is made, and the RRset stands at the revision of the
/// commit.
#[tokio::test]
async fn a_change_at_the_right_revision_is_made() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let done = service
        .change_records_if(
            &cx(),
            zone,
            &[a(WWW, &["192.0.2.90"])],
            &[(key.clone(), at)],
            false,
        )
        .await
        .expect("the right revision");
    let written = done.written.expect("written").revision;
    assert!(written > at, "{written} after {at}");
    assert_eq!(revision_of(&store, &key).await, written);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.90"]);
}

/// An old revision beside a right change of another RRset: the whole batch is refused,
/// the refusal names the RRset, and the store takes no commit.
#[tokio::test]
async fn an_old_revision_refuses_the_whole_batch() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let old = revision_of(&store, &key).await;
    set_www(&service, zone, &["192.0.2.81", "192.0.2.95"]).await;
    let other = a_key(zone, &ScopeName::DEFAULT, "mail.example.test");
    let before = store_revision(&store).await;
    let error = service
        .change_records_if(
            &cx(),
            zone,
            &[
                a("mail.example.test", &["192.0.2.25"]),
                a(WWW, &["192.0.2.90"]),
            ],
            &[(other.clone(), Revision::ZERO), (key.clone(), old)],
            false,
        )
        .await
        .expect_err("an old revision");
    assert_changed(&error, &key);
    assert_eq!(store_revision(&store).await, before, "no commit");
    assert_eq!(addresses(&store, &key).await, ["192.0.2.81", "192.0.2.95"]);
    assert_eq!(revision_of(&store, &other).await, Revision::ZERO);
}

/// Revision 0 says that the RRset does not exist: it is made where there is none, and
/// refused where one stands.
#[tokio::test]
async fn revision_zero_is_an_rrset_that_does_not_exist() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let new = a_key(zone, &ScopeName::DEFAULT, "new.example.test");
    service
        .change_records_if(
            &cx(),
            zone,
            &[a("new.example.test", &["192.0.2.85"])],
            &[(new.clone(), Revision::ZERO)],
            false,
        )
        .await
        .expect("no RRset stands there");
    assert_eq!(addresses(&store, &new).await, ["192.0.2.85"]);

    let error = service
        .change_records_if(
            &cx(),
            zone,
            &[a(WWW, &["192.0.2.90"])],
            &[(key.clone(), Revision::ZERO)],
            false,
        )
        .await
        .expect_err("an RRset stands there");
    assert_changed(&error, &key);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.80", "192.0.2.81"]);
}

/// The revision of an RRset that is gone is refused; the RRset does not come back.
#[tokio::test]
async fn the_revision_of_a_deleted_rrset_is_refused() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let delete = Change {
        op: Op::Delete,
        ..a(WWW, &[])
    };
    service
        .change_records(&cx(), zone, &[delete], false)
        .await
        .expect("delete");
    let add = Change {
        op: Op::Add,
        ..a(WWW, &["192.0.2.90"])
    };
    let error = service
        .change_records_if(&cx(), zone, &[add], &[(key.clone(), at)], false)
        .await
        .expect_err("the RRset is gone");
    assert_changed(&error, &key);
    assert_eq!(revision_of(&store, &key).await, Revision::ZERO);
}

/// Two changes of one RRset are both judged against the RRset before the batch: both are
/// made at its revision, and the revision that the batch itself would give is refused.
#[tokio::test]
async fn two_changes_of_one_rrset_are_judged_before_the_batch() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let change = |op: Op, address: &str| Change {
        op,
        ..a(WWW, &[address])
    };
    let at = revision_of(&store, &key).await;
    let done = service
        .change_records_if(
            &cx(),
            zone,
            &[
                change(Op::Add, "192.0.2.90"),
                change(Op::Remove, "192.0.2.80"),
            ],
            &[(key.clone(), at), (key.clone(), at)],
            false,
        )
        .await
        .expect("both at the revision before the batch");
    assert_eq!(addresses(&store, &key).await, ["192.0.2.81", "192.0.2.90"]);

    let at = done.written.expect("written").revision;
    let next = store_revision(&store).await.next();
    let error = service
        .change_records_if(
            &cx(),
            zone,
            &[
                change(Op::Add, "192.0.2.80"),
                change(Op::Remove, "192.0.2.90"),
            ],
            &[(key.clone(), at), (key.clone(), next)],
            false,
        )
        .await
        .expect_err("the second at the revision after the batch");
    assert_changed(&error, &key);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.81", "192.0.2.90"]);
}

/// The refusal names the first condition in the list that fails, not the first in the
/// canonical order of the names; of one name and type in two scopes it names the scope.
#[tokio::test]
async fn the_refusal_names_the_first_condition_that_fails() {
    let (service, store) = new_service();
    let (zone, www) = zone_with_www(&service).await;
    let alpha = a_key(zone, &ScopeName::DEFAULT, "alpha.example.test");
    let old = Revision(1);
    let error = service
        .change_records_if(
            &cx(),
            zone,
            &[
                a(WWW, &["192.0.2.90"]),
                a("alpha.example.test", &["192.0.2.91"]),
            ],
            &[(www.clone(), old), (alpha, old)],
            false,
        )
        .await
        .expect_err("two old revisions");
    assert_changed(&error, &www);

    let inside = a_key(zone, &scope("inside"), WWW);
    let of_inside = |address: &str| Change {
        scope: scope("inside"),
        ..a(WWW, &[address])
    };
    service
        .change_records(&cx(), zone, &[of_inside("192.0.2.80")], false)
        .await
        .expect("www inside");
    let right = [
        (www.clone(), revision_of(&store, &www).await),
        (inside.clone(), revision_of(&store, &inside).await),
    ];
    for stale in 0..right.len() {
        let mut conditions = right.clone();
        conditions[stale].1 = old;
        let error = service
            .change_records_if(
                &cx(),
                zone,
                &[a(WWW, &["192.0.2.90"]), of_inside("192.0.2.90")],
                &conditions,
                false,
            )
            .await
            .expect_err("one scope at an old revision");
        assert_changed(&error, &right[stale].0);
    }
}

/// A dry run is judged too: at the right revision it gives the diff, at an old one the
/// refusal that the write would give.
#[tokio::test]
async fn a_dry_run_is_refused_at_an_old_revision() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let old = revision_of(&store, &key).await;
    set_www(&service, zone, &["192.0.2.81"]).await;
    let at = revision_of(&store, &key).await;
    let changes = [a(WWW, &["192.0.2.90"])];
    let dry = service
        .change_records_if(&cx(), zone, &changes, &[(key.clone(), at)], true)
        .await
        .expect("the right revision");
    assert!(dry.dry_run && dry.written.is_none());
    assert_eq!(dry.diff.len(), 1);

    let error = service
        .change_records_if(&cx(), zone, &changes, &[(key.clone(), old)], true)
        .await
        .expect_err("an old revision");
    assert_changed(&error, &key);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.81"]);
}

/// A change that changes nothing is judged too: at the right revision it writes nothing
/// and the RRset keeps its revision, at an old one it is refused.
#[tokio::test]
async fn a_change_that_changes_nothing_is_judged_too() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let old = revision_of(&store, &key).await;
    set_www(&service, zone, &["192.0.2.81"]).await;
    let at = revision_of(&store, &key).await;
    let same = [a(WWW, &["192.0.2.81"])];
    let done = service
        .change_records_if(&cx(), zone, &same, &[(key.clone(), at)], false)
        .await
        .expect("the right revision");
    assert!(done.written.is_none() && done.diff.is_empty(), "{done:?}");
    assert_eq!(revision_of(&store, &key).await, at);

    let error = service
        .change_records_if(&cx(), zone, &same, &[(key.clone(), old)], false)
        .await
        .expect_err("an old revision");
    assert_changed(&error, &key);
    assert_eq!(revision_of(&store, &key).await, at);
}

/// The condition holds until the commit: another commit that writes the RRset between
/// the plan and the write makes the batch plan again, and there it is refused.
#[tokio::test]
async fn a_commit_between_the_plan_and_the_write_is_refused() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let write = change_later(&service, zone, a(WWW, &["192.0.2.95"]));
    let interloper = Interloper::once(&store, puts_an_rrset, write);
    let new = a_key(zone, &ScopeName::DEFAULT, "new.example.test");
    let error = service_over(&interloper)
        .change_records_if(
            &cx(),
            zone,
            &[
                a("new.example.test", &["192.0.2.85"]),
                a(WWW, &["192.0.2.90"]),
            ],
            &[(key.clone(), at)],
            false,
        )
        .await
        .expect_err("another wrote the RRset first");
    assert_changed(&error, &key);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.95"]);
    assert_eq!(revision_of(&store, &new).await, Revision::ZERO);
}

/// The same where the conditioned change changes nothing in `default` and the real change is
/// in another scope: no serial of `default` moves with the batch, so the promise rests on
/// the RRset itself.
#[tokio::test]
async fn a_commit_between_is_refused_when_the_batch_writes_another_scope() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let write = change_later(&service, zone, a(WWW, &["192.0.2.95"]));
    let interloper = Interloper::once(&store, puts_an_rrset, write);
    let inside = Change {
        scope: scope("inside"),
        ..a(WWW, &["192.0.2.90"])
    };
    let error = service_over(&interloper)
        .change_records_if(
            &cx(),
            zone,
            &[a(WWW, &["192.0.2.80", "192.0.2.81"]), inside],
            &[(key.clone(), at)],
            false,
        )
        .await
        .expect_err("another wrote the RRset first");
    assert_changed(&error, &key);
    assert_eq!(addresses(&store, &key).await, ["192.0.2.95"]);
    let inside = a_key(zone, &scope("inside"), WWW);
    assert_eq!(revision_of(&store, &inside).await, Revision::ZERO);
}

/// The order of the refusals: the zone, then the revision, then what the plan refuses.
#[tokio::test]
async fn the_revision_is_judged_after_the_zone_and_before_the_plan() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let (www, old) = standing(&store, &key).await;
    let kept = RrSet {
        origin: Origin::Ipam,
        ..www.expect("www")
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch.put_typed(&RRSETS, &key, &kept).expect("stage");
    store.propose(batch).await.expect("ipam write");
    let at = revision_of(&store, &key).await;
    let change = [a(WWW, &["192.0.2.90"])];

    let error = service
        .change_records_if(&cx(), zone, &change, &[(key.clone(), at)], false)
        .await
        .expect_err("the origin");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");

    let nowhere = tenko_core::dns::ZoneId::generate();
    let condition = (a_key(nowhere, &ScopeName::DEFAULT, WWW), at);
    let error = service
        .change_records_if(&cx(), nowhere, &change, &[condition], false)
        .await
        .expect_err("no such zone");
    assert!(error.is(codes::ZONE_NOT_FOUND), "{error:?}");

    let error = service
        .change_records_if(&cx(), zone, &change, &[(key.clone(), old)], false)
        .await
        .expect_err("an old revision");
    assert_changed(&error, &key);
}

/// Through the job engine, with one idempotency key: the call again is refused because
/// of its own first write, and the RRset holds the change once. When another has taken the
/// change out since, the call again is refused too, and the engine's replay does not report
/// the first write as this one.
#[tokio::test]
async fn a_call_again_with_its_idempotency_key_is_refused() {
    let store = Arc::new(MemStore::default());
    let shared = Arc::clone(&store) as Arc<dyn Store>;
    let staging = Arc::new(super::import::ImportStaging::default());
    let mut jobs =
        tenko_jobs::JobEngine::new(Arc::clone(&shared), tenko_jobs::EngineConfig::default());
    for handler in super::step_handlers(&staging) {
        jobs.register(handler);
    }
    let service = ZoneService::new(shared, Arc::new(jobs), None, staging, ZoneConfig::default());
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let changes = [Change {
        op: Op::Add,
        ..a(WWW, &["192.0.2.90"])
    }];
    let conditions = [(key.clone(), at)];
    let keyed = || {
        let key = tenko_core::IdempotencyKey::new("one-key").expect("key");
        cx().with_idempotency(key)
    };
    let done = service
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect("the first call");
    let written = done.written.expect("written").revision;
    let error = service
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect_err("the call again");
    assert_changed(&error, &key);
    let with_it = ["192.0.2.80", "192.0.2.81", "192.0.2.90"];
    assert_eq!(addresses(&store, &key).await, with_it);
    assert_eq!(revision_of(&store, &key).await, written);

    set_www(&service, zone, &["192.0.2.80", "192.0.2.81"]).await;
    let error = service
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect_err("the call again, after another took the change out");
    assert_changed(&error, &key);
}

const NEW: &str = "new.example.test";

/// The service with a job engine, which answers a repeated idempotency key with its first job.
fn service_with_engine(store: Arc<dyn Store>) -> Arc<ZoneService> {
    let staging = Arc::new(super::import::ImportStaging::default());
    let config = tenko_jobs::EngineConfig::default();
    let mut jobs = tenko_jobs::JobEngine::new(Arc::clone(&store), config);
    for handler in super::step_handlers(&staging) {
        jobs.register(handler);
    }
    ZoneService::new(store, Arc::new(jobs), None, staging, ZoneConfig::default())
}

/// A call with the one idempotency key of these tests.
fn keyed() -> RequestCtx {
    let key = tenko_core::IdempotencyKey::new("one-key").expect("key");
    cx().with_idempotency(key)
}

/// Deletes the A set at `owner`, as another caller without a key.
async fn delete_a(service: &ZoneService, zone: tenko_core::dns::ZoneId, owner: &str) {
    let delete = Change {
        op: Op::Delete,
        ..a(owner, &[])
    };
    service
        .change_records(&cx(), zone, &[delete], false)
        .await
        .expect("delete");
}

/// The call made its RRset at revision 0 and another deleted it since, so the condition
/// holds again. The job engine answers the call again with its first job: nothing is
/// written, and that is a refusal, not a success. The RRset stays away.
#[tokio::test]
async fn a_call_again_is_refused_when_its_new_rrset_was_deleted_since() {
    let store = Arc::new(MemStore::default());
    let service = service_with_engine(Arc::clone(&store) as Arc<dyn Store>);
    let (zone, _) = zone_with_www(&service).await;
    let new = a_key(zone, &ScopeName::DEFAULT, NEW);
    let changes = [a(NEW, &["192.0.2.85"])];
    let conditions = [(new.clone(), Revision::ZERO)];
    service
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect("the first call");
    delete_a(&service, zone, NEW).await;

    let before = store_revision(&store).await;
    let error = service
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect_err("the call again");
    assert_changed(&error, &new);
    assert_eq!(store_revision(&store).await, before, "no commit");
    assert_eq!(revision_of(&store, &new).await, Revision::ZERO);
}

/// A job of another kind took the key first. The engine answers the batch with that job, so
/// nothing is written, and that is the same refusal.
#[tokio::test]
async fn a_batch_whose_key_another_kind_of_job_took_is_refused() {
    use super::jobs::{WRITE_STEP, WriteParams, with_batch};
    use tenko_jobs::{JobKind, JobSpec, StepKind, StepSpec};

    let store = Arc::new(MemStore::default());
    let shared = Arc::clone(&store) as Arc<dyn Store>;
    let service = service_with_engine(Arc::clone(&shared));
    let (zone, key) = zone_with_www(&service).await;
    let config = tenko_jobs::EngineConfig::default();
    let mut other = tenko_jobs::JobEngine::new(shared, config);
    other.register(Arc::new(super::jobs::WriteStep));
    let params = WriteParams {
        nonce: uuid::Uuid::now_v7(),
        summary: "another job".to_owned(),
        targets: Vec::new(),
        mutations: 0,
    };
    let spec = JobSpec {
        kind: JobKind::from_static("ipam.edit"),
        title: tenko_core::MessageKey::from_static("jobs.ipam.edit"),
        targets: Vec::new(),
        steps: vec![StepSpec {
            kind: StepKind::from_static(WRITE_STEP),
            params: HexBytes(
                tenko_core::codec::to_cbor(&params)
                    .expect("params")
                    .to_vec(),
            ),
            timeout: None,
        }],
        timeout: std::time::Duration::from_secs(60),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    };
    let request = keyed();
    let batch = WriteBatch::for_request(&request);
    with_batch(&params, batch, other.run_inline(spec, &request))
        .await
        .expect("the job of the other kind");

    let at = revision_of(&store, &key).await;
    let before = store_revision(&store).await;
    let error = service
        .change_records_if(
            &keyed(),
            zone,
            &[a(WWW, &["192.0.2.90"])],
            &[(key.clone(), at)],
            false,
        )
        .await
        .expect_err("the batch with the key of the other job");
    assert_changed(&error, &key);
    assert_eq!(store_revision(&store).await, before, "no commit");
    assert_eq!(revision_of(&store, &key).await, at);
}

/// Another took the first write back to the same records, and the key comes again with the
/// revisions that stand now, for the same change and for another value. Every condition
/// holds, nothing is written, and the refusal names the first condition in the list.
#[tokio::test]
async fn a_call_again_at_the_present_revision_is_refused() {
    let store = Arc::new(MemStore::default());
    let service = service_with_engine(Arc::clone(&store) as Arc<dyn Store>);
    let (zone, www) = zone_with_www(&service).await;
    let new = a_key(zone, &ScopeName::DEFAULT, NEW);
    let changes = |address: &str| {
        let add = Change {
            op: Op::Add,
            ..a(WWW, &[address])
        };
        [add, a(NEW, &["192.0.2.85"])]
    };
    let conditions = |at: Revision| [(www.clone(), at), (new.clone(), Revision::ZERO)];
    let first = conditions(revision_of(&store, &www).await);
    service
        .change_records_if(&keyed(), zone, &changes("192.0.2.90"), &first, false)
        .await
        .expect("the first call");
    set_www(&service, zone, &["192.0.2.80", "192.0.2.81"]).await;
    delete_a(&service, zone, NEW).await;

    let before = store_revision(&store).await;
    let now = conditions(revision_of(&store, &www).await);
    for address in ["192.0.2.90", "192.0.2.95"] {
        let error = service
            .change_records_if(&keyed(), zone, &changes(address), &now, false)
            .await
            .expect_err(address);
        assert_changed(&error, &www);
        assert_eq!(store_revision(&store).await, before, "no commit: {address}");
    }
    assert_eq!(addresses(&store, &www).await, ["192.0.2.80", "192.0.2.81"]);
    assert_eq!(revision_of(&store, &new).await, Revision::ZERO);
}

/// Two calls with one key at the same time: the first commits between the plan and the write
/// of the second, and the job engine answers the second with the job of the first.
#[tokio::test]
async fn a_call_beside_the_first_with_its_key_is_refused() {
    let store = Arc::new(MemStore::default());
    let service = service_with_engine(Arc::clone(&store) as Arc<dyn Store>);
    let (zone, key) = zone_with_www(&service).await;
    let changes = [Change {
        op: Op::Add,
        ..a(WWW, &["192.0.2.90"])
    }];
    let conditions = [(key.clone(), revision_of(&store, &key).await)];
    let first = {
        let (changes, conditions) = (changes.clone(), conditions.clone());
        Box::pin(async move {
            service
                .change_records_if(&keyed(), zone, &changes, &conditions, false)
                .await
                .expect("the first call");
        })
    };
    let interloper = Interloper::once(&store, puts_an_rrset, first);
    let error = service_with_engine(interloper as Arc<dyn Store>)
        .change_records_if(&keyed(), zone, &changes, &conditions, false)
        .await
        .expect_err("the second call");
    assert_changed(&error, &key);
    let once = ["192.0.2.80", "192.0.2.81", "192.0.2.90"];
    assert_eq!(addresses(&store, &key).await, once);
}

/// Without a condition a call again is answered with the revision and the job of the first
/// write, also when another has taken that write back; nothing is written.
#[tokio::test]
async fn a_call_again_without_a_condition_answers_with_the_first_write() {
    let store = Arc::new(MemStore::default());
    let service = service_with_engine(Arc::clone(&store) as Arc<dyn Store>);
    let (zone, _) = zone_with_www(&service).await;
    let changes = [a(NEW, &["192.0.2.85"])];
    let first = service
        .change_records_if(&keyed(), zone, &changes, &[], false)
        .await
        .expect("the first call");
    let first = first.written.expect("written");
    delete_a(&service, zone, NEW).await;

    let before = store_revision(&store).await;
    let again = service
        .change_records_if(&keyed(), zone, &changes, &[], false)
        .await
        .expect("the call again");
    assert_eq!(again.diff.len(), 1);
    let again = again.written.expect("the first write");
    assert_eq!((again.revision, again.job), (first.revision, first.job));
    assert_eq!(store_revision(&store).await, before, "no commit");
    let new = a_key(zone, &ScopeName::DEFAULT, NEW);
    assert_eq!(revision_of(&store, &new).await, Revision::ZERO);
}

/// The answer has the revision of the commit, not the next one after the view of the plan:
/// here a write in another zone comes between, and the batch still goes in at once.
#[tokio::test]
async fn the_revision_of_a_write_is_the_one_of_its_commit() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let other = service.create(&cx(), new_zone("other.test")).await;
    let other = other.expect("create").zone.id;
    let at = revision_of(&store, &key).await;
    let write = change_later(&service, other, a("www.other.test", &["192.0.2.95"]));
    let interloper = Interloper::once(&store, puts_an_rrset, write);
    let done = service_over(&interloper)
        .change_records_if(
            &cx(),
            zone,
            &[a(WWW, &["192.0.2.90"])],
            &[(key.clone(), at)],
            false,
        )
        .await
        .expect("the other write touches nothing of the batch");
    let attempts = interloper.fenced.lock().expect("fenced").len();
    assert_eq!(
        attempts, 1,
        "planned once, on the view before the other write"
    );
    let written = done.written.expect("written").revision;
    assert_eq!(written, revision_of(&store, &key).await);
}

/// The order of the refusals holds in a dry run: the revision, then what the plan refuses.
#[tokio::test]
async fn a_dry_run_judges_the_revision_before_the_plan() {
    let (service, store) = new_service();
    let (zone, key) = zone_with_www(&service).await;
    let at = revision_of(&store, &key).await;
    let change = [Change {
        origin: Origin::Ipam,
        ..a(WWW, &["192.0.2.90"])
    }];
    let error = service
        .change_records_if(&cx(), zone, &change, &[(key.clone(), at)], true)
        .await
        .expect_err("the origin");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");

    let error = service
        .change_records_if(&cx(), zone, &change, &[(key.clone(), Revision(1))], true)
        .await
        .expect_err("an old revision");
    assert_changed(&error, &key);
}

/// The act that makes open names static, with the idempotency key of an earlier write: the job
/// engine answers with that write's job, so the act says that it wrote nothing.
#[tokio::test]
async fn an_act_with_a_used_idempotency_key_does_not_say_that_it_closed_the_names() {
    use tenko_core::dns::ZoneMakeStatic;

    let store = Arc::new(MemStore::default());
    let service = service_with_engine(Arc::clone(&store) as Arc<dyn Store>);
    let zone = service
        .create(&cx(), new_zone("example.test"))
        .await
        .expect("create")
        .zone
        .id;
    let open = Change {
        origin: Origin::Ad,
        ..a(WWW, &["192.0.2.80"])
    };
    service
        .change_records(&keyed(), zone, &[open], false)
        .await
        .expect("the open name");
    let list = ZoneMakeStatic {
        dry_run: true,
        ..ZoneMakeStatic::default()
    };
    let listed = service.make_static(&cx(), zone, &list).await.expect("list");
    let act = ZoneMakeStatic {
        approve: Some(listed.digest.clone()),
        ..ZoneMakeStatic::default()
    };
    let at = store.status().revision;
    let refused = service.make_static(&keyed(), zone, &act).await;
    let refused = refused.expect_err("nothing was written");
    assert!(refused.is(codes::ZONE_MAKE_STATIC_CHANGED), "{refused:?}");
    assert_eq!(refused.coded().params["digest"], listed.digest);
    assert_eq!(store.status().revision, at);
    let written = service.make_static(&cx(), zone, &act).await;
    assert_eq!(written.expect("another key").rrsets, 1);
}
