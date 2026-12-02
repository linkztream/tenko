//! The compare against the fake primary of the transfer client's tests (owner names sent in
//! upper case), over an in-memory store. Every rule that leaves something out is shown beside
//! a real difference in the same zone, which must still show.

use std::{net::Ipv4Addr, sync::Arc};

use tenko_core::{
    Coded as _,
    dns::{
        RecordData, SerialPolicy, SoaDefaults, TransferPolicy, UpdatePolicy, ZoneKind, ZoneScope,
        tables::{RRSETS, ZONES},
    },
};
use tenko_store::{KeyRange, MemStore, ReadConsistency, ReadViewExt as _, Store};

use super::*;
use crate::{
    xfr::{
        inbound::tests::{Feed, name, primary},
        message::Record,
    },
    zone::ZoneConfig,
};

fn record(owner: &str, ttl: u32, data: &RecordData) -> Record {
    Record {
        name: name(owner),
        rtype: data.rtype(),
        class: 1,
        ttl,
        rdata: Rdata::from_data(data),
    }
}

fn soa(mname: &str, serial: u32) -> RecordData {
    RecordData::Soa {
        mname: name(mname),
        rname: name("hostmaster.example.test"),
        serial,
        refresh: 900,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    }
}

fn a(last: u8) -> RecordData {
    RecordData::A {
        address: Ipv4Addr::new(192, 0, 2, last),
    }
}

fn ns(host: &str) -> RecordData {
    RecordData::Ns { host: name(host) }
}

/// A TXT record of one character string of exactly these octets.
fn txt(owner: &str, octets: &[u8]) -> Record {
    let mut wire = vec![u8::try_from(octets.len()).expect("short")];
    wire.extend_from_slice(octets);
    Record {
        name: name(owner),
        rtype: Rtype::TXT,
        class: 1,
        ttl: 300,
        rdata: Rdata::from_wire(Rtype::TXT, &wire).expect("TXT data"),
    }
}

/// The zone as `dc1.example.test` serves it.
fn zone_records() -> Vec<Record> {
    vec![
        record("example.test", 3600, &soa("dc1.example.test", 10)),
        record("example.test", 3600, &ns("dc1.example.test")),
        record("www.example.test", 300, &a(1)),
        record("www.example.test", 300, &a(2)),
        txt("t3.example.test", b"a\x80b"),
        txt("t4.example.test", b"ab"),
        record("alias.example.test", 300, &cname("www.example.test")),
    ]
}

/// The fake primary sends a CNAME's target in upper case.
fn cname(target: &str) -> RecordData {
    RecordData::Cname {
        target: name(target),
    }
}

/// The apex NS names left out: the plan's controllers and the node.
fn own() -> Vec<DnsName> {
    ["dc1.example.test", "dc2.example.test", "tenko.example.test"]
        .map(name)
        .to_vec()
}

/// Every address on loopback passes the egress policy.
fn loopback() -> EgressPolicy {
    EgressPolicy::with_allowed(vec!["127.0.0.0/8".parse().expect("a prefix")])
}

struct Fixture {
    service: Arc<ZoneService>,
    store: Arc<MemStore>,
    zone: Zone,
}

/// A secondary zone `example.test` whose copy is `records`, as a transfer writes it.
async fn fixture(records: Vec<Record>) -> Fixture {
    fixture_of(records, ZoneKind::Secondary).await
}

/// A zone `example.test` of `kind` whose records are `records`.
async fn fixture_of(records: Vec<Record>, kind: ZoneKind) -> Fixture {
    let store = Arc::new(MemStore::default());
    let stamp = || Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Dns));
    let zone = Zone {
        id: ZoneId::generate(),
        name: name("example.test"),
        kind,
        tenant: None,
        scopes: vec![ZoneScope::default_scope()],
        serial: SerialPolicy::default(),
        soa: SoaDefaults::new(name("dc1.example.test"), name("hostmaster.example.test")),
        transfer: TransferPolicy::default(),
        update: UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        reverse_of: None,
        catalog: false,
        served: false,
        description: None,
        created: stamp(),
        updated: stamp(),
    };
    let copy = copy_of(&zone, &Fetched::Full { records, bytes: 0 }).expect("a copy");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    batch.put_typed(&ZONES, &zone.id, &zone).expect("encode");
    for set in copy.values() {
        batch.put_typed(&RRSETS, &set.key(), set).expect("encode");
    }
    store.propose(batch).await.expect("commit");
    let dynamic = Arc::clone(&store) as Arc<dyn Store>;
    let service = ZoneService::with_direct_jobs(dynamic, None, ZoneConfig::default());
    Fixture {
        service,
        store,
        zone,
    }
}

impl Fixture {
    async fn compare(
        &self,
        controllers: &[Controller],
        deadline: Duration,
    ) -> ZoneResult<ZoneCompareReport> {
        let cx = RequestCtx::system(SystemComponent::Dns);
        let run = (self.zone.id, DelegationId::generate());
        let own = own();
        (self.service)
            .compare_with(&cx, run, controllers, (&own, &loopback()), deadline)
            .await
    }
}

/// A controller named `name` at the addresses of `primaries`, in order.
async fn controller(name: &str, feeds: Vec<Feed>) -> Controller {
    let mut addresses = Vec::new();
    for feed in feeds {
        addresses.push(primary(feed).await.address);
    }
    Controller {
        name: name.to_owned(),
        addresses,
    }
}

/// The order of records, the case of names (owners and a CNAME target), the apex SOA (another
/// primary name and serial) and the apex NS of the plan's controllers and node are not
/// compared; in the same zone a changed A record is, on both sides, and so are a name only the
/// controller holds and an RRset only Tenko holds. The compare is audited with each
/// controller's state and the revision of Tenko's copy.
#[tokio::test]
async fn ignored_items_hide_no_difference_beside_them() {
    let fixture = fixture(zone_records()).await;
    let mut ignored = zone_records();
    ignored[0] = record("example.test", 3600, &soa("dc2.example.test", 11));
    ignored.push(record("example.test", 3600, &ns("dc2.example.test")));
    ignored.push(record("example.test", 3600, &ns("tenko.example.test")));
    ignored[1..].reverse();
    let mut changed = ignored.clone();
    let www = changed
        .iter_mut()
        .find(|r| r.rdata == Rdata::from_data(&a(2)));
    www.expect("the A record").rdata = Rdata::from_data(&a(3));
    changed.push(record("new.example.test", 300, &a(9)));
    changed.retain(|r| r.name != name("t4.example.test"));
    let controllers = [
        controller("dc1.example.test", vec![Feed::Zone(ignored)]).await,
        controller("dc2.example.test", vec![Feed::Zone(changed)]).await,
    ];
    let report = fixture
        .compare(&controllers, DEADLINE)
        .await
        .expect("a report");
    assert_eq!(report.serial, Some(10));
    assert!(!report.equal);
    let [dc1, dc2] = &report.controllers[..] else {
        panic!("two controllers: {report:?}");
    };
    assert_eq!(
        (dc1.state, dc1.serial),
        (CompareState::Equal, Some(11)),
        "{dc1:?}"
    );
    assert_eq!(dc2.state, CompareState::Differs, "{dc2:?}");
    assert_eq!((dc2.only_controller, dc2.only_tenko), (2, 2));
    let listed: Vec<_> = (dc2.differences.iter())
        .map(|d| {
            (
                d.name.as_str(),
                d.rtype.as_str(),
                d.side,
                d.ttl,
                d.data.as_str(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                "new.example.test",
                "A",
                CompareSide::Controller,
                300,
                "192.0.2.9"
            ),
            ("t4.example.test", "TXT", CompareSide::Tenko, 300, "\"ab\""),
            (
                "www.example.test",
                "A",
                CompareSide::Controller,
                300,
                "192.0.2.3"
            ),
            (
                "www.example.test",
                "A",
                CompareSide::Tenko,
                300,
                "192.0.2.2"
            ),
        ]
    );
    let view = fixture
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let audit = view.scan_typed(&tenko_store::tables::AUDIT, KeyRange::all(), 10, false);
    let records = audit.expect("the audit");
    let [(_, record, _)] = &records[..] else {
        panic!("one audit record: {records:?}");
    };
    assert_eq!(record.draft.action.as_str(), "dns.zone.compare");
    let context = &record.draft.details.context;
    let states = r#"{"dc1.example.test":"equal","dc2.example.test":"differs"}"#;
    assert_eq!(context["controllers"], states);
    assert_eq!(context["serial"], "10");
    assert_eq!(context["revision"], report.revision.0.to_string());
}

/// A foreign apex name server differs on either side, the controllers' own beside it not.
#[tokio::test]
async fn a_foreign_apex_ns_differs_on_either_side() {
    let mut ours = zone_records();
    ours.push(record("example.test", 3600, &ns("ns9.example.net")));
    let fixture = fixture(ours).await;
    let mut theirs = zone_records();
    theirs.push(record("example.test", 3600, &ns("ns8.example.net")));
    theirs.push(record("example.test", 3600, &ns("dc2.example.test")));
    let controllers = [controller("dc1.example.test", vec![Feed::Zone(theirs)]).await];
    let report = fixture
        .compare(&controllers, DEADLINE)
        .await
        .expect("a report");
    let dc1 = &report.controllers[0];
    assert_eq!(dc1.state, CompareState::Differs);
    let listed: Vec<_> = (dc1.differences.iter())
        .map(|d| (d.rtype.as_str(), d.side, d.data.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            ("NS", CompareSide::Controller, "ns8.example.net."),
            ("NS", CompareSide::Tenko, "ns9.example.net."),
        ]
    );
}

/// When Tenko holds the zone as primary (after the flip), the whole apex NS RRset is left out
/// on both sides, a foreign apex NS on a controller and one only Tenko holds included: the pair of the test above, where
/// Tenko is a secondary. An NS below the apex is compared, and an A record beside the apex NS
/// still differs, alone.
#[tokio::test]
async fn a_primary_leaves_out_the_whole_apex_ns_set() {
    let mut ours = zone_records();
    ours[1] = record("example.test", 3600, &ns("tenko.example.test"));
    ours.push(record("example.test", 3600, &ns("ns9.example.net")));
    let fixture = fixture_of(ours, ZoneKind::Primary).await;
    let mut foreign = zone_records();
    foreign.push(record("example.test", 3600, &ns("ns8.example.net")));
    let mut changed = foreign.clone();
    changed[3] = record("www.example.test", 300, &a(3));
    let mut delegated = foreign.clone();
    delegated.push(record("sub.example.test", 3600, &ns("ns7.example.net")));
    let controllers = [
        controller("dc1.example.test", vec![Feed::Zone(foreign)]).await,
        controller("dc2.example.test", vec![Feed::Zone(changed)]).await,
        controller("dc3.example.test", vec![Feed::Zone(delegated)]).await,
    ];
    let report = fixture
        .compare(&controllers, DEADLINE)
        .await
        .expect("a report");
    let listed: Vec<_> = (report.controllers.iter())
        .map(|c| {
            let differences: Vec<_> = (c.differences.iter())
                .map(|d| (d.name.as_str(), d.rtype.as_str(), d.side, d.data.as_str()))
                .collect();
            (c.state, c.only_controller, c.only_tenko, differences)
        })
        .collect();
    assert_eq!(
        listed,
        [
            (CompareState::Equal, 0, 0, vec![]),
            (
                CompareState::Differs,
                1,
                1,
                vec![
                    (
                        "www.example.test",
                        "A",
                        CompareSide::Controller,
                        "192.0.2.3"
                    ),
                    ("www.example.test", "A", CompareSide::Tenko, "192.0.2.2"),
                ]
            ),
            (
                CompareState::Differs,
                1,
                0,
                vec![(
                    "sub.example.test",
                    "NS",
                    CompareSide::Controller,
                    "ns7.example.net."
                )]
            ),
        ]
    );
}

/// TXT data is compared octet for octet (0x80 against 0x81, a NUL against none), a CNAME
/// target by name, and an RRset's TTL: the smallest of a controller RRset's TTLs, as the copy
/// holds it, is equal; another smallest TTL makes every record of the RRset differ.
#[tokio::test]
async fn txt_octets_and_rrset_ttls_are_compared_exactly() {
    let fixture = fixture(zone_records()).await;
    let with = |change: &dyn Fn(&mut Vec<Record>)| {
        let mut records = zone_records();
        change(&mut records);
        Feed::Zone(records)
    };
    let controllers = [
        controller(
            "dc1.example.test",
            vec![with(&|r| r[4] = txt("t3.example.test", b"a\x81b"))],
        )
        .await,
        controller(
            "dc2.example.test",
            vec![with(&|r| r[5] = txt("t4.example.test", b"a\0b"))],
        )
        .await,
        controller("dc3.example.test", vec![with(&|r| r[3].ttl = 3600)]).await,
        controller(
            "dc4.example.test",
            vec![with(&|r| (r[2].ttl, r[3].ttl) = (600, 600))],
        )
        .await,
        controller(
            "dc5.example.test",
            vec![with(&|r| {
                r[6] = record("alias.example.test", 300, &cname("t3.example.test"));
            })],
        )
        .await,
    ];
    let report = fixture
        .compare(&controllers, DEADLINE)
        .await
        .expect("a report");
    let states: Vec<_> = (report.controllers.iter())
        .map(|c| (c.state, c.only_controller, c.only_tenko))
        .collect();
    assert_eq!(
        states,
        [
            (CompareState::Differs, 1, 1),
            (CompareState::Differs, 1, 1),
            (CompareState::Equal, 0, 0),
            (CompareState::Differs, 2, 2),
            (CompareState::Differs, 1, 1),
        ]
    );
    let data: Vec<_> = (report.controllers[0].differences.iter())
        .map(|d| d.data.as_str())
        .collect();
    assert_eq!(data, ["\"a\\129b\"", "\"a\\128b\""]);
}

/// An address the egress policy refuses and one that closes the connection are failures, and
/// the next address is tried; a refusal, and a zone a copy cannot hold, end the controller's
/// tries; a zone past the bounds and a transfer cut before its closing SOA fail.
#[tokio::test]
async fn failures_try_the_next_address_and_a_refusal_ends_the_tries() {
    let fixture = fixture(zone_records()).await;
    let mut first = controller(
        "dc1.example.test",
        vec![Feed::Close, Feed::Zone(zone_records())],
    )
    .await;
    first
        .addresses
        .insert(0, "0.0.0.0:53".parse().expect("an address"));
    let answered = first.addresses[2];
    let refused = controller(
        "dc2.example.test",
        vec![Feed::Refused, Feed::Zone(zone_records())],
    )
    .await;
    let refusing = refused.addresses[0];
    let large = controller("dc3.example.test", vec![Feed::LongNames]).await;
    let cut = controller("dc4.example.test", vec![Feed::Cut(zone_records())]).await;
    let mut two_cnames = zone_records();
    two_cnames.push(record("alias.example.test", 300, &cname("t3.example.test")));
    let held = vec![Feed::Zone(two_cnames), Feed::Zone(zone_records())];
    let unholdable = controller("dc5.example.test", held).await;
    let all = [first, refused, large, cut, unholdable];
    let report = (fixture.compare(&all, DEADLINE).await).expect("a report");
    let [dc1, dc2, dc3, dc4, dc5] = &report.controllers[..] else {
        panic!("five controllers: {report:?}");
    };
    assert_eq!(
        (dc1.state, dc1.address),
        (CompareState::Equal, Some(answered.ip()))
    );
    assert_eq!(dc2.state, CompareState::Refused, "{dc2:?}");
    assert_eq!(dc2.address, Some(refusing.ip()));
    assert!(
        dc2.detail.as_deref().is_some_and(|d| d.contains("RCODE 5")),
        "{dc2:?}"
    );
    assert_eq!(dc3.state, CompareState::Failed, "{dc3:?}");
    assert!(
        dc3.detail.as_deref().is_some_and(|d| d.contains("decodes")),
        "{dc3:?}"
    );
    assert_eq!(
        (dc4.state, dc4.serial),
        (CompareState::Failed, None),
        "{dc4:?}"
    );
    assert!(
        dc4.detail
            .as_deref()
            .is_some_and(|d| d.contains("ended early")),
        "{dc4:?}"
    );
    // `failed`, not the `equal` of its second address.
    assert_eq!(
        (dc5.state, dc5.serial),
        (CompareState::Failed, None),
        "{dc5:?}"
    );
    assert!(
        dc5.detail
            .as_deref()
            .is_some_and(|d| d.contains("exactly one record")),
        "{dc5:?}"
    );
    assert!(!report.equal);
}

/// The deadline ends the controller being tried (`failed`) and leaves the rest `not_tried`;
/// a second compare while one runs is refused with `dns.zone.compare.busy`.
#[tokio::test]
async fn the_deadline_leaves_the_rest_not_tried_and_one_compare_runs_at_a_time() {
    let fixture = fixture(zone_records()).await;
    let controllers = [
        controller("dc1.example.test", vec![Feed::Trickle]).await,
        controller("dc2.example.test", vec![Feed::Zone(zone_records())]).await,
    ];
    let (first, second) = tokio::join!(
        fixture.compare(&controllers, Duration::from_millis(700)),
        fixture.compare(&controllers, DEADLINE),
    );
    let error = second.expect_err("busy");
    assert_eq!((error.code(), error.http_status()), (COMPARE_BUSY, 429));
    let report = first.expect("a report");
    let [dc1, dc2] = &report.controllers[..] else {
        panic!("two controllers: {report:?}");
    };
    assert_eq!(dc1.state, CompareState::Failed, "{dc1:?}");
    assert!(
        dc1.detail
            .as_deref()
            .is_some_and(|d| d.contains("deadline")),
        "{dc1:?}"
    );
    assert_eq!((dc2.state, dc2.address), (CompareState::NotTried, None));
}
