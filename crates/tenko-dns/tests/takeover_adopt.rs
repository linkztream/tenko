//! The DNS side of a DHCP takeover (WP14.2 design note sections 2.6 and 2.7, package T3):
//! the frozen A, DHCID and PTR of a Windows DHCP name become `dhcp` records with Tenko's
//! DHCID, and the compensation puts back, byte for byte, what nobody changed since. Each test
//! runs the zone service over the in-memory store, with the zones as a flip leaves them.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use tenko_core::{
    JobId, Principal, RequestCtx, SystemComponent, Timestamp,
    clock::testing,
    dns::{
        DnsName, DnssecMode, NameOwner, NameOwnerKey, Origin, OwnerSource, PrincipalName, Rdata,
        RecordData, RrSet, RrSetKey, Rtype, ScopeName, SerialPolicy, SoaDefaults, TextBytes,
        ZoneId, ZoneKind, codes,
        tables::{JOURNAL, NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::Stamp,
    migrate::{
        ImageKind,
        codes::{TAKEOVER_SIGNED_ZONE, skip},
        tables::TAKEOVER_IMAGES,
    },
    serde_util::HexBytes,
};
use tenko_dns::{
    placement::block_owner,
    zone::{
        NewZone, ZoneConfig, ZoneService, ZoneSummary,
        adopt::{Adoption, Forward, LeaseName},
        records::{Change, Op},
    },
};
use tenko_store::{KeyRange, MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch};

const FORWARD: &str = "lan.example.test";
const REVERSE: &str = "2.0.192.in-addr.arpa";
const DHCID: Rtype = Rtype(49);
/// The TTL Windows wrote, which an adopted record keeps.
const WINDOWS_TTL: u32 = 1_200;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn host(label: &str) -> DnsName {
    name(&format!("{label}.{FORWARD}"))
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn ptr_name(last: u8) -> DnsName {
    name(&format!("{last}.{REVERSE}"))
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Jobs)
}

fn key(zone: ZoneId, owner: &DnsName, rtype: Rtype) -> RrSetKey {
    RrSetKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: owner.clone(),
        rtype,
    }
}

fn dhcid(byte: u8) -> RecordData {
    RecordData::Unknown {
        rtype: DHCID,
        data: HexBytes(vec![0, 1, 1, byte]),
    }
}

fn rrset(
    zone: ZoneId,
    owner: &DnsName,
    rtype: Rtype,
    data: &[RecordData],
    origin: Origin,
) -> RrSet {
    RrSet {
        zone,
        scope: ScopeName::DEFAULT,
        name: owner.clone(),
        rtype,
        ttl: WINDOWS_TTL,
        rdata: data.iter().map(Rdata::from_data).collect(),
        origin,
        key: None,
        principal: None,
        updated: Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Dns)),
    }
}

fn a(address: Ipv4Addr) -> RecordData {
    RecordData::A { address }
}

/// A live owner row of `principal`, held until `hold_until`.
fn owner_row(principal: &str, hold_until: Option<Timestamp>) -> NameOwner {
    NameOwner {
        sid: None,
        principal: PrincipalName::parse(principal).expect("principal"),
        since: Timestamp::now(),
        hold_until,
        how: OwnerSource::Created,
    }
}

/// The principal the source's DHCP server updates DNS as.
const DHCP_SERVER: &str = "dhcp1$@LAN.EXAMPLE.TEST";

fn writers() -> BTreeSet<PrincipalName> {
    BTreeSet::from([PrincipalName::parse(DHCP_SERVER).expect("principal")])
}

/// A lease at `last` named `label` whose DHCID is the one [`Lab::frozen`] stores there (an
/// arbitrary RDATA here: the module compares what the caller computes).
fn lease(last: u8, label: &str) -> LeaseName {
    at(ip(last), host(label))
}

/// What a lease's names gave: the forward name, and the PTR adopted at `reverse`.
fn named(forward: Forward, reverse: Option<DnsName>) -> Adoption {
    Adoption {
        forward,
        reverse,
        skipped_ptr: None,
    }
}

/// A primary zone, as a flip leaves one (unsigned, the default scope only).
async fn create(zones: &ZoneService, apex: &str) -> ZoneId {
    let new = NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
        name_servers: vec![name("ns1.example.test")],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    };
    zones.create(&cx(), new).await.expect("zone").zone.id
}

struct Lab {
    store: Arc<MemStore>,
    zones: Arc<ZoneService>,
    forward: ZoneId,
    reverse: ZoneId,
    job: JobId,
}

impl Lab {
    async fn new() -> Self {
        let store = Arc::new(MemStore::default());
        let zones = ZoneService::with_direct_jobs(
            Arc::clone(&store) as Arc<dyn Store>,
            None,
            ZoneConfig::default(),
        );
        Self {
            forward: create(&zones, FORWARD).await,
            reverse: create(&zones, REVERSE).await,
            store,
            zones,
            job: JobId::generate(),
        }
    }

    /// Stores RRsets of one record each as a flip or a writer left them.
    async fn put(&self, sets: &[(ZoneId, &DnsName, Rtype, RecordData, Origin)]) {
        let sets: Vec<RrSet> = sets
            .iter()
            .map(|(zone, owner, rtype, data, origin)| {
                rrset(*zone, owner, *rtype, std::slice::from_ref(data), *origin)
            })
            .collect();
        self.store_sets(&sets).await;
    }

    async fn store_sets(&self, sets: &[RrSet]) {
        let mut batch = WriteBatch::for_request(&cx());
        for set in sets {
            batch.put_typed(&RRSETS, &set.key(), set).expect("rrset");
        }
        self.store.propose(batch).await.expect("rrsets");
    }

    /// Gives the name `label` an owner row of `principal` (held until `hold_until`), and
    /// makes `writer` the principal that wrote its DHCID.
    async fn own(
        &self,
        label: &str,
        principal: &str,
        writer: Option<&str>,
        hold_until: Option<Timestamp>,
    ) {
        let mut dhcid_set = self
            .rrset(&key(self.forward, &host(label), DHCID))
            .await
            .expect("a DHCID");
        dhcid_set.principal = writer.map(|writer| PrincipalName::parse(writer).expect("writer"));
        let row = owner_row(principal, hold_until);
        let mut batch = WriteBatch::for_request(&cx());
        batch
            .put_typed(&RRSETS, &dhcid_set.key(), &dhcid_set)
            .expect("rrset");
        batch
            .put_typed(&NAME_OWNERS, &self.owner_key(label), &row)
            .expect("owner");
        self.store.propose(batch).await.expect("owner");
    }

    fn owner_key(&self, label: &str) -> NameOwnerKey {
        NameOwnerKey {
            zone: self.forward,
            scope: ScopeName::DEFAULT,
            name: host(label),
        }
    }

    /// Every stored RRset, owner row and image, as bytes.
    async fn snapshot(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        [RRSETS.name(), NAME_OWNERS.name(), TAKEOVER_IMAGES.name()]
            .into_iter()
            .flat_map(|table| {
                view.scan(table, KeyRange::all(), usize::MAX, false)
                    .expect("scan")
            })
            .map(|(key, row)| (key.to_vec(), row.value.to_vec()))
            .collect()
    }

    /// Sets the stored kind and signing mode of `zone`.
    async fn set_zone(&self, zone: ZoneId, kind: ZoneKind, mode: DnssecMode) {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let (mut row, _) = view.get_typed(&ZONES, &zone).expect("read").expect("zone");
        row.kind = kind;
        row.dnssec.mode = mode;
        let mut batch = WriteBatch::for_request(&cx());
        batch.put_typed(&ZONES, &zone, &row).expect("row");
        self.store.propose(batch).await.expect("zone");
    }

    /// The frozen A, DHCID and PTR of `label` at `last`, as the flip leaves a DHCP name.
    async fn frozen(&self, last: u8, label: &str) {
        let IpAddr::V4(address) = ip(last) else {
            unreachable!()
        };
        let owner = host(label);
        self.put(&[
            (
                self.forward,
                &owner,
                Rtype::A,
                RecordData::A { address },
                Origin::Transfer,
            ),
            (self.forward, &owner, DHCID, dhcid(last), Origin::Transfer),
            (
                self.reverse,
                &ptr_name(last),
                Rtype::PTR,
                RecordData::Ptr {
                    target: owner.clone(),
                },
                Origin::Transfer,
            ),
        ])
        .await;
    }

    fn keys(&self, last: u8, label: &str) -> [RrSetKey; 3] {
        [
            key(self.forward, &host(label), Rtype::A),
            key(self.forward, &host(label), DHCID),
            key(self.reverse, &ptr_name(last), Rtype::PTR),
        ]
    }

    /// The stored bytes of RRsets.
    async fn bytes(&self, keys: &[RrSetKey]) -> Vec<Option<Vec<u8>>> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        keys.iter()
            .map(|key| {
                view.get(RRSETS.name(), &RRSETS.key(key))
                    .expect("read")
                    .map(|versioned| versioned.value.to_vec())
            })
            .collect()
    }

    async fn rrset(&self, key: &RrSetKey) -> Option<RrSet> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&RRSETS, key)
            .expect("read")
            .map(|(set, _)| set)
    }

    async fn serial(&self, zone: ZoneId) -> u32 {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let row = ZoneService::zone(view.as_ref(), zone).expect("zone");
        ZoneService::scope_serial(view.as_ref(), &row.zone, &ScopeName::DEFAULT)
            .expect("serial")
            .expect("an SOA")
    }

    /// One chunk of the adoption step, committed.
    async fn adopt(&self, leases: &[LeaseName]) -> Vec<Adoption> {
        self.adopt_with(leases, &BTreeSet::new(), &BTreeSet::new())
            .await
    }

    async fn adopt_with(
        &self,
        leases: &[LeaseName],
        frozen: &BTreeSet<ZoneId>,
        writers: &BTreeSet<PrincipalName>,
    ) -> Vec<Adoption> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let mut batch = WriteBatch::for_request(&cx());
        let adoptions = self
            .zones
            .stage_adopt(
                view.as_ref(),
                &cx(),
                (self.job, 7),
                self.forward,
                true,
                (frozen, writers),
                leases,
                &mut batch,
            )
            .expect("adopt");
        if !batch.is_empty() {
            self.store.propose(batch).await.expect("the chunk commits");
        }
        adoptions
    }

    /// The owner row of `label` in the forward zone, as stored.
    async fn owner(&self, label: &str) -> Option<Vec<u8>> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get(NAME_OWNERS.name(), &NAME_OWNERS.key(&self.owner_key(label)))
            .expect("read")
            .map(|row| row.value.to_vec())
    }

    /// The images this job holds of `kind`.
    async fn image_count(&self, kind: ImageKind) -> usize {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&TAKEOVER_IMAGES, KeyRange::all(), usize::MAX, false)
            .expect("images")
            .into_iter()
            .filter(|((job, found, _), _, _)| *job == self.job && *found == kind)
            .count()
    }

    /// The RRset keys this job holds images of.
    async fn images(&self) -> Vec<RrSetKey> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&TAKEOVER_IMAGES, KeyRange::all(), usize::MAX, false)
            .expect("images")
            .into_iter()
            .filter(|((job, kind, _), _, _)| *job == self.job && *kind == ImageKind::RrSet)
            .map(|((_, _, bytes), _, _)| RRSETS.decode_key(&bytes).expect("an RRset key"))
            .collect()
    }

    /// The compensation of every RRset image, committed; the names left.
    async fn restore(&self) -> Vec<DnsName> {
        let keys = self.images().await;
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let mut batch = WriteBatch::for_request(&cx());
        let left = self
            .zones
            .stage_restore(view.as_ref(), &cx(), self.job, &keys, &mut batch)
            .expect("restore");
        self.store
            .propose(batch)
            .await
            .expect("the restore commits");
        left
    }

    /// A privileged update from Windows' DHCP server rewrites the name with its own DHCID.
    async fn windows_update(&self, label: &str, byte: u8) {
        self.zones
            .change_records(
                &cx(),
                self.forward,
                &[Change {
                    op: Op::Set,
                    scope: ScopeName::DEFAULT,
                    name: host(label),
                    rtype: DHCID,
                    ttl: None,
                    records: vec![dhcid(byte)],
                    take_over: true,
                    origin: Origin::Dynamic,
                }],
                false,
            )
            .await
            .expect("the update");
    }
}

#[tokio::test]
async fn adoption_and_compensation_are_byte_equal() {
    let lab = Lab::new().await;
    lab.frozen(50, "pc1").await;
    let keys = lab.keys(50, "pc1");
    let before = lab.bytes(&keys).await;
    let serials = (lab.serial(lab.forward).await, lab.serial(lab.reverse).await);

    let adopted = lab.adopt(&[lease(50, "pc1")]).await;
    assert_eq!(adopted, [named(Forward::Adopted, Some(ptr_name(50)))]);
    for key in &keys {
        let set = lab.rrset(key).await.expect("the RRset stays");
        assert_eq!(set.origin, Origin::Dhcp, "{key:?}");
        assert_eq!(set.ttl, WINDOWS_TTL, "{key:?}");
    }
    let dhcid_set = lab.rrset(&keys[1]).await.expect("dhcid");
    assert_eq!(
        dhcid_set.records().expect("records"),
        [RecordData::Unknown {
            rtype: DHCID,
            data: HexBytes(lease(50, "pc1").dhcid)
        }]
    );
    // The data the zones serve did not change: Windows' DHCID is kept.
    assert_eq!(
        (lab.serial(lab.forward).await, lab.serial(lab.reverse).await),
        serials
    );
    assert_eq!(lab.images().await.len(), 3);

    // A re-run of the chunk finds its own writes and stages nothing.
    let after = lab.bytes(&keys).await;
    assert_eq!(lab.adopt(&[lease(50, "pc1")]).await, adopted);
    assert_eq!(lab.bytes(&keys).await, after);

    assert_eq!(lab.restore().await, Vec::<DnsName>::new());
    assert_eq!(lab.bytes(&keys).await, before, "byte-equal to the source's");
    assert_eq!(lab.images().await, Vec::<RrSetKey>::new());
    // A restore again finds no image and changes nothing.
    assert_eq!(lab.restore().await, Vec::<DnsName>::new());
    assert_eq!(lab.bytes(&keys).await, before);
}

#[tokio::test]
async fn an_absent_set_is_left_and_listed() {
    let lab = Lab::new().await;
    lab.frozen(51, "pc2").await;
    let keys = lab.keys(51, "pc2");
    let before = lab.bytes(&keys).await;
    lab.adopt(&[lease(51, "pc2")]).await;
    // A person deletes the PTR between the adoption and the rollback.
    lab.zones
        .change_records(
            &cx(),
            lab.reverse,
            &[Change {
                op: Op::Delete,
                scope: ScopeName::DEFAULT,
                name: ptr_name(51),
                rtype: Rtype::PTR,
                ttl: None,
                records: Vec::new(),
                take_over: true,
                origin: Origin::Manual,
            }],
            false,
        )
        .await
        .expect("delete");

    assert_eq!(lab.restore().await, [ptr_name(51)]);
    let after = lab.bytes(&keys).await;
    assert_eq!(after[..2], before[..2], "the forward name is restored");
    assert_eq!(after[2], None, "the deleted PTR stays deleted");
    assert_eq!(lab.images().await, Vec::<RrSetKey>::new());
}

#[tokio::test]
async fn a_privileged_update_is_left_by_compensation_and_adopted_again_by_the_delta() {
    let lab = Lab::new().await;
    lab.frozen(52, "pc3").await;
    let keys = lab.keys(52, "pc3");
    let before = lab.bytes(&keys).await;
    lab.adopt(&[lease(52, "pc3")]).await;
    lab.windows_update("pc3", 0x77).await;
    let updated = lab.bytes(&keys).await;

    // The delta adopts the name again for the client Windows wrote it for; the first
    // before-image stays. The push's former client is another client now.
    let rewritten = LeaseName {
        dhcid: vec![0, 1, 1, 0x77],
        ..lease(52, "pc3")
    };
    let mut stale = lab.adopt(&[lease(52, "pc3")]).await;
    assert_eq!(
        stale.pop().map(|adoption| adoption.forward),
        Some(Forward::Skipped(skip::DHCID_MISMATCH))
    );
    assert_eq!(
        lab.adopt(std::slice::from_ref(&rewritten)).await,
        [named(Forward::Adopted, Some(ptr_name(52)))]
    );
    let dhcid_set = lab.rrset(&keys[1]).await.expect("dhcid");
    assert_eq!(dhcid_set.origin, Origin::Dhcp);
    assert_eq!(
        dhcid_set.records().expect("records"),
        [RecordData::Unknown {
            rtype: DHCID,
            data: HexBytes(rewritten.dhcid)
        }]
    );
    assert_eq!(lab.restore().await, Vec::<DnsName>::new());
    assert_eq!(lab.bytes(&keys).await, before);

    // Without the delta, the compensation leaves Windows' write and lists the name.
    lab.adopt(&[lease(52, "pc3")]).await;
    lab.windows_update("pc3", 0x78).await;
    let updated_again = lab.bytes(&keys).await;
    assert_ne!(updated_again[1], updated[1]);
    assert_eq!(lab.restore().await, [host("pc3")]);
    let after = lab.bytes(&keys).await;
    assert_eq!(after[1], updated_again[1], "Windows' DHCID stays");
    assert_eq!(after[0], before[0]);
    assert_eq!(after[2], before[2]);
}

/// One rule judges every name whatever its origin: a `dhcp` set without an image of this
/// job (left by the DDNS worker before a revert) is the lease's only with its DHCID. The PTR
/// follows a forward name that is absent (a client without a name of its own) or another
/// client's (the second client of a shared host name), so that it does not block the next
/// client's PTR.
#[tokio::test]
async fn the_dhcid_judges_every_origin_and_a_ptr_follows_an_absent_or_anothers_name() {
    let lab = Lab::new().await;
    lab.frozen(86, "shared").await;
    let ptr = |last: u8, label: &str| {
        (
            lab.reverse,
            ptr_name(last),
            RecordData::Ptr {
                target: host(label),
            },
        )
    };
    for (zone, owner, data) in [ptr(85, "workgroup"), ptr(87, "shared")] {
        lab.put(&[(zone, &owner, Rtype::PTR, data, Origin::Transfer)])
            .await;
    }
    let left = host("left");
    lab.put(&[
        (lab.forward, &left, Rtype::A, a(v4(88)), Origin::Dhcp),
        (lab.forward, &left, DHCID, dhcid(99), Origin::Dhcp),
    ])
    .await;
    let adopted = lab
        .adopt(&[
            lease(85, "workgroup"),
            lease(86, "shared"),
            lease(87, "shared"),
            lease(88, "left"),
        ])
        .await;
    let mismatch = Forward::Skipped(skip::DHCID_MISMATCH);
    assert_eq!(
        adopted,
        [
            named(Forward::Absent, Some(ptr_name(85))),
            named(Forward::Adopted, Some(ptr_name(86))),
            named(mismatch, Some(ptr_name(87))),
            named(mismatch, None),
        ]
    );
    let left_dhcid = lab.rrset(&key(lab.forward, &left, DHCID)).await;
    assert_eq!(
        left_dhcid.map(|set| set.rdata),
        Some(vec![Rdata::from_data(&dhcid(99))])
    );
    // The same client's own `dhcp` name is adopted.
    let own = LeaseName {
        dhcid: vec![0, 1, 1, 99],
        ..lease(88, "left")
    };
    assert_eq!(lab.adopt(&[own]).await, [named(Forward::Adopted, None)]);
}

#[tokio::test]
async fn a_signed_zone_is_refused() {
    let lab = Lab::new().await;
    lab.frozen(53, "pc4").await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let (mut zone, _) = view
        .get_typed(&ZONES, &lab.forward)
        .expect("read")
        .expect("zone");
    zone.dnssec.mode = DnssecMode::Imported;
    let mut batch = WriteBatch::for_request(&cx());
    batch.put_typed(&ZONES, &lab.forward, &zone).expect("row");
    lab.store.propose(batch).await.expect("signed");

    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let error = lab
        .zones
        .stage_adopt(
            view.as_ref(),
            &cx(),
            (lab.job, 7),
            lab.forward,
            true,
            (&BTreeSet::new(), &BTreeSet::new()),
            &[lease(53, "pc4")],
            &mut batch,
        )
        .expect_err("refused");
    assert!(error.is(TAKEOVER_SIGNED_ZONE), "{error:?}");
    assert!(batch.is_empty());
}

#[tokio::test]
async fn mixed_names_and_names_below_a_delegation_or_child_zone_are_skipped() {
    let lab = Lab::new().await;
    lab.frozen(54, "mixed").await;
    lab.put(&[(
        lab.forward,
        &host("mixed"),
        Rtype::TXT,
        RecordData::Txt {
            strings: vec![TextBytes(b"asset 54".to_vec())],
        },
        Origin::Ad,
    )])
    .await;
    // A delegation `sub` and a child zone `child`, each with a frozen DHCP name below it.
    lab.put(&[(
        lab.forward,
        &host("sub"),
        Rtype::NS,
        RecordData::Ns {
            host: name("ns.sub.lan.example.test"),
        },
        Origin::Ad,
    )])
    .await;
    lab.frozen(55, "pc5.sub").await;
    create(&lab.zones, "child.lan.example.test").await;
    lab.frozen(56, "pc6.child").await;
    let keys: Vec<RrSetKey> = [(54, "mixed"), (55, "pc5.sub"), (56, "pc6.child")]
        .into_iter()
        .flat_map(|(last, label)| lab.keys(last, label))
        .collect();
    let before = lab.bytes(&keys).await;

    let adopted = lab
        .adopt(&[
            lease(54, "mixed"),
            lease(55, "pc5.sub"),
            lease(56, "pc6.child"),
            lease(57, "nobody"),
        ])
        .await;
    assert_eq!(
        adopted,
        [
            named(Forward::Skipped(skip::MIXED_NAME), None),
            named(Forward::Skipped(skip::BELOW_DELEGATION), None),
            named(Forward::Skipped(skip::BELOW_DELEGATION), None),
            named(Forward::Absent, None),
        ]
    );
    assert_eq!(lab.bytes(&keys).await, before, "nothing converted");
    assert_eq!(lab.images().await, Vec::<RrSetKey>::new());
}

#[tokio::test]
async fn an_adopted_name_loses_its_owner_and_a_restore_puts_it_back() {
    let lab = Lab::new().await;
    lab.frozen(58, "pc8").await;
    // The owner wrote the DHCID: the name is the lease's machine's alone.
    let machine = "pc8$@LAN.EXAMPLE.TEST";
    lab.own("pc8", machine, Some(machine), None).await;
    let owned = lab.owner("pc8").await.expect("an owner");

    lab.adopt(&[lease(58, "pc8")]).await;
    assert_eq!(
        lab.owner("pc8").await,
        None,
        "the adopted name has no owner"
    );
    assert_eq!(lab.image_count(ImageKind::Owner).await, 1);
    // A re-run writes nothing: the owner image stays as the first adoption wrote it.
    let keys = lab.keys(58, "pc8");
    let after = lab.bytes(&keys).await;
    assert_eq!(lab.adopt(&[lease(58, "pc8")]).await.len(), 1);
    assert_eq!(lab.bytes(&keys).await, after);
    assert_eq!(lab.image_count(ImageKind::Owner).await, 1);

    // The caller names one key of the name; its other RRsets and its owner come along.
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let left = lab
        .zones
        .stage_restore(view.as_ref(), &cx(), lab.job, &keys[..1], &mut batch)
        .expect("restore");
    lab.store.propose(batch).await.expect("the restore commits");
    assert_eq!(left, Vec::<DnsName>::new());
    assert_eq!(lab.owner("pc8").await, Some(owned), "byte-equal");
    assert_eq!(lab.image_count(ImageKind::Owner).await, 0);
    assert_eq!(
        lab.images().await,
        [keys[2].clone()],
        "the PTR is another name"
    );
}

#[tokio::test]
async fn a_restore_puts_an_absent_owner_back_and_keeps_one_written_since() {
    let lab = Lab::new().await;
    let machine = "pc9$@LAN.EXAMPLE.TEST";
    lab.frozen(59, "pc9").await;
    lab.own("pc9", machine, Some(machine), None).await;
    let laptop = "pc11$@LAN.EXAMPLE.TEST";
    lab.frozen(76, "pc11").await;
    lab.own("pc11", laptop, Some(laptop), None).await;
    let owned = lab.owner("pc9").await.expect("an owner");
    lab.adopt(&[lease(59, "pc9"), lease(76, "pc11")]).await;
    // Windows rewrites pc9's DHCID; a new owner claims pc11.
    lab.windows_update("pc9", 0x79).await;
    let since = NameOwner {
        sid: None,
        principal: PrincipalName::parse("laptop$@LAN.EXAMPLE.TEST").expect("principal"),
        since: Timestamp::now(),
        hold_until: None,
        how: OwnerSource::Created,
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch
        .put_typed(&NAME_OWNERS, &lab.owner_key("pc11"), &since)
        .expect("owner");
    lab.store.propose(batch).await.expect("owner");
    let claimed = lab.owner("pc11").await.expect("the new owner");

    assert_eq!(lab.restore().await, [host("pc11"), host("pc9")]);
    assert_eq!(
        lab.owner("pc9").await,
        Some(owned),
        "back, though pc9 is left"
    );
    assert_eq!(
        lab.owner("pc11").await,
        Some(claimed),
        "the newer owner stays"
    );
    assert_eq!(lab.image_count(ImageKind::Owner).await, 0);
}

#[tokio::test]
async fn an_owner_written_while_the_chunk_is_planned_fails_its_commit() {
    let lab = Lab::new().await;
    lab.frozen(77, "pc12").await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    lab.zones
        .stage_adopt(
            view.as_ref(),
            &cx(),
            (lab.job, 7),
            lab.forward,
            true,
            (&BTreeSet::new(), &BTreeSet::new()),
            &[lease(77, "pc12")],
            &mut batch,
        )
        .expect("adopt");
    // The owner row alone, so only the owner expectation can fail.
    let row = NameOwner {
        sid: None,
        principal: PrincipalName::parse("pc12$@LAN.EXAMPLE.TEST").expect("principal"),
        since: Timestamp::now(),
        hold_until: None,
        how: OwnerSource::Created,
    };
    let mut claim = WriteBatch::for_request(&cx());
    claim
        .put_typed(&NAME_OWNERS, &lab.owner_key("pc12"), &row)
        .expect("owner");
    lab.store.propose(claim).await.expect("owner");
    lab.store
        .propose(batch)
        .await
        .expect_err("the owner is newer than the plan");
}

#[tokio::test]
async fn the_same_lease_twice_in_a_chunk_converts_once() {
    let lab = Lab::new().await;
    lab.frozen(60, "twice").await;
    let serial = lab.serial(lab.forward).await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let row = ZoneService::zone(view.as_ref(), lab.forward).expect("zone");
    let before = ZoneService::summary(view.as_ref(), &row.zone).expect("summary");

    assert_eq!(
        lab.adopt(&[lease(60, "twice"), lease(60, "twice")]).await,
        [
            named(Forward::Adopted, Some(ptr_name(60))),
            named(Forward::Skipped(skip::CONFLICT), None),
        ]
    );
    // The data served does not change: no serial step.
    assert_eq!(lab.serial(lab.forward).await, serial);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let entries = view
        .scan_typed(
            &JOURNAL,
            KeyRange::prefix(tenko_core::codec::key::encode_key(&lab.forward)),
            usize::MAX,
            false,
        )
        .expect("journal");
    let removed = entries
        .iter()
        .flat_map(|(_, entry, _)| &entry.removed)
        .filter(|record| record.rtype == DHCID)
        .count();
    assert_eq!(
        removed, 0,
        "the served data, and so the journal, is unchanged"
    );
    // The lab stores the frozen rows without their counters, so only the `dhcp` count,
    // which starts at none, shows the conversions: the A and the DHCID, once each.
    let after = ZoneService::summary(view.as_ref(), &row.zone).expect("summary");
    let dhcp = |summary: &ZoneSummary| {
        summary
            .origins
            .iter()
            .find(|(origin, _)| *origin == Origin::Dhcp)
            .map_or(0, |(_, count)| *count)
    };
    assert_eq!(dhcp(&after), dhcp(&before) + 2);
}

/// One stored name state of the guard table and what its adoption gives.
struct Guard {
    lease: LeaseName,
    /// The RFC 2317 zone is frozen for this lease.
    frozen: bool,
    /// The source's DHCP writers.
    writers: BTreeSet<PrincipalName>,
    expected: Adoption,
}

const BLOCK: &str = "0/26.100.51.198.in-addr.arpa";

fn v4(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn blocked(last: u8) -> DnsName {
    block_owner(&name(BLOCK), Ipv4Addr::new(198, 51, 100, last))
}

/// A lease at `addr` named `owner` whose DHCID is [`dhcid`] of the address's last octet.
fn at(addr: impl Into<IpAddr>, owner: DnsName) -> LeaseName {
    let addr = addr.into();
    let last = match addr {
        IpAddr::V4(v4) => v4.octets()[3],
        IpAddr::V6(v6) => v6.octets()[15],
    };
    LeaseName {
        addr,
        name: owner,
        dhcid: vec![0, 1, 1, last],
        ptr_dhcid: vec![0, 1, 1, 0xef, last],
    }
}

/// The stored states of the guard table, apart from the frozen DHCP names.
fn guard_sets(f: ZoneId, reverse: ZoneId, block: ZoneId) -> Vec<RrSet> {
    let txfr = Origin::Transfer;
    let mut sets = vec![
        rrset(f, &host("manual"), Rtype::A, &[a(v4(60))], Origin::Manual),
        rrset(f, &host("manual"), DHCID, &[dhcid(60)], txfr),
        rrset(f, &host("ipam"), Rtype::A, &[a(v4(61))], Origin::Ipam),
        rrset(f, &host("ipam"), DHCID, &[dhcid(61)], txfr),
        rrset(f, &host("two"), Rtype::A, &[a(v4(62)), a(v4(162))], txfr),
        rrset(f, &host("two"), DHCID, &[dhcid(62)], txfr),
        rrset(f, &host("dual"), Rtype::A, &[a(v4(63))], txfr),
        rrset(
            f,
            &host("dual"),
            Rtype::AAAA,
            &[RecordData::Aaaa {
                address: "2001:db8::63".parse().expect("v6"),
            }],
            txfr,
        ),
        rrset(f, &host("dual"), DHCID, &[dhcid(63)], txfr),
        rrset(
            f,
            &host("alias"),
            Rtype::CNAME,
            &[RecordData::Cname {
                target: host("pc1"),
            }],
            txfr,
        ),
        rrset(f, &host("bare"), Rtype::A, &[a(v4(65))], txfr),
        rrset(
            f,
            &host("dn"),
            Rtype::DNAME,
            &[RecordData::Dname {
                target: name("elsewhere.example.test"),
            }],
            Origin::Manual,
        ),
        rrset(
            reverse,
            &ptr_name(74),
            Rtype::PTR,
            &[
                RecordData::Ptr {
                    target: host("twoptr"),
                },
                RecordData::Ptr {
                    target: host("other"),
                },
            ],
            txfr,
        ),
    ];
    // A name whose PTR has two targets, one without a reverse zone, and two in the block.
    for (label, address) in [
        ("twoptr", v4(74)),
        ("noreverse", Ipv4Addr::new(203, 0, 113, 10)),
        ("block", Ipv4Addr::new(198, 51, 100, 10)),
        ("blockfrozen", Ipv4Addr::new(198, 51, 100, 11)),
    ] {
        sets.push(rrset(f, &host(label), Rtype::A, &[a(address)], txfr));
        let last = address.octets()[3];
        sets.push(rrset(f, &host(label), DHCID, &[dhcid(last)], txfr));
    }
    for (last, label) in [(10, "block"), (11, "blockfrozen")] {
        sets.push(rrset(
            block,
            &blocked(last),
            Rtype::PTR,
            &[RecordData::Ptr {
                target: host(label),
            }],
            txfr,
        ));
    }
    sets
}

/// The guard table: each lease, the frozen zones and DHCP writers it is adopted with, and
/// what it gives.
fn guard_rows() -> Vec<Guard> {
    let skipped = |lease, code| Guard {
        lease,
        frozen: false,
        writers: BTreeSet::new(),
        expected: named(Forward::Skipped(code), None),
    };
    let no_ptr = |lease, frozen| Guard {
        lease,
        frozen,
        writers: BTreeSet::new(),
        expected: named(Forward::Adopted, None),
    };
    vec![
        skipped(lease(60, "manual"), skip::ORIGIN),
        skipped(lease(61, "ipam"), skip::ORIGIN),
        skipped(lease(62, "two"), skip::OTHER_ADDRESSES),
        skipped(lease(63, "dual"), skip::OTHER_ADDRESSES),
        skipped(lease(64, "alias"), skip::CNAME),
        skipped(lease(65, "bare"), skip::NO_DHCID),
        skipped(
            at(v4(66), name("pc.other.example.test")),
            skip::FOREIGN_NAME,
        ),
        skipped(at(v4(67), name(FORWARD)), skip::FOREIGN_NAME),
        skipped(lease(68, "wpad"), skip::PROTECTED_NAME),
        skipped(lease(69, "*.wild"), skip::PROTECTED_NAME),
        skipped(lease(70, "pc.dn"), skip::BELOW_DELEGATION),
        skipped(lease(71, "owned"), skip::OWNED_OTHER),
        skipped(lease(72, "unwritten"), skip::OWNED_OTHER),
        // An owner that is not one of the source's DHCP writers.
        Guard {
            writers: writers(),
            ..skipped(lease(71, "owned"), skip::OWNED_OTHER)
        },
        Guard {
            writers: writers(),
            ..skipped(lease(72, "unwritten"), skip::OWNED_OTHER)
        },
        Guard {
            expected: Adoption {
                skipped_ptr: Some((ptr_name(83), skip::OWNED_OTHER)),
                ..named(Forward::Adopted, None)
            },
            ..no_ptr(lease(83, "ptrowned"), false)
        },
        no_ptr(lease(74, "twoptr"), false),
        no_ptr(at(Ipv4Addr::new(203, 0, 113, 10), host("noreverse")), false),
        no_ptr(
            at(Ipv4Addr::new(198, 51, 100, 11), host("blockfrozen")),
            true,
        ),
    ]
}

#[tokio::test]
async fn each_guard_leaves_the_stored_name_as_it_was() {
    let lab = Lab::new().await;
    let block = create(&lab.zones, BLOCK).await;
    lab.store_sets(&guard_sets(lab.forward, lab.reverse, block))
        .await;
    for (last, label) in [
        (68, "wpad"),
        (69, "*.wild"),
        (70, "pc.dn"),
        (71, "owned"),
        (72, "unwritten"),
        (83, "ptrowned"),
    ] {
        lab.frozen(last, label).await;
    }
    let other = Some("pc99$@LAN.EXAMPLE.TEST");
    lab.own("owned", "pc71$@LAN.EXAMPLE.TEST", other, None)
        .await;
    lab.own("unwritten", "pc72$@LAN.EXAMPLE.TEST", None, None)
        .await;
    // Another principal owns the PTR's name: the forward name is adopted, the PTR is not.
    let reverse_owner = NAME_OWNERS.key(&NameOwnerKey {
        zone: lab.reverse,
        scope: ScopeName::DEFAULT,
        name: ptr_name(83),
    });
    let mut batch = WriteBatch::for_request(&cx());
    batch.put(
        NAME_OWNERS.name().clone(),
        reverse_owner.clone(),
        NAME_OWNERS
            .encode(&owner_row("pc99$@LAN.EXAMPLE.TEST", None))
            .expect("owner"),
    );
    lab.store.propose(batch).await.expect("owner");

    let ptrs = [
        key(block, &blocked(11), Rtype::PTR),
        key(lab.reverse, &ptr_name(74), Rtype::PTR),
        key(lab.reverse, &ptr_name(83), Rtype::PTR),
    ];
    let unchanged = async || {
        let view = lab.store.read(ReadConsistency::Local).await.expect("view");
        let owner = view.get(NAME_OWNERS.name(), &reverse_owner).expect("read");
        (lab.bytes(&ptrs).await, owner.map(|row| row.value.to_vec()))
    };
    for row in guard_rows() {
        let before = lab.snapshot().await;
        let ptr = unchanged().await;
        let frozen = if row.frozen {
            BTreeSet::from([block])
        } else {
            BTreeSet::new()
        };
        let adopted = lab
            .adopt_with(std::slice::from_ref(&row.lease), &frozen, &row.writers)
            .await;
        let what = row.lease.name.as_str();
        assert_eq!(adopted, std::slice::from_ref(&row.expected), "{what}");
        if matches!(row.expected.forward, Forward::Skipped(_)) {
            assert_eq!(lab.snapshot().await, before, "{what}: nothing written");
        } else {
            assert_eq!(
                unchanged().await,
                ptr,
                "{what}: no PTR or its owner changed"
            );
        }
    }
    // The block's PTR, where the block is kept.
    assert_eq!(
        lab.adopt(&[at(Ipv4Addr::new(198, 51, 100, 10), host("block"))])
            .await,
        [named(Forward::Adopted, Some(blocked(10)))]
    );
}

#[tokio::test]
async fn an_owner_that_wrote_the_name_is_a_dhcp_writer_or_is_past_its_hold_lets_it_go() {
    let lab = Lab::new().await;
    for (last, label) in [(73, "expired"), (81, "writer"), (82, "assigned")] {
        lab.frozen(last, label).await;
    }
    let past: Timestamp = "2026-01-01T00:00:00Z".parse().expect("time");
    let other = Some("pc99$@LAN.EXAMPLE.TEST");
    lab.own("expired", "pc73$@LAN.EXAMPLE.TEST", other, Some(past))
        .await;
    let machine = "pc81$@LAN.EXAMPLE.TEST";
    lab.own("writer", machine, Some(machine), None).await;
    // A frozen DHCID names no writer; the source's DHCP server owns the name.
    lab.own("assigned", DHCP_SERVER, None, None).await;

    let adopted = lab
        .adopt_with(
            &[
                lease(73, "expired"),
                lease(81, "writer"),
                lease(82, "assigned"),
            ],
            &BTreeSet::new(),
            &writers(),
        )
        .await;
    let reverse = |last| named(Forward::Adopted, Some(ptr_name(last)));
    assert_eq!(adopted, [reverse(73), reverse(81), reverse(82)]);
    for label in ["expired", "writer", "assigned"] {
        assert_eq!(lab.owner(label).await, None, "{label}");
    }
    assert_eq!(
        lab.image_count(ImageKind::Owner).await,
        3,
        "each owner with its image"
    );
}

/// OPS-09: while the clock guard holds the clock no hold has passed, so the name is still its
/// owner's.
#[tokio::test]
async fn an_owner_past_its_hold_keeps_the_name_while_the_clock_is_held() {
    let lab = Lab::new().await;
    lab.frozen(73, "expired").await;
    let past: Timestamp = "2026-01-01T00:00:00Z".parse().expect("time");
    let other = Some("pc99$@LAN.EXAMPLE.TEST");
    lab.own("expired", "pc73$@LAN.EXAMPLE.TEST", other, Some(past))
        .await;
    let before = lab.snapshot().await;
    let expired = || [lease(73, "expired")];

    let clock = testing::hold_jump(15 * 86_400_000, past);
    let owned = named(Forward::Skipped(skip::OWNED_OTHER), None);
    assert_eq!(lab.adopt(&expired()).await, [owned]);
    assert_eq!(lab.snapshot().await, before, "nothing written");
    drop(clock);
    let adopted = named(Forward::Adopted, Some(ptr_name(73)));
    assert_eq!(lab.adopt(&expired()).await, [adopted]);
}

#[tokio::test]
async fn a_signed_reverse_zone_is_refused() {
    let lab = Lab::new().await;
    lab.frozen(75, "signed").await;
    lab.set_zone(lab.reverse, ZoneKind::Primary, DnssecMode::Imported)
        .await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let error = lab
        .zones
        .stage_adopt(
            view.as_ref(),
            &cx(),
            (lab.job, 7),
            lab.forward,
            true,
            (&BTreeSet::new(), &BTreeSet::new()),
            &[lease(75, "signed")],
            &mut batch,
        )
        .expect_err("refused");
    assert!(error.is(TAKEOVER_SIGNED_ZONE), "{error:?}");
}

#[tokio::test]
async fn a_forward_zone_that_is_not_primary_is_refused() {
    let lab = Lab::new().await;
    lab.frozen(84, "pc16").await;
    lab.set_zone(lab.forward, ZoneKind::Secondary, DnssecMode::Off)
        .await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut batch = WriteBatch::for_request(&cx());
    let error = lab
        .zones
        .stage_adopt(
            view.as_ref(),
            &cx(),
            (lab.job, 7),
            lab.forward,
            true,
            (&BTreeSet::new(), &BTreeSet::new()),
            &[lease(84, "pc16")],
            &mut batch,
        )
        .expect_err("refused");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
    assert!(batch.is_empty());
}

#[tokio::test]
async fn a_dhcid_that_is_empty_or_too_long_is_refused() {
    let lab = Lab::new().await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    for size in [0, usize::from(u16::MAX) + 1] {
        let mut batch = WriteBatch::for_request(&cx());
        let error = lab
            .zones
            .stage_adopt(
                view.as_ref(),
                &cx(),
                (lab.job, 7),
                lab.forward,
                true,
                (&BTreeSet::new(), &BTreeSet::new()),
                &[LeaseName {
                    dhcid: vec![1; size],
                    ..lease(78, "pc13")
                }],
                &mut batch,
            )
            .expect_err("refused");
        assert!(error.is(codes::RECORD_INVALID), "{size}: {error:?}");
        assert!(batch.is_empty());
    }
}

#[tokio::test]
async fn a_restore_writes_nothing_in_a_zone_no_longer_primary() {
    let lab = Lab::new().await;
    let machine = "pc14$@LAN.EXAMPLE.TEST";
    lab.frozen(79, "pc14").await;
    lab.own("pc14", machine, Some(machine), None).await;
    let keys = lab.keys(79, "pc14");
    let before = lab.bytes(&keys).await;
    lab.adopt(&[lease(79, "pc14")]).await;
    let adopted = lab.bytes(&keys).await;
    lab.set_zone(lab.forward, ZoneKind::Secondary, DnssecMode::Off)
        .await;

    assert_eq!(lab.restore().await, [host("pc14")]);
    let after = lab.bytes(&keys).await;
    assert_eq!(
        after[..2],
        adopted[..2],
        "the secondary zone is not written"
    );
    assert_eq!(after[2], before[2], "the primary reverse zone is");
    assert_eq!(lab.owner("pc14").await, None);
    assert_eq!(lab.image_count(ImageKind::Owner).await, 0);
    assert_eq!(lab.images().await, Vec::<RrSetKey>::new());
}

#[tokio::test]
async fn a_row_in_a_non_canonical_encoding_comes_back_byte_for_byte() {
    let lab = Lab::new().await;
    lab.frozen(80, "pc15").await;
    let keys = lab.keys(80, "pc15");
    // The TTL 1200 as a four-octet integer, where the canonical encoding takes two.
    let canonical = lab.bytes(&keys[..1]).await[0].clone().expect("the A");
    let short = [0x19, 0x04, 0xb0];
    let ttl = canonical
        .windows(short.len())
        .position(|window| window == short)
        .expect("the TTL");
    let mut long = canonical[..ttl].to_vec();
    long.extend([0x1a, 0x00, 0x00, 0x04, 0xb0]);
    long.extend(&canonical[ttl + short.len()..]);
    let mut batch = WriteBatch::for_request(&cx());
    batch.put(RRSETS.name().clone(), RRSETS.key(&keys[0]), long.clone());
    lab.store.propose(batch).await.expect("row");
    assert_eq!(
        lab.rrset(&keys[0]).await.expect("the A").ttl,
        WINDOWS_TTL,
        "the row decodes"
    );

    lab.adopt(&[lease(80, "pc15")]).await;
    assert_eq!(lab.restore().await, Vec::<DnsName>::new());
    assert_eq!(lab.bytes(&keys[..1]).await, [Some(long)]);
}
