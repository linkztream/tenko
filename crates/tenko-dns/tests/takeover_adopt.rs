//! The DNS side of a DHCP takeover (WP14.2 design note sections 2.6 and 2.7, package T3):
//! the frozen A, DHCID and PTR of a Windows DHCP name become `dhcp` records with Tenko's
//! DHCID, and the compensation puts back, byte for byte, what nobody changed since. Each test
//! runs the zone service over the in-memory store, with the zones as a flip leaves them.

use std::{collections::BTreeSet, net::IpAddr, sync::Arc};

use tenko_core::{
    JobId, Principal, RequestCtx, SystemComponent, Timestamp,
    dns::{
        DnsName, DnssecMode, NameOwner, NameOwnerKey, Origin, OwnerSource, PrincipalName, Rdata,
        RecordData, RrSet, RrSetKey, Rtype, ScopeName, SerialPolicy, SoaDefaults, TextBytes,
        ZoneId, ZoneKind,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::Stamp,
    migrate::{
        ImageKind,
        codes::{TAKEOVER_SIGNED_ZONE, skip},
        tables::TAKEOVER_IMAGES,
    },
    serde_util::HexBytes,
};
use tenko_dns::zone::{
    NewZone, ZoneConfig, ZoneService,
    adopt::{Adoption, LeaseName},
    records::{Change, Op},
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

/// A lease at `last` named `label`, with Tenko's DHCID (an arbitrary RDATA here: the module
/// copies what the caller computes).
fn lease(last: u8, label: &str) -> LeaseName {
    LeaseName {
        addr: ip(last),
        name: host(label),
        dhcid: vec![0, 1, 1, 0xee, last],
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

    /// Stores RRsets as a flip or a writer left them.
    async fn put(&self, sets: &[(ZoneId, &DnsName, Rtype, RecordData, Origin)]) {
        let stamp = Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Dns));
        let mut batch = WriteBatch::new(stamp.by.clone(), stamp.at);
        for (zone, owner, rtype, data, origin) in sets {
            let set = RrSet {
                zone: *zone,
                scope: ScopeName::DEFAULT,
                name: (*owner).clone(),
                rtype: *rtype,
                ttl: WINDOWS_TTL,
                rdata: vec![Rdata::from_data(data)],
                origin: *origin,
                key: None,
                principal: None,
                updated: stamp.clone(),
            };
            batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
        }
        self.store.propose(batch).await.expect("rrsets");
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
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let mut batch = WriteBatch::for_request(&cx());
        let adoptions = self
            .zones
            .stage_adopt(
                view.as_ref(),
                &cx(),
                (self.job, 7),
                self.forward,
                &BTreeSet::new(),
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
        let key = NameOwnerKey {
            zone: self.forward,
            scope: ScopeName::DEFAULT,
            name: host(label),
        };
        view.get(NAME_OWNERS.name(), &NAME_OWNERS.key(&key))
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
    assert_eq!(
        adopted,
        [Adoption::Adopted {
            reverse: Some(ptr_name(50))
        }]
    );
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
    // The DHCID changed what the forward zone serves; the PTR's data did not.
    assert_eq!(lab.serial(lab.forward).await, serials.0 + 1);
    assert_eq!(lab.serial(lab.reverse).await, serials.1);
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

    // The delta adopts the name again from the push; the first before-image stays.
    assert_eq!(
        lab.adopt(&[lease(52, "pc3")]).await,
        [Adoption::Adopted {
            reverse: Some(ptr_name(52))
        }]
    );
    let dhcid_set = lab.rrset(&keys[1]).await.expect("dhcid");
    assert_eq!(dhcid_set.origin, Origin::Dhcp);
    assert_eq!(
        dhcid_set.records().expect("records"),
        [RecordData::Unknown {
            rtype: DHCID,
            data: HexBytes(lease(52, "pc3").dhcid)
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
            &BTreeSet::new(),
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
            Adoption::Skipped(skip::MIXED_NAME),
            Adoption::Skipped(skip::BELOW_DELEGATION),
            Adoption::Skipped(skip::BELOW_DELEGATION),
            Adoption::Absent,
        ]
    );
    assert_eq!(lab.bytes(&keys).await, before, "nothing converted");
    assert_eq!(lab.images().await, Vec::<RrSetKey>::new());
}

#[tokio::test]
async fn an_adopted_name_loses_its_owner_and_a_restore_puts_it_back() {
    let lab = Lab::new().await;
    lab.frozen(58, "pc8").await;
    let row = NameOwner {
        sid: None,
        principal: PrincipalName::parse("pc8$@LAN.EXAMPLE.TEST").expect("principal"),
        since: Timestamp::now(),
        hold_until: None,
        how: OwnerSource::Created,
    };
    let key = NameOwnerKey {
        zone: lab.forward,
        scope: ScopeName::DEFAULT,
        name: host("pc8"),
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch.put_typed(&NAME_OWNERS, &key, &row).expect("owner");
    lab.store.propose(batch).await.expect("owner");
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
async fn a_name_left_keeps_no_restored_owner() {
    let lab = Lab::new().await;
    lab.frozen(59, "pc9").await;
    let key = NameOwnerKey {
        zone: lab.forward,
        scope: ScopeName::DEFAULT,
        name: host("pc9"),
    };
    let mut batch = WriteBatch::for_request(&cx());
    let row = NameOwner {
        sid: None,
        principal: PrincipalName::parse("pc9$@LAN.EXAMPLE.TEST").expect("principal"),
        since: Timestamp::now(),
        hold_until: None,
        how: OwnerSource::Created,
    };
    batch.put_typed(&NAME_OWNERS, &key, &row).expect("owner");
    lab.store.propose(batch).await.expect("owner");
    lab.adopt(&[lease(59, "pc9")]).await;
    lab.windows_update("pc9", 0x79).await;

    assert_eq!(lab.restore().await, [host("pc9")]);
    assert_eq!(lab.owner("pc9").await, None);
    assert_eq!(lab.image_count(ImageKind::Owner).await, 0);
}
