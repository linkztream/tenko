//! The DNSSEC signer and the signed answers (WP6.3) over an in-memory store and vault.
//!
//! The checks do not trust the signer's own code: the signed data of every RRSIG is put
//! together here from the stored rows or, for answers, from the canonical form that
//! `hickory-proto` writes for the records it decodes, and verified with the DNSKEY of the
//! zone through `aws-lc-rs`. The NSEC and NSEC3 chains are walked here in canonical and in
//! hash order.

mod support;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use aws_lc_rs::{
    digest,
    signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey},
};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use support::answer::{Query, query};
use tenko_core::{
    JobId, RequestCtx, Revision, SystemComponent, Timestamp,
    dns::{
        Denial, DnsName, DnssecAlgorithm, DnssecMode, DnssecPolicy, KeyRole, KeyState, Origin,
        Rdata, RecordData, RrSet, Rtype, ScopeName, SerialPolicy, SignState, SoaDefaults, Zone,
        ZoneId, ZoneKind, codes,
        tables::{JOURNAL, RRSETS, SIGN_STATE},
    },
    serde_util::HexBytes,
    testing::wait_until_async,
};
use tenko_dns::{
    DnsData,
    authoritative::{Authoritative, rcode},
    catalog::{Catalog, CatalogHandle},
    cookie::CookieSecret,
    dnssec::{Signer, SignerConfig, Trigger, chain, health, rollover},
    respond::{Clock, Conn, Reply, Responder, Scratch},
    zone::{
        DirectJobs, ImportStaging, NewZone, ZoneChange, ZoneConfig, ZoneJobs, ZoneService,
        records::{Change, Op},
    },
};
use tenko_jobs::{Job, JobError, JobSpec, StepContext, StepError, StepOutcome};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, MemStore, ReadConsistency, ReadView,
    ReadViewExt, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};
use tenko_vault::{
    DataKey, KekProtection, KekProvider, KekRing, MemKek, MemVault, Vault as _, VaultError,
};
use tokio_util::sync::CancellationToken;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

// ---------------------------------------------------------------------------------------
// A zone service whose job runner knows the rollover steps

/// Jobs run in place by a runner set after the signer exists.
#[derive(Default)]
struct LateJobs(OnceLock<Arc<DirectJobs>>);

#[async_trait::async_trait]
impl ZoneJobs for LateJobs {
    async fn run_inline(&self, spec: JobSpec, cx: &RequestCtx) -> Result<Job, JobError> {
        self.0.get().expect("runner").run_inline(spec, cx).await
    }

    async fn submit(&self, spec: JobSpec, cx: &RequestCtx) -> Result<JobId, JobError> {
        self.0.get().expect("runner").submit(spec, cx).await
    }
}

struct Setup {
    zones: Arc<ZoneService>,
    signer: Arc<Signer>,
    jobs: Arc<DirectJobs>,
    vault: Arc<MemVault>,
    kek: Arc<Kek>,
}

/// The vault's key-encryption key, which a test can take down; it counts the uses it refused.
#[derive(Debug)]
struct Kek {
    key: MemKek,
    down: AtomicBool,
    refused: AtomicUsize,
}

impl Kek {
    fn up(&self) -> Result<(), VaultError> {
        if self.down.load(Ordering::SeqCst) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err(VaultError::KekUnavailable {
                reason: "taken down by the test".to_owned(),
            });
        }
        Ok(())
    }
}

impl KekProvider for Kek {
    fn id(&self) -> &str {
        self.key.id()
    }

    fn protection(&self) -> KekProtection {
        self.key.protection()
    }

    fn wrap(&self, dek: &DataKey, aad: &[u8]) -> Result<Vec<u8>, VaultError> {
        self.up()?;
        self.key.wrap(dek, aad)
    }

    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<DataKey, VaultError> {
        self.up()?;
        self.key.unwrap(wrapped, aad)
    }
}

fn setup() -> Setup {
    let store = Arc::new(MemStore::default());
    let kek = Arc::new(Kek {
        key: MemKek::generate("mem-1"),
        down: AtomicBool::new(false),
        refused: AtomicUsize::new(0),
    });
    let vault = Arc::new(MemVault::with_ring(
        Arc::clone(&store),
        KekRing::new(Arc::clone(&kek) as Arc<dyn KekProvider>),
    ));
    let late = Arc::new(LateJobs::default());
    let staging = Arc::new(ImportStaging::default());
    let zones = ZoneService::new(
        Arc::clone(&store) as Arc<dyn Store>,
        Arc::clone(&late) as Arc<dyn ZoneJobs>,
        Some(Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>),
        Arc::clone(&staging),
        ZoneConfig::default(),
    );
    let signer = Signer::new(
        Arc::clone(&zones),
        Arc::clone(&vault) as Arc<dyn tenko_vault::Vault>,
        SignerConfig::default(),
    );
    let mut direct = DirectJobs::new(Arc::clone(&store) as Arc<dyn Store>);
    for handler in tenko_dns::zone::step_handlers(&staging) {
        direct.register(handler);
    }
    for handler in rollover::step_handlers(&signer) {
        direct.register(handler);
    }
    let direct = Arc::new(direct);
    assert!(late.0.set(Arc::clone(&direct)).is_ok());
    Setup {
        zones,
        signer,
        jobs: direct,
        vault,
        kek,
    }
}

const APEX: &str = "example.test";

/// A zone at `apex` with TTLs of a second, so a rollover's waits take seconds, and one
/// name server with its address.
async fn bare_zone(setup: &Setup, apex: &str) -> ZoneId {
    let server = format!("ns1.{apex}");
    let mut soa = SoaDefaults::new(name(&server), name(&format!("hostmaster.{apex}")));
    soa.ttl = 1;
    soa.minimum = 1;
    let written = setup
        .zones
        .create(
            &cx(),
            NewZone {
                name: name(apex),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa,
                name_servers: vec![name(&server)],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: tenko_core::dns::UpdatePolicy::default(),
                dnssec: DnssecPolicy::default(),
                source: None,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("zone");
    let id = written.zone.id;
    setup
        .zones
        .change_records(&cx(), id, &[set(&server, vec![a("192.0.2.1")])], false)
        .await
        .expect("name server");
    id
}

/// The zone used by most tests.
async fn new_zone(setup: &Setup) -> ZoneId {
    let id = bare_zone(setup, APEX).await;
    let changes = vec![
        set("www.example.test", vec![a("192.0.2.10"), a("192.0.2.11")]),
        set(
            "example.test",
            vec![RecordData::Mx {
                preference: 10,
                exchange: name("mail.example.test"),
            }],
        ),
        set("mail.example.test", vec![a("192.0.2.25")]),
        // A delegation with glue, and one with a DS.
        set(
            "sub.example.test",
            vec![RecordData::Ns {
                host: name("ns.sub.example.test"),
            }],
        ),
        set("ns.sub.example.test", vec![a("192.0.2.53")]),
        set(
            "secure.example.test",
            vec![RecordData::Ns {
                host: name("ns1.example.test"),
            }],
        ),
        set(
            "secure.example.test",
            vec![RecordData::Ds {
                key_tag: 12345,
                algorithm: 13,
                digest_type: 2,
                digest: HexBytes(vec![7; 32]),
            }],
        ),
        // Empty non-terminals c.example.test and b.c.example.test.
        set("a.b.c.example.test", vec![a("192.0.2.30")]),
        // A wildcard below an empty non-terminal.
        set(
            "*.wild.example.test",
            vec![RecordData::Txt {
                strings: vec![tenko_core::dns::TextBytes(b"wild".to_vec())],
            }],
        ),
        set(
            "alias.example.test",
            vec![RecordData::Cname {
                target: name("www.example.test"),
            }],
        ),
    ];
    setup
        .zones
        .change_records(&cx(), id, &changes, false)
        .await
        .expect("records");
    id
}

fn a(address: &str) -> RecordData {
    RecordData::A {
        address: address.parse().expect("address"),
    }
}

fn set(owner: &str, records: Vec<RecordData>) -> Change {
    Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: records.first().expect("records").rtype(),
        ttl: Some(1),
        records,
        take_over: false,
        origin: Origin::Manual,
    }
}

async fn enable(setup: &Setup, zone: ZoneId, policy: DnssecPolicy) {
    setup
        .zones
        .update(
            &cx(),
            zone,
            ZoneChange {
                dnssec: Some(policy),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("policy");
    setup
        .signer
        .sync(zone, Trigger::full(false))
        .await
        .expect("signed");
}

fn online(algorithm: DnssecAlgorithm, denial: Denial) -> DnssecPolicy {
    DnssecPolicy {
        mode: DnssecMode::Online,
        algorithm,
        denial,
        ..DnssecPolicy::default()
    }
}

fn nsec3() -> Denial {
    Denial::Nsec3 {
        iterations: 0,
        salt: HexBytes(Vec::new()),
    }
}

async fn view(setup: &Setup) -> Arc<dyn ReadView> {
    setup.zones.view(None).await.expect("view")
}

async fn zone_row(setup: &Setup, id: ZoneId) -> Zone {
    ZoneService::zone(view(setup).await.as_ref(), id)
        .expect("zone")
        .zone
}

async fn zone_rows(setup: &Setup, id: ZoneId) -> Vec<RrSet> {
    view(setup)
        .await
        .scan_typed(
            &RRSETS,
            KeyRange::prefix(tenko_core::codec::key::encode_key(&id)),
            usize::MAX,
            false,
        )
        .expect("rows")
        .into_iter()
        .map(|(_, row, _)| row)
        .collect()
}

// ---------------------------------------------------------------------------------------
// An independent check of a signed zone's rows

/// The canonical order of names (RFC 4034, section 6.1).
fn canonical(name: &DnsName) -> Vec<Vec<u8>> {
    let mut labels: Vec<Vec<u8>> = name
        .labels()
        .map(|label| label.as_bytes().to_vec())
        .collect();
    labels.reverse();
    if name.is_root() {
        labels.clear();
    }
    labels
}

fn wire(name: &DnsName) -> Vec<u8> {
    let mut out = Vec::new();
    if !name.is_root() {
        for label in name.labels() {
            out.push(u8::try_from(label.len()).expect("label"));
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn labels_of(name: &DnsName) -> usize {
    name.label_count() - usize::from(name.is_wildcard())
}

/// A DNSKEY of the zone: algorithm, public key, key tag.
struct Dnskey {
    algorithm: u8,
    key: Vec<u8>,
    tag: u16,
}

fn dnskeys(rows: &[RrSet]) -> Vec<Dnskey> {
    rows.iter()
        .filter(|row| row.rtype == Rtype::DNSKEY)
        .flat_map(|row| row.rdata.iter())
        .map(|rdata| {
            let bytes = rdata.as_bytes();
            let mut sum: u32 = 0;
            for (index, byte) in bytes.iter().enumerate() {
                sum += if index % 2 == 0 {
                    u32::from(*byte) << 8
                } else {
                    u32::from(*byte)
                };
            }
            sum += (sum >> 16) & 0xffff;
            Dnskey {
                algorithm: bytes[3],
                key: bytes[4..].to_vec(),
                tag: u16::try_from(sum & 0xffff).expect("tag"),
            }
        })
        .collect()
}

/// Verifies an RRSIG (record data) over the records of `owner` and `rtype` with `keys`.
fn verifies(
    sig: &[u8],
    keys: &[Dnskey],
    owner: &DnsName,
    rtype: Rtype,
    records: &[Vec<u8>],
) -> bool {
    let covered = u16::from_be_bytes([sig[0], sig[1]]);
    let algorithm = sig[2];
    let labels = sig[3];
    let original_ttl = u32::from_be_bytes([sig[4], sig[5], sig[6], sig[7]]);
    let tag = u16::from_be_bytes([sig[16], sig[17]]);
    // The signer's name: an uncompressed name after the 18 octets.
    let mut end = 18;
    while sig[end] != 0 {
        end += 1 + usize::from(sig[end]);
    }
    end += 1;
    if covered != rtype.0 {
        return false;
    }
    // The owner as signed: the wildcard for a name with more labels than the RRSIG says.
    let owner_labels: Vec<&str> = owner.labels().collect();
    let signed_owner = if owner_labels.len() > usize::from(labels) {
        let keep = &owner_labels[owner_labels.len() - usize::from(labels)..];
        name(&format!("*.{}", keep.join(".")))
    } else {
        owner.clone()
    };
    let mut data = sig[..end].to_vec();
    let mut sorted = records.to_vec();
    sorted.sort();
    sorted.dedup();
    for record in sorted {
        data.extend_from_slice(&wire(&signed_owner));
        data.extend_from_slice(&rtype.0.to_be_bytes());
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&original_ttl.to_be_bytes());
        data.extend_from_slice(&u16::try_from(record.len()).expect("len").to_be_bytes());
        data.extend_from_slice(&record);
    }
    keys.iter()
        .filter(|key| key.tag == tag && key.algorithm == algorithm)
        .any(|key| match algorithm {
            13 => {
                let mut point = vec![4];
                point.extend_from_slice(&key.key);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(&data, &sig[end..])
                    .is_ok()
            }
            15 => UnparsedPublicKey::new(&ED25519, &key.key)
                .verify(&data, &sig[end..])
                .is_ok(),
            _ => false,
        })
}

/// Whether `name` lies below a cut of the zone (or is a cut's glue).
fn occluded(name: &DnsName, rows: &[RrSet]) -> bool {
    let apex = DnsName::new(APEX).expect("apex");
    rows.iter().any(|row| {
        row.rtype == Rtype::NS
            && row.name != apex
            && name != &row.name
            && name.is_subdomain_of(&row.name)
    })
}

fn is_cut(name: &DnsName, rows: &[RrSet]) -> bool {
    name.as_str() != APEX
        && rows
            .iter()
            .any(|row| row.rtype == Rtype::NS && &row.name == name)
}

/// Checks a signed zone: every authoritative RRset is signed by every key that must sign
/// it, nothing else is signed, the chain is complete and in order. Returns the chain's
/// owners (original names for NSEC, hashes for NSEC3).
#[allow(clippy::too_many_lines, reason = "one check of a signed zone")]
fn check_zone(rows: &[RrSet], keys_expected: &[(u16, bool)], nsec3: bool) -> usize {
    let keys = dnskeys(rows);
    assert!(!keys.is_empty(), "the zone has a DNSKEY set");
    let sigs: HashMap<&DnsName, &RrSet> = rows
        .iter()
        .filter(|row| row.rtype == Rtype::RRSIG)
        .map(|row| (&row.name, row))
        .collect();
    for row in rows.iter().filter(|row| row.rtype != Rtype::RRSIG) {
        let glue = occluded(&row.name, rows)
            || (is_cut(&row.name, rows) && !matches!(row.rtype, Rtype::DS | Rtype::NSEC));
        let found: Vec<&Rdata> = sigs
            .get(&row.name)
            .map(|sigs| {
                sigs.rdata
                    .iter()
                    .filter(|sig| {
                        u16::from_be_bytes([sig.as_bytes()[0], sig.as_bytes()[1]]) == row.rtype.0
                    })
                    .collect()
            })
            .unwrap_or_default();
        if glue {
            assert!(
                found.is_empty(),
                "{} {} is glue and not signed",
                row.name,
                row.rtype
            );
            continue;
        }
        let records: Vec<Vec<u8>> = row.rdata.iter().map(|r| r.as_bytes().to_vec()).collect();
        let key_set = matches!(row.rtype, Rtype::DNSKEY | Rtype::CDS | Rtype::CDNSKEY);
        let wanted: Vec<u16> = keys_expected
            .iter()
            .filter(|(_, signs_keys)| *signs_keys == key_set)
            .map(|(tag, _)| *tag)
            .collect();
        assert_eq!(
            found.len(),
            wanted.len(),
            "{} {} signatures",
            row.name,
            row.rtype
        );
        for sig in found {
            let tag = u16::from_be_bytes([sig.as_bytes()[16], sig.as_bytes()[17]]);
            assert!(
                wanted.contains(&tag),
                "{} {} signed by {tag}",
                row.name,
                row.rtype
            );
            assert!(
                verifies(sig.as_bytes(), &keys, &row.name, row.rtype, &records),
                "{} {} signature verifies",
                row.name,
                row.rtype
            );
            assert_eq!(
                usize::from(sig.as_bytes()[3]),
                labels_of(&row.name),
                "labels of {}",
                row.name
            );
        }
    }
    // Every RRSIG covers an RRset that exists.
    for sig_row in sigs.values() {
        for sig in &sig_row.rdata {
            let covered = Rtype(u16::from_be_bytes([sig.as_bytes()[0], sig.as_bytes()[1]]));
            assert!(
                rows.iter()
                    .any(|row| row.name == sig_row.name && row.rtype == covered),
                "the signature of {} {covered} covers an RRset",
                sig_row.name
            );
        }
    }
    let apex = name(APEX);
    // The names of the chain: data names that are not occluded.
    let mut names: BTreeMap<Vec<Vec<u8>>, (DnsName, BTreeSet<u16>)> = BTreeMap::new();
    for row in rows {
        if occluded(&row.name, rows) || chain::hash_of_owner(&row.name, &apex).is_some() && nsec3 {
            continue;
        }
        if matches!(row.rtype, Rtype::NSEC3) {
            continue;
        }
        let entry = names
            .entry(canonical(&row.name))
            .or_insert_with(|| (row.name.clone(), BTreeSet::new()));
        let listed_at_cut = matches!(
            row.rtype,
            Rtype::NS | Rtype::DS | Rtype::RRSIG | Rtype::NSEC
        );
        if listed_at_cut || !is_cut(&row.name, rows) {
            entry.1.insert(row.rtype.0);
        }
    }
    if nsec3 {
        assert!(
            rows.iter().all(|row| row.rtype != Rtype::NSEC),
            "no NSEC in an NSEC3 zone"
        );
        let param = rows
            .iter()
            .find(|row| row.rtype == Rtype::NSEC3PARAM && row.name == apex)
            .expect("NSEC3PARAM at the apex");
        assert_eq!(param.rdata[0].as_bytes(), &[1, 0, 0, 0, 0]);
        // The original names: the chain names and every empty non-terminal above one.
        let mut originals: BTreeMap<[u8; 20], (DnsName, BTreeSet<u16>)> = BTreeMap::new();
        for (owner, types) in names.values() {
            let mut types = types.clone();
            types.remove(&Rtype::NSEC3.0);
            let hash = sha1(&wire(owner));
            originals.insert(hash, (owner.clone(), types));
            let mut parent = owner.parent();
            while let Some(ancestor) = parent {
                if ancestor == apex || !ancestor.is_subdomain_of(&apex) {
                    break;
                }
                originals
                    .entry(sha1(&wire(&ancestor)))
                    .or_insert_with(|| (ancestor.clone(), BTreeSet::new()));
                parent = ancestor.parent();
            }
        }
        let records: BTreeMap<[u8; 20], RecordData> = rows
            .iter()
            .filter(|row| row.rtype == Rtype::NSEC3)
            .map(|row| {
                let hash = chain::hash_of_owner(&row.name, &apex).expect("a hashed owner");
                (hash, row.rdata[0].decode(Rtype::NSEC3).expect("NSEC3"))
            })
            .collect();
        assert_eq!(
            records.keys().collect::<Vec<_>>(),
            originals.keys().collect::<Vec<_>>(),
            "one NSEC3 per chain name and empty non-terminal"
        );
        let order: Vec<&[u8; 20]> = records.keys().collect();
        for (index, (hash, record)) in records.iter().enumerate() {
            let RecordData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                next_hashed,
                types,
                ..
            } = record
            else {
                panic!("NSEC3");
            };
            assert_eq!((*hash_algorithm, *flags, *iterations), (1, 0, 0));
            assert_eq!(next_hashed.0, order[(index + 1) % order.len()].to_vec());
            let (owner, expected) = &originals[hash];
            let mut expected: BTreeSet<u16> = expected
                .iter()
                .copied()
                .filter(|t| *t != Rtype::NSEC.0)
                .collect();
            if expected.is_empty() || (is_cut(owner, rows) && !expected.contains(&Rtype::DS.0)) {
                expected.remove(&Rtype::RRSIG.0);
            }
            let listed: BTreeSet<u16> = types.iter().map(|t| t.0).collect();
            assert_eq!(listed, expected, "NSEC3 types of {owner}");
        }
        records.len()
    } else {
        let owners: Vec<&(DnsName, BTreeSet<u16>)> = names.values().collect();
        for (index, (owner, types)) in owners.iter().enumerate() {
            let row = rows
                .iter()
                .find(|row| row.rtype == Rtype::NSEC && &row.name == owner)
                .unwrap_or_else(|| panic!("NSEC at {owner}"));
            let RecordData::Nsec {
                next,
                types: listed,
            } = row.rdata[0].decode(Rtype::NSEC).expect("NSEC")
            else {
                panic!("NSEC");
            };
            assert_eq!(
                &next,
                &owners[(index + 1) % owners.len()].0,
                "the NSEC of {owner}"
            );
            let listed: BTreeSet<u16> = listed.iter().map(|t| t.0).collect();
            assert_eq!(&listed, types, "NSEC types of {owner}");
        }
        owners.len()
    }
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref());
    out
}

/// The tags of the keys that sign, with whether each signs the DNSKEY set.
async fn signing_tags(setup: &Setup, zone: ZoneId) -> Vec<(u16, bool)> {
    let (state, _) = ZoneService::sign_state(view(setup).await.as_ref(), zone)
        .expect("read")
        .expect("state");
    let mut tags = Vec::new();
    for key in &state.keys {
        let signs_keys = matches!(key.role, KeyRole::Ksk | KeyRole::Csk)
            && matches!(key.state, KeyState::Published | KeyState::Active);
        let signs_data =
            matches!(key.role, KeyRole::Zsk | KeyRole::Csk) && key.state == KeyState::Active;
        if signs_keys {
            tags.push((key.key_tag, true));
        }
        if signs_data {
            tags.push((key.key_tag, false));
        }
    }
    tags
}

// ---------------------------------------------------------------------------------------
// Signing

#[tokio::test]
async fn a_zone_is_signed_with_nsec_by_each_algorithm_and_every_signature_verifies() {
    for algorithm in [DnssecAlgorithm::EcdsaP256Sha256, DnssecAlgorithm::Ed25519] {
        let setup = setup();
        let zone = new_zone(&setup).await;
        let before = ZoneService::scope_serial(
            view(&setup).await.as_ref(),
            &zone_row(&setup, zone).await,
            &ScopeName::DEFAULT,
        )
        .expect("serial")
        .expect("serial");
        enable(&setup, zone, online(algorithm, Denial::Nsec)).await;
        let rows = zone_rows(&setup, zone).await;
        let (state, _) = ZoneService::sign_state(view(&setup).await.as_ref(), zone)
            .expect("read")
            .expect("state");
        assert_eq!(state.keys.len(), 2);
        assert!(
            state
                .keys
                .iter()
                .all(|key| key.algorithm == algorithm && key.state == KeyState::Active)
        );
        assert!(state.signed_serial.is_some_and(|serial| serial > before));
        assert!(state.expires.is_some() && state.next_resign.is_some());
        let tags = signing_tags(&setup, zone).await;
        let chained = check_zone(&rows, &tags, false);
        // apex, alias, a.b.c, mail, ns1, secure, sub, www, *.wild
        assert_eq!(chained, 9);
        // CDS and CDNSKEY for the KSK (RFC 7344).
        let ksk = state
            .keys
            .iter()
            .find(|key| key.role == KeyRole::Ksk)
            .expect("ksk");
        let cds = rows
            .iter()
            .find(|row| row.rtype == Rtype::CDS)
            .expect("CDS");
        assert_eq!(cds.rdata.len(), 1);
        assert_eq!(&cds.rdata[0].as_bytes()[..2], &ksk.key_tag.to_be_bytes());
        assert!(rows.iter().any(|row| row.rtype == Rtype::CDNSKEY));
        assert!(
            rows.iter()
                .filter(|row| row.origin == Origin::Dnssec)
                .all(|row| matches!(
                    row.rtype,
                    Rtype::RRSIG | Rtype::NSEC | Rtype::DNSKEY | Rtype::CDS | Rtype::CDNSKEY
                ))
        );
        // The signer's rows are left out of the records list unless asked for.
        let zone_value = zone_row(&setup, zone).await;
        let (listed, _) = ZoneService::rrsets(
            view(&setup).await.as_ref(),
            &zone_value,
            &tenko_dns::zone::RrSetFilter::scope(ScopeName::DEFAULT),
            None,
            1000,
        )
        .expect("list");
        assert!(listed.iter().all(|(row, _)| row.origin != Origin::Dnssec));
        // A second pass finds nothing to do.
        let report = setup
            .signer
            .sync(zone, Trigger::full(true))
            .await
            .expect("again");
        assert_eq!(report.rows, 0, "{algorithm:?}");
    }
}

#[tokio::test]
async fn nsec3_covers_every_name_and_empty_non_terminal_in_hash_order() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, nsec3()),
    )
    .await;
    let rows = zone_rows(&setup, zone).await;
    let tags = signing_tags(&setup, zone).await;
    // nine chain names and three empty non-terminals: c, b.c, wild
    assert_eq!(check_zone(&rows, &tags, true), 12);
    // Switching to NSEC replaces the chain.
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let rows = zone_rows(&setup, zone).await;
    assert!(
        rows.iter()
            .all(|row| !matches!(row.rtype, Rtype::NSEC3 | Rtype::NSEC3PARAM))
    );
    assert_eq!(check_zone(&rows, &tags, false), 9);
}

#[tokio::test]
async fn a_change_re_signs_only_its_rrsets_and_neighbors_and_is_journaled() {
    for denial in [Denial::Nsec, nsec3()] {
        let setup = setup();
        let zone = new_zone(&setup).await;
        enable(
            &setup,
            zone,
            online(DnssecAlgorithm::EcdsaP256Sha256, denial.clone()),
        )
        .await;
        let nsec3_zone = matches!(denial, Denial::Nsec3 { .. });
        let before = zone_rows(&setup, zone).await;
        // A new name below a new empty non-terminal, and a changed RRset.
        let changes = vec![
            set("x.new.example.test", vec![a("192.0.2.77")]),
            set("www.example.test", vec![a("192.0.2.12")]),
        ];
        setup
            .zones
            .change_records(&cx(), zone, &changes, false)
            .await
            .expect("change");
        let dirty: HashSet<(DnsName, Rtype)> = [
            (name("x.new.example.test"), Rtype::A),
            (name("www.example.test"), Rtype::A),
            (name(APEX), Rtype::SOA),
        ]
        .into_iter()
        .collect();
        let report = setup
            .signer
            .sync(
                zone,
                Trigger {
                    changed: HashMap::from([(ScopeName::DEFAULT, dirty)]),
                    ..Trigger::default()
                },
            )
            .await
            .expect("pass");
        assert!(!report.full);
        // The pass writes the changed owners, their chain neighbors and the apex: a
        // handful of rows, where a full pass writes every one.
        assert!(report.rows > 0 && report.rows <= 14, "{report:?}");
        let after = zone_rows(&setup, zone).await;
        let tags = signing_tags(&setup, zone).await;
        check_zone(&after, &tags, nsec3_zone);
        // The signatures of untouched RRsets stayed as they were.
        let mail = |rows: &[RrSet]| {
            rows.iter()
                .find(|row| row.rtype == Rtype::RRSIG && row.name.as_str() == "ns1.example.test")
                .cloned()
                .expect("ns1 RRSIG")
        };
        assert_eq!(mail(&before).rdata, mail(&after).rdata);
        // The journal entry of the pass carries the new signatures (IXFR needs them).
        let view = view(&setup).await;
        let entries = view
            .scan_typed(
                &JOURNAL,
                KeyRange::prefix(tenko_core::codec::key::encode_key(&zone)),
                usize::MAX,
                true,
            )
            .expect("journal");
        let (_, last, _) = entries.first().expect("an entry");
        assert!(last.added.iter().any(|record| record.rtype == Rtype::RRSIG));
        assert_eq!(last.added[0].rtype, Rtype::SOA);
        // Deleting the name takes it and its empty non-terminal out of the chain.
        let delete = vec![Change {
            op: Op::Delete,
            records: Vec::new(),
            ..set("x.new.example.test", vec![a("192.0.2.77")])
        }];
        setup
            .zones
            .change_records(&cx(), zone, &delete, false)
            .await
            .expect("delete");
        let dirty: HashSet<(DnsName, Rtype)> = [
            (name("x.new.example.test"), Rtype::A),
            (name(APEX), Rtype::SOA),
        ]
        .into_iter()
        .collect();
        setup
            .signer
            .sync(
                zone,
                Trigger {
                    changed: HashMap::from([(ScopeName::DEFAULT, dirty)]),
                    ..Trigger::default()
                },
            )
            .await
            .expect("pass");
        let after = zone_rows(&setup, zone).await;
        check_zone(&after, &tags, nsec3_zone);
        assert!(
            after
                .iter()
                .all(|row| !row.name.as_str().ends_with("new.example.test"))
        );
    }
}

#[tokio::test]
async fn off_removes_the_rows_and_online_again_takes_the_keys_up() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(&setup, zone, online(DnssecAlgorithm::Ed25519, Denial::Nsec)).await;
    let tags: BTreeSet<u16> = signing_tags(&setup, zone)
        .await
        .into_iter()
        .map(|(tag, _)| tag)
        .collect();
    enable(&setup, zone, DnssecPolicy::default()).await;
    let rows_off = zone_rows(&setup, zone).await;
    assert!(rows_off.iter().all(|row| row.origin != Origin::Dnssec));
    let (state, _) = ZoneService::sign_state(view(&setup).await.as_ref(), zone)
        .expect("read")
        .expect("state");
    assert!(state.keys.iter().all(|key| key.state == KeyState::Retired));
    enable(&setup, zone, online(DnssecAlgorithm::Ed25519, Denial::Nsec)).await;
    let again: BTreeSet<u16> = signing_tags(&setup, zone)
        .await
        .into_iter()
        .map(|(tag, _)| tag)
        .collect();
    assert_eq!(again, tags, "the DS at the parent stays valid");
    check_zone(
        &zone_rows(&setup, zone).await,
        &signing_tags(&setup, zone).await,
        false,
    );
}

#[tokio::test]
async fn the_signers_types_are_refused_for_other_writers() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let nsec = set(
        "www.example.test",
        vec![RecordData::Nsec {
            next: name(APEX),
            types: vec![Rtype::A],
        }],
    );
    let error = setup
        .zones
        .change_records(&cx(), zone, std::slice::from_ref(&nsec), false)
        .await
        .expect_err("refused");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");
    let error = setup
        .zones
        .change_records(
            &cx(),
            zone,
            &[Change {
                take_over: true,
                ..nsec
            }],
            false,
        )
        .await
        .expect_err("refused with take_over too");
    assert!(error.is(codes::RECORD_ORIGIN), "{error:?}");
}

#[tokio::test]
async fn an_imported_zone_keeps_its_signatures_and_warns_before_they_expire() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    let now = tenko_core::Timestamp::now();
    let unix = u32::try_from(now.unix_nanos() / 1_000_000_000).expect("time");
    let sig = RecordData::Rrsig {
        type_covered: Rtype::A,
        algorithm: 13,
        labels: 3,
        original_ttl: 1,
        expiration: unix + 3 * 86_400,
        inception: unix - 3_600,
        key_tag: 1,
        signer: name(APEX),
        signature: HexBytes(vec![1; 64]),
    };
    setup
        .zones
        .change_records(&cx(), zone, &[set("www.example.test", vec![sig])], false)
        .await
        .expect("imported signature");
    enable(
        &setup,
        zone,
        DnssecPolicy {
            mode: DnssecMode::Imported,
            ..DnssecPolicy::default()
        },
    )
    .await;
    let view = view(&setup).await;
    let (state, _) = ZoneService::sign_state(view.as_ref(), zone)
        .expect("read")
        .expect("state");
    let expires = state.expires.expect("the expiry is read");
    assert!(expires.saturating_since(now).as_secs() > 2 * 86_400);
    let findings = health::all(view.as_ref(), now).expect("findings");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, health::EXPIRING);
    assert_eq!(findings[0].params["zone"], APEX);
    let rows = zone_rows(&setup, zone).await;
    assert!(
        rows.iter()
            .any(|row| row.rtype == Rtype::RRSIG && row.origin == Origin::Manual)
    );
}

// ---------------------------------------------------------------------------------------
// Signed answers

struct Engine {
    responder: Responder<Authoritative>,
    scratch: Scratch,
    clock: Clock,
}

async fn engine(setup: &Setup) -> Engine {
    let view = view(setup).await;
    let mut image = DnsData {
        revision: view.revision(),
        ..DnsData::default()
    };
    for (id, zone, _) in view
        .scan_typed(
            &tenko_core::dns::tables::ZONES,
            KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("zones")
    {
        image.zones.insert(id, zone);
    }
    for (key, row, _) in view
        .scan_typed(&RRSETS, KeyRange::all(), usize::MAX, false)
        .expect("rows")
    {
        image.rrsets.insert(key, row);
    }
    let catalog = Catalog::build(&image);
    Engine {
        responder: Responder::new(
            Authoritative::new(CatalogHandle::new(catalog)),
            CookieSecret::with_secret([3; 16]),
        )
        .with_metrics(false),
        scratch: Scratch::new(),
        clock: Clock::now(),
    }
}

impl Engine {
    fn ask(&mut self, query: &Query) -> hickory_proto::op::Message {
        let conn = Conn {
            client: SocketAddr::new("192.0.2.200".parse().expect("client"), 40000),
            local: "192.0.2.53:53".parse().expect("local"),
            transport: tenko_core::dns::QueryTransport::Udp,
        };
        let reply = self.responder.respond(
            &query.bytes(0x4242),
            &conn,
            &self.clock,
            Instant::now(),
            &mut self.scratch,
        );
        assert_eq!(reply, Reply::Send);
        hickory_proto::op::Message::from_vec(&self.scratch.out)
            .expect("an independent decoder reads it")
    }
}

/// The canonical record data `hickory-proto` writes for a record it decoded.
fn canonical_rdata(record: &hickory_proto::rr::Record) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = BinEncoder::new(&mut out);
    encoder.set_canonical_form(true);
    record.data.emit(&mut encoder).expect("emit");
    out
}

/// Verifies every RRset of `records` against its RRSIGs in the same list; returns the
/// RRsets by type in the order met. Panics on an RRset without a valid signature.
fn verify_section(records: &[hickory_proto::rr::Record], keys: &[Dnskey]) -> Vec<(DnsName, u16)> {
    let mut sets: Vec<(DnsName, u16, Vec<Vec<u8>>)> = Vec::new();
    let mut sigs: Vec<(DnsName, Vec<u8>)> = Vec::new();
    for record in records {
        let owner = name(&record.name.to_ascii().to_ascii_lowercase());
        let rtype = u16::from(record.record_type());
        let data = canonical_rdata(record);
        if rtype == Rtype::RRSIG.0 {
            sigs.push((owner, data));
        } else if let Some(entry) = sets.iter_mut().find(|(o, t, _)| o == &owner && *t == rtype) {
            entry.2.push(data);
        } else {
            sets.push((owner, rtype, vec![data]));
        }
    }
    for (owner, rtype, data) in &sets {
        if *rtype == Rtype::NS.0 && owner.as_str() != APEX {
            // The NS set of a referral belongs to the child and is not signed.
            continue;
        }
        if *rtype == Rtype::CNAME.0
            && data.len() == 1
            && sigs
                .iter()
                .all(|(o, s)| o != owner || u16::from_be_bytes([s[0], s[1]]) != *rtype)
        {
            // A CNAME synthesized from a DNAME is unsigned.
            continue;
        }
        let ok = sigs
            .iter()
            .filter(|(o, _)| o == owner)
            .any(|(_, sig)| verifies(sig, keys, owner, Rtype(*rtype), data));
        assert!(ok, "{owner} {rtype} has a valid signature");
    }
    sets.into_iter()
        .map(|(owner, rtype, _)| (owner, rtype))
        .collect()
}

fn types_in(records: &[hickory_proto::rr::Record]) -> Vec<u16> {
    records
        .iter()
        .map(|record| u16::from(record.record_type()))
        .collect()
}

#[tokio::test]
async fn answers_with_do_carry_signatures_and_proofs_that_verify() {
    for denial in [Denial::Nsec, nsec3()] {
        let setup = setup();
        let zone = new_zone(&setup).await;
        enable(
            &setup,
            zone,
            online(DnssecAlgorithm::EcdsaP256Sha256, denial.clone()),
        )
        .await;
        let keys = dnskeys(&zone_rows(&setup, zone).await);
        let mut engine = engine(&setup).await;
        let nsec3_zone = matches!(denial, Denial::Nsec3 { .. });
        let denial_type = if nsec3_zone {
            Rtype::NSEC3.0
        } else {
            Rtype::NSEC.0
        };

        // Without DO nothing changes.
        let plain = engine.ask(&query("www.example.test", 1));
        assert_eq!(types_in(&plain.answers), [1, 1]);
        assert_eq!(plain.authorities.len(), 0);

        // A positive answer with its RRSIG; AD is never set.
        let answer = engine.ask(&query("www.example.test", 1).dnssec());
        assert!(!answer.metadata.authentic_data);
        assert_eq!(types_in(&answer.answers), [1, 1, 46]);
        verify_section(&answer.answers, &keys);

        // The DNSKEY set, signed by the KSK.
        let answer = engine.ask(&query(APEX, 48).dnssec());
        verify_section(&answer.answers, &keys);

        // NXDOMAIN: the SOA and the denial records, all signed.
        let answer = engine.ask(&query("nope.example.test", 1).dnssec());
        assert_eq!(u16::from(answer.metadata.response_code), rcode::NXDOMAIN);
        let authority = verify_section(&answer.authorities, &keys);
        assert!(authority.iter().any(|(_, t)| *t == Rtype::SOA.0));
        let proofs = authority.iter().filter(|(_, t)| *t == denial_type).count();
        assert!(proofs >= if nsec3_zone { 2 } else { 1 }, "{authority:?}");

        // NODATA at a name, at an empty non-terminal, and at a wildcard.
        for (qname, qtype) in [
            ("www.example.test", 16),
            ("c.example.test", 1),
            ("any.wild.example.test", 1),
        ] {
            let answer = engine.ask(&query(qname, qtype).dnssec());
            assert_eq!(u16::from(answer.metadata.response_code), 0, "{qname}");
            assert!(answer.answers.is_empty(), "{qname}");
            let authority = verify_section(&answer.authorities, &keys);
            assert!(
                authority.iter().any(|(_, t)| *t == denial_type),
                "{qname}: {authority:?}"
            );
        }

        // An answer from the wildcard proves that the name itself does not exist.
        let answer = engine.ask(&query("any.wild.example.test", 16).dnssec());
        assert_eq!(types_in(&answer.answers), [16, 46]);
        verify_section(&answer.answers, &keys);
        let authority = verify_section(&answer.authorities, &keys);
        assert!(
            authority.iter().any(|(_, t)| *t == denial_type),
            "{authority:?}"
        );

        // A CNAME and its target, both signed.
        let answer = engine.ask(&query("alias.example.test", 1).dnssec());
        assert_eq!(types_in(&answer.answers), [5, 46, 1, 1, 46]);
        verify_section(&answer.answers, &keys);

        // A referral: the signed DS, or the proof of none.
        let answer = engine.ask(&query("host.secure.example.test", 1).dnssec());
        let authority = verify_section(&answer.authorities, &keys);
        assert!(authority.iter().any(|(_, t)| *t == Rtype::DS.0));
        let answer = engine.ask(&query("host.sub.example.test", 1).dnssec());
        let authority = verify_section(&answer.authorities, &keys);
        assert!(
            authority.iter().any(|(_, t)| *t == denial_type),
            "{authority:?}"
        );
        assert!(authority.iter().all(|(_, t)| *t != Rtype::DS.0));
    }
}

// ---------------------------------------------------------------------------------------
// Rollovers

#[tokio::test]
async fn a_zsk_rollover_publishes_signs_and_retires_with_the_zone_valid_throughout() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let old_zsk = signing_tags(&setup, zone)
        .await
        .into_iter()
        .find(|(_, keys)| !keys)
        .expect("zsk")
        .0;
    let job = setup
        .zones
        .start_rollover(&cx(), zone, KeyRole::Zsk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Zsk)
        })
        .await
        .expect("rollover");
    let job = setup.jobs.job(job).expect("ran");
    assert_eq!(job.state, tenko_jobs::JobState::Succeeded, "{job:?}");
    let (state, _) = ZoneService::sign_state(view(&setup).await.as_ref(), zone)
        .expect("read")
        .expect("state");
    assert!(state.rollover_job.is_none());
    let old = state
        .keys
        .iter()
        .find(|key| key.key_tag == old_zsk)
        .expect("old key");
    assert_eq!(old.state, KeyState::Removed);
    let tags = signing_tags(&setup, zone).await;
    let new_zsk = tags.iter().find(|(_, keys)| !keys).expect("new zsk").0;
    assert_ne!(new_zsk, old_zsk);
    let rows = zone_rows(&setup, zone).await;
    check_zone(&rows, &tags, false);
    assert_eq!(dnskeys(&rows).len(), 2, "the old ZSK left the DNSKEY set");
    // A second rollover is refused while the zone is not signed online.
    enable(&setup, zone, DnssecPolicy::default()).await;
    let error = setup
        .zones
        .start_rollover(&cx(), zone, KeyRole::Zsk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Zsk)
        })
        .await
        .expect_err("not online");
    assert!(error.is(codes::DNSSEC_NOT_ONLINE));
}

/// The zone service's store, answering the next `lies` batches with `Timeout` after they
/// applied: a write whose outcome the caller cannot know.
struct Lying {
    inner: Arc<dyn Store>,
    lies: Mutex<u32>,
}

#[async_trait::async_trait]
impl Store for Lying {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let committed = self.inner.propose(batch).await?;
        let mut lies = self.lies.lock().expect("lies");
        if *lies == 0 {
            return Ok(committed);
        }
        *lies -= 1;
        Err(StoreError::Timeout)
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

/// Runs the rollover step `kind` of `job` once, its own write answered with `Timeout` after
/// it applied when `lie`.
async fn rollover_step(
    setup: &Setup,
    zone: ZoneId,
    job: JobId,
    kind: &str,
    lie: bool,
) -> Result<StepOutcome, StepError> {
    let spec = rollover::job_spec(&zone_row(setup, zone).await, KeyRole::Zsk);
    let (index, step) = spec
        .steps
        .iter()
        .enumerate()
        .find(|(_, step)| step.kind.to_string() == kind)
        .expect("step");
    let handler = rollover::step_handlers(&setup.signer)
        .into_iter()
        .find(|handler| handler.kind() == step.kind)
        .expect("handler");
    let store = Lying {
        inner: Arc::clone(setup.zones.store()),
        lies: Mutex::new(u32::from(lie)),
    };
    let context = StepContext {
        job,
        step: u16::try_from(index).expect("index"),
        attempt: 1,
        request: cx(),
        store: Arc::new(store),
        deadline: None,
    };
    handler.execute(&step.params.0, &context).await
}

#[tokio::test]
async fn a_publish_whose_write_landed_unanswered_serves_the_new_key_after_its_rerun() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    assert_eq!(dnskeys(&zone_rows(&setup, zone).await).len(), 2);
    let job = JobId::generate();
    let error = rollover_step(&setup, zone, job, rollover::PUBLISH_STEP, true)
        .await
        .expect_err("answered Timeout");
    assert!(
        matches!(error, StepError::Store(StoreError::Timeout)),
        "{error}"
    );
    let rerun = rollover_step(&setup, zone, job, rollover::PUBLISH_STEP, false).await;
    assert!(matches!(rerun, Ok(StepOutcome::Done { .. })), "{rerun:?}");
    assert_eq!(
        dnskeys(&zone_rows(&setup, zone).await).len(),
        3,
        "the published key is in the served DNSKEY set"
    );
}

#[tokio::test]
async fn an_activation_whose_write_landed_unanswered_signs_with_the_new_key_after_its_rerun() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let job = JobId::generate();
    let published = rollover_step(&setup, zone, job, rollover::PUBLISH_STEP, false).await;
    assert!(
        matches!(published, Ok(StepOutcome::Done { .. })),
        "{published:?}"
    );
    let error = rollover_step(&setup, zone, job, rollover::ACTIVATE_STEP, true)
        .await
        .expect_err("answered Timeout");
    assert!(
        matches!(error, StepError::Store(StoreError::Timeout)),
        "{error}"
    );
    let rerun = rollover_step(&setup, zone, job, rollover::ACTIVATE_STEP, false).await;
    // Every RRset is signed by the keys the state names: the new ZSK signs the data.
    let rows = zone_rows(&setup, zone).await;
    check_zone(&rows, &signing_tags(&setup, zone).await, false);
    assert!(matches!(rerun, Ok(StepOutcome::Done { .. })), "{rerun:?}");
}

#[tokio::test]
async fn a_ksk_rollover_ends_with_the_new_key_alone_in_cds() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(&setup, zone, online(DnssecAlgorithm::Ed25519, Denial::Nsec)).await;
    let job = setup
        .zones
        .start_rollover(&cx(), zone, KeyRole::Ksk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Ksk)
        })
        .await
        .expect("rollover");
    let job = setup.jobs.job(job).expect("ran");
    assert_eq!(job.state, tenko_jobs::JobState::Succeeded, "{job:?}");
    let tags = signing_tags(&setup, zone).await;
    let ksk = tags.iter().find(|(_, keys)| *keys).expect("ksk").0;
    let rows = zone_rows(&setup, zone).await;
    check_zone(&rows, &tags, false);
    let cds = rows
        .iter()
        .find(|row| row.rtype == Rtype::CDS)
        .expect("CDS");
    assert_eq!(cds.rdata.len(), 1);
    assert_eq!(&cds.rdata[0].as_bytes()[..2], &ksk.to_be_bytes());
    // A rollover of a role the zone does not use is refused.
    let error = setup
        .zones
        .start_rollover(&cx(), zone, KeyRole::Csk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Csk)
        })
        .await
        .expect_err("no csk");
    assert!(error.is(codes::ZONE_INVALID));
}

#[tokio::test]
async fn a_csk_zone_signs_everything_with_one_key() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        DnssecPolicy {
            csk: true,
            ..online(DnssecAlgorithm::EcdsaP256Sha256, nsec3())
        },
    )
    .await;
    let (state, _) = ZoneService::sign_state(view(&setup).await.as_ref(), zone)
        .expect("read")
        .expect("state");
    assert_eq!(state.keys.len(), 1);
    assert_eq!(state.keys[0].role, KeyRole::Csk);
    let rows = zone_rows(&setup, zone).await;
    check_zone(&rows, &signing_tags(&setup, zone).await, true);
    let dnskey = rows
        .iter()
        .find(|row| row.rtype == Rtype::DNSKEY)
        .expect("DNSKEY");
    assert_eq!(&dnskey.rdata[0].as_bytes()[..2], &257u16.to_be_bytes());
}

/// A signing state of `zone` signed at `signed` whose earliest signature expires in 10 days.
fn signed_state(zone: &Zone, signed: Timestamp, now: Timestamp) -> SignState {
    SignState {
        zone: zone.id,
        keys: Vec::new(),
        signed_serial: Some(1),
        last_signed: Some(signed),
        next_resign: None,
        signed_revision: None,
        expires: now.checked_add(Duration::from_secs(10 * 86_400)),
        rollover_job: None,
    }
}

#[test]
fn health_warns_when_the_clock_went_back() {
    let mut zone = support::zone(APEX);
    zone.dnssec.mode = DnssecMode::Online;
    let now = Timestamp::now();
    let later = now.checked_add(Duration::from_secs(600)).expect("later");
    let state = signed_state(&zone, later, now);
    let findings = health::findings(&zone, &state, now);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, health::CLOCK_SKEW);
    let fine = health::findings(&zone, &state, later);
    assert!(fine.is_empty(), "{fine:?}");
}

#[test]
fn health_warns_of_a_policy_stored_outside_its_bounds() {
    let mut zone = support::zone(APEX);
    zone.dnssec = DnssecPolicy {
        signature_validity_days: 10,
        resign_before_days: 7,
        ..online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec)
    };
    let now = Timestamp::now();
    let state = signed_state(&zone, now, now);
    let findings = health::findings(&zone, &state, now);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, health::POLICY_CLAMPED);
    assert_eq!(findings[0].params["zone"], APEX);
    assert_eq!(findings[0].params["signature_validity_days"], "10");
    assert_eq!(findings[0].params["resign_before_days"], "7");
    assert_eq!(
        findings[0].detail,
        "the DNSSEC policy of zone example.test has a signature validity of 10 days and a \
         re-sign time of 7 days, outside the allowed bounds; it is signed with 10 and 6 days until the policy is saved within them"
    );
    zone.dnssec.resign_before_days = 6;
    let fine = health::findings(&zone, &state, now);
    assert!(fine.is_empty(), "{fine:?}");
}

// ---------------------------------------------------------------------------------------
// The leader loop: its timer and its passes that fail

/// A signer of its own (no keys in memory) with a timer of 100 ms, leading until the token
/// is canceled.
fn lead(
    setup: &Setup,
) -> (
    CancellationToken,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let signer = Signer::new(
        Arc::clone(&setup.zones),
        Arc::clone(&setup.vault) as Arc<dyn tenko_vault::Vault>,
        SignerConfig {
            tick: Duration::from_millis(100),
            ..SignerConfig::default()
        },
    );
    let service = signer.leader_service();
    let stop = CancellationToken::new();
    let token = stop.clone();
    (
        stop,
        tokio::spawn(async move { service.run(0, token).await }),
    )
}

async fn sign_state(setup: &Setup, zone: ZoneId) -> Option<SignState> {
    ZoneService::sign_state(view(setup).await.as_ref(), zone)
        .expect("read")
        .map(|(state, _)| state)
}

#[tokio::test]
async fn the_timer_re_signs_the_zones_after_one_that_cannot_be_signed() {
    let setup = setup();
    let one = bare_zone(&setup, "one.example.test").await;
    let two = bare_zone(&setup, "two.example.test").await;
    for zone in [one, two] {
        enable(
            &setup,
            zone,
            online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
        )
        .await;
    }
    // The timer looks at the zones in id order: the zone whose keys are gone comes first.
    let (broken, healthy) = (one.min(two), one.max(two));
    for key in sign_state(&setup, broken).await.expect("state").keys {
        setup
            .vault
            .delete(&cx(), key.secret)
            .await
            .expect("delete the key");
    }
    let (stop, leader) = lead(&setup);
    // The loop runs once a pass of a change has recorded it. The first change may be signed
    // by the pass at the start; the second comes after that pass, so a change pass signs it.
    let apex = zone_row(&setup, healthy).await.name;
    for owner in ["www", "ftp"] {
        let owner = format!("{owner}.{apex}");
        setup
            .zones
            .change_records(&cx(), healthy, &[set(&owner, vec![a("192.0.2.80")])], false)
            .await
            .expect("change");
        let changed = view(&setup).await.revision();
        wait_until_async("the change signed", async || {
            sign_state(&setup, healthy)
                .await
                .and_then(|state| state.signed_revision)
                .is_some_and(|signed| signed >= changed)
        })
        .await;
    }
    // Both zones are due.
    let past = Timestamp::from_unix_nanos(0).expect("1970");
    let mut batch = WriteBatch::for_request(&cx());
    // Not a retry of the test's earlier writes, which share its request.
    batch.idempotency = None;
    for zone in [broken, healthy] {
        let mut state = sign_state(&setup, zone).await.expect("state");
        state.next_resign = Some(past);
        batch.put_typed(&SIGN_STATE, &zone, &state).expect("stage");
    }
    setup.zones.store().propose(batch).await.expect("due");
    wait_until_async("the healthy zone re-signed by the timer", async || {
        sign_state(&setup, healthy)
            .await
            .and_then(|state| state.next_resign)
            .is_some_and(|due| due > past)
    })
    .await;
    assert_eq!(
        sign_state(&setup, broken)
            .await
            .and_then(|state| state.next_resign),
        Some(past),
        "the zone without keys is not signed"
    );
    stop.cancel();
    leader
        .await
        .expect("join")
        .expect("the signer stops cleanly");
}

#[tokio::test]
async fn a_pass_that_failed_is_done_again_at_the_next_tick() {
    let setup = setup();
    let zone = bare_zone(&setup, APEX).await;
    setup.kek.down.store(true, Ordering::SeqCst);
    let (stop, leader) = lead(&setup);
    // The change: signing turns on, and its pass cannot store the zone's new keys.
    setup
        .zones
        .update(
            &cx(),
            zone,
            ZoneChange {
                dnssec: Some(online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec)),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("policy");
    wait_until_async("the pass failed", async || {
        setup.kek.refused.load(Ordering::SeqCst) > 0
    })
    .await;
    setup.kek.down.store(false, Ordering::SeqCst);
    wait_until_async("the zone signed at a later tick", async || {
        sign_state(&setup, zone)
            .await
            .is_some_and(|state| state.signed_serial.is_some())
    })
    .await;
    check_zone(
        &zone_rows(&setup, zone).await,
        &signing_tags(&setup, zone).await,
        false,
    );
    stop.cancel();
    leader
        .await
        .expect("join")
        .expect("the signer stops cleanly");
}

#[tokio::test]
async fn a_record_set_changed_before_a_failed_pass_is_signed_over_its_new_data() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    // The signature of www now covers its old address.
    setup
        .zones
        .change_records(
            &cx(),
            zone,
            &[set("www.example.test", vec![a("192.0.2.12")])],
            false,
        )
        .await
        .expect("change");
    // The leader's first pass cannot load the keys.
    setup.kek.down.store(true, Ordering::SeqCst);
    let (stop, leader) = lead(&setup);
    wait_until_async("the pass failed", async || {
        setup.kek.refused.load(Ordering::SeqCst) > 0
    })
    .await;
    setup.kek.down.store(false, Ordering::SeqCst);
    wait_until_async("the zone signed at a later tick", async || {
        sign_state(&setup, zone)
            .await
            .is_some_and(|state| state.signed_revision.is_some())
    })
    .await;
    check_zone(
        &zone_rows(&setup, zone).await,
        &signing_tags(&setup, zone).await,
        false,
    );
    stop.cancel();
    leader
        .await
        .expect("join")
        .expect("the signer stops cleanly");
}

// ---------------------------------------------------------------------------------------
// A change of the signing policy while a rollover runs

type Hook = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// A store that runs another writer once, just before the first batch that puts a row into
/// `table`.
struct Racing {
    inner: Arc<dyn Store>,
    table: &'static str,
    hook: Mutex<Option<Hook>>,
}

impl Racing {
    fn new(inner: &Arc<dyn Store>, table: &'static str, hook: Hook) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(inner),
            table,
            hook: Mutex::new(Some(hook)),
        })
    }
}

#[async_trait::async_trait]
impl Store for Racing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let puts = batch.mutations.iter().any(|mutation| {
            matches!(mutation, tenko_store::Mutation::Put { table, .. } if table.as_str() == self.table)
        });
        let hook = if puts {
            self.hook.lock().expect("hook").take()
        } else {
            None
        };
        if let Some(hook) = hook {
            hook.await;
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

/// A job that is not final (queued on an engine over the zone service's store), to stand
/// for the rollover the signing state names.
async fn open_job(setup: &Setup) -> (tenko_jobs::JobEngine, JobId) {
    let engine = tenko_jobs::JobEngine::new(
        Arc::clone(setup.zones.store()),
        tenko_jobs::EngineConfig::default(),
    );
    let spec = tenko_jobs::testing::spec(vec![tenko_jobs::testing::manual(
        "jobs.test.task",
        None,
        None,
    )]);
    let job = engine.submit(spec, &cx()).await.expect("submit");
    (engine, job)
}

/// The publish step of a ZSK rollover of `zone` by `signer`: its handler, its parameters
/// and its context as job `job`, its writes through `store`.
fn publish_step(
    signer: &Arc<Signer>,
    zone: &Zone,
    job: JobId,
    store: Arc<dyn Store>,
) -> (Arc<dyn tenko_jobs::StepHandler>, Vec<u8>, StepContext) {
    let step = rollover::job_spec(zone, KeyRole::Zsk).steps.remove(0);
    assert_eq!(step.kind.to_string(), rollover::PUBLISH_STEP);
    let handler = rollover::step_handlers(signer)
        .into_iter()
        .find(|handler| handler.kind() == step.kind)
        .expect("handler");
    let context = StepContext {
        job,
        step: 0,
        attempt: 1,
        request: cx(),
        store,
        deadline: None,
    };
    (handler, step.params.0, context)
}

/// The publish step of a ZSK rollover of `zone` as job `job`, its writes through `store`.
fn publish(setup: &Setup, zone: &Zone, job: JobId, store: Arc<dyn Store>) -> Hook {
    let (handler, params, context) = publish_step(&setup.signer, zone, job, store);
    Box::pin(async move {
        let outcome = handler.execute(&params, &context).await;
        assert!(
            matches!(outcome, Ok(StepOutcome::Done { .. })),
            "{outcome:?}"
        );
    })
}

fn signing_off() -> ZoneChange {
    ZoneChange {
        dnssec: Some(DnssecPolicy::default()),
        ..ZoneChange::default()
    }
}

async fn state_row(setup: &Setup, zone: ZoneId) -> (SignState, Revision) {
    ZoneService::sign_state(view(setup).await.as_ref(), zone)
        .expect("read")
        .expect("state")
}

/// While the signing state names a rollover job that is not final, any change of the
/// policy is refused with `dns.dnssec.rollover_running` naming the job, and nothing is
/// written; a change of another field goes through. A job that ended, or is gone, holds
/// nothing.
#[tokio::test]
async fn a_policy_change_is_refused_while_a_rollover_runs() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    let policy = online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec);
    enable(&setup, zone, policy.clone()).await;
    let (engine, job) = open_job(&setup).await;
    publish(
        &setup,
        &zone_row(&setup, zone).await,
        job,
        Arc::clone(setup.zones.store()),
    )
    .await;
    let (state, revision) = state_row(&setup, zone).await;
    assert_eq!(state.rollover_job, Some(job));
    let before = ZoneService::zone(view(&setup).await.as_ref(), zone).expect("zone");
    let mut validity = policy.clone();
    validity.signature_validity_days += 1;
    for change in [DnssecPolicy::default(), validity] {
        let error = setup
            .zones
            .update(
                &cx(),
                zone,
                ZoneChange {
                    dnssec: Some(change),
                    ..ZoneChange::default()
                },
                None,
            )
            .await
            .expect_err("a rollover runs");
        assert!(error.is(codes::DNSSEC_ROLLOVER_RUNNING), "{error}");
        assert_eq!(error.coded().params.get("job"), Some(&job.to_string()));
        let after = ZoneService::zone(view(&setup).await.as_ref(), zone).expect("zone");
        assert_eq!(after.revision, before.revision, "the zone is unchanged");
        assert_eq!(state_row(&setup, zone).await, (state.clone(), revision));
    }
    setup
        .zones
        .update(
            &cx(),
            zone,
            ZoneChange {
                description: Some("described".to_owned()),
                dnssec: Some(policy),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("the same policy and another field");
    engine.cancel(job, &cx()).await.expect("cancel");
    assert!(
        engine.job(job).await.expect("job").state.is_terminal(),
        "a queued job is canceled at once"
    );
    setup
        .zones
        .update(&cx(), zone, signing_off(), None)
        .await
        .expect("a final job holds nothing");
}

/// A rollover job named by the signing state but gone from the jobs holds nothing.
#[tokio::test]
async fn a_rollover_job_that_is_gone_holds_nothing() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let job = JobId::generate();
    publish(
        &setup,
        &zone_row(&setup, zone).await,
        job,
        Arc::clone(setup.zones.store()),
    )
    .await;
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, Some(job));
    setup
        .zones
        .update(&cx(), zone, signing_off(), None)
        .await
        .expect("a job that is gone holds nothing");
}

/// The rollover takes the zone between a policy change's read and its write: the change is
/// stale, plans again on the new state and is refused; the rollover keeps the zone.
#[tokio::test]
async fn a_rollover_that_starts_during_a_policy_change_refuses_the_change() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let (_engine, job) = open_job(&setup).await;
    let hook = publish(
        &setup,
        &zone_row(&setup, zone).await,
        job,
        Arc::clone(setup.zones.store()),
    );
    let racing = Racing::new(setup.zones.store(), "dns.zones", hook);
    let changing =
        ZoneService::with_direct_jobs(racing as Arc<dyn Store>, None, ZoneConfig::default());
    let error = changing
        .update(&cx(), zone, signing_off(), None)
        .await
        .expect_err("planned again and refused");
    assert!(error.is(codes::DNSSEC_ROLLOVER_RUNNING), "{error}");
    assert_eq!(zone_row(&setup, zone).await.dnssec.mode, DnssecMode::Online);
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, Some(job));
}

/// The other order: the policy change lands between the rollover's read and its write. The
/// rollover's write is stale, it reads again, finds the zone no longer signed online and
/// is refused with `dns.dnssec.not_online`; the zone is not taken and no key is published.
#[tokio::test]
async fn a_policy_change_during_a_rollovers_start_refuses_the_rollover() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let (_engine, job) = open_job(&setup).await;
    let zones = Arc::clone(&setup.zones);
    let change: Hook = Box::pin(async move {
        zones
            .update(&cx(), zone, signing_off(), None)
            .await
            .expect("the change lands first");
    });
    let racing = Racing::new(setup.zones.store(), "dns.sign_state", change);
    let (handler, params, context) =
        publish_step(&setup.signer, &zone_row(&setup, zone).await, job, racing);
    let error = handler
        .execute(&params, &context)
        .await
        .expect_err("not online");
    match error {
        StepError::Coded(coded) => assert_eq!(coded.code, codes::DNSSEC_NOT_ONLINE),
        other => panic!("{other:?}"),
    }
    assert_eq!(zone_row(&setup, zone).await.dnssec.mode, DnssecMode::Off);
    let (state, _) = state_row(&setup, zone).await;
    assert_eq!(state.rollover_job, None);
    assert!(
        state
            .keys
            .iter()
            .all(|key| key.state != KeyState::Published),
        "{state:?}"
    );
}

/// A zone service over the setup's store whose rollovers wait in the queue of an engine that
/// runs a job only when the test drives it, through `store`; and the engine.
fn queued_rollovers(
    setup: &Setup,
    store: Arc<dyn Store>,
) -> (Arc<ZoneService>, tenko_jobs::JobEngine) {
    let mut engine =
        tenko_jobs::JobEngine::new(Arc::clone(&store), tenko_jobs::EngineConfig::default());
    for handler in rollover::step_handlers(&setup.signer) {
        engine.register(handler);
    }
    let zones = ZoneService::new(
        store,
        Arc::new(engine.clone()) as Arc<dyn ZoneJobs>,
        Some(Arc::clone(&setup.vault) as Arc<dyn tenko_vault::Vault>),
        Arc::new(ImportStaging::default()),
        ZoneConfig::default(),
    );
    (zones, engine)
}

/// Starts a rollover of `role`; a drive leaves a KSK rollover waiting for the parent.
async fn start(zones: &ZoneService, zone: ZoneId, role: KeyRole) -> JobId {
    zones
        .start_rollover(&cx(), zone, role, |zone, _| rollover::job_spec(zone, role))
        .await
        .expect("started")
}

/// The error the publish step of `job` failed with.
fn publish_error(job: &Job) -> tenko_core::CodedError {
    match &job.steps[0].state {
        tenko_jobs::StepState::Failed { error } => error.clone(),
        other => panic!("the publish step did not fail: {other:?}"),
    }
}

fn published(state: &SignState) -> usize {
    state
        .keys
        .iter()
        .filter(|key| key.state == KeyState::Published)
        .count()
}

/// Clears the job's name from the zone's signing state, leaving its keys.
async fn forget_name(setup: &Setup, zone: ZoneId) {
    let (mut state, revision) = state_row(setup, zone).await;
    state.rollover_job = None;
    let mut batch = WriteBatch::new(
        tenko_core::Principal::system(SystemComponent::Dns),
        Timestamp::now(),
    );
    batch.expect_typed(&SIGN_STATE, &zone, Some(revision));
    batch.put_typed(&SIGN_STATE, &zone, &state).expect("encode");
    setup.zones.store().propose(batch).await.expect("commit");
}

/// A rollover canceled while it waits in the queue never named itself in the signing state:
/// the next rollover starts and takes the zone at its publish step.
#[tokio::test]
async fn a_rollover_canceled_in_the_queue_leaves_the_zone_free() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let (queued, engine) = queued_rollovers(&setup, Arc::clone(setup.zones.store()));
    let first = start(&queued, zone, KeyRole::Ksk).await;
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, None);
    engine.cancel(first, &cx()).await.expect("cancel");
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, None);
    let again = start(&queued, zone, KeyRole::Ksk).await;
    let ran = engine.drive_once(again).await.expect("drive");
    assert!(
        matches!(ran.steps[0].state, tenko_jobs::StepState::Done),
        "{ran:?}"
    );
    let (state, _) = state_row(&setup, zone).await;
    assert_eq!(state.rollover_job, Some(again));
    assert_eq!(published(&state), 1, "{state:?}");
}

/// A policy change that meets a rollover still in the queue goes through; the rollover ends
/// at its publish step with `dns.zone.invalid`, saying to start a new one, and publishes
/// nothing.
#[tokio::test]
async fn a_policy_change_before_a_rollovers_publish_step_ends_the_rollover() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    let mut policy = online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec);
    enable(&setup, zone, policy.clone()).await;
    let (queued, engine) = queued_rollovers(&setup, Arc::clone(setup.zones.store()));
    let mut validity = policy.clone();
    validity.signature_validity_days += 1;
    let mut denial = validity.clone();
    denial.denial = nsec3();
    let mut csk = denial.clone();
    csk.csk = true;
    for change in [validity, denial, csk] {
        let job = start(&queued, zone, KeyRole::Zsk).await;
        setup
            .zones
            .update(
                &cx(),
                zone,
                ZoneChange {
                    dnssec: Some(change.clone()),
                    ..ZoneChange::default()
                },
                None,
            )
            .await
            .expect("a queued rollover holds nothing");
        let ended = engine.drive_once(job).await.expect("drive");
        assert!(ended.state.is_terminal(), "{ended:?}");
        let error = publish_error(&ended);
        assert_eq!(error.code, codes::ZONE_INVALID, "{error:?}");
        assert!(error.detail.contains("start a new rollover"), "{error:?}");
        assert_eq!(zone_row(&setup, zone).await.dnssec, change);
        let (state, _) = state_row(&setup, zone).await;
        assert_eq!(state.rollover_job, None);
        assert_eq!(published(&state), 0, "{state:?}");
        policy = change;
    }
    assert!(policy.csk);
}

/// Signing turned off before a queued rollover's publish step ends it with
/// `dns.dnssec.not_online`.
#[tokio::test]
async fn signing_turned_off_before_a_rollovers_publish_step_ends_the_rollover() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let (queued, engine) = queued_rollovers(&setup, Arc::clone(setup.zones.store()));
    let job = start(&queued, zone, KeyRole::Zsk).await;
    setup
        .zones
        .update(&cx(), zone, signing_off(), None)
        .await
        .expect("a queued rollover holds nothing");
    let ended = engine.drive_once(job).await.expect("drive");
    assert_eq!(publish_error(&ended).code, codes::DNSSEC_NOT_ONLINE);
}

/// Two rollovers started at once are both queued; the first to reach its publish step takes
/// the zone, the other ends there with `dns.dnssec.rollover_running` naming the first and
/// publishes nothing: one new key in all.
#[tokio::test]
async fn of_two_rollovers_started_at_once_one_publishes() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let (queued, engine) = queued_rollovers(&setup, Arc::clone(setup.zones.store()));
    let (first, second) = tokio::join!(
        start(&queued, zone, KeyRole::Ksk),
        start(&queued, zone, KeyRole::Ksk)
    );
    let ran = engine.drive_once(first).await.expect("drive");
    assert!(!ran.state.is_terminal(), "{ran:?}");
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, Some(first));
    let ended = engine.drive_once(second).await.expect("drive");
    let error = publish_error(&ended);
    assert_eq!(error.code, codes::DNSSEC_ROLLOVER_RUNNING, "{error:?}");
    assert_eq!(error.params.get("job"), Some(&first.to_string()));
    let (state, _) = state_row(&setup, zone).await;
    assert_eq!(state.rollover_job, Some(first));
    assert_eq!(published(&state), 1, "{state:?}");
}

/// A rollover job of an older version carries no policy: its publish step compares none and
/// takes the zone as before. An older version reads the parameters of a newer job and
/// ignores the policy.
#[tokio::test]
async fn a_rollover_of_an_older_version_publishes_without_a_policy() {
    #[derive(serde::Deserialize)]
    struct Older {
        zone: ZoneId,
        phase: rollover::Phase,
    }
    let setup = setup();
    let zone = new_zone(&setup).await;
    enable(
        &setup,
        zone,
        online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec),
    )
    .await;
    let mut spec = rollover::job_spec(&zone_row(&setup, zone).await, KeyRole::Ksk);
    let newer: Older = tenko_core::codec::from_cbor(&spec.steps[0].params.0).expect("decode");
    assert_eq!((newer.zone, newer.phase), (zone, rollover::Phase::Publish));
    for step in &mut spec.steps {
        let mut params: rollover::Params =
            tenko_core::codec::from_cbor(&step.params.0).expect("decode");
        assert!(params.policy.is_some());
        params.policy = None;
        step.params = HexBytes(
            tenko_core::codec::to_cbor(&params)
                .expect("encode")
                .to_vec(),
        );
    }
    let (_, engine) = queued_rollovers(&setup, Arc::clone(setup.zones.store()));
    let job = engine.submit(spec, &cx()).await.expect("submit");
    let mut validity = zone_row(&setup, zone).await.dnssec;
    validity.signature_validity_days += 1;
    setup
        .zones
        .update(
            &cx(),
            zone,
            ZoneChange {
                dnssec: Some(validity),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("changed");
    let ran = engine.drive_once(job).await.expect("drive");
    assert!(
        matches!(ran.steps[0].state, tenko_jobs::StepState::Done),
        "{ran:?}"
    );
    assert_eq!(state_row(&setup, zone).await.0.rollover_job, Some(job));
}

/// When the ZSK of a zone with `zsk_rollover_days` of one is due.
async fn due_zsk(setup: &Setup, zone: ZoneId) -> Timestamp {
    let (state, _) = state_row(setup, zone).await;
    let key = state
        .keys
        .iter()
        .find(|key| key.role == KeyRole::Zsk && key.state == KeyState::Active)
        .expect("zsk");
    let activated = key.activated.expect("activated");
    activated
        .checked_add(Duration::from_secs(2 * 86_400))
        .expect("time")
}

/// A rollover whose undo failed ends with its name and its published key in the signing
/// state. Neither a person nor the schedule starts another rollover, nor does another
/// rollover's publish step take the zone: the key never becomes active and the state is
/// unchanged. The refusal says that the named job has ended and left its key behind.
/// Without the name, the publish step still takes no key it did not publish.
#[tokio::test]
async fn a_rollover_whose_undo_failed_refuses_every_new_rollover() {
    let setup = setup();
    let zone = new_zone(&setup).await;
    let mut policy = online(DnssecAlgorithm::EcdsaP256Sha256, Denial::Nsec);
    policy.zsk_rollover_days = Some(1);
    enable(&setup, zone, policy).await;
    let now = due_zsk(&setup, zone).await;
    let (engine, failed) = open_job(&setup).await;
    engine.cancel(failed, &cx()).await.expect("the job ends");
    publish(
        &setup,
        &zone_row(&setup, zone).await,
        failed,
        Arc::clone(setup.zones.store()),
    )
    .await;
    // The undo, by a signer without a vault, fails.
    let zones =
        ZoneService::with_direct_jobs(Arc::clone(setup.zones.store()), None, ZoneConfig::default());
    let signer = Signer::new(
        zones,
        Arc::clone(&setup.vault) as _,
        SignerConfig::default(),
    );
    let store = Arc::clone(setup.zones.store());
    let (handler, params, context) =
        publish_step(&signer, &zone_row(&setup, zone).await, failed, store);
    let undo = handler.compensate(&params, None, &context).await;
    assert!(
        matches!(&undo, Err(StepError::InvalidParams(text)) if text == "the vault does not run"),
        "{undo:?}"
    );
    let (state, revision) = state_row(&setup, zone).await;
    assert_eq!(state.rollover_job, Some(failed));
    assert_eq!(published(&state), 1, "{state:?}");
    let error = setup
        .zones
        .start_rollover(&cx(), zone, KeyRole::Zsk, |zone, _| {
            rollover::job_spec(zone, KeyRole::Zsk)
        })
        .await
        .expect_err("the zone names a rollover");
    assert!(error.is(codes::DNSSEC_ROLLOVER_RUNNING), "{error}");
    let refused = error.coded();
    assert_eq!(refused.params.get("job"), Some(&failed.to_string()));
    assert!(
        refused.detail.contains("has ended and left its key behind"),
        "{error}"
    );
    assert!(
        !refused.detail.contains("wait") && !refused.detail.contains("cancel"),
        "{error}"
    );
    rollover::schedule(&setup.signer, &zone_row(&setup, zone).await, &state, now).await;
    let other = rollover_step(
        &setup,
        zone,
        JobId::generate(),
        rollover::PUBLISH_STEP,
        false,
    )
    .await
    .expect_err("the zone names another job");
    match other {
        StepError::Coded(coded) => assert_eq!(coded.code, codes::DNSSEC_ROLLOVER_RUNNING),
        other => panic!("{other:?}"),
    }
    assert_eq!(state_row(&setup, zone).await, (state, revision));
    // A published key that no rollover names is no rerun: refused, nothing written.
    forget_name(&setup, zone).await;
    let before = state_row(&setup, zone).await;
    for job in [failed, JobId::generate()] {
        let refused = rollover_step(&setup, zone, job, rollover::PUBLISH_STEP, false).await;
        assert!(
            matches!(refused, Err(StepError::InvalidParams(_))),
            "{refused:?}"
        );
    }
    assert_eq!(state_row(&setup, zone).await, before);
}
