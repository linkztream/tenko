//! The cost of an honest validation, by cause. For each case: the walk's sub-queries (the
//! unit of `MAX_FETCHES`), what each DS answer said (a DS set, an insecure delegation, no
//! cut), the DNSKEY questions, the signature verifications, the NSEC3 hashes and the queries
//! to authorities (the unit of the client query's quota); cold, warm (the same answer again
//! over the key table) and for a sibling name in the same zone; each with the parents'
//! denials as NSEC, as NSEC3 (iterations 0, no salt) and as NSEC3 with opt-out.
//!
//! The cost past the cap is measured, not computed: the walk is resumed over the key table
//! its earlier runs filled (with the verification cap lifted), and the distinct sub-queries
//! of all runs are its cost without the cap. The counts printed are today's walk; the
//! assertions hold only the verdicts, and the verifications derived from the answers
//! against those the validator reports.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

use tenko_core::{
    dns::{DnsName, DnssecAlgorithm, KeyRole, RecordData, Rtype, SecurityState, TextBytes},
    serde_util::HexBytes,
};

use super::{
    Harness, Keys, LabKeys, ROOT, Window, apex, cname, glue, harness_over, harness_with, lab_ip,
    name, ns, sign, soa, wire_of,
};
use crate::{
    dnssec::{
        canonical::{RrsigHead, rrsig_labels, signed_data},
        chain::{HASH_LEN, hashed_owner, nsec3_hash},
    },
    infra::servers::FAILURES_BEFORE_BACKOFF,
    recurse::{
        Outcome, Question,
        message::{
            self,
            types::{self, A, DS},
        },
    },
    recursion::{
        BogusReason, ChainContext, KeyFetch, MemAuthority, MemZone, Quirks, Validation,
        ValidationCaps, Validator, WorkBudget,
        validator::{FetchError, Fetched, Limit},
    },
    validate::{
        EngineFetch,
        chain::MAX_FETCHES,
        nsec::{self, CutProof, Nsec},
        nsec3::{Chain, Nsec3},
        rrset::{Budget, group},
    },
};

/// How the parents deny a DS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denial {
    Nsec,
    /// NSEC3, iterations 0, no salt (RFC 9276).
    Nsec3,
    /// The same with opt-out: no record for an unsigned delegation, nor for an empty
    /// non-terminal only above such (RFC 5155 section 7.1).
    OptOut,
}

/// What a DS answer said, judged as the walk judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Ds,
    Insecure,
    NotACut,
    Other,
}

fn hash_of(name: &DnsName) -> [u8; HASH_LEN] {
    nsec3_hash(&name.to_wire().to_ascii_lowercase(), &[], 0)
}

/// The RRSIG over `data`, the one record at `owner`, by the ZSK of the zone at `apex`.
fn signature(keys: &Keys, apex: &DnsName, owner: &DnsName, data: &RecordData) -> RecordData {
    let window = Window::valid();
    let head = RrsigHead {
        type_covered: data.rtype(),
        algorithm: keys.algorithm.number(),
        labels: rrsig_labels(owner),
        original_ttl: 300,
        expiration: window.expiration,
        inception: window.inception,
        key_tag: keys.tag(KeyRole::Zsk),
        signer: apex,
    };
    let rdata = wire_of(data);
    let signed = signed_data(&head, owner, data.rtype(), [rdata.as_slice()]);
    let signature = keys.zsk.sign(&signed).expect("sign");
    RecordData::from_wire(Rtype::RRSIG, &head.with_signature(&signature)).expect("rrsig")
}

fn push_record(out: &mut Vec<u8>, owner: &DnsName, data: &RecordData) {
    owner.write_wire(out);
    out.extend_from_slice(&data.rtype().0.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    let rdata = wire_of(data);
    out.extend_from_slice(&u16::try_from(rdata.len()).expect("rdata").to_be_bytes());
    out.extend_from_slice(&rdata);
}

/// The NSEC3 chain of one signed zone, by hash: the hash, the hashed owner, the record and
/// its signature.
struct Nsec3Zone {
    apex: DnsName,
    records: Vec<([u8; HASH_LEN], DnsName, RecordData, RecordData)>,
}

impl Nsec3Zone {
    /// The chain of `zone` (not signed yet) as a signer builds it (RFC 5155 section 7.1):
    /// a record per owner and per empty non-terminal, none below a cut; with `opt_out`,
    /// none for an unsigned delegation nor for an empty non-terminal only above one.
    fn new(zone: &MemZone, keys: &Keys, opt_out: bool) -> Self {
        let apex = zone.apex.clone();
        let has = |owner: &DnsName, rtype: Rtype| {
            zone.records
                .iter()
                .any(|(name, _, data)| name == owner && data.rtype() == rtype)
        };
        let cuts: Vec<DnsName> = zone
            .records
            .iter()
            .filter(|(owner, _, data)| *owner != apex && data.rtype() == Rtype::NS)
            .map(|(owner, _, _)| owner.clone())
            .collect();
        let unsigned_cut = |owner: &DnsName| cuts.contains(owner) && !has(owner, Rtype::DS);
        let mut owners: Vec<DnsName> = Vec::new();
        for (owner, _, _) in &zone.records {
            let below_cut = cuts
                .iter()
                .any(|cut| owner != cut && owner.is_subdomain_of(cut));
            if below_cut || owners.contains(owner) || (opt_out && unsigned_cut(owner)) {
                continue;
            }
            owners.push(owner.clone());
        }
        let mut all = owners.clone();
        for owner in &owners {
            let mut up = owner.parent();
            while let Some(between) = up {
                if between == apex || !between.is_subdomain_of(&apex) {
                    break;
                }
                if !all.contains(&between) {
                    all.push(between.clone());
                }
                up = between.parent();
            }
        }
        let mut hashed: Vec<([u8; HASH_LEN], Vec<Rtype>)> = all
            .iter()
            .map(|owner| {
                let at_cut = cuts.contains(owner);
                let mut types: Vec<Rtype> = zone
                    .records
                    .iter()
                    .filter(|(name, _, data)| {
                        name == owner && (!at_cut || matches!(data.rtype(), Rtype::NS | Rtype::DS))
                    })
                    .map(|(_, _, data)| data.rtype())
                    .collect();
                if *owner == apex {
                    types.push(Rtype::DNSKEY);
                }
                if !types.is_empty() && !unsigned_cut(owner) {
                    types.push(Rtype::RRSIG);
                }
                types.sort_unstable();
                types.dedup();
                (hash_of(owner), types)
            })
            .collect();
        hashed.sort_by_key(|record| record.0);
        let records = (0..hashed.len())
            .map(|index| {
                let (hash, types) = &hashed[index];
                let next = hashed[(index + 1) % hashed.len()].0;
                let owner = hashed_owner(hash, &apex);
                let data = RecordData::Nsec3 {
                    hash_algorithm: 1,
                    flags: u8::from(opt_out),
                    iterations: 0,
                    salt: HexBytes(Vec::new()),
                    next_hashed: HexBytes(next.to_vec()),
                    types: types.clone(),
                };
                let sig = signature(keys, &apex, &owner, &data);
                (*hash, owner, data, sig)
            })
            .collect();
        Self { apex, records }
    }

    fn matching(&self, hash: &[u8; HASH_LEN]) -> Option<usize> {
        self.records.iter().position(|record| record.0 == *hash)
    }

    fn covering(&self, hash: &[u8; HASH_LEN]) -> Option<usize> {
        let count = self.records.len();
        (0..count).find(|&index| {
            let (own, next) = (self.records[index].0, self.records[(index + 1) % count].0);
            if next > own {
                *hash > own && *hash < next
            } else {
                *hash > own || *hash < next
            }
        })
    }

    /// The parent's answer to DS at `child` as an authoritative server gives it (RFC 5155
    /// sections 7.2.3 and 7.2.4): the record matching the name, else the closest
    /// encloser's record and the one covering the next closer name. The id and the RCODE
    /// are those of `original`.
    fn denial(&self, original: &[u8], child: &DnsName) -> Vec<u8> {
        let mut proof = Vec::new();
        if let Some(index) = self.matching(&hash_of(child)) {
            proof.push(index);
        } else {
            let mut below = child.clone();
            let mut up = child.parent();
            while let Some(candidate) = up {
                if let Some(index) = self.matching(&hash_of(&candidate)) {
                    proof.push(index);
                    proof.extend(self.covering(&hash_of(&below)));
                    break;
                }
                if candidate == self.apex {
                    break;
                }
                below = candidate.clone();
                up = candidate.parent();
            }
        }
        proof.dedup();
        let mut out = original[..2].to_vec();
        out.extend_from_slice(&[0x84, original[3] & 0x0f]);
        for count in [1, 0, 2 * proof.len(), 0] {
            out.extend_from_slice(&u16::try_from(count).expect("count").to_be_bytes());
        }
        child.write_wire(&mut out);
        out.extend_from_slice(&DS.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for index in proof {
            let (_, owner, data, sig) = &self.records[index];
            push_record(&mut out, owner, data);
            push_record(&mut out, owner, sig);
        }
        out
    }
}

/// One case: the zones from the root down, the data, the question and a sibling name.
struct Spec {
    what: String,
    /// Apexes below the root, top down; `true` when signed (with its DS in the parent).
    zones: Vec<(String, bool)>,
    /// Each record goes to the deepest zone that holds its owner.
    data: Vec<(String, RecordData)>,
    qname: String,
    qtype: u16,
    sibling: String,
    state: SecurityState,
}

/// The servers of a case: the root at .10, zone `i` at .(11 + i), and with two servers
/// per zone a silent one at .(111 + i).
struct Lab {
    root_keys: LabKeys,
    servers: Vec<(IpAddr, MemZone)>,
    silent: Vec<IpAddr>,
    /// The root first.
    apexes: Vec<DnsName>,
    nsec3: Vec<Nsec3Zone>,
}

impl Lab {
    fn new(spec: &Spec, denial: Denial, two_servers: bool) -> Self {
        let root_keys = LabKeys::new();
        let keys: Vec<Keys> = spec
            .zones
            .iter()
            .map(|_| Keys::new(DnssecAlgorithm::EcdsaP256Sha256))
            .collect();
        let mut root = MemZone::new(DnsName::root())
            .record(DnsName::root(), 86_400, soa(""))
            .record(DnsName::root(), 86_400, ns("a.root.test"))
            .record(name("a.root.test"), 86_400, glue(ROOT));
        let mut zones: Vec<MemZone> = Vec::new();
        let mut silent = Vec::new();
        for (index, (apex_name, signed)) in spec.zones.iter().enumerate() {
            let last = u8::try_from(11 + index).expect("address");
            let mut hosts = vec![(format!("ns.{apex_name}"), last)];
            if two_servers {
                hosts.push((format!("ns2.{apex_name}"), last + 100));
                silent.push(lab_ip(last + 100));
            }
            let up = (0..index)
                .rev()
                .find(|&up| name(apex_name).is_subdomain_of(&name(&spec.zones[up].0)));
            let parent = match up {
                Some(up) => &mut zones[up],
                None => &mut root,
            };
            for (host, address) in &hosts {
                parent.records.push((name(apex_name), 3600, ns(host)));
                parent.records.push((name(host), 3600, glue(*address)));
            }
            if *signed {
                parent
                    .records
                    .push((name(apex_name), 3600, keys[index].ds(&name(apex_name))));
            }
            let mut zone = apex(apex_name, &hosts[0].0);
            for (host, address) in &hosts {
                if *host != hosts[0].0 {
                    zone.records.push((name(apex_name), 3600, ns(host)));
                }
                zone.records.push((name(host), 3600, glue(*address)));
            }
            zones.push(zone);
        }
        for (owner, data) in &spec.data {
            let owner = name(owner);
            let index = (0..zones.len())
                .rev()
                .find(|&index| owner.is_subdomain_of(&zones[index].apex))
                .expect("a zone holds the data");
            zones[index].records.push((owner, 300, data.clone()));
        }
        let mut nsec3 = Vec::new();
        if denial != Denial::Nsec {
            let opt_out = denial == Denial::OptOut;
            nsec3.push(Nsec3Zone::new(&root, &root_keys.root, opt_out));
            for (index, zone) in zones.iter().enumerate() {
                if spec.zones[index].1 {
                    nsec3.push(Nsec3Zone::new(zone, &keys[index], opt_out));
                }
            }
        }
        let mut servers = vec![(lab_ip(ROOT), sign(root, &root_keys.root, Window::valid()))];
        for (index, zone) in zones.into_iter().enumerate() {
            let zone = if spec.zones[index].1 {
                sign(zone, &keys[index], Window::valid())
            } else {
                zone
            };
            servers.push((lab_ip(u8::try_from(11 + index).expect("address")), zone));
        }
        let mut apexes = vec![DnsName::root()];
        apexes.extend(spec.zones.iter().map(|(apex, _)| name(apex)));
        Self {
            root_keys,
            servers,
            silent,
            apexes,
            nsec3,
        }
    }

    /// The engine's budget. The deepest chain takes 30 of the 32 queries when every server
    /// answers. One choice in 16 goes to a random server outside its back-off whose attempt
    /// fits the clock, a silent one included, failed or not, until its third failure backs
    /// it off for longer than this walk in memory takes: the resolution gets three queries
    /// per silent server on top, or the deepest chain fails at random.
    fn budget(&self) -> WorkBudget {
        let explored = self.silent.len() * usize::try_from(FAILURES_BEFORE_BACKOFF).expect("small");
        WorkBudget {
            queries: WorkBudget::DEFAULT.queries + u16::try_from(explored).expect("few"),
            ..WorkBudget::DEFAULT
        }
    }

    fn authority(&self) -> MemAuthority {
        let mut authority = MemAuthority::new();
        for (address, zone) in &self.servers {
            authority = authority.serve(*address, zone.clone());
        }
        for address in &self.silent {
            authority = authority.quirks(
                *address,
                Quirks {
                    silent: true,
                    ..Quirks::default()
                },
            );
        }
        authority
    }

    /// What the parent's answer to DS at `child` says, judged as the walk judges it, and
    /// the verifications and NSEC3 hashes that took; under NSEC3 the answer is first
    /// replaced by the parent's NSEC3 denial.
    fn answer_ds(&self, child: &DnsName, answer: &mut Vec<u8>) -> (Said, u32, u32) {
        let wire = child.to_wire().to_ascii_lowercase();
        let Some(parsed) = message::parse(answer) else {
            return (Said::Other, 0, 0);
        };
        if parsed
            .answer
            .iter()
            .any(|rr| rr.rtype == DS && rr.owner == wire)
        {
            return (Said::Ds, 1, 0);
        }
        let parent = self
            .apexes
            .iter()
            .filter(|apex| *apex != child && child.is_subdomain_of(apex))
            .max_by_key(|apex| apex.label_count())
            .cloned()
            .unwrap_or_else(DnsName::root);
        let parsed = match self.nsec3.iter().find(|zone| zone.apex == parent) {
            Some(zone) => {
                let denial = zone.denial(answer, child);
                *answer = denial;
                message::parse(answer).expect("the denial parses")
            }
            None => parsed,
        };
        let parent = parent.to_wire();
        let (mut plain, mut hashed, mut verifications) = (Vec::new(), Vec::new(), 0);
        let sets = group(&parsed.authority);
        for set in &sets {
            let signed = set
                .sigs
                .iter()
                .any(|sig| sig.signer.eq_ignore_ascii_case(&parent));
            if !signed || (set.rtype != types::NSEC && set.rtype != types::NSEC3) {
                continue;
            }
            verifications += 1;
            for data in &set.records {
                if set.rtype == types::NSEC {
                    plain.extend(Nsec::parse(set.owner, data));
                } else {
                    hashed.extend(Nsec3::parse(set.owner, data, &parent));
                }
            }
        }
        let mut budget = Budget::default();
        let proof = if plain.is_empty() {
            Chain::new(&hashed, &parent).and_then(|chain| {
                chain
                    .delegation(&wire, &ValidationCaps::DEFAULT, &mut budget)
                    .ok()
                    .flatten()
            })
        } else {
            nsec::delegation(&plain, &wire, &parent)
        };
        let said = match proof {
            Some(CutProof::Insecure) => Said::Insecure,
            Some(CutProof::NotACut) => Said::NotACut,
            _ => Said::Other,
        };
        // The closest encloser search starts its step at zero (`Chain::step`): the hash of
        // the name that found no match before it is counted here.
        let unmatched =
            !hashed.is_empty() && !hashed.iter().any(|record| record.matches(&hash_of(child)));
        (said, verifications, budget.hashes + u32::from(unmatched))
    }
}

/// What the walk asked, each question once, in the order asked.
#[derive(Debug, Default)]
struct Tally {
    asked: Vec<(Vec<u8>, u16)>,
    ds: Vec<Said>,
    dnskey: u32,
    verifications: u32,
    hashes: u32,
}

/// A [`KeyFetch`] that counts the sub-queries it passes on and tallies what they said.
struct Counting<'a> {
    inner: &'a dyn KeyFetch,
    lab: &'a Lab,
    fetches: AtomicU32,
    tally: Mutex<Tally>,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a dyn KeyFetch, lab: &'a Lab) -> Self {
        Self {
            inner,
            lab,
            fetches: AtomicU32::new(0),
            tally: Mutex::default(),
        }
    }

    fn fetches(&self) -> u32 {
        self.fetches.load(Ordering::Relaxed)
    }

    fn tally(&self) -> MutexGuard<'_, Tally> {
        self.tally.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait::async_trait]
impl KeyFetch for Counting<'_> {
    async fn fetch(&self, name: &DnsName, rtype: Rtype) -> Result<Fetched, FetchError> {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let mut fetched = self.inner.fetch(name, rtype).await?;
        let (said, verifications, hashes) = if rtype.0 == DS {
            self.lab.answer_ds(name, &mut fetched.message)
        } else {
            (Said::Other, 1, 0)
        };
        let mut tally = self.tally();
        let key = (name.to_wire(), rtype.0);
        // A resumed walk asks again what the run before could not finish.
        if !tally.asked.contains(&key) {
            tally.asked.push(key);
            tally.verifications += verifications;
            tally.hashes += hashes;
            if rtype.0 == DS {
                tally.ds.push(said);
            } else {
                tally.dnskey += 1;
            }
        }
        Ok(fetched)
    }
}

/// The answer to `qname` and the queries its resolution sent.
async fn resolve(harness: &Harness, qname: &str, qtype: u16) -> (Vec<u8>, u16) {
    let wire = name(qname).to_wire();
    let resolved = harness
        .engine
        .resolve(Question {
            qname: &wire,
            qtype,
            qclass: 1,
            view: None,
        })
        .await;
    assert!(
        matches!(resolved.outcome, Outcome::Answered),
        "{qname}: {:?}",
        resolved.outcome
    );
    (resolved.message.clone(), resolved.subqueries)
}

async fn judge(
    harness: &Harness,
    fetch: &dyn KeyFetch,
    answer: &[u8],
    qname: &str,
    qtype: u16,
    caps: ValidationCaps,
) -> Validation {
    let qname = name(qname);
    let root = DnsName::root();
    let ctx = ChainContext {
        qname: &qname,
        qtype,
        zone: &root,
        cd: false,
        anchors: &harness.anchors,
        infra: harness.infra.as_ref(),
        fetch,
        now: std::time::SystemTime::now(),
        caps,
    };
    harness.validator.validate(answer, &ctx).await
}

/// The signed RRsets of an answer: what the validator verifies besides the walk.
fn signed_sets(answer: &[u8]) -> u32 {
    let parsed = message::parse(answer).expect("parses");
    let sets = group(&parsed.answer);
    u32::try_from(sets.iter().filter(|set| !set.sigs.is_empty()).count()).expect("count")
}

/// The DS questions the walk would ask if it used a verified NSEC record again for every
/// label it covers (RFC 8198 section 5.1): a run of labels that are no cut costs one
/// question, the covering record's next name lying at or below the run's last label in
/// these single-branch labs. NSEC3 skips nothing: each empty non-terminal has a record of
/// its own (RFC 5155 section 7.1) that only its own hash finds.
fn with_reuse(ds: &[Said], denial: Denial) -> usize {
    if denial != Denial::Nsec {
        return ds.len();
    }
    ds.iter()
        .enumerate()
        .filter(|&(index, said)| {
            *said != Said::NotACut || index == 0 || ds[index - 1] != Said::NotACut
        })
        .count()
}

/// Measures `spec` under `denial` and prints one line.
async fn cost(spec: &Spec, denial: Denial, two_servers: bool) {
    let lab = Lab::new(spec, denial, two_servers);
    let (qname, qtype) = (spec.qname.as_str(), spec.qtype);
    // Cold, under today's caps.
    let today = harness_with(lab.authority(), &lab.root_keys, lab.budget()).await;
    let (answer, _) = resolve(&today, qname, qtype).await;
    let engine_fetch = EngineFetch::new(Arc::clone(&today.engine));
    let counting = Counting::new(&engine_fetch, &lab);
    let cold = judge(
        &today,
        &counting,
        &answer,
        qname,
        qtype,
        ValidationCaps::DEFAULT,
    )
    .await;
    let capped = counting.fetches();
    let stopped = match (cold.state, cold.reason) {
        (SecurityState::Bogus, Some(BogusReason::Limit(Limit::FetchCap))) => {
            assert!(capped >= MAX_FETCHES, "{}: {capped} fetches", spec.what);
            "fetches"
        }
        (SecurityState::Bogus, Some(BogusReason::Limit(Limit::Checks))) => "verifications",
        (SecurityState::Bogus, Some(BogusReason::Cap)) => "hashes",
        _ => "-",
    };
    // Without the caps: the walk resumed over the key table until it finishes.
    let free = harness_with(lab.authority(), &lab.root_keys, lab.budget()).await;
    let (answer, resolution) = resolve(&free, qname, qtype).await;
    let engine_fetch = EngineFetch::new(Arc::clone(&free.engine));
    let counting = Counting::new(&engine_fetch, &lab);
    let lifted = ValidationCaps {
        per_query: u32::MAX,
        ..ValidationCaps::DEFAULT
    };
    let mut runs = 0;
    let whole = loop {
        runs += 1;
        let validation = judge(&free, &counting, &answer, qname, qtype, lifted).await;
        // A run the cap on sub-queries cuts short fails closed; the next one resumes over
        // what the key table learned.
        if validation.reason != Some(BogusReason::Limit(Limit::FetchCap)) || runs == 16 {
            break validation;
        }
    };
    assert_eq!(whole.state, spec.state, "{} under {denial:?}", spec.what);
    let walk_queries = engine_fetch.subqueries();
    let (asked, ds, dnskey, verifications, hashes) = {
        let tally = counting.tally();
        (
            tally.asked.len(),
            tally.ds.clone(),
            tally.dnskey,
            tally.verifications + signed_sets(&answer),
            tally.hashes,
        )
    };
    if runs == 1 {
        assert_eq!(
            verifications, whole.verifications,
            "{} under {denial:?}: the verifications derived from the answers",
            spec.what
        );
    }
    // Warm: the same answer again over the key table; then a sibling name.
    let engine_fetch = EngineFetch::new(Arc::clone(&free.engine));
    let warm = Counting::new(&engine_fetch, &lab);
    judge(&free, &warm, &answer, qname, qtype, ValidationCaps::DEFAULT).await;
    let (sibling_answer, _) = resolve(&free, &spec.sibling, qtype).await;
    let sibling = Counting::new(&engine_fetch, &lab);
    let sibling_state = judge(
        &free,
        &sibling,
        &sibling_answer,
        &spec.sibling,
        qtype,
        ValidationCaps::DEFAULT,
    )
    .await
    .state;
    let count = |said: Said| ds.iter().filter(|other| **other == said).count();
    println!(
        "COST|{}|{denial:?}|servers {}|delegations {}|ds {}|insecure {}|not-a-cut {}|other {}|\
         dnskey {dnskey}|total {asked}|today {capped} {:?} by {stopped} ({} verifications)|\
         warm {}|sibling {} {sibling_state:?}|verifications {verifications} (validator {} in \
         {runs} runs)|hashes {hashes}|with reuse {}|queries {resolution} + {walk_queries}",
        spec.what,
        if two_servers { "2, one silent" } else { "1" },
        count(Said::Ds) + count(Said::Insecure),
        count(Said::Ds),
        count(Said::Insecure),
        count(Said::NotACut),
        count(Said::Other),
        cold.state,
        cold.verifications,
        warm.fetches(),
        sibling.fetches(),
        whole.verifications,
        with_reuse(&ds, denial) + usize::try_from(dnskey).expect("count"),
    );
}

async fn costs(specs: &[Spec]) {
    for spec in specs {
        for denial in [Denial::Nsec, Denial::Nsec3, Denial::OptOut] {
            cost(spec, denial, false).await;
        }
    }
}

fn signed(apex: &str) -> (String, bool) {
    (apex.to_owned(), true)
}

fn unsigned(apex: &str) -> (String, bool) {
    (apex.to_owned(), false)
}

fn ptr() -> RecordData {
    RecordData::Ptr {
        target: name("host.example.test"),
    }
}

fn txt() -> RecordData {
    RecordData::Txt {
        strings: vec![TextBytes::from_text("v=1")],
    }
}

fn address() -> RecordData {
    RecordData::A {
        address: Ipv4Addr::new(192, 0, 2, 1),
    }
}

/// The nibble labels of `2001:db8::1` from the right, as many as `count`, and `ip6.arpa`.
fn nibbles(count: usize) -> String {
    let all = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2";
    let labels: Vec<&str> = all.split('.').collect();
    let mut out: Vec<&str> = labels[labels.len() - count..].to_vec();
    out.push("ip6.arpa");
    out.join(".")
}

/// Case 3: the PTR of `2001:db8::1` with the deepest zone at `/prefix`, delegated from
/// a signed /32.
fn reverse(prefix: usize, deepest_signed: bool) -> Spec {
    let mut zones = vec![
        signed("arpa"),
        signed("ip6.arpa"),
        (nibbles(8), prefix > 32 || deepest_signed),
    ];
    if prefix > 32 {
        zones.push((nibbles(prefix / 4), deepest_signed));
    }
    let (qname, sibling) = (nibbles(32), format!("2.{}", nibbles(31)));
    Spec {
        what: format!(
            "3 PTR, deepest zone /{prefix} {}",
            if deepest_signed { "signed" } else { "unsigned" }
        ),
        zones,
        data: vec![(qname.clone(), ptr()), (sibling.clone(), ptr())],
        qname,
        qtype: Rtype::PTR.0,
        sibling,
        state: if deepest_signed {
            SecurityState::Secure
        } else {
            SecurityState::Insecure
        },
    }
}

fn reverse_cases() -> Vec<Spec> {
    let mut specs = Vec::new();
    for prefix in [32, 48, 56, 64, 124] {
        for deepest_signed in [true, false] {
            specs.push(reverse(prefix, deepest_signed));
        }
    }
    specs
}

/// Case 7: a CNAME chain of three over three signed zones, each `labels` labels below
/// `test` (the labels between empty non-terminals of `test`).
fn cname_chain(labels: usize) -> Spec {
    let zone = |last: &str| {
        let mut parts: Vec<String> = (1..labels).map(|label| format!("l{label}")).collect();
        parts.push(last.to_owned());
        parts.push("test".to_owned());
        parts.join(".")
    };
    let (one, two, three) = (zone("one"), zone("two"), zone("three"));
    Spec {
        what: format!("7 CNAME chain of three, zones {labels} labels below test"),
        zones: vec![signed("test"), signed(&one), signed(&two), signed(&three)],
        data: vec![
            (format!("a.{one}"), cname(&format!("b.{two}"))),
            (format!("x.{one}"), cname(&format!("b.{two}"))),
            (format!("b.{two}"), cname(&format!("c.{three}"))),
            (format!("c.{three}"), address()),
        ],
        qname: format!("a.{one}"),
        qtype: A,
        sibling: format!("x.{one}"),
        state: SecurityState::Secure,
    }
}

/// `count` labels `a` (the first one `first`) above `suffix`.
fn ones(first: &str, count: usize, suffix: &str) -> String {
    let mut labels = vec![first.to_owned()];
    labels.extend((1..count).map(|_| "a".to_owned()));
    labels.push(suffix.to_owned());
    labels.join(".")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn walk_cost_of_reverse_ipv6_names() {
    // Case 4 (the only delegation at /32, the data at 32 nibbles) is case 3 at /32.
    costs(&reverse_cases()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn walk_cost_of_forward_names() {
    let deep10 = (20..30)
        .map(|label| format!("l{label}"))
        .collect::<Vec<_>>()
        .join(".")
        + ".example.test";
    let long = ones("a", 125, "y.x");
    let long_sibling = ones("b", 125, "y.x");
    let deep_zone = ones("a", 118, "y.x");
    let dkim = "s1._domainkey.mail.eu.dept.example.test".to_owned();
    let specs = [
        Spec {
            what: "1 www two levels deep, signed".to_owned(),
            zones: vec![signed("test"), signed("example.test")],
            data: vec![
                ("www.example.test".to_owned(), address()),
                ("mail.example.test".to_owned(), address()),
            ],
            qname: "www.example.test".to_owned(),
            qtype: A,
            sibling: "mail.example.test".to_owned(),
            state: SecurityState::Secure,
        },
        Spec {
            what: "2 unsigned zone 10 labels under a signed one".to_owned(),
            zones: vec![signed("test"), signed("example.test"), unsigned(&deep10)],
            data: vec![
                (format!("www.{deep10}"), address()),
                (format!("mail.{deep10}"), address()),
            ],
            qname: format!("www.{deep10}"),
            qtype: A,
            sibling: format!("mail.{deep10}"),
            state: SecurityState::Insecure,
        },
        Spec {
            what: "6 DKIM name 7 labels deep, no cut below example.test".to_owned(),
            zones: vec![signed("test"), signed("example.test")],
            data: vec![
                (dkim.clone(), txt()),
                ("_dmarc.example.test".to_owned(), txt()),
            ],
            qname: dkim,
            qtype: Rtype::TXT.0,
            sibling: "_dmarc.example.test".to_owned(),
            state: SecurityState::Secure,
        },
        Spec {
            what: "8a 127 labels, signed, no cut below y.x".to_owned(),
            zones: vec![signed("x"), signed("y.x")],
            data: vec![(long.clone(), txt()), (long_sibling.clone(), txt())],
            qname: long.clone(),
            qtype: Rtype::TXT.0,
            sibling: long_sibling.clone(),
            state: SecurityState::Secure,
        },
        Spec {
            what: "8b 127 labels in an unsigned zone of 120 labels".to_owned(),
            zones: vec![signed("x"), signed("y.x"), unsigned(&deep_zone)],
            data: vec![(long.clone(), txt()), (long_sibling.clone(), txt())],
            qname: long,
            qtype: Rtype::TXT.0,
            sibling: long_sibling,
            state: SecurityState::Insecure,
        },
    ];
    costs(&specs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn walk_cost_of_a_cname_chain() {
    costs(&[cname_chain(1), cname_chain(11)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn walk_cost_of_reverse_ipv4_names() {
    let zones = vec![
        signed("arpa"),
        signed("in-addr.arpa"),
        signed("192.in-addr.arpa"),
        signed("2.0.192.in-addr.arpa"),
    ];
    let mut classless = zones.clone();
    classless.push(signed("0/28.2.0.192.in-addr.arpa"));
    let specs = [
        Spec {
            what: "5a PTR in a /24 zone".to_owned(),
            zones,
            data: vec![
                ("5.2.0.192.in-addr.arpa".to_owned(), ptr()),
                ("6.2.0.192.in-addr.arpa".to_owned(), ptr()),
            ],
            qname: "5.2.0.192.in-addr.arpa".to_owned(),
            qtype: Rtype::PTR.0,
            sibling: "6.2.0.192.in-addr.arpa".to_owned(),
            state: SecurityState::Secure,
        },
        Spec {
            what: "5b PTR through an RFC 2317 /28 delegation".to_owned(),
            zones: classless,
            data: vec![
                (
                    "5.2.0.192.in-addr.arpa".to_owned(),
                    cname("5.0/28.2.0.192.in-addr.arpa"),
                ),
                (
                    "6.2.0.192.in-addr.arpa".to_owned(),
                    cname("6.0/28.2.0.192.in-addr.arpa"),
                ),
                ("5.0/28.2.0.192.in-addr.arpa".to_owned(), ptr()),
                ("6.0/28.2.0.192.in-addr.arpa".to_owned(), ptr()),
            ],
            qname: "5.2.0.192.in-addr.arpa".to_owned(),
            qtype: Rtype::PTR.0,
            sibling: "6.2.0.192.in-addr.arpa".to_owned(),
            state: SecurityState::Secure,
        },
    ];
    costs(&specs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn walk_cost_with_one_of_two_servers_silent() {
    for spec in [
        reverse(48, true),
        reverse(64, true),
        reverse(124, true),
        cname_chain(1),
        cname_chain(11),
    ] {
        cost(&spec, Denial::Nsec, false).await;
        cost(&spec, Denial::Nsec, true).await;
    }
}

/// The answers of a walk's sub-queries by name and type.
type Recorded = Vec<((Vec<u8>, u16), Vec<u8>)>;

/// A [`KeyFetch`] that keeps every answer `inner` gives, for [`Replay`].
struct Recording<'a> {
    inner: &'a dyn KeyFetch,
    seen: Mutex<Recorded>,
}

#[async_trait::async_trait]
impl KeyFetch for Recording<'_> {
    async fn fetch(&self, name: &DnsName, rtype: Rtype) -> Result<Fetched, FetchError> {
        let fetched = self.inner.fetch(name, rtype).await?;
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(((name.to_wire(), rtype.0), fetched.message.clone()));
        Ok(fetched)
    }
}

/// A [`KeyFetch`] that answers from a recording at once: the walk's own work alone.
struct Replay(Recorded);

#[async_trait::async_trait]
impl KeyFetch for Replay {
    async fn fetch(&self, name: &DnsName, rtype: Rtype) -> Result<Fetched, FetchError> {
        let key = (name.to_wire(), rtype.0);
        self.0
            .iter()
            .find(|(asked, _)| *asked == key)
            .map(|(_, message)| Fetched {
                message: message.clone(),
                zone: name.clone(),
            })
            .ok_or(FetchError::Unreachable)
    }
}

/// The validator's own time for one cold validation of `spec` (the sub-queries answered
/// from a recording), median and p99 over `runs` fresh key tables, with the verifications
/// it reports.
async fn cpu_of(spec: &Spec, denial: Denial, runs: usize) -> (f64, f64, Validation) {
    let lab = Lab::new(spec, denial, false);
    let (qname, qtype) = (spec.qname.as_str(), spec.qtype);
    let first = harness_over(lab.authority(), &lab.root_keys).await;
    let (answer, _) = resolve(&first, qname, qtype).await;
    let engine_fetch = EngineFetch::new(Arc::clone(&first.engine));
    let counting = Counting::new(&engine_fetch, &lab);
    let recording = Recording {
        inner: &counting,
        seen: Mutex::default(),
    };
    judge(
        &first,
        &recording,
        &answer,
        qname,
        qtype,
        ValidationCaps::DEFAULT,
    )
    .await;
    let replay = Replay(
        recording
            .seen
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner),
    );
    let mut times = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs {
        let fresh = harness_over(lab.authority(), &lab.root_keys).await;
        let start = std::time::Instant::now();
        let validation = judge(
            &fresh,
            &replay,
            &answer,
            qname,
            qtype,
            ValidationCaps::DEFAULT,
        )
        .await;
        times.push(start.elapsed());
        last = Some(validation);
    }
    times.sort_unstable();
    let micros = |index: usize| times[index].as_secs_f64() * 1e6;
    (
        micros(runs / 2),
        micros(runs * 99 / 100),
        last.expect("a run"),
    )
}

#[tokio::test]
#[ignore = "a measurement, not a check; run by hand in the release profile; runner: bench/README.md"]
async fn the_cpu_time_of_one_cold_validation() {
    let long = ones("a", 125, "y.x");
    let specs = [
        Spec {
            what: "www two levels deep, signed".to_owned(),
            zones: vec![signed("test"), signed("example.test")],
            data: vec![
                ("www.example.test".to_owned(), address()),
                ("mail.example.test".to_owned(), address()),
            ],
            qname: "www.example.test".to_owned(),
            qtype: A,
            sibling: "mail.example.test".to_owned(),
            state: SecurityState::Secure,
        },
        reverse(64, true),
        reverse(124, true),
        Spec {
            what: "127 labels, signed, no cut below y.x".to_owned(),
            zones: vec![signed("x"), signed("y.x")],
            data: vec![(long.clone(), txt())],
            qname: long.clone(),
            qtype: Rtype::TXT.0,
            sibling: long,
            state: SecurityState::Secure,
        },
    ];
    println!(
        "ECDSA P-256 zones; microseconds; caps MAX_FETCHES {MAX_FETCHES}, per_query {}",
        ValidationCaps::DEFAULT.per_query
    );
    println!("| case | denial | median | p99 | state | verifications |");
    for spec in &specs {
        for denial in [Denial::Nsec, Denial::Nsec3] {
            let (median, p99, validation) = cpu_of(spec, denial, 50).await;
            println!(
                "| {} | {denial:?} | {median:.0} | {p99:.0} | {:?} | {} |",
                spec.what, validation.state, validation.verifications
            );
        }
    }
}
