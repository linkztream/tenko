//! Dynamic updates (WP6.2, RFC 2136) through the update path over a zone service on an
//! in-memory store, the store feed and the catalog the node answers from: every
//! operation, every prerequisite, TSIG and the access lists, the origin rules, the answer
//! once the index holds the commit, SERVFAIL when the store refuses the write and when the
//! index does not follow. And an unserved zone, which neither the index nor the transfer and
//! update paths answer for. The listeners are left out: the tests call what the update sink
//! and the transfer path run for each message.

mod support;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tenko_core::{
    Principal, RequestCtx, SystemComponent, Timestamp,
    audit::AuditDraft,
    dns::{
        AclEntry, DnsName, Origin, PrimaryServer, QueryTransport, Rdata, RecordData, Rtype,
        ScopeName, SecondarySource, SerialPolicy, SoaDefaults, TransferPolicy, TsigAlgorithm,
        UpdatePolicy, Zone, ZoneKind,
        tables::{RRSETS, ZONES},
    },
    testing::wait_until_async,
};
use tenko_dns::{
    MemIndex,
    authoritative::Authoritative,
    catalog::{self, CatalogHandle},
    cookie::CookieSecret,
    index::{DefaultScopes, Index as _, Lookup},
    rate::{
        ResponseKind,
        limiter::{
            LimitSettings, Limiter, RRL_DROPPED_COUNTER, RRL_SLIPPED_COUNTER, RrlSettings,
            UPDATE_BURST,
        },
    },
    respond::{Clock, Conn, Reply, ReplyPath, Responder, Scratch, replies_dropped},
    store_feed,
    tsig::{self, Signer, TsigKey, Verifier},
    update::{
        UpdatePath, UpdateSettings, UpdateSink,
        message::{
            CLASS_ANY, CLASS_IN, CLASS_NONE, TYPE_ANY, ede, push_record, rcode, write_request,
        },
        policy::{ProfileCell, UpdateProfile},
    },
    wire::{self, MAX_MESSAGE_LEN},
    xfr::{
        Directory, NotifyHandler, StoreJournal, TransferAudit, TransferSink as _,
        message::{OPCODE_NOTIFY, OPCODE_QUERY, TYPE_IXFR, TYPE_SOA, write_request as xfr_request},
        out::XfrOut,
    },
    zone::{
        NewZone, ZoneChange, ZoneConfig, ZoneService,
        acl::NewAcl,
        keys::NewKey,
        records::{Change, Op},
    },
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, MemStore, ReadConsistency, ReadView, Store,
    StoreError, StoreStatus, WatchFilter, WriteBatch,
};
use tenko_vault::MemVault;
use tokio_util::sync::CancellationToken;

const KEY: &str = "update.example.test";
const ZONE: &str = "example.test";

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn wire_name(text: &str) -> Vec<u8> {
    name(text).to_wire()
}

/// A store that refuses every write while it is closed, as a store without quorum does.
#[derive(Debug)]
struct Gate {
    inner: Arc<MemStore>,
    closed: AtomicBool,
}

#[async_trait::async_trait]
impl Store for Gate {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(StoreError::NoQuorum);
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<tenko_core::Revision>,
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

#[derive(Default)]
struct Refusals(Mutex<Vec<AuditDraft>>);

impl TransferAudit for Refusals {
    fn record(&self, draft: AuditDraft) {
        self.0.lock().expect("refusals").push(draft);
    }
}

struct Lab {
    store: Arc<Gate>,
    zones: Arc<ZoneService>,
    catalog: CatalogHandle,
    directory: Arc<Directory>,
    path: UpdatePath,
    zone: Zone,
    key: Arc<TsigKey>,
    refusals: Arc<Refusals>,
    stop: CancellationToken,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn client(address: &str) -> Conn {
    Conn {
        client: SocketAddr::new(address.parse().expect("address"), 40_000),
        local: "192.0.2.53:53".parse().expect("local"),
        transport: QueryTransport::Udp,
    }
}

/// `example.test` with `www A 192.0.2.1`, `mail MX 10 Mail.example.test` and an `ipam`
/// RRset `host A 192.0.2.50`; updates allowed from the access list `updaters` (a deny for
/// 203.0.113.0/24, then the key) and `lan` (192.0.2.0/24), with `require_tsig`.
#[allow(clippy::too_many_lines, reason = "the whole fixture in one place")]
async fn lab_with(follow: bool, settings: UpdateSettings, profile: UpdateProfile) -> Lab {
    let memory = Arc::new(MemStore::default());
    let store = Arc::new(Gate {
        inner: Arc::clone(&memory),
        closed: AtomicBool::new(false),
    });
    let vault = Arc::new(MemVault::with_store(Arc::clone(&memory)));
    let zones = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        Some(vault as Arc<dyn tenko_vault::Vault>),
        ZoneConfig::default(),
    );
    let created = zones
        .create_key(
            &cx(),
            NewKey {
                name: name(KEY),
                algorithm: TsigAlgorithm::HmacSha256,
                secret: None,
                description: None,
            },
        )
        .await
        .expect("key");
    let secret = tenko_dns::zone::encoding::base64_decode(created.secret.as_str()).expect("base64");
    let key = Arc::new(TsigKey::new(&name(KEY), TsigAlgorithm::HmacSha256, &secret));
    let (updaters, _) = zones
        .create_acl(
            &cx(),
            NewAcl {
                name: "updaters".to_owned(),
                entries: vec![
                    AclEntry::Prefix {
                        prefix: "203.0.113.0/24".parse().expect("prefix"),
                        deny: true,
                    },
                    AclEntry::Key {
                        name: name(KEY),
                        deny: false,
                    },
                ],
                description: None,
            },
        )
        .await
        .expect("acl");
    let (lan, _) = zones
        .create_acl(
            &cx(),
            NewAcl {
                name: "lan".to_owned(),
                entries: vec![AclEntry::Prefix {
                    prefix: "192.0.2.0/24".parse().expect("prefix"),
                    deny: false,
                }],
                description: None,
            },
        )
        .await
        .expect("acl");
    let written = zones
        .create(
            &cx(),
            NewZone {
                name: name(ZONE),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
                name_servers: vec![name("ns1.example.test")],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: UpdatePolicy {
                    allowed: vec![updaters.id, lan.id],
                    ..UpdatePolicy::default()
                },
                dnssec: tenko_core::dns::DnssecPolicy::default(),
                source: None,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("zone");
    let zone = written.zone;
    let set = |owner: &str, rtype: Rtype, records: Vec<RecordData>, origin: Origin| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype,
        ttl: Some(300),
        records,
        take_over: false,
        origin,
    };
    zones
        .change_records(
            &cx(),
            zone.id,
            &[
                set(
                    "www.example.test",
                    Rtype::A,
                    vec![RecordData::A {
                        address: "192.0.2.1".parse().expect("a"),
                    }],
                    Origin::Manual,
                ),
                set(
                    "mail.example.test",
                    Rtype::MX,
                    vec![RecordData::Mx {
                        preference: 10,
                        exchange: name("mail.example.test"),
                    }],
                    Origin::Manual,
                ),
            ],
            false,
        )
        .await
        .expect("records");
    zones
        .change_records(
            &cx(),
            zone.id,
            &[set(
                "host.example.test",
                Rtype::A,
                vec![RecordData::A {
                    address: "192.0.2.50".parse().expect("a"),
                }],
                Origin::Ipam,
            )],
            false,
        )
        .await
        .expect("ipam");
    let feed_store = Arc::clone(&store) as Arc<dyn Store>;
    let mut feed = store_feed::register(feed_store).expect("feed");
    let catalog = catalog::initial(&mut feed).await.expect("catalog");
    let stop = CancellationToken::new();
    if follow {
        tokio::spawn(catalog::follow(feed, catalog.clone(), stop.child_token()));
    }
    let directory = Arc::new(Directory::default());
    directory
        .load(&zones, &mut HashMap::new())
        .await
        .expect("directory");
    let refusals = Arc::new(Refusals::default());
    let path = UpdatePath::with_settings(
        catalog.clone(),
        Arc::clone(&directory),
        Arc::clone(&zones),
        Arc::new(ProfileCell::new(profile)),
        Arc::clone(&refusals) as Arc<dyn TransferAudit>,
        stop.child_token(),
        settings,
    );
    Lab {
        store,
        zones,
        catalog,
        directory,
        path,
        zone,
        key,
        refusals,
        stop,
    }
}

async fn lab() -> Lab {
    lab_with(true, UpdateSettings::default(), UpdateProfile::Standard).await
}

/// One RFC 2136 message under construction.
#[derive(Default)]
struct Msg {
    prereq: (u16, Vec<u8>),
    update: (u16, Vec<u8>),
}

impl Msg {
    fn pre(mut self, owner: &str, rtype: u16, class: u16, data: &[u8]) -> Self {
        push_record(&mut self.prereq.1, &wire_name(owner), rtype, class, 0, data);
        self.prereq.0 += 1;
        self
    }

    fn add(mut self, owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Self {
        push_record(
            &mut self.update.1,
            &wire_name(owner),
            rtype,
            CLASS_IN,
            ttl,
            data,
        );
        self.update.0 += 1;
        self
    }

    fn delete_rrset(mut self, owner: &str, rtype: u16) -> Self {
        push_record(
            &mut self.update.1,
            &wire_name(owner),
            rtype,
            CLASS_ANY,
            0,
            &[],
        );
        self.update.0 += 1;
        self
    }

    fn delete_name(self, owner: &str) -> Self {
        self.delete_rrset(owner, TYPE_ANY)
    }

    fn delete_record(mut self, owner: &str, rtype: u16, data: &[u8]) -> Self {
        push_record(
            &mut self.update.1,
            &wire_name(owner),
            rtype,
            CLASS_NONE,
            0,
            data,
        );
        self.update.0 += 1;
        self
    }

    fn bytes(&self, id: u16) -> Vec<u8> {
        let mut out = Vec::new();
        write_request(
            &mut out,
            id,
            &wire_name(ZONE),
            (self.prereq.0, &self.prereq.1),
            (self.update.0, &self.update.1),
        );
        out
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// What came back: the RCODE, the TSIG error when the answer carries one, the extended
/// error's info code and text.
#[derive(Debug)]
struct Got {
    rcode: u16,
    tsig_error: Option<u16>,
    ede: Option<u16>,
    text: Option<String>,
}

fn read(answer: &[u8]) -> Got {
    let header = wire::parse_header(answer).expect("header");
    assert!(header.qr);
    assert_eq!(header.opcode, 5);
    let tsig_error = tsig::find(answer).expect("tsig").map(|view| view.error);
    let mut ede = None;
    let mut text = None;
    let mut pos = wire::questions_end(answer, header.qdcount).expect("zone");
    for _ in 0..header.arcount {
        let record = wire::read_record(answer, pos).expect("record");
        if record.rtype == wire::TYPE_OPT {
            for (code, value) in wire::options(record.data(answer)) {
                if code == wire::OPTION_EXTENDED_ERROR && value.len() >= 2 {
                    ede = Some(u16::from_be_bytes([value[0], value[1]]));
                    text = Some(String::from_utf8_lossy(&value[2..]).into_owned());
                }
            }
        }
        pos = record.end();
    }
    Got {
        rcode: u16::from(header.rcode),
        tsig_error,
        ede,
        text,
    }
}

impl Lab {
    /// Sends `msg` signed with the lab's key from `from`, with EDNS, and checks the
    /// answer's signature.
    async fn signed(&self, msg: &Msg, from: &str) -> Got {
        self.send(msg, from, Some(&self.key)).await
    }

    async fn send(&self, msg: &Msg, from: &str, key: Option<&Arc<TsigKey>>) -> Got {
        let mut message = msg.bytes(0x2136);
        // EDNS, so that the answer carries the extended error.
        message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        message[11] = 1;
        let mut signer = key.map(|key| Signer::request(Arc::clone(key)));
        if let Some(signer) = &mut signer {
            assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        }
        let answer = self
            .path
            .answer(&message, &client(from))
            .await
            .expect("an answer");
        let got = read(&answer);
        if let (Some(signer), None | Some(0)) = (&signer, got.tsig_error) {
            let mut verifier = Verifier::new(
                signer.key().clone(),
                signer.last_mac().expect("request MAC"),
            );
            verifier
                .verify(&answer, now())
                .expect("the answer is signed");
        }
        got
    }

    /// The A records the index serves at `owner`.
    fn served(&self, owner: &str, rtype: Rtype) -> Vec<Vec<u8>> {
        let catalog = self.catalog.load();
        match catalog
            .index()
            .lookup(&DefaultScopes, &wire_name(owner), rtype)
        {
            Lookup::Answer { rrset, .. } => rrset
                .rdata
                .iter()
                .map(|rdata| rdata.as_bytes().to_vec())
                .collect(),
            _ => Vec::new(),
        }
    }

    async fn rrset(&self, owner: &str, rtype: Rtype) -> Option<tenko_core::dns::RrSet> {
        let view = self.zones.view(None).await.expect("view");
        let key = tenko_core::dns::RrSetKey {
            zone: self.zone.id,
            scope: ScopeName::DEFAULT,
            name: name(owner),
            rtype,
        };
        tenko_store::ReadViewExt::get_typed(view.as_ref(), &tenko_core::dns::tables::RRSETS, &key)
            .expect("read")
            .map(|(rrset, _)| rrset)
    }

    async fn serial(&self) -> u32 {
        let rrset = self.rrset(ZONE, Rtype::SOA).await.expect("soa");
        match rrset.records().expect("records").remove(0) {
            RecordData::Soa { serial, .. } => serial,
            _ => 0,
        }
    }

    async fn audit_actions(&self) -> Vec<String> {
        let view = self.zones.view(None).await.expect("view");
        tenko_store::ReadViewExt::scan_typed(
            view.as_ref(),
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record.draft.action.as_str().to_owned())
        .collect()
    }
}

const A_9: [u8; 4] = [192, 0, 2, 9];
const A_10: [u8; 4] = [192, 0, 2, 10];

/// DNS-11: an update is answered once the index serves it.
#[tokio::test]
async fn an_add_is_answered_once_the_index_serves_it() {
    let lab = lab().await;
    let before = lab.serial().await;
    let got = lab
        .signed(
            &Msg::default().add("new.example.test", 1, 120, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    assert_eq!(lab.served("new.example.test", Rtype::A), vec![A_9.to_vec()]);
    let rrset = lab
        .rrset("new.example.test", Rtype::A)
        .await
        .expect("rrset");
    assert_eq!((rrset.origin, rrset.ttl), (Origin::Dynamic, 120));
    assert_eq!(rrset.key.as_ref().map(DnsName::as_str), Some(KEY));
    assert_eq!(lab.serial().await, before + 1);
    assert!(
        lab.audit_actions()
            .await
            .iter()
            .any(|action| action == "dns.update.apply")
    );
}

#[tokio::test]
async fn replace_and_the_three_deletions() {
    let lab = lab().await;
    // Replace: delete the RRset and add in one update; the manual RRset becomes dynamic.
    let got = lab
        .signed(
            &Msg::default()
                .delete_rrset("www.example.test", 1)
                .add("www.example.test", 1, 300, &A_9)
                .add("www.example.test", 1, 300, &A_10),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    let mut served = lab.served("www.example.test", Rtype::A);
    served.sort();
    assert_eq!(served, vec![A_9.to_vec(), A_10.to_vec()]);
    // Delete one record.
    let got = lab
        .signed(
            &Msg::default().delete_record("www.example.test", 1, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0);
    assert_eq!(
        lab.served("www.example.test", Rtype::A),
        vec![A_10.to_vec()]
    );
    // Delete a name.
    let got = lab
        .signed(
            &Msg::default().delete_name("www.example.test"),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0);
    assert_eq!(
        lab.served("www.example.test", Rtype::A),
        Vec::<Vec<u8>>::new()
    );
    // The apex keeps its SOA and NS through a deletion of the name and of the NS set.
    let got = lab
        .signed(
            &Msg::default().delete_name(ZONE).delete_rrset(ZONE, 2),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0);
    assert!(lab.rrset(ZONE, Rtype::SOA).await.is_some());
    assert!(lab.rrset(ZONE, Rtype::NS).await.is_some());
}

#[tokio::test]
async fn each_prerequisite_is_tested() {
    let lab = lab().await;
    let www = "www.example.test";
    let nothing = "nothing.example.test";
    let mx = b"\x00\x0a\x04MAIL\x07Example\x04TEST\x00";
    let cases: [(Msg, u16); 10] = [
        (Msg::default().pre(www, 1, CLASS_ANY, &[]), 0),
        (
            Msg::default().pre(nothing, 1, CLASS_ANY, &[]),
            rcode::NXRRSET,
        ),
        (Msg::default().pre(www, 1, CLASS_NONE, &[]), rcode::YXRRSET),
        (Msg::default().pre(nothing, 1, CLASS_NONE, &[]), 0),
        (Msg::default().pre(www, TYPE_ANY, CLASS_ANY, &[]), 0),
        (
            Msg::default().pre(nothing, TYPE_ANY, CLASS_ANY, &[]),
            rcode::NXDOMAIN,
        ),
        (
            Msg::default().pre(www, TYPE_ANY, CLASS_NONE, &[]),
            rcode::YXDOMAIN,
        ),
        (Msg::default().pre(nothing, TYPE_ANY, CLASS_NONE, &[]), 0),
        // Value dependent, compared in canonical form: the exchange in another case.
        (Msg::default().pre("mail.example.test", 15, CLASS_IN, mx), 0),
        (
            Msg::default()
                .pre(www, 1, CLASS_IN, &[192, 0, 2, 1])
                .pre(www, 1, CLASS_IN, &A_9),
            rcode::NXRRSET,
        ),
    ];
    for (index, (msg, want)) in cases.iter().enumerate() {
        let got = lab.signed(msg, "192.0.2.10").await;
        assert_eq!(got.rcode, *want, "case {index}: {got:?}");
        if *want != 0 {
            assert!(
                got.text
                    .as_deref()
                    .is_some_and(|text| text.starts_with("prerequisite"))
            );
        }
    }
    // A prerequisite that does not hold leaves the update unapplied.
    let got = lab
        .signed(
            &Msg::default()
                .pre(nothing, TYPE_ANY, CLASS_ANY, &[])
                .add(nothing, 1, 60, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, rcode::NXDOMAIN);
    assert!(lab.rrset(nothing, Rtype::A).await.is_none());
}

/// DNS-17: an unsigned answer over UDP is never larger than the update it answers, so a
/// forged source gains no amplification through the update path: the extended error is left
/// out when it would make the answer larger. Over TCP it stays.
#[tokio::test]
async fn an_unsigned_udp_answer_is_never_larger_than_its_update() {
    let lab = lab().await;
    let mut message = Msg::default()
        .add("new.example.test", 1, 60, &A_9)
        .bytes(0x2136);
    message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    message[11] = 1;
    let udp = lab
        .path
        .answer(&message, &client("192.0.2.10"))
        .await
        .expect("answer");
    assert!(
        udp.len() <= message.len(),
        "{} > {}",
        udp.len(),
        message.len()
    );
    let got = read(&udp);
    assert_eq!((got.rcode, got.ede), (rcode::REFUSED, None), "{got:?}");
    let tcp = Conn {
        transport: QueryTransport::Tcp,
        ..client("192.0.2.10")
    };
    let got = read(&lab.path.answer(&message, &tcp).await.expect("answer"));
    assert_eq!(
        got.text.as_deref(),
        Some("the zone's updates need a TSIG key")
    );
}

/// DNS-11: TSIG and the access lists decide.
#[tokio::test]
async fn the_key_and_the_access_lists_decide() {
    let lab = lab().await;
    let add = Msg::default().add("new.example.test", 1, 60, &A_9);
    // Unsigned: the zone requires TSIG (the reason over UDP: see the test above).
    let got = lab.send(&add, "192.0.2.10", None).await;
    assert_eq!(got.rcode, rcode::REFUSED);
    // Signed, but from an address the first entry of `updaters` denies and `lan` does
    // not hold.
    let got = lab.signed(&add, "203.0.113.5").await;
    assert_eq!(got.rcode, rcode::REFUSED);
    assert_eq!(
        got.text.as_deref(),
        Some("no update access list allows the client, or one denies it")
    );
    // An unknown key: NOTAUTH with BADKEY.
    let stranger = Arc::new(TsigKey::new(
        &name("stranger.example.test"),
        TsigAlgorithm::HmacSha256,
        b"0123456789abcdef0123456789abcdef",
    ));
    let got = lab.send(&add, "192.0.2.10", Some(&stranger)).await;
    assert_eq!((got.rcode, got.tsig_error), (rcode::NOTAUTH, Some(17)));
    // The right name with the wrong secret: BADSIG.
    let forged = Arc::new(TsigKey::new(
        &name(KEY),
        TsigAlgorithm::HmacSha256,
        b"not the secret of the key at all",
    ));
    let got = lab.send(&add, "192.0.2.10", Some(&forged)).await;
    assert_eq!((got.rcode, got.tsig_error), (rcode::NOTAUTH, Some(16)));
    assert!(lab.rrset("new.example.test", Rtype::A).await.is_none());
    // From an address no prefix entry of the lists holds, only the key entry of `updaters`
    // can allow the update: signed with the key it is applied.
    let got = lab.signed(&add, "198.51.100.7").await;
    assert_eq!(got.rcode, 0, "the key entry allows the client: {got:?}");
    assert_eq!(lab.served("new.example.test", Rtype::A), vec![A_9.to_vec()]);
    let rrset = lab
        .rrset("new.example.test", Rtype::A)
        .await
        .expect("applied");
    assert_eq!(rrset.key.as_ref().map(DnsName::as_str), Some(KEY));
    let refusals = lab.refusals.0.lock().expect("refusals");
    assert!(
        refusals
            .iter()
            .all(|draft| draft.action.as_str() == "dns.update.refuse")
    );
    assert!(!refusals.is_empty());
}

/// TGL-09: the Lab profile takes unsigned updates from the lists.
#[tokio::test]
async fn the_lab_profile_takes_unsigned_updates_from_the_lists() {
    let lab = lab_with(true, UpdateSettings::default(), UpdateProfile::Lab).await;
    let got = lab
        .send(
            &Msg::default().add("lab.example.test", 1, 60, &A_9),
            "192.0.2.10",
            None,
        )
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    let rrset = lab
        .rrset("lab.example.test", Rtype::A)
        .await
        .expect("rrset");
    assert_eq!((rrset.origin, rrset.key), (Origin::Dynamic, None));
    let got = lab
        .send(
            &Msg::default().add("lab.example.test", 1, 60, &A_10),
            "198.51.100.7",
            None,
        )
        .await;
    assert_eq!(got.rcode, rcode::REFUSED, "outside the lists");
}

#[tokio::test]
async fn an_ipam_rrset_is_replaced_only_when_the_zone_allows_it() {
    let lab = lab().await;
    let msg = Msg::default()
        .add("new.example.test", 1, 60, &A_9)
        .delete_rrset("host.example.test", 1);
    let got = lab.signed(&msg, "192.0.2.10").await;
    assert_eq!(got.rcode, rcode::REFUSED);
    assert!(
        got.text
            .as_deref()
            .is_some_and(|text| text.starts_with("host.example.test A belongs to IPAM")),
        "{got:?}"
    );
    assert!(
        lab.rrset("new.example.test", Rtype::A).await.is_none(),
        "all or nothing"
    );
    let row = lab.zone.clone();
    lab.zones
        .update(
            &cx(),
            row.id,
            ZoneChange {
                update: Some(UpdatePolicy {
                    may_replace_ipam: true,
                    ..row.update.clone()
                }),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("policy");
    lab.directory
        .load(&lab.zones, &mut HashMap::new())
        .await
        .expect("directory");
    let got = lab.signed(&msg, "192.0.2.10").await;
    assert_eq!(got.rcode, 0, "{got:?}");
    assert!(lab.rrset("host.example.test", Rtype::A).await.is_none());
}

#[tokio::test]
async fn a_write_the_store_refuses_is_servfail_and_writes_nothing() {
    let lab = lab().await;
    let before = lab.serial().await;
    lab.store.closed.store(true, Ordering::SeqCst);
    let got = lab
        .signed(
            &Msg::default().add("new.example.test", 1, 60, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, rcode::SERVFAIL);
    assert!(
        got.text
            .as_deref()
            .is_some_and(|text| text.contains("sys.store.no_quorum")),
        "{got:?}"
    );
    lab.store.closed.store(false, Ordering::SeqCst);
    assert!(lab.rrset("new.example.test", Rtype::A).await.is_none());
    assert_eq!(lab.serial().await, before);
    let got = lab
        .signed(
            &Msg::default().add("new.example.test", 1, 60, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(
        got.rcode, 0,
        "the client retries once the store writes again"
    );
}

#[tokio::test]
async fn an_index_that_does_not_follow_answers_not_ready() {
    let settings = UpdateSettings {
        index_wait: Duration::from_millis(50),
        ..UpdateSettings::default()
    };
    let lab = lab_with(false, settings, UpdateProfile::Standard).await;
    let got = lab
        .signed(
            &Msg::default().add("new.example.test", 1, 60, &A_9),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, rcode::SERVFAIL);
    assert_eq!(got.ede, Some(ede::NOT_READY), "{got:?}");
    assert_eq!(
        got.text.as_deref(),
        Some("the update is committed; the server does not answer from it yet")
    );
    assert!(
        lab.rrset("new.example.test", Rtype::A).await.is_some(),
        "committed"
    );
}

#[tokio::test]
async fn the_format_answers() {
    let lab = lab().await;
    let mut other = Vec::new();
    write_request(&mut other, 1, &wire_name("other.test"), (0, &[]), (0, &[]));
    let answer = lab
        .path
        .answer(&other, &client("192.0.2.10"))
        .await
        .expect("answer");
    assert_eq!(read(&answer).rcode, rcode::NOTAUTH);
    let mut outside = Vec::new();
    push_record(
        &mut outside,
        &wire_name("www.other.test"),
        1,
        CLASS_IN,
        60,
        &A_9,
    );
    let mut message = Vec::new();
    write_request(&mut message, 1, &wire_name(ZONE), (0, &[]), (1, &outside));
    let answer = lab
        .path
        .answer(&message, &client("192.0.2.10"))
        .await
        .expect("answer");
    assert_eq!(read(&answer).rcode, rcode::NOTZONE);
    message.truncate(message.len() - 2);
    let answer = lab
        .path
        .answer(&message, &client("192.0.2.10"))
        .await
        .expect("answer");
    assert_eq!(read(&answer).rcode, rcode::FORMERR);
    message[2] |= 0x80;
    assert!(
        lab.path
            .answer(&message, &client("192.0.2.10"))
            .await
            .is_none(),
        "a response"
    );
}

#[tokio::test]
async fn concurrent_updates_of_one_zone_all_land() {
    let lab = Arc::new(lab().await);
    let before = lab.serial().await;
    let mut tasks = Vec::new();
    for index in 0..64u8 {
        let lab = Arc::clone(&lab);
        tasks.push(tokio::spawn(async move {
            let owner = format!("h{index}.example.test");
            lab.signed(
                &Msg::default().add(&owner, 1, 60, &[192, 0, 2, index]),
                "192.0.2.10",
            )
            .await
            .rcode
        }));
    }
    for task in tasks {
        assert_eq!(task.await.expect("task"), 0);
    }
    for index in 0..64u8 {
        let owner = format!("h{index}.example.test");
        assert_eq!(lab.served(&owner, Rtype::A), vec![vec![192, 0, 2, index]]);
    }
    let steps = lab.serial().await - before;
    assert!(
        (1..=64).contains(&steps),
        "one serial step per commit: {steps}"
    );
}

#[tokio::test]
async fn cname_rules_and_the_soa_are_kept() {
    let lab = lab().await;
    let soa_before = lab
        .rrset(ZONE, Rtype::SOA)
        .await
        .expect("soa")
        .records()
        .expect("records");
    // A CNAME at a name that holds data is ignored, data beside a CNAME too.
    let got = lab
        .signed(
            &Msg::default()
                .add("www.example.test", 5, 60, &wire_name("mail.example.test"))
                .add("alias.example.test", 5, 60, &wire_name("www.example.test"))
                .add("alias.example.test", 1, 60, &A_9)
                .add(ZONE, 6, 60, &[0; 22]),
            "192.0.2.10",
        )
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    assert!(lab.rrset("www.example.test", Rtype::CNAME).await.is_none());
    assert!(
        lab.rrset("alias.example.test", Rtype::CNAME)
            .await
            .is_some()
    );
    assert!(lab.rrset("alias.example.test", Rtype::A).await.is_none());
    // The SOA of the update is ignored: the zone keeps the SOA its settings write, with the
    // serial one step on for the commit and nothing else changed.
    let soa_after = lab
        .rrset(ZONE, Rtype::SOA)
        .await
        .expect("soa")
        .records()
        .expect("records");
    let renumbered = |record: &RecordData, to: u32| match record.clone() {
        RecordData::Soa {
            mname,
            rname,
            refresh,
            retry,
            expire,
            minimum,
            ..
        } => RecordData::Soa {
            mname,
            rname,
            serial: to,
            refresh,
            retry,
            expire,
            minimum,
        },
        other => panic!("not an SOA: {other:?}"),
    };
    let RecordData::Soa { serial: before, .. } = soa_before[0] else {
        panic!("not an SOA: {soa_before:?}");
    };
    assert_eq!(soa_after, vec![renumbered(&soa_before[0], before + 1)]);
    // An update that holds nothing but an SOA changes nothing at all.
    let got = lab
        .signed(&Msg::default().add(ZONE, 6, 60, &[0; 22]), "192.0.2.10")
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    assert_eq!(
        lab.rrset(ZONE, Rtype::SOA)
            .await
            .expect("soa")
            .records()
            .expect("records"),
        soa_after
    );
}

/// DNS-11: the sink admits an UPDATE before it copies it. Over the node's bound or the
/// client's, an unsigned update gets a header-only SERVFAIL written at once on the caller's
/// thread (the runtime of this test runs no task until it is awaited, so nothing was started
/// for it) and a signed one gets nothing, never an unsigned answer (RFC 8945 section 5.3);
/// the places come back when the admitted updates are answered. A client is an IPv4
/// address or an IPv6 /64.
#[tokio::test]
async fn updates_over_the_admission_bounds_are_refused_before_they_are_copied() {
    let settings = UpdateSettings {
        index_wait: Duration::from_millis(300),
        in_flight: 2,
        per_source: 1,
        ..UpdateSettings::default()
    };
    // The index does not follow: every admitted update holds its place for the index wait.
    let lab = lab_with(false, settings, UpdateProfile::Standard).await;
    let signed = |id: u16| {
        let mut message = Msg::default()
            .add("new.example.test", 1, 60, &A_9)
            .bytes(id);
        message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        message[11] = 1;
        let mut signer = Signer::request(Arc::clone(&lab.key));
        assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        message
    };
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let reply = ReplyPath::Tcp(sender);
    let refusal = |receiver: &mut tokio::sync::mpsc::Receiver<Vec<u8>>, id: u16| {
        let answer = receiver.try_recv().expect("answered at once");
        let header = wire::parse_header(&answer).expect("header");
        assert_eq!(
            (
                header.id,
                header.qr,
                header.opcode,
                header.rcode,
                answer.len()
            ),
            (id, true, 5, 2, wire::HEADER_LEN),
            "a header-only SERVFAIL"
        );
    };
    let dropped = |receiver: &mut tokio::sync::mpsc::Receiver<Vec<u8>>| {
        assert_eq!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "a signed update gets no answer"
        );
    };

    lab.path
        .submit(&signed(1), &client("192.0.2.10"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (1, 0));
    // The same client's second update is over its bound.
    let unsigned = Msg::default().add("new.example.test", 1, 60, &A_9).bytes(2);
    lab.path
        .submit(&unsigned, &client("192.0.2.10"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (1, 1));
    refusal(&mut receiver, 2);
    // Another client fits under the node's bound; a third client does not.
    lab.path
        .submit(&signed(3), &client("192.0.2.11"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (2, 1));
    lab.path
        .submit(&signed(4), &client("192.0.2.12"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (2, 2));
    dropped(&mut receiver);

    // The admitted updates are answered and give their places back.
    for _ in 0..2 {
        let answer = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .expect("in time")
            .expect("an answer");
        let header = wire::parse_header(&answer).expect("header");
        assert!(header.id == 1 || header.id == 3);
        assert_eq!(header.rcode, 2, "SERVFAIL: the index did not follow");
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while lab.path.in_flight() > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(lab.path.in_flight(), 0);

    // Two addresses of one IPv6 /64 are one client.
    lab.path
        .submit(&signed(5), &client("2001:db8:1:2::1"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (1, 2));
    lab.path
        .submit(&signed(6), &client("2001:db8:1:2:ffff::6"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (1, 3));
    dropped(&mut receiver);
    lab.path
        .submit(&signed(7), &client("2001:db8:1:3::1"), reply.clone());
    assert_eq!((lab.path.in_flight(), lab.path.refused()), (2, 3));
    lab.stop.cancel();
}

/// An admitted update whose answer cannot be sent is counted as a dropped reply (and
/// logged with the error's kind), like every other answer that is not handed over.
#[tokio::test]
async fn an_update_answer_that_cannot_be_sent_is_counted_as_dropped() {
    let lab = lab_with(true, UpdateSettings::default(), UpdateProfile::Standard).await;
    let message = Msg::default().add("new.example.test", 1, 60, &A_9).bytes(1);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let before = replies_dropped();
    // An IPv4 socket refuses an IPv6 destination on every platform, before any packet.
    lab.path.submit(
        &message,
        &client("2001:db8::1"),
        ReplyPath::Udp(Arc::new(socket)),
    );
    wait_until_async("the failed send counted", async || {
        replies_dropped() > before
    })
    .await;
    lab.stop.cancel();
}

/// The NOTIFY messages the transfer path hands on, by zone.
#[derive(Default)]
struct Notified(Mutex<Vec<tenko_core::dns::ZoneId>>);

impl NotifyHandler for Notified {
    fn notified(&self, zone: tenko_core::dns::ZoneId, _: IpAddr, _: Option<u32>, _: bool) {
        self.0.lock().expect("notified").push(zone);
    }
}

/// A takeover run's unserved copy `copy.test`, a secondary of 192.0.2.53 whose transfers are
/// open to anyone, with the rows a refresh writes (its SOA and `www A 192.0.2.9`) once the
/// index holds them; and the transfer path over the lab's catalog and directory.
async fn unserved(lab: &Lab) -> (Zone, Arc<XfrOut>, Arc<Notified>) {
    let (anyone, _) = lab
        .zones
        .create_acl(
            &cx(),
            NewAcl {
                name: "anyone".to_owned(),
                entries: vec![AclEntry::Prefix {
                    prefix: "0.0.0.0/0".parse().expect("prefix"),
                    deny: false,
                }],
                description: None,
            },
        )
        .await
        .expect("acl");
    let primary = PrimaryServer {
        address: "192.0.2.53".parse().expect("address"),
        port: 53,
        key: None,
        xot: false,
        tls_name: None,
    };
    let zone = lab
        .zones
        .create_unserved(
            &cx(),
            NewZone {
                name: name("copy.test"),
                kind: ZoneKind::Secondary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::default(),
                soa: SoaDefaults::new(name("ns1.copy.test"), name("hostmaster.copy.test")),
                name_servers: Vec::new(),
                transfer: TransferPolicy {
                    allow: vec![anyone.id],
                    require_tsig: false,
                    ..TransferPolicy::default()
                },
                update: UpdatePolicy::default(),
                dnssec: tenko_core::dns::DnssecPolicy::default(),
                source: Some(SecondarySource {
                    primaries: vec![primary],
                }),
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("an unserved copy")
        .zone;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    for (owner, data) in [
        ("copy.test", support::soa("copy.test", 60)),
        ("www.copy.test", support::a(9)),
    ] {
        let set = support::rrset(&zone, &ScopeName::DEFAULT, owner, &[data]);
        batch.put_typed(&RRSETS, &set.key(), &set).expect("encode");
    }
    lab.commit(batch).await;
    let notified = Arc::new(Notified::default());
    let path = Arc::new(XfrOut::new(
        lab.catalog.clone(),
        Arc::clone(&lab.directory),
        Arc::new(StoreJournal::new(Arc::clone(&lab.store) as Arc<dyn Store>)),
        Arc::clone(&lab.refusals) as Arc<dyn TransferAudit>,
        Some(Arc::clone(&notified) as Arc<dyn NotifyHandler>),
    ));
    (zone, path, notified)
}

impl Lab {
    /// Commits `batch`, then waits until the index and the directory hold it.
    async fn commit(&self, batch: WriteBatch) {
        let revision = self.store.propose(batch).await.expect("commit").revision;
        wait_until_async("the index holds the commit", || async {
            self.catalog.revision() >= revision
        })
        .await;
        self.directory
            .load(&self.zones, &mut HashMap::new())
            .await
            .expect("directory");
    }
}

/// What the node answers for `copy.test`: whether the index answers `www.copy.test` (the
/// walk of every query transport, which share one responder) and whether the reference index
/// does, the RCODE of an IXFR over UDP and the RCODE of an update.
async fn answers(lab: &Lab, path: &XfrOut) -> (bool, bool, u8, u16) {
    let www = wire_name("www.copy.test");
    let answered = |lookup: Lookup<'_>| matches!(lookup, Lookup::Answer { .. });
    let indexed = answered(
        lab.catalog
            .load()
            .index()
            .lookup(&DefaultScopes, &www, Rtype::A),
    );
    let view = lab.zones.view(None).await.expect("view");
    let image = store_feed::read_image(view.as_ref()).expect("image");
    let reference = answered(MemIndex::build(&image).lookup(&DefaultScopes, &www, Rtype::A));
    let soa = Rdata::from_data(&support::soa("copy.test", 60));
    let (mut ixfr, mut out) = (Vec::new(), Vec::new());
    xfr_request(
        &mut ixfr,
        1,
        OPCODE_QUERY,
        &wire_name("copy.test"),
        TYPE_IXFR,
        Some((60, soa.as_bytes())),
    );
    assert!(path.datagram(&ixfr, &client("192.0.2.10"), &mut out));
    let transfer = wire::parse_header(&out).expect("header").rcode;
    let mut add = Vec::new();
    push_record(&mut add, &www, 1, CLASS_IN, 60, &A_9);
    let mut update = Vec::new();
    write_request(&mut update, 2, &wire_name("copy.test"), (0, &[]), (1, &add));
    let update = read(
        &lab.path
            .answer(&update, &client("192.0.2.10"))
            .await
            .expect("an answer"),
    )
    .rcode;
    (indexed, reference, transfer, update)
}

/// An unserved zone gets no answer to a query on any transport, no transfer out and no
/// accepted update: each answers as for no zone (NOTAUTH), and the index keeps its rows in the
/// zone's own tree, none aside. Once the row says served, the same zone answers at once from
/// the rows the index already held (a secondary still refuses the update). NOTIFY out is
/// `xfr::notify`'s unit test.
#[tokio::test]
async fn an_unserved_zone_answers_no_query_transfer_update_or_notify() {
    let lab = lab().await;
    let (zone, path, _) = unserved(&lab).await;
    assert!(!zone.served);
    assert_eq!(
        answers(&lab, &path).await,
        (false, false, 9, rcode::NOTAUTH)
    );
    let stats = lab.catalog.load().index().stats();
    assert_eq!(
        (stats.zones, stats.scopes, stats.overlay_nodes, stats.aside),
        (1, 1, 0, 0),
        "{stats:?}"
    );
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    batch
        .put_typed(
            &ZONES,
            &zone.id,
            &Zone {
                served: true,
                ..zone
            },
        )
        .expect("encode");
    lab.commit(batch).await;
    assert_eq!(answers(&lab, &path).await, (true, true, 0, rcode::REFUSED));
    let stats = lab.catalog.load().index().stats();
    assert_eq!(
        (stats.zones, stats.scopes, stats.overlay_nodes, stats.aside),
        (2, 2, 2, 0),
        "{stats:?}"
    );
}

/// An unserved zone takes NOTIFY from its primary, which queues its refresh.
#[tokio::test]
async fn an_unserved_zone_takes_notify_and_refreshes() {
    let lab = lab().await;
    let (zone, path, notified) = unserved(&lab).await;
    let soa = Rdata::from_data(&support::soa("copy.test", 60));
    let (mut notify, mut out) = (Vec::new(), Vec::new());
    xfr_request(
        &mut notify,
        3,
        OPCODE_NOTIFY,
        &wire_name("copy.test"),
        TYPE_SOA,
        Some((60, soa.as_bytes())),
    );
    assert!(path.datagram(&notify, &client("192.0.2.53"), &mut out));
    assert_eq!(wire::parse_header(&out).expect("header").rcode, 0);
    assert_eq!(notified.0.lock().expect("notified").as_slice(), &[zone.id]);
}

/// The node's RRL defaults per security profile (`DnsLimitsSection::profile_default` in
/// `crates/tenko/src/config.rs`): `responses_per_second` and `errors_per_second`. Lab has
/// RRL off.
const PROFILES: [(&str, u32, u32); 2] = [("Home and Standard", 20, 10), ("Hardened", 5, 5)];

/// The UDP updates a domain controller sends in one registration round: 31 to 33 in the
/// Windows lab (E44).
const ROUND: usize = 33;

/// The update sink of a test whose updates never leave the responder.
struct Nowhere;

impl UpdateSink for Nowhere {
    fn submit(&self, _: &[u8], _: &Conn, _: ReplyPath) {}
}

/// A sender in a prefix IPAM knows: the node's default `exempt_known` exempts it.
const KNOWN: &str = "198.51.100.10";

/// A responder over the lab's catalog with an update path and the node's limiter at
/// `responses` and `errors` a second, exempting the prefix of [`KNOWN`] as IPAM would.
fn limited(lab: &Lab, responses: u32, errors: u32) -> Responder<Authoritative> {
    let settings = LimitSettings {
        rrl: Some(RrlSettings {
            responses_per_second: responses,
            errors_per_second: errors,
            ..RrlSettings::default()
        }),
        ..LimitSettings::default()
    };
    Responder::new(
        Authoritative::new(lab.catalog.clone()).with_rate_limiter(Arc::new(
            Limiter::new(settings).with_known_exempt(Arc::new(|client: IpAddr| {
                matches!(client, IpAddr::V4(v4) if v4.octets()[..3] == [198, 51, 100])
            })),
        )),
        CookieSecret::with_secret([5; 16]),
    )
    .with_updates(Arc::new(Nowhere))
    .with_metrics(false)
}

/// What the responder did with one message: its reply and whether the answer is truncated.
fn ask(
    responder: &Responder<Authoritative>,
    scratch: &mut Scratch,
    message: &[u8],
    from: &str,
    at: Instant,
) -> (Reply, bool) {
    let reply = responder.respond(message, &client(from), &Clock::now(), at, scratch);
    let tc = reply == Reply::Send && wire::parse_header(&scratch.out).is_some_and(|h| h.tc);
    (reply, tc)
}

/// How many of `count` copies of `message` from `from` leave the query path for the update
/// path; every other one gets the slip (an empty truncated answer) or nothing.
fn admitted(
    responder: &Responder<Authoritative>,
    scratch: &mut Scratch,
    message: &[u8],
    from: &str,
    count: usize,
    at: Instant,
) -> usize {
    let mut forwarded = 0;
    for _ in 0..count {
        match ask(responder, scratch, message, from, at) {
            (Reply::Forward { .. }, _) => forwarded += 1,
            (reply, tc) => assert!(reply == Reply::Drop || tc, "{reply:?}"),
        }
    }
    forwarded
}

/// DNS-17: UDP updates through the responder at each profile's defaults. A domain
/// controller's registration round passes, and the sender's own bucket limits it above
/// its rate plus the burst; another sender of its /24 and the /24's error answers are not
/// limited by it; a sender the node exempts (here one IPAM knows) is never limited; a second
/// later the sender has a second's tokens again. A limited update counts in the limiter and
/// never leaves the query path.
#[tokio::test]
async fn a_sender_has_its_own_update_bucket_at_the_node_defaults() {
    let lab = lab().await;
    let update = Msg::default().bytes(0x2136);
    let mut outside = Vec::new();
    xfr_request(
        &mut outside,
        7,
        OPCODE_QUERY,
        &wire_name("elsewhere.test"),
        TYPE_SOA,
        None,
    );
    let limited_count =
        || RRL_DROPPED_COUNTER.get(ResponseKind::Update.index()) + RRL_SLIPPED_COUNTER.get();
    for (profile, responses, errors) in PROFILES {
        let responder = limited(&lab, responses, errors);
        let s = &mut Scratch::new();
        let start = Instant::now();
        let burst = usize::try_from(responses + UPDATE_BURST).expect("small");
        let (controller, neighbor) = ("192.0.2.10", "192.0.2.11");

        let before = limited_count();
        assert_eq!(
            admitted(&responder, s, &update, controller, ROUND, start),
            ROUND,
            "{profile}: one registration round passes"
        );
        assert_eq!(
            admitted(&responder, s, &update, controller, 200 - ROUND, start),
            burst - ROUND,
            "{profile}: limited above the rate plus the burst"
        );
        assert_eq!(limited_count() - before, 200 - burst as u64, "{profile}");
        assert_eq!(
            admitted(&responder, s, &update, neighbor, ROUND, start),
            ROUND,
            "{profile}: another sender of the /24"
        );
        assert_eq!(
            ask(&responder, s, &outside, "192.0.2.12", start),
            (Reply::Send, false),
            "{profile}: the /24's error answers"
        );
        assert_eq!(
            admitted(&responder, s, &update, KNOWN, 1_000, start),
            1_000,
            "{profile}: an exempt sender is never limited"
        );
        let later = start + Duration::from_secs(1);
        let rate = usize::try_from(responses).expect("small");
        assert_eq!(
            admitted(&responder, s, &update, controller, rate + 10, later),
            rate,
            "{profile}: a second's tokens, no debt"
        );
    }
}

/// E44 F-5, RFC 8945 section 5.3: a limited UPDATE that carries a TSIG record is dropped,
/// never slipped, since the slip is an unsigned answer to a signed request (a Windows client
/// under secure-only updates logs it as an unsecured packet); the client sends it again. A
/// limited unsigned update keeps the slip.
#[tokio::test]
async fn a_limited_signed_update_is_dropped_never_slipped() {
    let lab = lab().await;
    let (_, responses, errors) = PROFILES[0];
    let responder = limited(&lab, responses, errors);
    let s = &mut Scratch::new();
    let start = Instant::now();
    let burst = usize::try_from(responses + UPDATE_BURST).expect("small");
    let add = Msg::default().add("new.example.test", 1, 60, &A_9);
    let mut signed = add.bytes(0x2136);
    assert!(Signer::request(Arc::clone(&lab.key)).sign(
        &mut signed,
        now(),
        0,
        &[],
        MAX_MESSAGE_LEN
    ));
    let dropped = || RRL_DROPPED_COUNTER.get(ResponseKind::Update.index());

    assert_eq!(
        admitted(&responder, s, &signed, "192.0.2.10", burst, start),
        burst
    );
    let before = (RRL_SLIPPED_COUNTER.get(), dropped());
    let replies: Vec<_> = (0..10)
        .map(|_| ask(&responder, s, &signed, "192.0.2.10", start))
        .collect();
    assert!(
        replies.iter().all(|reply| *reply == (Reply::Drop, false)),
        "{replies:?}"
    );
    assert_eq!(
        (RRL_SLIPPED_COUNTER.get() - before.0, dropped() - before.1),
        (0, 10)
    );

    let unsigned = add.bytes(0x2137);
    assert_eq!(
        admitted(&responder, s, &unsigned, "192.0.2.20", burst, start),
        burst
    );
    let slips = (0..10)
        .filter(|_| ask(&responder, s, &unsigned, "192.0.2.20", start) == (Reply::Send, true))
        .count();
    assert_eq!(slips, 5, "every second limited unsigned update is the slip");
}
