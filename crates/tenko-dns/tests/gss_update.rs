//! GSS-TSIG on the update path (WP13.2; DNS-28, TGL-09; identity plan sections 3.3 to
//! 3.6): TKEY through the update path, updates signed on a context, the principal's policy,
//! the ownership table of section 3.6 with `dns.name_owners`, the refusals of E43 (unknown
//! and expired contexts, a skewed signature, a replay), over a zone service on an
//! in-memory store and the catalog the node answers from.

mod support;

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tenko_core::dns::EncryptionType::Aes256CtsHmacSha1;
use tenko_core::dns::QueryTransport::{Doh, Dot, Tcp, Udp};
use tenko_core::{
    RequestCtx, SystemComponent,
    audit::AuditDraft,
    clock::testing,
    dns::{
        AclEntry, DnsName, KerberosUpdate, NameOwner, NameOwnerKey, Origin, OwnerSource, Ownership,
        PrincipalName, QueryTransport, Realm, RecordData, Rtype, ScopeName, SerialPolicy, Sid,
        SoaDefaults, TsigAlgorithm, UpdatePolicy, Zone, ZoneKind, tables::NAME_OWNERS,
    },
    testing::wait_until_async,
    timestamp::Timestamp,
};
use tenko_dns::{
    catalog::{self, CatalogHandle},
    index::{DefaultScopes, Index as _, Lookup},
    respond::{Conn, ReplyPath},
    server::{Hooks, Server, ServerConfig},
    store_feed,
    tkey::{
        GssContext, GssSettings, Tkey,
        testing::{Initiator, SPN, key, key_set, pair, realm},
        wire::{self as tkey_wire, answer_record, mode},
    },
    tsig::{self, GSS_TSIG, Mac, MacKey, Signer, TsigError, TsigKey, Verifier},
    update::{
        UpdatePath, UpdateSettings, UpdateSink,
        message::{CLASS_ANY, CLASS_IN, CLASS_NONE, TYPE_ANY, push_record, rcode, write_request},
        policy::{ProfileCell, UpdateProfile},
    },
    wire::{self, MAX_MESSAGE_LEN, TsigRecord},
    xfr::{
        self, Directory, StoreJournal, TransferAudit, TransferSink as _,
        inbound::{self, Fetched, Held, Primary, Step},
        message::{MAX_TRANSFER_MESSAGE, Record, TSIG_ROOM, read_answer},
        out::XfrOut,
    },
    zone::{
        NewZone, ZoneChange, ZoneConfig, ZoneService,
        acl::NewAcl,
        import::{ClaimRequest, ImportRequest, report_of},
        keys::NewKey,
        records::{Change, Op},
        zonefile,
    },
};
use tenko_store::{MemStore, ReadViewExt as _, Store, WriteBatch};
use tenko_vault::MemVault;
use tokio_util::sync::CancellationToken;

use support::{
    a, aaaa, dname,
    guarded::{
        Bench, DHCID, NO_LEASE, Ops, Sender, again, as_sent, audited_reason, cases, dhcid, lease,
        registered_ns, registration,
    },
    lines::Lines,
    ns, txt,
};

const ZONE: &str = "corp.example.test";
const KEY: &str = "update.corp.example.test";
const DOMAIN: &str = "S-1-5-21-1000-2000-3000";

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn sid(rid: u32) -> Sid {
    Sid::parse(&format!("{DOMAIN}-{rid}")).expect("sid")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[derive(Default)]
struct Audit(Mutex<Vec<AuditDraft>>);

impl TransferAudit for Audit {
    fn record(&self, draft: AuditDraft) {
        self.0.lock().expect("audit").push(draft);
    }
}

/// A principal of the tests and the two sides of its context.
struct Who {
    client: Arc<GssContext>,
    from: &'static str,
}

struct Lab {
    memory: Arc<MemStore>,
    zones: Arc<ZoneService>,
    path: UpdatePath,
    tkey: Arc<Tkey>,
    zone: Zone,
    hmac: Arc<TsigKey>,
    catalog: CatalogHandle,
    stop: CancellationToken,
    names: Mutex<u32>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn conn(from: &str) -> Conn {
    Conn {
        client: SocketAddr::new(from.parse().expect("address"), 40_000),
        local: "192.0.2.53:53".parse().expect("local"),
        transport: QueryTransport::Tcp,
    }
}

/// `corp.example.test`, secure only with ownership on: the list `ad-corp` takes every
/// principal of `CORP.EXAMPLE.TEST` and the TSIG key; Domain Admins (512) and Domain
/// Controllers (516) are privileged, group 1101 is `DnsUpdateProxy`. Records: `www` manual,
/// `host` from IPAM, `legacy` imported from AD without an owner, `old` dynamic without an
/// owner (written by TSIG before ownership).
#[allow(clippy::too_many_lines, reason = "the whole fixture in one place")]
async fn lab_with(ownership: Ownership, profile: UpdateProfile) -> Lab {
    let memory = Arc::new(MemStore::default());
    let vault = Arc::new(MemVault::with_store(Arc::clone(&memory)));
    let zones = ZoneService::with_direct_jobs(
        Arc::clone(&memory) as Arc<dyn Store>,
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
    let secret = tenko_dns::zone::encoding::base64_decode(created.secret.as_str()).expect("b64");
    let hmac = Arc::new(TsigKey::new(&name(KEY), TsigAlgorithm::HmacSha256, &secret));
    let (list, _) = zones
        .create_acl(
            &cx(),
            NewAcl {
                name: "ad-corp".to_owned(),
                entries: vec![
                    AclEntry::Kerberos {
                        realm: realm(),
                        principal: None,
                        from: None,
                        deny: false,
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
    let mut kerberos = KerberosUpdate::for_realm(realm());
    kerberos.ownership = ownership;
    kerberos.privileged = vec![sid(512), sid(516)];
    kerberos.update_proxy = Some(sid(1101));
    let written = zones
        .create(
            &cx(),
            NewZone {
                name: name(ZONE),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa: SoaDefaults::new(
                    name("ns1.corp.example.test"),
                    name("hostmaster.corp.example.test"),
                ),
                name_servers: vec![name("ns1.corp.example.test")],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: UpdatePolicy {
                    allowed: vec![list.id],
                    kerberos: Some(kerberos),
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
    let a = |owner: &str, last: u8, origin: Origin| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: Rtype::A,
        ttl: Some(300),
        records: vec![RecordData::A {
            address: std::net::Ipv4Addr::new(192, 0, 2, last),
        }],
        take_over: false,
        origin,
    };
    for change in [
        a("www.corp.example.test", 1, Origin::Manual),
        a("host.corp.example.test", 50, Origin::Ipam),
        a("legacy.corp.example.test", 60, Origin::Ad),
        a("old.corp.example.test", 70, Origin::Dynamic),
    ] {
        zones
            .change_records(&cx(), zone.id, &[change], false)
            .await
            .expect("records");
    }
    let mut feed = store_feed::register(Arc::clone(&memory) as Arc<dyn Store>).expect("feed");
    let catalog = catalog::initial(&mut feed).await.expect("catalog");
    let stop = CancellationToken::new();
    tokio::spawn(catalog::follow(feed, catalog.clone(), stop.child_token()));
    let directory = Arc::new(Directory::default());
    directory
        .load(&zones, &mut HashMap::new())
        .await
        .expect("directory");
    let tkey = Tkey::new(GssSettings::default());
    let path = UpdatePath::with_settings(
        catalog.clone(),
        directory,
        Arc::clone(&zones),
        Arc::new(ProfileCell::new(profile)),
        Arc::new(Audit::default()) as Arc<dyn TransferAudit>,
        stop.child_token(),
        UpdateSettings::default(),
    )
    .with_gss(Arc::clone(&tkey));
    Lab {
        memory,
        zones,
        path,
        tkey,
        zone,
        hmac,
        catalog,
        stop,
        names: Mutex::new(0),
    }
}

async fn lab() -> Lab {
    lab_with(Ownership::Windows, UpdateProfile::Standard).await
}

/// An update under construction.
#[derive(Default)]
struct Msg {
    prereq: (u16, Vec<u8>),
    update: (u16, Vec<u8>),
}

impl Msg {
    fn pre(mut self, owner: &str, rtype: u16, class: u16) -> Self {
        push_record(
            &mut self.prereq.1,
            &name(owner).to_wire(),
            rtype,
            class,
            0,
            &[],
        );
        self.prereq.0 += 1;
        self
    }

    fn rr(mut self, owner: &str, rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Self {
        push_record(
            &mut self.update.1,
            &name(owner).to_wire(),
            rtype,
            class,
            ttl,
            data,
        );
        self.update.0 += 1;
        self
    }

    fn add_a(mut self, owner: &str, last: u8) -> Self {
        push_record(
            &mut self.update.1,
            &name(owner).to_wire(),
            1,
            CLASS_IN,
            300,
            &[192, 0, 2, last],
        );
        self.update.0 += 1;
        self
    }

    fn add_srv(mut self, owner: &str) -> Self {
        let mut data = vec![0, 0, 0, 100, 1, 133];
        data.extend_from_slice(&name("dc01.corp.example.test").to_wire());
        push_record(
            &mut self.update.1,
            &name(owner).to_wire(),
            33,
            CLASS_IN,
            600,
            &data,
        );
        self.update.0 += 1;
        self
    }

    fn delete_name(mut self, owner: &str) -> Self {
        push_record(
            &mut self.update.1,
            &name(owner).to_wire(),
            TYPE_ANY,
            CLASS_ANY,
            0,
            &[],
        );
        self.update.0 += 1;
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_request(
            &mut out,
            0x2136,
            &name(ZONE).to_wire(),
            (self.prereq.0, &self.prereq.1),
            (self.update.0, &self.update.1),
        );
        out
    }
}

/// What came back.
#[derive(Debug, PartialEq, Eq)]
struct Got {
    rcode: u8,
    tsig_error: Option<u16>,
}

fn read(answer: &[u8]) -> Got {
    let header = wire::parse_header(answer).expect("header");
    Got {
        rcode: header.rcode,
        tsig_error: tsig::find(answer).expect("tsig").map(|view| view.error),
    }
}

const NOERROR: Got = Got {
    rcode: 0,
    tsig_error: Some(0),
};
const REFUSED: Got = Got {
    rcode: 5,
    tsig_error: Some(0),
};

impl Lab {
    /// A principal with its context adopted by the node.
    fn who(&self, principal: &str, sid: Option<Sid>, groups: Vec<Sid>, from: &'static str) -> Who {
        let mut count = self.names.lock().expect("names");
        *count += 1;
        let label = format!("ctx-{count}");
        let mut key_name = vec![u8::try_from(label.len()).expect("short")];
        key_name.extend_from_slice(label.as_bytes());
        key_name.extend_from_slice(&name(ZONE).to_wire());
        let address: IpAddr = from.parse().expect("address");
        let (acceptor, client) = pair(&key_name, principal, sid, groups, address, now());
        self.tkey.adopt(acceptor);
        Who { client, from }
    }

    /// Sends `msg` signed by `who` and checks the answer's signature.
    async fn gss(&self, who: &Who, msg: &Msg) -> Got {
        let mut message = msg.bytes();
        let mut signer = Signer::request(MacKey::Gss(Arc::clone(&who.client)));
        assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        let answer = self
            .path
            .answer(&message, &conn(who.from))
            .await
            .expect("an answer");
        let got = read(&answer);
        if got.tsig_error == Some(0) {
            let mut verifier = Verifier::new(
                MacKey::Gss(Arc::clone(&who.client)),
                signer.last_mac().expect("mac"),
            );
            verifier
                .verify(&answer, now())
                .expect("the answer is signed with the context");
        }
        got
    }

    /// What the node answers for the SRV records at `owner`.
    fn found(&self, owner: &str) -> &'static str {
        let catalog = self.catalog.load();
        match catalog
            .index()
            .lookup(&DefaultScopes, &name(owner).to_wire(), Rtype::SRV)
        {
            Lookup::Answer { .. } => "an answer",
            Lookup::Delegation { .. } => "a referral",
            _ => "something else",
        }
    }

    async fn indexed(&self) {
        let revision = self.zones.view(None).await.expect("view").revision();
        wait_until_async("the index holds what was written", || async {
            self.catalog.revision() >= revision
        })
        .await;
    }

    async fn tsig(&self, msg: &Msg) -> Got {
        let mut message = msg.bytes();
        let mut signer = Signer::request(Arc::clone(&self.hmac));
        assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        read(
            &self
                .path
                .answer(&message, &conn("192.0.2.200"))
                .await
                .expect("an answer"),
        )
    }

    async fn owner(&self, owner: &str) -> Option<NameOwner> {
        let view = self.zones.view(None).await.expect("view");
        view.get_typed(
            &NAME_OWNERS,
            &NameOwnerKey {
                zone: self.zone.id,
                scope: ScopeName::DEFAULT,
                name: name(owner),
            },
        )
        .expect("read")
        .map(|(owner, _)| owner)
    }

    async fn rrset(&self, owner: &str, rtype: Rtype) -> Option<tenko_core::dns::RrSet> {
        let view = self.zones.view(None).await.expect("view");
        view.get_typed(
            &tenko_core::dns::tables::RRSETS,
            &tenko_core::dns::RrSetKey {
                zone: self.zone.id,
                scope: ScopeName::DEFAULT,
                name: name(owner),
                rtype,
            },
        )
        .expect("read")
        .map(|(rrset, _)| rrset)
    }

    async fn audit(&self) -> Vec<AuditDraft> {
        let view = self.zones.view(None).await.expect("view");
        view.scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record.draft)
        .collect()
    }

    async fn set_hold(&self, owner: &str, until: Timestamp) {
        let mut row = self.owner(owner).await.expect("an owner");
        row.hold_until = Some(until);
        let mut batch = WriteBatch::for_request(&cx());
        batch
            .put_typed(
                &NAME_OWNERS,
                &NameOwnerKey {
                    zone: self.zone.id,
                    scope: ScopeName::DEFAULT,
                    name: name(owner),
                },
                &row,
            )
            .expect("encode");
        self.memory.propose(batch).await.expect("write");
    }
}

fn context_of(draft: &AuditDraft, key: &str) -> Option<String> {
    draft.details.context.get(key).cloned()
}

/// DNS-28: an update signed with GSS-TSIG is verified on the node's context, applied, and
/// answered signed with the context; the RRset records the principal, the name gets its
/// creator as owner, and the audit record carries the principal, its SID and the decision.
#[tokio::test]
async fn dns_28_a_gss_tsig_update_records_its_principal_and_owner() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a("pc01.corp.example.test", 21))
            .await,
        NOERROR
    );
    let rrset = lab
        .rrset("pc01.corp.example.test", Rtype::A)
        .await
        .expect("written");
    assert_eq!(rrset.origin, Origin::Dynamic);
    assert_eq!(rrset.key, None);
    assert_eq!(
        rrset.principal,
        Some(PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"))
    );
    let owner = lab.owner("pc01.corp.example.test").await.expect("an owner");
    assert_eq!(owner.sid, Some(sid(1001)));
    assert_eq!(owner.hold_until, None);
    let applied = lab
        .audit()
        .await
        .into_iter()
        .find(|draft| draft.action.as_str() == "dns.update.apply")
        .expect("audited");
    assert_eq!(
        context_of(&applied, "principal").as_deref(),
        Some("pc01$@CORP.EXAMPLE.TEST")
    );
    assert_eq!(context_of(&applied, "sid"), Some(sid(1001).to_string()));
    assert_eq!(context_of(&applied, "ownership").as_deref(), Some("owner"));
    assert_eq!(context_of(&applied, "key"), None);
}

/// DNS-28, E46: the rows of the ownership table of section 3.6 that need no imported owner
/// SIDs from a Windows source: a new name, an owned name, the owner, a privileged group, a member of
/// `DnsUpdateProxy`, the locator names, a record of IPAM, a manual record, a TSIG update.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the table of section 3.6 in one sequence"
)]
async fn dns_28_e46_the_ownership_table() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let dc = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let proxy = lab.who(
        "dhcp$@CORP.EXAMPLE.TEST",
        Some(sid(1003)),
        vec![sid(1101)],
        "192.0.2.3",
    );
    // A new name: the creator owns it.
    let pc01 = "pc01.corp.example.test";
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(pc01, 21)).await,
        NOERROR
    );
    // An owned name: another principal is refused, the owner and a privileged one pass.
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(pc01, 22)).await,
        REFUSED
    );
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(pc01, 23)).await,
        NOERROR
    );
    assert_eq!(lab.gss(&dc, &Msg::default().add_a(pc01, 24)).await, NOERROR);
    assert_eq!(
        lab.owner(pc01).await.expect("owner").sid,
        Some(sid(1001)),
        "kept"
    );
    // TSIG does not change an owned name, and takes no ownership elsewhere.
    assert_eq!(lab.tsig(&Msg::default().add_a(pc01, 25)).await, REFUSED);
    assert_eq!(
        lab.tsig(&Msg::default().add_a("printer.corp.example.test", 26))
            .await,
        NOERROR
    );
    assert_eq!(lab.owner("printer.corp.example.test").await, None);
    // Dynamic records without an owner: the next principal becomes the owner.
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a("old.corp.example.test", 71))
            .await,
        NOERROR
    );
    assert_eq!(
        lab.owner("old.corp.example.test").await.expect("owner").sid,
        Some(sid(1002))
    );
    // DnsUpdateProxy leaves a new name unowned; the next principal owns it.
    let pc09 = "pc09.corp.example.test";
    assert_eq!(
        lab.gss(&proxy, &Msg::default().add_a(pc09, 90)).await,
        NOERROR
    );
    assert_eq!(lab.owner(pc09).await, None);
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(pc09, 91)).await,
        NOERROR
    );
    assert_eq!(lab.owner(pc09).await.expect("owner").sid, Some(sid(1002)));
    // Locator names: privileged principals only, and no owner kept.
    let ldap = "_ldap._tcp.corp.example.test";
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_srv(ldap)).await,
        REFUSED
    );
    assert_eq!(lab.gss(&dc, &Msg::default().add_srv(ldap)).await, NOERROR);
    assert_eq!(lab.owner(ldap).await, None);
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(ZONE, 99)).await,
        REFUSED,
        "the apex"
    );
    // A record of IPAM: the origin rule refuses it, for a privileged principal too.
    assert_eq!(
        lab.gss(&dc, &Msg::default().add_a("host.corp.example.test", 51))
            .await,
        REFUSED
    );
    // A manual record: privileged principals only.
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a("www.corp.example.test", 2))
            .await,
        REFUSED
    );
    assert_eq!(
        lab.gss(&dc, &Msg::default().add_a("www.corp.example.test", 2))
            .await,
        NOERROR
    );
    // WP13.4: a privileged principal that writes a name without an owner owns it, as the
    // creator does on Windows; another principal cannot take it afterwards.
    let www = lab.owner("www.corp.example.test").await.expect("owned");
    assert_eq!(www.sid, Some(sid(1000)));
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a("www.corp.example.test", 3))
            .await,
        REFUSED
    );
}

/// DNS-28, E46: a record imported from AD without an owner is claimed only by the host it
/// names (or changed by a privileged principal); the claimant becomes the owner.
#[tokio::test]
async fn dns_28_e46_an_imported_name_is_claimed_by_its_own_host() {
    let lab = lab().await;
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let legacy = lab.who(
        "LEGACY$@CORP.EXAMPLE.TEST",
        Some(sid(1004)),
        vec![sid(515)],
        "192.0.2.60",
    );
    let name = "legacy.corp.example.test";
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(name, 61)).await,
        REFUSED
    );
    assert_eq!(
        lab.gss(&legacy, &Msg::default().add_a(name, 61)).await,
        NOERROR
    );
    let owner = lab.owner(name).await.expect("claimed");
    assert_eq!(owner.sid, Some(sid(1004)));
    let applied = lab
        .audit()
        .await
        .into_iter()
        .rfind(|draft| draft.action.as_str() == "dns.update.apply")
        .expect("audited");
    assert_eq!(
        context_of(&applied, "ownership").as_deref(),
        Some("claimed")
    );
}

/// DNS-28, E46: a name whose last record went keeps its owner for the hold: another
/// principal is refused within it, the owner may come back (the hold ends), and once the
/// hold has passed the name is new again.
#[tokio::test]
async fn dns_28_e46_a_removed_name_is_held_for_its_owner() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let pc01 = "pc01.corp.example.test";
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(pc01, 21)).await,
        NOERROR
    );
    assert_eq!(
        lab.gss(&alice, &Msg::default().delete_name(pc01)).await,
        NOERROR
    );
    let held = lab.owner(pc01).await.expect("held");
    let until = held.hold_until.expect("a hold");
    let days = until.unix_nanos() - held.since.unix_nanos();
    assert!(
        days >= 14 * 86_400 * 1_000_000_000,
        "fourteen days by default"
    );
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(pc01, 22)).await,
        REFUSED,
        "within the hold"
    );
    assert_eq!(
        lab.tsig(&Msg::default().add_a(pc01, 22)).await,
        REFUSED,
        "TSIG too"
    );
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(pc01, 23)).await,
        NOERROR,
        "the owner"
    );
    assert_eq!(
        lab.owner(pc01).await.expect("owner").hold_until,
        None,
        "the hold ended"
    );
    // After the hold the name is new again.
    assert_eq!(
        lab.gss(&alice, &Msg::default().delete_name(pc01)).await,
        NOERROR
    );
    let past = Timestamp::now()
        .checked_sub(Duration::from_secs(60))
        .expect("a past time");
    lab.set_hold(pc01, past).await;
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(pc01, 24)).await,
        NOERROR,
        "after the hold"
    );
    assert_eq!(lab.owner(pc01).await.expect("owner").sid, Some(sid(1002)));
}

/// OPS-09: the end of a hold takes the name from its owner for good, so while the clock guard
/// holds the clock no hold has passed, whatever the clock shows.
#[tokio::test]
async fn a_hold_does_not_pass_while_the_clock_is_held() {
    let lab = lab().await;
    let who = |principal: &str, rid, group, from| {
        let principal = format!("{principal}@CORP.EXAMPLE.TEST");
        lab.who(&principal, Some(sid(rid)), vec![sid(group)], from)
    };
    let owner = who("pc01$", 1001, 515, "192.0.2.21");
    let other = who("pc02$", 1002, 515, "192.0.2.22");
    let controller = who("dc01$", 1000, 516, "192.0.2.2");
    let past = Timestamp::now()
        .checked_sub(Duration::from_secs(60))
        .expect("a past time");
    let names = ["pc01", "one", "two"].map(|label| format!("{label}.corp.example.test"));
    let mut ended = Vec::new();
    for name in &names {
        for msg in [
            Msg::default().add_a(name, 21),
            Msg::default().delete_name(name),
        ] {
            assert_eq!(lab.gss(&owner, &msg).await, NOERROR);
        }
        lab.set_hold(name, past).await;
        ended.push(lab.owner(name).await.expect("an owner"));
    }
    let [taken, back, given] = &names;

    // Fifteen days ahead, past every hold of fourteen.
    let clock = testing::hold_jump(15 * 86_400_000, past);
    let take = Msg::default().add_a(taken, 22);
    assert_eq!(lab.gss(&other, &take).await, REFUSED);
    assert_eq!(lab.tsig(&take).await, REFUSED);
    assert_eq!(lab.owner(taken).await.as_ref(), Some(&ended[0]));
    // The owner comes back to its name, and a controller's update leaves it to the owner.
    for (signer, name, held) in [(&owner, back, &ended[1]), (&controller, given, &ended[2])] {
        let add = Msg::default().add_a(name, 23);
        assert_eq!(lab.gss(signer, &add).await, NOERROR);
        let mut kept = held.clone();
        kept.hold_until = None;
        assert_eq!(lab.owner(name).await, Some(kept));
    }
    // A refresh by the owner is no new ownership, so it writes nothing.
    lab.set_hold(back, past).await;
    let revision = async || lab.zones.view(None).await.expect("view").revision();
    let before = revision().await;
    let refresh = Msg::default().add_a(back, 23);
    assert_eq!(lab.gss(&owner, &refresh).await, NOERROR);
    assert_eq!(revision().await, before);

    drop(clock);
    assert_eq!(lab.gss(&owner, &refresh).await, NOERROR);
    assert_ne!(revision().await, before, "it owns the name anew");
    assert_eq!(lab.gss(&other, &take).await, NOERROR, "the name is free");
    assert_eq!(lab.owner(taken).await.expect("owner").sid, Some(sid(1002)));
}

/// DNS-28: an MIT principal (no PAC, no SID) owns by name; with `ownership = none` a zone
/// keeps no owners, unless the Hardened profile is in force.
#[tokio::test]
async fn dns_28_ownership_by_name_and_the_profiles() {
    let lab = lab().await;
    let carol = lab.who("carol@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.30");
    let dave = lab.who("dave@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.31");
    let ws = "ws.corp.example.test";
    assert_eq!(
        lab.gss(&carol, &Msg::default().add_a(ws, 30)).await,
        NOERROR
    );
    assert_eq!(lab.gss(&dave, &Msg::default().add_a(ws, 31)).await, REFUSED);
    assert_eq!(
        lab.gss(&carol, &Msg::default().add_a(ws, 32)).await,
        NOERROR
    );
    let off = lab_with(Ownership::None, UpdateProfile::Standard).await;
    let carol = off.who("carol@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.30");
    let dave = off.who("dave@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.31");
    assert_eq!(
        off.gss(&carol, &Msg::default().add_a(ws, 30)).await,
        NOERROR
    );
    assert_eq!(off.owner(ws).await, None);
    assert_eq!(off.gss(&dave, &Msg::default().add_a(ws, 31)).await, NOERROR);
    let hardened = lab_with(Ownership::None, UpdateProfile::Hardened).await;
    let carol = hardened.who("carol@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.30");
    let dave = hardened.who("dave@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.31");
    assert_eq!(
        hardened.gss(&carol, &Msg::default().add_a(ws, 30)).await,
        NOERROR
    );
    assert_eq!(
        hardened.gss(&dave, &Msg::default().add_a(ws, 31)).await,
        REFUSED,
        "Hardened keeps ownership"
    );
}

/// DNS-28, TGL-09: the principal's realm must be the zone's; an unsigned update is refused
/// in a zone that requires a signature.
#[tokio::test]
async fn dns_28_the_policy_checks_the_principal() {
    let lab = lab().await;
    let eve = lab.who("eve@OTHER.EXAMPLE.TEST", None, Vec::new(), "192.0.2.40");
    assert_eq!(
        lab.gss(&eve, &Msg::default().add_a("eve.corp.example.test", 40))
            .await,
        REFUSED
    );
    let unsigned = Msg::default().add_a("anon.corp.example.test", 41).bytes();
    let answer = lab
        .path
        .answer(&unsigned, &conn("192.0.2.41"))
        .await
        .expect("answer");
    assert_eq!(wire::parse_header(&answer).expect("header").rcode, 5);
}

/// DNS-28, E43: on a node that holds the account's keys an update on an unknown or expired
/// context is REFUSED with BADKEY, a skewed signature NOTAUTH with BADTIME, and a replayed
/// signed update NOTAUTH with BADSIG.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the four refusals of E43 in one place"
)]
async fn dns_28_e43_unknown_expired_skewed_and_replayed() {
    let lab = lab().await;
    install(&lab.tkey);
    let msg = Msg::default().add_a("pc05.corp.example.test", 50);
    // Unknown: the client's side of a context the node never held.
    let (_, stranger) = pair(
        b"\x07unknown\x04corp\x07example\x04test\x00",
        "pc05$@CORP.EXAMPLE.TEST",
        None,
        Vec::new(),
        "192.0.2.50".parse().expect("address"),
        now(),
    );
    let mut message = msg.bytes();
    assert!(Signer::request(MacKey::Gss(stranger)).sign(
        &mut message,
        now(),
        0,
        &[],
        MAX_MESSAGE_LEN
    ));
    let answer = lab
        .path
        .answer(&message, &conn("192.0.2.50"))
        .await
        .expect("answer");
    assert_eq!(
        read(&answer),
        Got {
            rcode: 5,
            tsig_error: Some(17)
        }
    );
    // Expired: a context whose hour has passed.
    let (acceptor, client) = pair(
        b"\x07expired\x04corp\x07example\x04test\x00",
        "pc05$@CORP.EXAMPLE.TEST",
        None,
        Vec::new(),
        "192.0.2.50".parse().expect("address"),
        now() - 7_200,
    );
    lab.tkey.adopt(acceptor);
    let mut message = msg.bytes();
    assert!(Signer::request(MacKey::Gss(client)).sign(
        &mut message,
        now(),
        0,
        &[],
        MAX_MESSAGE_LEN
    ));
    let answer = lab
        .path
        .answer(&message, &conn("192.0.2.50"))
        .await
        .expect("answer");
    assert_eq!(
        read(&answer),
        Got {
            rcode: 5,
            tsig_error: Some(17)
        }
    );
    // Skewed: signed 400 s ago.
    let pc05 = lab.who("pc05$@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.50");
    let mut message = msg.bytes();
    assert!(Signer::request(MacKey::Gss(Arc::clone(&pc05.client))).sign(
        &mut message,
        now() - 400,
        0,
        &[],
        MAX_MESSAGE_LEN
    ));
    let answer = lab
        .path
        .answer(&message, &conn("192.0.2.50"))
        .await
        .expect("answer");
    assert_eq!(
        read(&answer),
        Got {
            rcode: 9,
            tsig_error: Some(18)
        }
    );
    // Replayed: the same signed update twice.
    let mut message = msg.bytes();
    assert!(Signer::request(MacKey::Gss(Arc::clone(&pc05.client))).sign(
        &mut message,
        now(),
        0,
        &[],
        MAX_MESSAGE_LEN
    ));
    let first = lab
        .path
        .answer(&message, &conn("192.0.2.50"))
        .await
        .expect("answer");
    assert_eq!(read(&first).rcode, 0);
    let again = lab
        .path
        .answer(&message, &conn("192.0.2.50"))
        .await
        .expect("answer");
    assert_eq!(
        read(&again),
        Got {
            rcode: 9,
            tsig_error: Some(16)
        }
    );
}

/// DNS-28, E43 in process: a TKEY negotiation through the update path establishes a
/// context with the account's keys, and an update signed on it is applied; a path whose
/// node holds no keys answers TKEY REFUSED.
#[tokio::test]
async fn dns_28_e43_tkey_then_a_signed_update_through_the_update_path() {
    let lab = lab().await;
    let mut query = Vec::new();
    let key_name = b"\x0bpc07-tkey-1\x04corp\x07example\x04test\x00";
    let service_key = key(tenko_core::dns::EncryptionType::Aes256CtsHmacSha1, 0x77);
    let mut init = Initiator::new(
        service_key.clone(),
        5,
        "pc07$",
        i64::try_from(now()).expect("now"),
    );
    tkey_wire::write_query(
        &mut query,
        1,
        key_name,
        GSS_TSIG,
        mode::GSSAPI,
        &init.spnego_token(),
        0,
    );
    let answer = lab
        .path
        .answer(&query, &conn("192.0.2.70"))
        .await
        .expect("answer");
    assert_eq!(
        wire::parse_header(&answer).expect("header").rcode,
        5,
        "no keys yet"
    );
    lab.tkey
        .handle()
        .install(realm(), &[SPN.to_owned()], key_set(&service_key, 5))
        .expect("install");
    init.now += 1;
    init.cusec += 1;
    tkey_wire::write_query(
        &mut query,
        2,
        key_name,
        GSS_TSIG,
        mode::GSSAPI,
        &init.spnego_token(),
        0,
    );
    let answer = lab
        .path
        .answer(&query, &conn("192.0.2.70"))
        .await
        .expect("answer");
    let (_, error, token) = answer_record(&answer).expect("parses").expect("record");
    assert_eq!(error, 0);
    let client = init.finish(key_name, token, "192.0.2.53".parse().expect("server"));
    let pc07 = Who {
        client,
        from: "192.0.2.70",
    };
    assert_eq!(
        lab.gss(&pc07, &Msg::default().add_a("pc07.corp.example.test", 77))
            .await,
        NOERROR
    );
    assert!(lab.catalog.revision().0 > 0);
    let realm_of = Realm::new("CORP.EXAMPLE.TEST").expect("realm");
    assert_eq!(
        lab.tkey.handle().installed().map(|(realm, _)| realm),
        Some(realm_of)
    );
}

/// DNS-28, E46 (review): a name owned by a SID is not taken over by a ticket of the same
/// name without a PAC (a recreated account, `PA-PAC-REQUEST` false); a wildcard name is
/// for privileged principals only; an owner left without a hold on a name whose records
/// went outside the update path is stale, and the name is new again.
#[tokio::test]
async fn dns_28_e46_sid_owners_wildcards_and_stale_owners() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let no_pac = lab.who("pc01$@CORP.EXAMPLE.TEST", None, Vec::new(), "192.0.2.21");
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let dc = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let pc01 = "pc01.corp.example.test";
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(pc01, 21)).await,
        NOERROR
    );
    assert_eq!(
        lab.gss(&no_pac, &Msg::default().add_a(pc01, 29)).await,
        REFUSED,
        "no SID"
    );
    let wildcard = "*.corp.example.test";
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(wildcard, 66)).await,
        REFUSED
    );
    assert_eq!(
        lab.gss(&dc, &Msg::default().add_a(wildcard, 66)).await,
        NOERROR
    );
    assert_eq!(lab.owner(wildcard).await, None);
    // An owner row without a hold on a name without records: stale.
    let gone = "gone.corp.example.test";
    lab.put_owner(
        gone,
        NameOwner {
            sid: Some(sid(1001)),
            principal: PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"),
            since: Timestamp::now(),
            hold_until: None,
            how: OwnerSource::Created,
        },
    )
    .await;
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(gone, 70)).await,
        NOERROR
    );
    assert_eq!(lab.owner(gone).await.expect("owner").sid, Some(sid(1002)));
}

// WP13.4: the remaining rows of E46.

/// The Windows file of the E46 table: `srv01` static (no aging mark), `ws05` and `ws06`
/// dynamic (`[AGE:n]`), `mixed` with one dynamic and one static record, `txt01` an aged
/// record of a type no client registers for itself, and a WINS record, which is a loss.
const WINDOWS_FILE: &str = "\
;  Database file corp.example.test.dns for corp.example.test zone.
@                       [AGE:0] 3600 WINS L1 C900 ( 192.0.2.9 )
srv01                   1200    A       192.0.2.10
ws05                    [AGE:3660412]   1200    A       192.0.2.15
ws06                    [AGE:3660413]   1200    A       192.0.2.16
mixed                   [AGE:3660414]   1200    A       192.0.2.17
                        1200    A       192.0.2.18
txt01                   [AGE:3660415]   1200    TXT     \"an aged record of another type\"
";

/// Who acts in a row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Actor {
    /// PC01$, a member computer (SID 1001).
    Pc01,
    /// PC02$, another member computer (1002).
    Pc02,
    /// PC07$, the computer an administrator hands names to (1007).
    Pc07,
    /// DC01$, a domain controller (1000, Domain Controllers).
    Dc,
    /// An administrator (1500, Domain Admins).
    Admin,
    /// WS05$ (1005), the host a Windows file's dynamic record names.
    Ws05,
    /// WS06$ (1006), the owner a migration adapter read.
    Ws06,
    /// A rebuilt WS06$ under a new account (1099): the same name, another SID.
    Ws06Rebuilt,
    /// SRV01$ (1010), whose record is static in the file.
    Srv01,
    /// The TSIG key of the list.
    Tsig,
}

/// What a row does.
enum Do {
    /// A signed update.
    Update(Actor, Msg),
    /// An administrator's release through the zone service.
    Release(&'static str),
    /// An administrator's assignment to PC07$ with its SID.
    Assign(&'static str),
    /// An administrator's assignment that the zone service refuses with this code.
    AssignRefused(&'static str, &'static str),
    /// A migration adapter's owner (MIG-06): WS06$ with its SID.
    ImportOwner(&'static str),
    /// An administrator adds a manual AAAA record through the API.
    Manual(&'static str),
}

/// One row: what is done, the answer, and the owner of the name after it (by RID and how).
struct Row {
    what: &'static str,
    name: &'static str,
    action: Do,
    expect: Option<Got>,
    owner: Option<(u32, OwnerSource)>,
}

/// DNS-28, MIG-06, E46: the rows WP13.4 adds to the table of
/// section 3.6, in one sequence on one zone: a controller's own name, a refresh, the
/// static records beside an owner's, the Windows file's import marking, the owner of the
/// Windows adapter, release and assignment.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the table is the test")]
async fn dns_28_e46_the_remaining_rows() {
    let lab = lab().await;
    // The Windows file first: the preview lists what it would mark `ad` and what it keeps
    // `manual`, and the import carries the approval of that list.
    let request = |approval| tenko_dns::zone::import::ImportRequest {
        zone: lab.zone.id,
        scope: ScopeName::DEFAULT,
        text: WINDOWS_FILE.to_owned(),
        replace: false,
        dialect: tenko_dns::zone::zonefile::Dialect::Windows,
        claim: tenko_dns::zone::import::ClaimRequest {
            approval,
            ..Default::default()
        },
    };
    let preview = lab
        .zones
        .preview_import(&cx(), &request(None))
        .await
        .expect("preview");
    assert_eq!(preview.claimable, 2, "ws05 and ws06; mixed stays manual");
    let listed: Vec<(&str, &str)> = preview
        .claimable_names
        .iter()
        .map(|entry| (entry.name.as_str(), entry.claimant.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            ("ws05.corp.example.test", "WS05$"),
            ("ws06.corp.example.test", "WS06$")
        ]
    );
    assert_eq!(
        preview.held_back, 1,
        "mixed: a static record beside the aged one"
    );
    assert_eq!(preview.lost, 1, "the WINS record");
    let digest = preview
        .claimable_digest
        .as_deref()
        .expect("a digest")
        .parse()
        .expect("the digest reads");
    let (job, _) = lab
        .zones
        .start_import(&cx(), request(Some(digest)))
        .await
        .expect("import");
    let direct = lab.zones.direct_jobs().expect("direct jobs");
    let report =
        tenko_dns::zone::import::report_of(&direct.job(job).expect("job")).expect("report");
    assert_eq!(report.claimable, 2);
    assert_eq!(
        lab.rrset("txt01.corp.example.test", Rtype::TXT)
            .await
            .expect("imported")
            .origin,
        Origin::Manual,
        "only A, AAAA and PTR records become claimable"
    );
    for (owner, origin) in [
        ("srv01.corp.example.test", Origin::Manual),
        ("ws05.corp.example.test", Origin::Ad),
        ("ws06.corp.example.test", Origin::Ad),
        ("mixed.corp.example.test", Origin::Manual),
    ] {
        assert_eq!(
            lab.rrset(owner, Rtype::A).await.expect("imported").origin,
            origin,
            "{owner}"
        );
    }
    let who = |actor: Actor| -> Option<Who> {
        let (principal, rid, groups): (&str, u32, Vec<Sid>) = match actor {
            Actor::Pc01 => ("pc01$@CORP.EXAMPLE.TEST", 1001, vec![sid(515)]),
            Actor::Pc02 => ("pc02$@CORP.EXAMPLE.TEST", 1002, vec![sid(515)]),
            Actor::Pc07 => ("pc07$@CORP.EXAMPLE.TEST", 1007, vec![sid(515)]),
            Actor::Dc => ("dc01$@CORP.EXAMPLE.TEST", 1000, vec![sid(516)]),
            Actor::Admin => ("administrator@CORP.EXAMPLE.TEST", 1500, vec![sid(512)]),
            Actor::Ws05 => ("WS05$@CORP.EXAMPLE.TEST", 1005, vec![sid(515)]),
            Actor::Ws06 => ("WS06$@CORP.EXAMPLE.TEST", 1006, vec![sid(515)]),
            Actor::Ws06Rebuilt => ("WS06$@CORP.EXAMPLE.TEST", 1099, vec![sid(515)]),
            Actor::Srv01 => ("SRV01$@CORP.EXAMPLE.TEST", 1010, vec![sid(515)]),
            Actor::Tsig => return None,
        };
        Some(lab.who(principal, Some(sid(rid)), groups, "192.0.2.30"))
    };
    let pc01 = "pc01.corp.example.test";
    let dc01 = "dc01.corp.example.test";
    let ws05 = "ws05.corp.example.test";
    let ws06 = "ws06.corp.example.test";
    let spare = "spare.corp.example.test";
    let created = OwnerSource::Created;
    let rows = vec![
        Row {
            what: "a controller creates its host name and owns it",
            name: dc01,
            action: Do::Update(Actor::Dc, Msg::default().add_a(dc01, 2)),
            expect: Some(NOERROR),
            owner: Some((1000, created)),
        },
        Row {
            what: "a member computer cannot take a controller's name",
            name: dc01,
            action: Do::Update(Actor::Pc02, Msg::default().add_a(dc01, 66)),
            expect: Some(REFUSED),
            owner: Some((1000, created)),
        },
        Row {
            what: "TSIG cannot either",
            name: dc01,
            action: Do::Update(Actor::Tsig, Msg::default().add_a(dc01, 66)),
            expect: Some(REFUSED),
            owner: Some((1000, created)),
        },
        Row {
            what: "a Domain Admin changes it, the owner stays",
            name: dc01,
            action: Do::Update(Actor::Admin, Msg::default().add_a(dc01, 3)),
            expect: Some(NOERROR),
            owner: Some((1000, created)),
        },
        Row {
            what: "a member creates its own name",
            name: pc01,
            action: Do::Update(Actor::Pc01, Msg::default().add_a(pc01, 21)),
            expect: Some(NOERROR),
            owner: Some((1001, created)),
        },
        Row {
            what: "an administrator adds a manual record beside it",
            name: pc01,
            action: Do::Manual(pc01),
            expect: None,
            owner: Some((1001, created)),
        },
        Row {
            what: "a refresh (the same data again) keeps the owner",
            name: pc01,
            action: Do::Update(Actor::Pc01, Msg::default().add_a(pc01, 21)),
            expect: Some(NOERROR),
            owner: Some((1001, created)),
        },
        Row {
            what: "the owner cannot delete the manual record beside its own",
            name: pc01,
            action: Do::Update(Actor::Pc01, Msg::default().delete_name(pc01)),
            expect: Some(REFUSED),
            owner: Some((1001, created)),
        },
        Row {
            what: "a static record of the Windows file is not claimable by its host",
            name: "srv01.corp.example.test",
            action: Do::Update(
                Actor::Srv01,
                Msg::default().add_a("srv01.corp.example.test", 11),
            ),
            expect: Some(REFUSED),
            owner: None,
        },
        Row {
            what: "another host cannot claim a dynamic record of the file",
            name: ws05,
            action: Do::Update(Actor::Pc02, Msg::default().add_a(ws05, 66)),
            expect: Some(REFUSED),
            owner: None,
        },
        Row {
            what: "its own host claims it",
            name: ws05,
            action: Do::Update(Actor::Ws05, Msg::default().add_a(ws05, 15)),
            expect: Some(NOERROR),
            owner: Some((1005, OwnerSource::Claimed)),
        },
        Row {
            what: "the Windows adapter's owner (MIG-06) is written as imported",
            name: ws06,
            action: Do::ImportOwner(ws06),
            expect: None,
            owner: Some((1006, OwnerSource::Imported)),
        },
        Row {
            what: "a rebuilt account of the same name is refused (the SID decides)",
            name: ws06,
            action: Do::Update(Actor::Ws06Rebuilt, Msg::default().add_a(ws06, 16)),
            expect: Some(REFUSED),
            owner: Some((1006, OwnerSource::Imported)),
        },
        Row {
            what: "the imported owner refreshes its record",
            name: ws06,
            action: Do::Update(Actor::Ws06, Msg::default().add_a(ws06, 16)),
            expect: Some(NOERROR),
            owner: Some((1006, OwnerSource::Imported)),
        },
        Row {
            what: "an administrator releases the claimed name",
            name: ws05,
            action: Do::Release(ws05),
            expect: None,
            owner: None,
        },
        Row {
            what: "a released name is not open to any principal",
            name: ws05,
            action: Do::Update(Actor::Pc02, Msg::default().add_a(ws05, 66)),
            expect: Some(REFUSED),
            owner: None,
        },
        Row {
            what: "its own host claims it again",
            name: ws05,
            action: Do::Update(Actor::Ws05, Msg::default().add_a(ws05, 15)),
            expect: Some(NOERROR),
            owner: Some((1005, OwnerSource::Claimed)),
        },
        Row {
            what: "a name holding a manual record is not given an owner",
            name: pc01,
            action: Do::AssignRefused(pc01, "dns.owner.protected"),
            expect: None,
            owner: Some((1001, created)),
        },
        Row {
            what: "an administrator hands the claimed name to PC07$",
            name: ws05,
            action: Do::Assign(ws05),
            expect: None,
            owner: Some((1007, OwnerSource::Assigned)),
        },
        Row {
            what: "the old owner is refused",
            name: ws05,
            action: Do::Update(Actor::Ws05, Msg::default().add_a(ws05, 25)),
            expect: Some(REFUSED),
            owner: Some((1007, OwnerSource::Assigned)),
        },
        Row {
            what: "the new owner changes it",
            name: ws05,
            action: Do::Update(Actor::Pc07, Msg::default().add_a(ws05, 27)),
            expect: Some(NOERROR),
            owner: Some((1007, OwnerSource::Assigned)),
        },
        Row {
            what: "a name without records is held for the principal it is assigned to",
            name: spare,
            action: Do::Assign(spare),
            expect: None,
            owner: Some((1007, OwnerSource::Assigned)),
        },
        Row {
            what: "another principal cannot create it within the hold",
            name: spare,
            action: Do::Update(Actor::Pc02, Msg::default().add_a(spare, 66)),
            expect: Some(REFUSED),
            owner: Some((1007, OwnerSource::Assigned)),
        },
        Row {
            what: "the assigned principal creates it",
            name: spare,
            action: Do::Update(Actor::Pc07, Msg::default().add_a(spare, 77)),
            expect: Some(NOERROR),
            owner: Some((1007, OwnerSource::Assigned)),
        },
    ];
    for row in rows {
        let got = match row.action {
            Do::Update(actor, msg) => Some(match who(actor) {
                Some(who) => lab.gss(&who, &msg).await,
                None => lab.tsig(&msg).await,
            }),
            Do::Manual(owner) => {
                lab.zones
                    .change_records(
                        &cx(),
                        lab.zone.id,
                        &[Change {
                            op: Op::Set,
                            scope: ScopeName::DEFAULT,
                            name: name(owner),
                            rtype: Rtype::AAAA,
                            ttl: Some(300),
                            records: vec![RecordData::Aaaa {
                                address: "2001:db8::1".parse().expect("address"),
                            }],
                            take_over: false,
                            origin: Origin::Manual,
                        }],
                        false,
                    )
                    .await
                    .expect(row.what);
                None
            }
            Do::Release(owner) => {
                lab.zones
                    .release_owner(&cx(), lab.zone.id, &ScopeName::DEFAULT, &name(owner), None)
                    .await
                    .expect(row.what);
                assert_eq!(
                    lab.rrset(owner, Rtype::A).await.expect("records").origin,
                    Origin::Ad,
                    "{}: the records are claimable again",
                    row.what
                );
                None
            }
            Do::Assign(owner) => {
                lab.zones
                    .assign_owner(
                        &cx(),
                        lab.zone.id,
                        &tenko_dns::zone::ownership::OwnerAssignment {
                            scope: ScopeName::DEFAULT,
                            name: name(owner),
                            principal: PrincipalName::parse("pc07$@CORP.EXAMPLE.TEST")
                                .expect("principal"),
                            sid: Some(sid(1007)),
                            expect: None,
                        },
                    )
                    .await
                    .expect(row.what);
                None
            }
            Do::AssignRefused(owner, code) => {
                let error = lab
                    .zones
                    .assign_owner(
                        &cx(),
                        lab.zone.id,
                        &tenko_dns::zone::ownership::OwnerAssignment {
                            scope: ScopeName::DEFAULT,
                            name: name(owner),
                            principal: PrincipalName::parse("pc07$@CORP.EXAMPLE.TEST")
                                .expect("principal"),
                            sid: Some(sid(1007)),
                            expect: None,
                        },
                    )
                    .await
                    .expect_err(row.what);
                assert!(error.is(code), "{}: {error:?}", row.what);
                None
            }
            Do::ImportOwner(owner) => {
                let imported = lab
                    .zones
                    .import_owners(
                        &cx(),
                        lab.zone.id,
                        &ScopeName::DEFAULT,
                        &[
                            tenko_dns::zone::ownership::ImportedOwner {
                                name: name(owner),
                                principal: PrincipalName::parse("WS06$@CORP.EXAMPLE.TEST")
                                    .expect("principal"),
                                sid: Some(sid(1006)),
                            },
                            tenko_dns::zone::ownership::ImportedOwner {
                                name: name("_ldap._tcp.corp.example.test"),
                                principal: PrincipalName::parse("dc01$@CORP.EXAMPLE.TEST")
                                    .expect("principal"),
                                sid: Some(sid(1000)),
                            },
                        ],
                    )
                    .await
                    .expect(row.what);
                assert_eq!(
                    (imported.written, imported.skipped),
                    (1, 1),
                    "a locator name keeps no owner"
                );
                None
            }
        };
        assert_eq!(got, row.expect, "{}", row.what);
        let owner = lab.owner(row.name).await;
        assert_eq!(
            owner.as_ref().map(|owner| (owner.sid.clone(), owner.how)),
            row.owner.map(|(rid, how)| (Some(sid(rid)), how)),
            "{}",
            row.what
        );
    }
    // The manual AAAA beside pc01 is still there, and still manual.
    assert_eq!(
        lab.rrset(pc01, Rtype::AAAA).await.expect("kept").origin,
        Origin::Manual
    );
}

/// DNS-28: a protected name (a well-known service name such as `wpad`, `isatap` or
/// `autodiscover` as the first label, or a first label of the zone's own list) without an
/// owner goes to a privileged principal only, whatever the record type and whoever the
/// lists admit (a principal by its Kerberos entry, a `DnsUpdateProxy` member, a TSIG key);
/// a name below a protected label and every other new name are unaffected. The refusal
/// carries its own code and names the principal.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence over the signers")]
async fn dns_28_a_service_name_is_created_by_a_privileged_principal_only() {
    /// Sends `msg` signed with `key` from `from`: the answer, and the code of the refusal
    /// audited for it.
    async fn send(
        path: &UpdatePath,
        audit: &Audit,
        key: MacKey,
        from: &str,
        msg: &Msg,
    ) -> (Got, Option<String>) {
        let before = audit.0.lock().expect("audit").len();
        let mut message = msg.bytes();
        let mut signer = Signer::request(key);
        assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        let answer = path.answer(&message, &conn(from)).await.expect("an answer");
        let code = audit.0.lock().expect("audit")[before..]
            .iter()
            .find(|draft| draft.action.as_str() == "dns.update.refuse")
            .and_then(|draft| context_of(draft, "code"));
        (read(&answer), code)
    }
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let proxy = lab.who(
        "dhcp$@CORP.EXAMPLE.TEST",
        Some(sid(1003)),
        vec![sid(1101)],
        "192.0.2.3",
    );
    let dc = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    // The zone protects `proxy` beside the built-in names.
    lab.zones
        .update(
            &cx(),
            lab.zone.id,
            ZoneChange {
                update: Some(UpdatePolicy {
                    protected_labels: vec!["proxy".to_owned()],
                    ..lab.zone.update.clone()
                }),
                ..ZoneChange::default()
            },
            None,
        )
        .await
        .expect("protected labels");
    // A path of its own, so that its audit sink can be read: each refusal is checked by
    // the code it is audited with.
    let audit = Arc::new(Audit::default());
    let directory = Arc::new(Directory::default());
    directory
        .load(&lab.zones, &mut HashMap::new())
        .await
        .expect("directory");
    let path = UpdatePath::with_settings(
        lab.catalog.clone(),
        directory,
        Arc::clone(&lab.zones),
        Arc::new(ProfileCell::new(UpdateProfile::Standard)),
        Arc::clone(&audit) as Arc<dyn TransferAudit>,
        lab.stop.child_token(),
        UpdateSettings::default(),
    )
    .with_gss(Arc::clone(&lab.tkey));
    let gss = |who: &Who| MacKey::Gss(Arc::clone(&who.client));
    let service_refusal = (REFUSED, Some("dns.update.service_name".to_owned()));
    let wpad = "wpad.corp.example.test";
    let isatap = "isatap.corp.example.test";
    for service in [
        wpad,
        isatap,
        "wpad.branch.corp.example.test",
        "autodiscover.corp.example.test",
        "proxy.corp.example.test",
    ] {
        for (what, key, from, msg) in [
            (
                "A",
                gss(&alice),
                alice.from,
                Msg::default().add_a(service, 21),
            ),
            (
                "SRV",
                gss(&alice),
                alice.from,
                Msg::default().add_srv(service),
            ),
            (
                "by DnsUpdateProxy",
                gss(&proxy),
                proxy.from,
                Msg::default().add_a(service, 3),
            ),
            (
                "by TSIG",
                MacKey::from(Arc::clone(&lab.hmac)),
                "192.0.2.200",
                Msg::default().add_a(service, 4),
            ),
        ] {
            assert_eq!(
                send(&path, &audit, key, from, &msg).await,
                service_refusal,
                "{service} {what}"
            );
        }
        assert_eq!(lab.rrset(service, Rtype::A).await, None, "{service}");
        assert_eq!(lab.owner(service).await, None, "{service}");
    }
    // The other refusals keep the general code.
    assert_eq!(
        send(
            &path,
            &audit,
            gss(&alice),
            alice.from,
            &Msg::default().add_a("www.corp.example.test", 21)
        )
        .await,
        (REFUSED, Some("dns.update.refused".to_owned())),
        "a manual record"
    );
    // Other new names, and a name below a service label, which no client looks up for the
    // service, stay with the lists.
    for other in [
        "wpad2.corp.example.test",
        "pc01.wpad.corp.example.test",
        "pc01.corp.example.test",
    ] {
        assert_eq!(
            lab.gss(&alice, &Msg::default().add_a(other, 21)).await,
            NOERROR,
            "{other}"
        );
    }
    assert_eq!(
        lab.tsig(&Msg::default().add_a("printer.corp.example.test", 26))
            .await,
        NOERROR
    );
    // A privileged principal creates it and owns it; then the owner rule holds.
    assert_eq!(lab.gss(&dc, &Msg::default().add_a(wpad, 2)).await, NOERROR);
    assert_eq!(lab.owner(wpad).await.expect("owned").sid, Some(sid(1000)));
    assert_eq!(
        send(
            &path,
            &audit,
            gss(&alice),
            alice.from,
            &Msg::default().add_a(wpad, 21)
        )
        .await,
        (REFUSED, Some("dns.update.refused".to_owned())),
        "an owned service name: the owner rule"
    );
    // The service-name refusal names the principal and the name.
    let refusals = audit.0.lock().expect("audit");
    let refusal = refusals
        .iter()
        .find(|draft| context_of(draft, "code").as_deref() == Some("dns.update.service_name"))
        .expect("audited");
    assert_eq!(
        context_of(refusal, "principal").as_deref(),
        Some("pc01$@CORP.EXAMPLE.TEST")
    );
    assert!(
        context_of(refusal, "reason").is_some_and(|reason| reason.contains(wpad)),
        "the reason names the name"
    );
}

/// The locator records of the domain, which only a privileged account may change, are not
/// taken by an NS or a DNAME at the label above them either: a client that looks for a
/// controller still gets the controllers' answer, not a referral or a redirection.
#[tokio::test]
async fn an_ordinary_account_does_not_take_the_locator_records_from_above() {
    let mut taken = Vec::new();
    for (at, code) in [
        ("_tcp.corp.example.test", 2),
        ("_tcp.corp.example.test", 39),
        ("_sites.corp.example.test", 2),
    ] {
        let lab = lab().await;
        let dc = lab.who(
            "dc01$@CORP.EXAMPLE.TEST",
            Some(sid(1000)),
            vec![sid(516)],
            "192.0.2.2",
        );
        let alice = lab.who(
            "pc01$@CORP.EXAMPLE.TEST",
            Some(sid(1001)),
            vec![sid(515)],
            "192.0.2.21",
        );
        let locators = [
            "_ldap._tcp.corp.example.test",
            "_ldap._tcp.site._sites.corp.example.test",
        ];
        for ldap in locators {
            assert_eq!(lab.gss(&dc, &Msg::default().add_srv(ldap)).await, NOERROR);
        }
        lab.indexed().await;
        let before = locators.map(|ldap| lab.found(ldap));
        let other = name("other.test").to_wire();
        let got = lab
            .gss(&alice, &Msg::default().rr(at, code, CLASS_IN, 60, &other))
            .await;
        lab.indexed().await;
        let after = locators.map(|ldap| lab.found(ldap));
        if got != REFUSED || before != after {
            taken.push(format!(
                "type {code} at {at}: {got:?}; {before:?} became {after:?}"
            ));
        }
    }
    assert!(taken.is_empty(), "taken: {taken:#?}");
}

/// In a zone with owners too, an account that is not privileged neither redirects nor
/// delegates a name that nobody has, and a key does not write a wildcard: each answers a
/// protected name below it.
#[tokio::test]
async fn an_ordinary_signer_neither_delegates_nor_writes_a_wildcard() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let other = name("other.test").to_wire();
    let mut taken = Vec::new();
    for (at, code) in [
        ("east.corp.example.test", 2),
        ("west.corp.example.test", 39),
    ] {
        let msg = Msg::default().rr(at, code, CLASS_IN, 60, &other);
        let got = lab.gss(&alice, &msg).await;
        if got != REFUSED {
            taken.push(format!("type {code} at {at} by an account: {got:?}"));
        }
    }
    let wildcard = Msg::default().add_a("*.corp.example.test", 66);
    let got = lab.tsig(&wildcard).await;
    let stands = lab.rrset("*.corp.example.test", Rtype::A).await;
    if got != REFUSED || stands.is_some() {
        taken.push(format!("a wildcard by a key: {got:?}"));
    }
    assert!(taken.is_empty(), "taken: {taken:#?}");
}

/// DNS-28: a service name an unprivileged principal owns stays its own (an administrator
/// gave it, or it was created before the rule); once released, neither the computer of
/// that name nor another may claim it, and a privileged principal may.
#[tokio::test]
async fn dns_28_an_owned_service_name_stays_with_its_owner_until_released() {
    let lab = lab().await;
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let named = lab.who(
        "WPAD$@CORP.EXAMPLE.TEST",
        Some(sid(1005)),
        vec![sid(515)],
        "192.0.2.25",
    );
    let dc = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let wpad = "wpad.corp.example.test";
    lab.zones
        .assign_owner(
            &cx(),
            lab.zone.id,
            &tenko_dns::zone::ownership::OwnerAssignment {
                scope: ScopeName::DEFAULT,
                name: name(wpad),
                principal: PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"),
                sid: Some(sid(1001)),
                expect: None,
            },
        )
        .await
        .expect("assigned");
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(wpad, 21)).await,
        NOERROR
    );
    assert_eq!(
        lab.gss(&alice, &Msg::default().add_a(wpad, 22)).await,
        NOERROR,
        "the owner changes it again"
    );
    assert_eq!(
        lab.gss(&bob, &Msg::default().add_a(wpad, 23)).await,
        REFUSED
    );
    lab.zones
        .release_owner(&cx(), lab.zone.id, &ScopeName::DEFAULT, &name(wpad), None)
        .await
        .expect("released");
    assert_eq!(
        lab.rrset(wpad, Rtype::A).await.expect("kept").origin,
        Origin::Ad
    );
    // The computer of that name would claim the released record by the claim rule.
    assert_eq!(
        lab.gss(&named, &Msg::default().add_a(wpad, 25)).await,
        REFUSED
    );
    assert_eq!(lab.gss(&dc, &Msg::default().add_a(wpad, 2)).await, NOERROR);
    assert_eq!(lab.owner(wpad).await.expect("owned").sid, Some(sid(1000)));
}

/// DNS-28, identity plan section 3.8: the hourly refreshes of Windows re-send what the zone
/// holds; they are answered NOERROR and write nothing (no serial step, no `dns.update.apply`,
/// no RRset or owner row rewritten), in a group beside a real change too, while a TTL
/// change is written and another principal's refresh is still refused. The shapes are
/// Netlogon's (an add of a record held, alone or in a set of two; delete the record or the
/// RRset, then add it; with the prerequisite "no CNAME") and the DNS client's PTR refresh,
/// here at a name of the forward zone.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the refresh shapes in one sequence")]
async fn dns_28_a_windows_refresh_writes_nothing() {
    let lab = lab().await;
    let dc1 = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let dc2 = lab.who(
        "dc02$@CORP.EXAMPLE.TEST",
        Some(sid(1006)),
        vec![sid(516)],
        "192.0.2.3",
    );
    let alice = lab.who(
        "pc01$@CORP.EXAMPLE.TEST",
        Some(sid(1001)),
        vec![sid(515)],
        "192.0.2.21",
    );
    let bob = lab.who(
        "pc02$@CORP.EXAMPLE.TEST",
        Some(sid(1002)),
        vec![sid(515)],
        "192.0.2.22",
    );
    let target = |host: &str| name(host).to_wire();
    let srv = |host: &str| [&[0, 0, 0, 100, 1, 133][..], &target(host)].concat();
    let (dc1_name, dc2_name) = ("dc01.corp.example.test", "dc02.corp.example.test");
    let (ldap, guid) = (
        "_ldap._tcp.corp.example.test",
        "guid._msdcs.corp.example.test",
    );
    let (pdc, ptr) = (
        "_ldap._tcp.pdc._msdcs.corp.example.test",
        "ptr21.corp.example.test",
    );
    let apex_a = || Msg::default().rr(ZONE, 1, CLASS_IN, 600, &[192, 0, 2, 5]);
    let ldap_dc1 = || Msg::default().rr(ldap, 33, CLASS_IN, 600, &srv(dc1_name));
    let cname = || Msg::default().rr(guid, 5, CLASS_IN, 600, &target(dc1_name));
    let pdc_srv = || Msg::default().rr(pdc, 33, CLASS_IN, 600, &srv(dc1_name));
    let ptr_add = || Msg::default().rr(ptr, 12, CLASS_IN, 1200, &target("pc01.corp.example.test"));
    let ptr_refresh = || {
        Msg::default()
            .pre(ptr, 5, CLASS_NONE)
            .rr(ptr, 12, CLASS_ANY, 0, &[])
            .rr(ptr, 12, CLASS_IN, 1200, &target("pc01.corp.example.test"))
    };
    for (who, msg) in [
        (&dc1, &apex_a()),
        (&dc1, &ldap_dc1()),
        (
            &dc2,
            &Msg::default().rr(ldap, 33, CLASS_IN, 600, &srv(dc2_name)),
        ),
        (&dc1, &cname()),
        (&dc1, &pdc_srv()),
        (&alice, &ptr_add()),
    ] {
        assert_eq!(lab.gss(who, msg).await, NOERROR);
    }
    // A manual name without an owner: the first identical update makes it dynamic, owned by
    // the controller, and is written; from then on it is a refresh.
    let (serial_first, applied_first) = (lab.serial().await, lab.applied().await);
    let www = || Msg::default().add_a("www.corp.example.test", 1);
    assert_eq!(lab.gss(&dc1, &www()).await, NOERROR);
    assert_eq!(
        (lab.serial().await, lab.applied().await),
        (serial_first + 1, applied_first + 1)
    );
    let owned = lab.owner("www.corp.example.test").await.expect("owned");
    assert_eq!(
        (owned.sid, owned.how),
        (Some(sid(1000)), OwnerSource::Created)
    );
    let held = [
        (ZONE, Rtype::A),
        (ldap, Rtype::SRV),
        (guid, Rtype::CNAME),
        (pdc, Rtype::SRV),
        (ptr, Rtype::PTR),
        ("www.corp.example.test", Rtype::A),
    ];
    let rrsets = async || {
        let mut all = Vec::new();
        for (owner, rtype) in held {
            all.push(lab.rrset(owner, rtype).await.expect("held"));
        }
        all
    };
    let (serial_before, applied_before, rrsets_before) =
        (lab.serial().await, lab.applied().await, rrsets().await);
    let owner_before = lab.owner(ptr).await.expect("the creator owns it");
    let refreshes = [
        (&dc1, apex_a()),
        (&dc1, ldap_dc1()),
        (
            &dc1,
            Msg::default()
                .rr(ldap, 33, CLASS_NONE, 0, &srv(dc1_name))
                .rr(ldap, 33, CLASS_IN, 600, &srv(dc1_name)),
        ),
        (
            &dc1,
            Msg::default().rr(guid, 5, CLASS_ANY, 0, &[]).rr(
                guid,
                5,
                CLASS_IN,
                600,
                &target(dc1_name),
            ),
        ),
        (
            &dc1,
            Msg::default()
                .pre(pdc, 5, CLASS_NONE)
                .rr(pdc, 33, CLASS_ANY, 0, &[])
                .rr(pdc, 33, CLASS_IN, 600, &srv(dc1_name)),
        ),
        (&alice, ptr_refresh()),
        (&dc1, www()),
    ];
    for (who, msg) in &refreshes {
        assert_eq!(lab.gss(who, msg).await, NOERROR);
    }
    assert_eq!(lab.serial().await, serial_before, "the serial stays");
    assert_eq!(lab.applied().await, applied_before, "no apply record");
    assert_eq!(rrsets().await, rrsets_before, "no RRset rewritten");
    assert_eq!(
        lab.owner(ptr).await,
        Some(owner_before),
        "the owner row stays"
    );
    // Another principal's refresh is refused as before.
    assert_eq!(lab.gss(&bob, &ptr_refresh()).await, REFUSED);
    // In one group beside refreshes, a TTL change steps the serial once and is the only
    // update audited.
    let ttl = Msg::default().rr(ZONE, 1, CLASS_IN, 900, &[192, 0, 2, 5]);
    let (srv_again, ptr_again) = (ldap_dc1(), ptr_refresh());
    let (a, b, c) = tokio::join!(
        lab.gss(&dc1, &srv_again),
        lab.gss(&alice, &ptr_again),
        lab.gss(&dc1, &ttl)
    );
    assert_eq!([a, b, c], [NOERROR, NOERROR, NOERROR]);
    assert_eq!(lab.serial().await, serial_before + 1);
    assert_eq!(lab.applied().await, applied_before + 1);
    assert_eq!(lab.rrset(ZONE, Rtype::A).await.expect("apex").ttl, 900);
    // A refresh that makes its signer the first owner of a dynamic name is written.
    let old = "old.corp.example.test";
    assert_eq!(lab.gss(&bob, &Msg::default().add_a(old, 70)).await, NOERROR);
    assert_eq!(lab.owner(old).await.expect("owned").sid, Some(sid(1002)));
    assert_eq!(lab.serial().await, serial_before + 2);
}

/// DNS-28, identity plan section 3.8: after a takeover the zone holds what the controllers
/// register, imported with the origin `ad`. A controller's first registration of the same
/// data is written: the RRsets become `dynamic`, its host name gets the controller as owner,
/// the locator name none; its next registration writes nothing.
#[tokio::test]
async fn dns_28_a_controller_first_registration_of_imported_records_is_written() {
    let lab = lab().await;
    let dc1 = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let (host, kerberos) = ("dc01.corp.example.test", "_kerberos._tcp.corp.example.test");
    let imported = |owner: &str, rtype: Rtype, ttl: u32, record: RecordData| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype,
        ttl: Some(ttl),
        records: vec![record],
        take_over: false,
        origin: Origin::Ad,
    };
    let address = RecordData::A {
        address: std::net::Ipv4Addr::new(192, 0, 2, 2),
    };
    let srv = RecordData::Srv {
        priority: 0,
        weight: 100,
        port: 88,
        target: name(host),
    };
    lab.zones
        .change_records(
            &cx(),
            lab.zone.id,
            &[
                imported(host, Rtype::A, 1200, address),
                imported(kerberos, Rtype::SRV, 600, srv),
            ],
            false,
        )
        .await
        .expect("imported");
    let srv_wire = [&[0, 0, 0, 100, 0, 88][..], &name(host).to_wire()].concat();
    let register = Msg::default()
        .rr(host, 1, CLASS_IN, 1200, &[192, 0, 2, 2])
        .rr(kerberos, 33, CLASS_IN, 600, &srv_wire);
    let (serial, applied) = (lab.serial().await, lab.applied().await);
    assert_eq!(lab.gss(&dc1, &register).await, NOERROR);
    assert_eq!(
        (lab.serial().await, lab.applied().await),
        (serial + 1, applied + 1)
    );
    for (owner, rtype) in [(host, Rtype::A), (kerberos, Rtype::SRV)] {
        let rrset = lab.rrset(owner, rtype).await.expect("held");
        assert_eq!(rrset.origin, Origin::Dynamic, "{owner}");
    }
    let owner = lab.owner(host).await.expect("owned");
    assert_eq!(
        (owner.sid, owner.how),
        (Some(sid(1000)), OwnerSource::Created)
    );
    assert_eq!(
        lab.owner(kerberos).await,
        None,
        "a locator name keeps no owner"
    );
    assert_eq!(lab.gss(&dc1, &register).await, NOERROR);
    assert_eq!(
        (lab.serial().await, lab.applied().await),
        (serial + 1, applied + 1),
        "the next registration writes nothing"
    );
}

impl Lab {
    async fn serial(&self) -> u32 {
        match self.rrset(ZONE, Rtype::SOA).await.expect("soa").records() {
            Ok(records) => match records.first() {
                Some(RecordData::Soa { serial, .. }) => *serial,
                _ => 0,
            },
            Err(_) => 0,
        }
    }

    /// The number of `dns.update.apply` records.
    async fn applied(&self) -> usize {
        self.audit()
            .await
            .iter()
            .filter(|draft| draft.action.as_str() == "dns.update.apply")
            .count()
    }

    async fn put_owner(&self, owner: &str, row: NameOwner) {
        let mut batch = WriteBatch::for_request(&cx());
        batch
            .put_typed(
                &NAME_OWNERS,
                &NameOwnerKey {
                    zone: self.zone.id,
                    scope: ScopeName::DEFAULT,
                    name: name(owner),
                },
                &row,
            )
            .expect("encode");
        self.memory.propose(batch).await.expect("write");
    }
}

/// A name a flip kept frozen (it holds `transfer` RRsets in a primary zone) takes no new
/// RRset of any type from anyone and gives nobody its ownership, a privileged principal
/// included.
#[tokio::test]
async fn a_frozen_name_takes_no_record_and_no_owner() {
    let lab = lab().await;
    let frozen = "laptop-01.corp.example.test";
    let transfer = |rtype: Rtype, records: Vec<RecordData>| Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(frozen),
        rtype,
        ttl: Some(1200),
        records,
        take_over: false,
        origin: Origin::Transfer,
    };
    lab.zones
        .change_records(
            &cx(),
            lab.zone.id,
            &[transfer(
                Rtype::A,
                vec![RecordData::A {
                    address: std::net::Ipv4Addr::new(192, 0, 2, 110),
                }],
            )],
            false,
        )
        .await
        .expect("a frozen name");
    let pc = lab.who(
        "laptop-01$@CORP.EXAMPLE.TEST",
        Some(sid(1010)),
        vec![sid(515)],
        "192.0.2.110",
    );
    let dc = lab.who(
        "dc01$@CORP.EXAMPLE.TEST",
        Some(sid(1000)),
        vec![sid(516)],
        "192.0.2.2",
    );
    let aaaa = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (who, msg) in [
        (&pc, Msg::default().rr(frozen, 28, CLASS_IN, 300, &aaaa)),
        (
            &pc,
            Msg::default().rr(frozen, 16, CLASS_IN, 300, b"\x04test"),
        ),
        (&dc, Msg::default().add_srv(frozen)),
        (&dc, Msg::default().rr(frozen, 28, CLASS_IN, 300, &aaaa)),
    ] {
        assert_eq!(lab.gss(who, &msg).await, REFUSED);
    }
    for rtype in [Rtype::AAAA, Rtype::TXT, Rtype::SRV] {
        assert!(lab.rrset(frozen, rtype).await.is_none(), "{rtype}");
    }
    assert!(
        lab.owner(frozen).await.is_none(),
        "nobody owns a frozen name"
    );
    assert_eq!(
        lab.rrset(frozen, Rtype::A).await.map(|rrset| rrset.origin),
        Some(Origin::Transfer)
    );
}

// Who may write, by an update, a record that answers for names other than its own.

/// A lab behind a path of its own, whose audit sink and directory can be reached.
struct Open {
    lab: Lab,
    directory: Arc<Directory>,
    path: Arc<UpdatePath>,
    audit: Arc<Audit>,
    /// Where the updates go over a socket: the server that takes them.
    server: Option<Server>,
}

/// [`lab_with`] with the zone's own list protecting `proxy`.
async fn open(ownership: Ownership, profile: UpdateProfile) -> Open {
    let lab = lab_with(ownership, profile).await;
    let audit = Arc::new(Audit::default());
    let directory = Arc::new(Directory::default());
    let path = UpdatePath::with_settings(
        lab.catalog.clone(),
        Arc::clone(&directory),
        Arc::clone(&lab.zones),
        Arc::new(ProfileCell::new(profile)),
        Arc::clone(&audit) as Arc<dyn TransferAudit>,
        lab.stop.child_token(),
        UpdateSettings::default(),
    )
    .with_gss(Arc::clone(&lab.tkey));
    let open = Open {
        lab,
        directory,
        path: Arc::new(path),
        audit,
        server: None,
    };
    let proxy = |update: &mut UpdatePolicy| update.protected_labels = vec!["proxy".to_owned()];
    open.bench().set_policy(proxy).await;
    open
}

impl Open {
    /// The transfer path over the store of the zone.
    fn transfers(&self) -> Arc<XfrOut> {
        Arc::new(XfrOut::new(
            self.lab.catalog.clone(),
            Arc::clone(&self.directory),
            Arc::new(StoreJournal::new(self.lab.memory.clone())),
            Arc::clone(&self.audit) as Arc<dyn TransferAudit>,
            None,
        ))
    }

    /// A server of the node on a loopback socket that answers transfers of the zone and updates.
    async fn serve(&self) -> Server {
        let config = ServerConfig {
            listen: vec!["127.0.0.1:0".parse().expect("address")],
            ..ServerConfig::default()
        };
        let hooks = Hooks {
            transfers: Some(self.transfers()),
            updates: Some(Arc::clone(&self.path) as Arc<dyn UpdateSink>),
            ..Hooks::default()
        };
        Server::start_authoritative(config, self.lab.catalog.clone(), hooks)
            .await
            .expect("the server")
    }

    fn bench(&self) -> Bench<'_> {
        Bench {
            zones: &self.lab.zones,
            zone: &self.lab.zone,
            path: &self.path,
            directory: &self.directory,
            catalog: &self.lab.catalog,
            server: self.server.as_ref().map(|server| server.tcp_addresses()[0]),
        }
    }

    /// Lets every address of 192.0.2.0/24 and of the loopback network in, an unsigned client of
    /// one too.
    async fn let_addresses_in(&self) {
        let lan = NewAcl {
            name: "lan".to_owned(),
            entries: vec![prefix("192.0.2.0/24"), prefix("127.0.0.0/8")],
            description: None,
        };
        let (lan, _) = self.lab.zones.create_acl(&cx(), lan).await.expect("acl");
        self.lab.indexed().await;
        let change = |update: &mut UpdatePolicy| {
            update.allowed.push(lan.id);
            update.require_tsig = false;
        };
        self.bench().set_policy(change).await;
    }

    fn keyed(&self) -> Sender {
        Sender::signed("a key", Arc::clone(&self.lab.hmac), "192.0.2.200")
    }

    fn sender(&self, what: &'static str, account: &str, rid: u32, group: u32) -> Sender {
        let principal = format!("{account}@CORP.EXAMPLE.TEST");
        let from = "192.0.2.21";
        let who = self
            .lab
            .who(&principal, Some(sid(rid)), vec![sid(group)], from);
        Sender::signed(what, who.client, from)
    }

    /// A member computer, `PC01$`.
    fn account(&self) -> Sender {
        self.sender("an ordinary account", "pc01$", 1001, 515)
    }

    /// A member of `DnsUpdateProxy`.
    fn proxy(&self) -> Sender {
        self.sender("a DnsUpdateProxy member", "dhcp$", 1003, 1101)
    }

    /// A domain controller, whose group is privileged.
    fn controller(&self) -> Sender {
        self.sender("a privileged account", "dc01$", 1000, 516)
    }
}

/// Without owners an ordinary account, and a member of `DnsUpdateProxy`, writes no protected
/// name, wildcard, NS, DNAME or DS, new or a person's.
#[tokio::test]
async fn without_owners_an_account_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    let mut wrong = Vec::new();
    for by in [open.account(), open.proxy()] {
        wrong.extend(open.bench().refuses(&by, &cases(ZONE)).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Without owners a privileged account writes each of them, a person's too, and no name gets
/// an owner by it.
#[tokio::test]
async fn without_owners_a_privileged_account_writes_what_answers_for_other_names() {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    let by = open.controller();
    let wrong = open.bench().does(&by, &cases(ZONE), None).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// With owners an unsigned client that the lists let in writes none of them either.
#[tokio::test]
async fn with_owners_an_unsigned_client_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::Windows, UpdateProfile::Lab).await;
    open.let_addresses_in().await;
    let by = Sender::unsigned("192.0.2.10");
    let wrong = open.bench().refuses(&by, &cases(ZONE)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// With owners a key writes none of them either, no wildcard, NS, DNAME or DS at a name that
/// nobody owns: from above they answer for the names that a domain's sign-in uses.
#[tokio::test]
async fn with_owners_a_key_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let wrong = open.bench().refuses(&open.keyed(), &cases(ZONE)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// With owners an ordinary account, and a member of `DnsUpdateProxy`, writes none of them:
/// a free name is not enough for an NS, a DNAME or a DS.
#[tokio::test]
async fn with_owners_an_account_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let mut wrong = Vec::new();
    for by in [open.account(), open.proxy()] {
        wrong.extend(open.bench().refuses(&by, &cases(ZONE)).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The apex is a locator name: with owners an ordinary account, and a member of
/// `DnsUpdateProxy`, is refused there also what the apex would ignore from another sender.
#[tokio::test]
async fn with_owners_an_account_is_refused_every_operation_at_the_apex() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let last = ns(&format!("ns1.{ZONE}"));
    let before = open.bench().rows().await;
    for by in [open.account(), open.proxy()] {
        for (what, ops) in [
            ("the NS set", Ops::default().delete_rrset(ZONE, Rtype::NS)),
            ("its last NS", Ops::default().delete_record(ZONE, &last)),
            ("the name", Ops::default().delete_name(ZONE)),
        ] {
            let got = open.bench().send(&by, &ops).await;
            assert!(got.refused(), "{what} by {}: {got:?}", by.what);
        }
    }
    assert!(open.bench().rows().await == before, "a row was written");
}

/// With owners a privileged account writes each of them, a person's too. It owns a protected
/// name and a delegated one as it owns every name that it writes, a wildcard and the apex
/// never.
#[tokio::test]
async fn with_owners_a_privileged_account_writes_what_answers_for_other_names() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let by = open.controller();
    let owner = sid(1000);
    let wrong = open.bench().does(&by, &cases(ZONE), Some(&owner)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The owner of a name writes no NS there: not at its own computer's name, and not at a
/// protected name that an administrator gave it, where it may write an address.
#[tokio::test]
async fn an_owner_does_not_delegate_its_own_name() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (pc01, wpad) = (format!("pc01.{ZONE}"), format!("wpad.{ZONE}"));
    let assignment = tenko_dns::zone::ownership::OwnerAssignment {
        scope: ScopeName::DEFAULT,
        name: name(&wpad),
        principal: PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"),
        sid: Some(sid(1001)),
        expect: None,
    };
    let zones = &open.lab.zones;
    zones
        .assign_owner(&cx(), open.lab.zone.id, &assignment)
        .await
        .expect("assigned");
    let by = open.account();
    let mut wrong = Vec::new();
    for at in [&pc01, &wpad] {
        let got = open
            .bench()
            .send(&by, &Ops::default().add(at, &a(21)))
            .await;
        assert_eq!(got.rcode, 0, "an address at {at}: {got:?}");
        let before = open.bench().rows().await;
        let delegation = Ops::default().add(at, &ns("ns.other.test"));
        let got = open.bench().send(&by, &delegation).await;
        if !got.refused() || open.bench().rows().await != before {
            wrong.push(format!("an NS at {at}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A key delegates no name of an account, and an administrator who releases the name gives it
/// no right to that: the released name takes an address from the key, as every name that
/// nobody owns, and no NS.
#[tokio::test]
async fn a_released_name_takes_an_address_from_a_key_and_no_delegation() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let branch = format!("branch.{ZONE}");
    let address = Ops::default().add(&branch, &a(21));
    let got = open.bench().send(&open.account(), &address).await;
    assert_eq!(got.rcode, 0, "{got:?}");
    let delegation = Ops::default().add(&branch, &ns("ns.other.test"));
    let mut wrong = Vec::new();
    for (released, reason) in [
        (false, "is owned by"),
        (true, "needs a privileged principal"),
    ] {
        if released {
            let zones = &open.lab.zones;
            zones
                .release_owner(
                    &cx(),
                    open.lab.zone.id,
                    &ScopeName::DEFAULT,
                    &name(&branch),
                    None,
                )
                .await
                .expect("released");
        }
        let before = open.bench().rows().await;
        let got = open.bench().send(&open.keyed(), &delegation).await;
        let written = open.bench().rows().await != before;
        if !got.refused() || !got.text.contains(reason) || written {
            wrong.push(format!("an NS, released {released}: {got:?}"));
        }
    }
    let address = Ops::default().add(&branch, &a(40));
    let after = [(branch.as_str(), Rtype::A, vec![a(21), a(40)])];
    let by = open.keyed();
    let step = open.bench().step(&by, "an address", address, &after).await;
    wrong.extend(step);
    assert!(wrong.is_empty(), "{wrong:#?}");
    let set = open
        .bench()
        .set(&branch, Rtype::A)
        .await
        .expect("it stands");
    assert_eq!(set.key, Some(name(KEY)));
    assert_eq!(open.bench().owner(&branch).await, None);
}

/// Hardened keeps owners whatever `ownership` says, so an ordinary account is refused as in
/// a zone with owners.
#[tokio::test]
async fn hardened_an_account_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::None, UpdateProfile::Hardened).await;
    let wrong = open.bench().refuses(&open.account(), &cases(ZONE)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A key is refused there too, although `ownership` says none.
#[tokio::test]
async fn hardened_a_key_writes_nothing_that_answers_for_other_names() {
    let open = open(Ownership::None, UpdateProfile::Hardened).await;
    let wrong = open.bench().refuses(&open.keyed(), &cases(ZONE)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Nobody becomes the owner of a protected name or a wildcard by an update that changes
/// nothing there: one message with an address at the sender's own name and a deletion of a
/// type that the guarded name lacks is refused whole. The guarded name is a record without an
/// owner, dynamic or imported; the sender is an ordinary account and `WPAD$`, the computer
/// that could claim the imported one.
#[tokio::test]
async fn nobody_becomes_the_owner_of_a_guarded_name_by_an_update_that_changes_nothing() {
    let mut wrong = Vec::new();
    for (label, origin) in [
        ("wpad", Origin::Dynamic),
        ("wpad", Origin::Ad),
        ("*", Origin::Dynamic),
    ] {
        for (account, rid) in [("pc01$", 1001), ("WPAD$", 1005)] {
            let open = open(Ownership::Windows, UpdateProfile::Standard).await;
            let at = format!("{label}.{ZONE}");
            open.bench().write(&at, Rtype::A, &[a(81)], origin).await;
            let before = open.bench().rows().await;
            let ops = Ops::default()
                .add(&format!("desk.{ZONE}"), &a(21))
                .delete_rrset(&at, Rtype::TXT);
            let by = open.sender("an account", account, rid, 515);
            let got = open.bench().send(&by, &ops).await;
            if !got.refused() || open.bench().rows().await != before {
                let owner = open.bench().owner(&at).await.map(|row| row.principal);
                wrong.push(format!(
                    "{at} ({origin:?}) by {account}: {got:?}, {owner:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// [`cases`] but the additions of a DNAME alone, which a zone with Kerberos settings refuses by
/// another code ([`in_a_zone_with_kerberos_settings_an_ordinary_signer_adds_no_other_type`]).
fn by_the_guard() -> Vec<support::guarded::Case> {
    let mut all = cases(ZONE);
    all.retain(|case| !case.what.starts_with("a new DNAME"));
    all
}

/// Each refusal of an account is audited once with its code, its principal, the name and,
/// where the type is what is refused, the type.
#[tokio::test]
async fn each_refusal_of_the_guard_is_audited_once_with_its_code_and_its_principal() {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    let take = || std::mem::take(&mut *open.audit.0.lock().expect("audit"));
    let mut wrong = Vec::new();
    for by in [open.account(), open.proxy()] {
        wrong.extend(open.bench().audits(&by, &by_the_guard(), take).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A controller whose group is privileged registers all its records, the NS at the apex too,
/// in a zone with owners and in one without.
#[tokio::test]
async fn a_controller_registers_its_records_and_its_ns() {
    let mut wrong = Vec::new();
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        let mut records = registration(ZONE);
        records.push(registered_ns(ZONE));
        wrong.extend(open.bench().registers(&open.controller(), &records).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The zone without owners and without a privileged group: nobody is privileged there.
async fn without_privileged_groups() -> Open {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    let change = |update: &mut UpdatePolicy| {
        let kerberos = update.kerberos.as_mut().expect("Kerberos settings");
        kerberos.privileged.clear();
    };
    open.bench().set_policy(change).await;
    open
}

/// Where nobody is privileged a controller that signs still registers its addresses and its
/// locator records.
#[tokio::test]
async fn a_controller_without_a_privileged_group_registers_its_records() {
    let open = without_privileged_groups().await;
    let by = open.controller();
    let wrong = open.bench().registers(&by, &registration(ZONE)).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Where nobody is privileged a controller that signs does not register its NS.
#[tokio::test]
async fn a_controller_without_a_privileged_group_registers_no_ns() {
    let open = without_privileged_groups().await;
    let before = open.bench().rows().await;
    let (at, record) = registered_ns(ZONE);
    let ops = Ops::default().add(&at, &record);
    let got = open.bench().send(&open.controller(), &ops).await;
    assert!(got.refused(), "{got:?}");
    assert!(open.bench().rows().await == before, "a row was written");
}

/// What an ordinary account does today it still does, in a zone with owners and in one
/// without: it adds, refreshes, changes and deletes the addresses of its own name and
/// registers an SRV at a free name that is no locator. It owns the names only where the zone
/// keeps owners. Without owners the lists alone decide over the rest: a locator record, an
/// address at the apex and a person's address.
#[tokio::test]
async fn an_account_keeps_its_right_to_ordinary_records() {
    let own = format!("pc01.{ZONE}");
    let own = own.as_str();
    let service = format!("_vlmcs._tcp.{ZONE}");
    let (four, six) = (Rtype::A, Rtype::AAAA);
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        let (bench, by) = (open.bench(), open.account());
        let add = || Ops::default().add(own, &a(21)).add(own, &aaaa(21));
        let both = [(own, four, vec![a(21)]), (own, six, vec![aaaa(21)])];
        let mut wrong = Vec::new();
        wrong.extend(bench.step(&by, "a new name", add(), &both).await);
        let before = bench.rows().await;
        wrong.extend(bench.step(&by, "a refresh", add(), &both).await);
        assert!(bench.rows().await == before, "a refresh writes nothing");
        let change = Ops::default().delete_rrset(own, four).add(own, &a(22));
        let after = [(own, four, vec![a(22)]), (own, six, vec![aaaa(21)])];
        wrong.extend(bench.step(&by, "a change", change, &after).await);
        let records = [(service.clone(), registration(ZONE)[0].1.clone())];
        wrong.extend(bench.registers(&by, &records).await);
        for at in [own, &service] {
            let owner = bench.owner(at).await.and_then(|row| row.sid);
            let keeps = ownership == Ownership::Windows;
            assert_eq!(owner, keeps.then(|| sid(1001)), "{at}, {ownership:?}");
        }
        let gone = [(own, four, Vec::new()), (own, six, Vec::new())];
        let delete = Ops::default().delete_name(own);
        wrong.extend(bench.step(&by, "a deletion", delete, &gone).await);
        if ownership == Ownership::None {
            let mut records = registration(ZONE);
            records.push((format!("www.{ZONE}"), a(22)));
            wrong.extend(bench.registers(&by, &records).await);
            for (at, _) in &records {
                assert_eq!(bench.owner(at).await, None, "{at}");
            }
        }
        assert!(wrong.is_empty(), "{ownership:?}: {wrong:#?}");
    }
}

/// Programs that hold a key keep their names beside the accounts, and own none. Only the one
/// that writes a wildcard keeps nothing where the zone keeps owners: each message of it is
/// refused whole, the mark at an ordinary name too.
#[tokio::test]
async fn programs_with_a_key_keep_their_names_beside_the_accounts() {
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        let (bench, by) = (open.bench(), open.keyed());
        let wrong = if ownership == Ownership::Windows {
            let mut wrong = bench.refuses_ingress(&by).await;
            wrong.extend(bench.tools(&by).await);
            wrong
        } else {
            bench.programs(&by).await
        };
        assert!(wrong.is_empty(), "{ownership:?}: {wrong:#?}");
    }
}

/// A DHCP server with a key gets no name for a device that calls itself `wpad`, with owners
/// and without.
#[tokio::test]
async fn a_dhcp_server_with_a_key_gets_no_wpad_beside_the_accounts() {
    let mut wrong = Vec::new();
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        let before = open.bench().rows().await;
        let ops = lease(&format!("wpad.{ZONE}"));
        let got = open.bench().send(&open.keyed(), &ops).await;
        if !got.refused() || open.bench().rows().await != before {
            wrong.push(format!("{ownership:?}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Where a person has a record at `wpad`, a DHCP server that signs as a controller writes no
/// lease there with the condition of RFC 4703, that the name is free or holds the client's
/// DHCID. One that sends no condition puts the device's address there all the same, and so does
/// one that only asks that no DHCID stands there.
#[tokio::test]
async fn a_persons_record_stops_only_a_dhcp_server_with_the_rfc_4703_condition() {
    let at = format!("wpad.{ZONE}");
    let address = || Ops::default().add(&at, &a(40)).add(&at, &dhcid());
    let forms = [
        ("free", lease(&at), 6),
        ("its own", address().needs_record(&at, &dhcid()), 8),
        ("no DHCID", address().needs(&at, DHCID, CLASS_NONE), 0),
        ("no condition", address(), 0),
    ];
    for ownership in [Ownership::Windows, Ownership::None] {
        for (what, ops, rcode) in &forms {
            let open = open(ownership, UpdateProfile::Standard).await;
            let bench = open.bench();
            bench
                .write(&at, Rtype::TXT, &[txt("nobody")], Origin::Manual)
                .await;
            bench.indexed().await;
            let before = bench.rows().await;
            let got = bench.send(&open.controller(), ops).await;
            assert_eq!(got.rcode, *rcode, "{ownership:?}, {what}: {got:?}");
            let stopped = bench.rows().await == before;
            assert_eq!(stopped, *rcode != 0, "{ownership:?}, {what}");
            let served = bench.found(&at, Rtype::A).await == "an answer";
            assert_eq!(served, *rcode == 0, "{ownership:?}, {what}");
        }
    }
}

/// A zone as an older version left it: an ordinary account wrote an NS at `_tcp` and owns the
/// name, so the locator record below it is a referral.
async fn with_a_taken_tcp() -> (Open, String) {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (ldap, record) = registration(ZONE).swap_remove(0);
    let manual = Origin::Manual;
    open.bench()
        .write(&ldap, Rtype::SRV, &[record], manual)
        .await;
    let taken = format!("_tcp.{ZONE}");
    let server = [ns("ns.other.test")];
    open.bench()
        .write(&taken, Rtype::NS, &server, Origin::Dynamic)
        .await;
    let row = NameOwner {
        sid: Some(sid(1001)),
        principal: PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"),
        since: Timestamp::now(),
        hold_until: None,
        how: OwnerSource::Created,
    };
    open.lab.put_owner(&taken, row).await;
    open.lab.indexed().await;
    assert_eq!(open.lab.found(&ldap), "a referral");
    (open, taken)
}

/// What stands already stays: the account that wrote the NS neither deletes it nor its name,
/// and writes an address beside it as at any name of its own. The locator record is a
/// referral until somebody else removes the NS.
#[tokio::test]
async fn the_writer_of_a_delegation_does_not_delete_it() {
    let (open, taken) = with_a_taken_tcp().await;
    let (bench, by) = (open.bench(), open.account());
    let before = bench.rows().await;
    let mut wrong = Vec::new();
    for (what, ops) in [
        ("the NS set", Ops::default().delete_rrset(&taken, Rtype::NS)),
        ("the name", Ops::default().delete_name(&taken)),
    ] {
        let got = bench.send(&by, &ops).await;
        if !got.refused() || bench.rows().await != before {
            wrong.push(format!("{what}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "deleted: {wrong:#?}");
    let after = [(taken.as_str(), Rtype::A, vec![a(21)])];
    let address = Ops::default().add(&taken, &a(21));
    assert_eq!(bench.step(&by, "an address", address, &after).await, None);
    open.lab.indexed().await;
    let found = open.lab.found(&format!("_ldap._tcp.{ZONE}"));
    assert_eq!(found, "a referral");
}

/// The way back: a privileged account deletes the NS by an update, or a person deletes it and
/// takes it over, and the locator record is answered again.
#[tokio::test]
async fn a_controller_or_a_person_removes_a_delegation_that_an_account_wrote() {
    for by_update in [true, false] {
        let (open, taken) = with_a_taken_tcp().await;
        if by_update {
            let ops = Ops::default().delete_rrset(&taken, Rtype::NS);
            let got = open.bench().send(&open.controller(), &ops).await;
            assert_eq!(got.rcode, 0, "{got:?}");
        } else {
            let manual = Origin::Manual;
            open.bench().write(&taken, Rtype::NS, &[], manual).await;
        }
        open.lab.indexed().await;
        let found = open.lab.found(&format!("_ldap._tcp.{ZONE}"));
        assert_eq!(found, "an answer", "by an update: {by_update}");
    }
}

/// An owner row that stands from the time when the zone kept owners gives no right once it
/// keeps none: the account that owned `wpad` neither refreshes, changes nor deletes it. The
/// record is still there and the row stands unchanged.
#[tokio::test]
async fn a_left_over_owner_has_no_right_to_a_protected_name() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (bench, by, wpad) = (open.bench(), open.account(), format!("wpad.{ZONE}"));
    let assignment = tenko_dns::zone::ownership::OwnerAssignment {
        scope: ScopeName::DEFAULT,
        name: name(&wpad),
        principal: PrincipalName::parse("pc01$@CORP.EXAMPLE.TEST").expect("principal"),
        sid: Some(sid(1001)),
        expect: None,
    };
    let zones = &open.lab.zones;
    zones
        .assign_owner(&cx(), open.lab.zone.id, &assignment)
        .await
        .expect("assigned");
    let got = bench.send(&by, &Ops::default().add(&wpad, &a(21))).await;
    assert_eq!(got.rcode, 0, "{got:?}");
    let off = |update: &mut UpdatePolicy| {
        let kerberos = update.kerberos.as_mut().expect("Kerberos settings");
        kerberos.ownership = Ownership::None;
    };
    bench.set_policy(off).await;
    let owner = bench.owner(&wpad).await.expect("the row is left over");
    assert_eq!(owner.sid, Some(sid(1001)));
    let mut wrong = Vec::new();
    for (what, ops) in again(&wpad, &a(21)) {
        let before = bench.rows().await;
        let got = bench.send(&by, &ops).await;
        if !got.refused() || bench.rows().await != before {
            wrong.push(format!("{what}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(bench.owner(&wpad).await, Some(owner));
    assert_eq!(bench.sets(&wpad).await.len(), 1, "it still stands");
}

// What a key may not write in a zone with owners, and what it still writes there.

/// The names by which the computers of a domain find its controllers, the apex among them, two
/// of them in the capitals that a program may send.
const LOCATORS: [&str; 10] = [
    "_ldap._tcp.corp.example.test",
    "_ldap._tcp.site._sites.corp.example.test",
    "_kerberos._udp.corp.example.test",
    "_KPASSWD._tcp.corp.example.test",
    "_gc._tcp.corp.example.test",
    "_msdcs.corp.example.test",
    "guid._msdcs.corp.example.test",
    "DomainDnsZones.corp.example.test",
    "forestdnszones.corp.example.test",
    ZONE,
];

/// Who wrote the address that stands at a name before an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrote {
    Nobody,
    Person,
    Import,
    /// The key itself, while the zone had no Kerberos settings.
    Key,
}

/// Every update of the address `held` at `at`, and what a type holds after it: a second
/// address, two other types, what [`again`] has, and a type that is not there.
fn updates(at: &str, held: &RecordData) -> Vec<(&'static str, Ops, Rtype, Vec<RecordData>)> {
    let srv = registration(ZONE)[0].1.clone();
    let (second, mark) = (a(9), txt("mark"));
    let mut all = vec![
        (
            "a second address",
            Ops::default().add(at, &second),
            Rtype::A,
            vec![held.clone(), second],
        ),
        (
            "a TXT",
            Ops::default().add(at, &mark),
            Rtype::TXT,
            vec![mark],
        ),
        (
            "an SRV",
            Ops::default().add(at, &srv),
            Rtype::SRV,
            vec![srv],
        ),
        (
            "a deletion of a type that is not there",
            Ops::default().delete_rrset(at, Rtype::AAAA),
            Rtype::A,
            vec![held.clone()],
        ),
    ];
    let after = [vec![held.clone()], vec![a(99)], vec![], vec![], vec![]];
    for ((what, ops), after) in again(at, held).into_iter().zip(after) {
        all.push((what, ops, Rtype::A, after));
    }
    all
}

impl Open {
    fn refusals(&self) -> Vec<AuditDraft> {
        std::mem::take(&mut *self.audit.0.lock().expect("audit"))
    }

    /// Changes the Kerberos settings of the zone, `None` for a zone without any.
    async fn set_kerberos(&self, kerberos: Option<KerberosUpdate>) {
        let change = |update: &mut UpdatePolicy| update.kerberos = kerberos;
        self.bench().set_policy(change).await;
    }

    /// The Kerberos settings of the lab with this ownership.
    fn kerberos(&self, ownership: Ownership) -> KerberosUpdate {
        KerberosUpdate {
            ownership,
            ..self.lab.zone.update.kerberos.clone().expect("settings")
        }
    }

    /// Leaves `held` at `at`, written by `wrote`, and nothing else but the NS set of the apex.
    /// `owners` are the settings of a zone with owners, which it lacks while the key writes.
    async fn leave(
        &self,
        at: &str,
        held: &RecordData,
        wrote: Wrote,
        owners: Option<&KerberosUpdate>,
    ) {
        let bench = self.bench();
        bench.clear(at).await;
        let record = std::slice::from_ref(held);
        match wrote {
            Wrote::Nobody => {}
            Wrote::Person => bench.write(at, Rtype::A, record, Origin::Manual).await,
            Wrote::Import => bench.write(at, Rtype::A, record, Origin::Ad).await,
            Wrote::Key => {
                if owners.is_some() {
                    self.set_kerberos(None).await;
                }
                let got = bench
                    .send(&self.keyed(), &Ops::default().add(at, held))
                    .await;
                assert_eq!(got.rcode, 0, "{at}: {got:?}");
                if owners.is_some() {
                    self.set_kerberos(owners.cloned()).await;
                }
            }
        }
    }
}

/// With owners a key changes nothing at a name that a domain's sign-in uses, the apex among
/// them: not where nothing stands, not a person's or an imported address, not one that it
/// wrote itself before the zone kept owners, and not by an update that would change nothing.
/// Each update is REFUSED, writes nothing and is audited once by the general code.
#[tokio::test]
async fn with_owners_a_key_changes_no_name_that_sign_in_uses() {
    let mut wrong = Vec::new();
    for (ownership, profile) in [
        (Ownership::Windows, UpdateProfile::Standard),
        (Ownership::Windows, UpdateProfile::Lab),
        (Ownership::None, UpdateProfile::Hardened),
    ] {
        let open = open(ownership, profile).await;
        let (bench, by, held) = (open.bench(), open.keyed(), a(81));
        let kept = open.kerberos(ownership);
        for at in LOCATORS {
            let mut all: Vec<_> = updates(at, &held)
                .into_iter()
                .map(|(what, ops, ..)| (what, ops))
                .collect();
            if at == ZONE {
                let last = ns(&format!("ns1.{ZONE}"));
                all.push(("the NS set", Ops::default().delete_rrset(at, Rtype::NS)));
                all.push(("its last NS", Ops::default().delete_record(at, &last)));
            }
            for wrote in [Wrote::Nobody, Wrote::Person, Wrote::Import, Wrote::Key] {
                open.leave(at, &held, wrote, Some(&kept)).await;
                let mut before = bench.rows().await;
                for (what, ops) in &all {
                    open.refusals();
                    let got = bench.send(&by, ops).await;
                    let drafts = open.refusals();
                    let audited = audited_reason(&drafts, &by, "dns.update.refused", at);
                    let written = bench.rows().await != before;
                    if !got.refused() || written || audited.is_none() {
                        wrong.push(format!(
                            "{profile:?}: {what} at {at}, by {wrote:?} before: {got:?}, written \
                             {written}, audited {audited:?}"
                        ));
                    }
                    if written {
                        open.leave(at, &held, wrote, Some(&kept)).await;
                        before = bench.rows().await;
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Where the zone keeps no owners the lists alone decide over these names, for a key as for
/// an account: every such update is done.
#[tokio::test]
async fn without_owners_a_key_changes_the_names_that_sign_in_uses() {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    let (bench, by, held) = (open.bench(), open.keyed(), a(81));
    let mut wrong = Vec::new();
    for at in LOCATORS {
        for wrote in [Wrote::Person, Wrote::Import, Wrote::Key] {
            for (what, ops, rtype, after) in updates(at, &held) {
                open.leave(at, &held, wrote, None).await;
                let after = [(at, rtype, after)];
                wrong.extend(bench.step(&by, what, ops, &after).await);
            }
        }
        assert_eq!(bench.owner(at).await, None, "{at}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Each refusal of a key in a zone with owners is audited once: a protected name by its own
/// code, all else by the general one, with the key, the name and, where the type is what is
/// refused, the type. The apex is refused for its name.
#[tokio::test]
async fn with_owners_each_refusal_of_a_key_is_audited_once() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let mut all = by_the_guard();
    for case in &mut all {
        case.by_name = case.at == ZONE;
    }
    let take = || open.refusals();
    let wrong = open.bench().audits(&open.keyed(), &all, take).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What a key keeps in a zone with owners: every name that no account owns and that sign-in
/// does not use, also the label above the locator records, a service of another kind, a name
/// below a wildcard or a protected label, a person's address and an imported one. Each stands
/// with its name and gets no owner. A deletion of an NS that is not there is no delegation.
#[tokio::test]
async fn with_owners_a_key_keeps_the_ordinary_names() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (bench, by) = (open.bench(), open.keyed());
    let app = format!("app.{ZONE}");
    let records = [
        (app.clone(), a(30)),
        (format!("_tcp.{ZONE}"), a(31)),
        (
            format!("_vlmcs._tcp.{ZONE}"),
            registration(ZONE)[0].1.clone(),
        ),
        (format!("a-any.apps.{ZONE}"), txt("heritage=ingress")),
        (format!("pc01.wpad.{ZONE}"), a(32)),
        (format!("www.{ZONE}"), a(33)),
        (format!("legacy.{ZONE}"), a(34)),
    ];
    let mut wrong = bench.registers(&by, &records).await;
    for (at, _) in &records {
        assert_eq!(bench.owner(at).await, None, "{at}");
    }
    let before = bench.rows().await;
    for ops in [
        Ops::default().delete_rrset(&app, Rtype::NS),
        Ops::default().delete_record(&app, &ns("ns.other.test")),
    ] {
        wrong.extend(bench.step(&by, "a deletion of no NS", ops, &[]).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(bench.rows().await == before, "a row was written");
}

/// One wildcard refuses the whole message of a key, whether it stands first or last.
#[tokio::test]
async fn with_owners_a_wildcard_refuses_the_whole_message_of_a_key() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let bench = open.bench();
    let (app, star) = (format!("app2.{ZONE}"), format!("*.apps.{ZONE}"));
    let before = bench.rows().await;
    let mut wrong = Vec::new();
    for (what, ops) in [
        ("last", Ops::default().add(&app, &a(30)).add(&star, &a(30))),
        ("first", Ops::default().add(&star, &a(30)).add(&app, &a(30))),
    ] {
        let got = bench.send(&open.keyed(), &ops).await;
        if !got.refused() || bench.rows().await != before {
            wrong.push(format!("the wildcard {what}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The zone before it got Kerberos settings: a key wrote a wildcard, an NS at `branch`, a
/// locator record and an address at the apex, in one message.
async fn with_what_a_key_wrote_before() -> (Open, [(String, RecordData); 4]) {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    open.set_kerberos(None).await;
    let records = [
        (format!("*.apps.{ZONE}"), a(30)),
        (format!("branch.{ZONE}"), ns("ns.other.test")),
        registration(ZONE).swap_remove(0),
        (ZONE.to_owned(), a(31)),
    ];
    let all = records
        .iter()
        .fold(Ops::default(), |ops, (at, record)| ops.add(at, record));
    let got = open.bench().send(&open.keyed(), &all).await;
    assert_eq!(got.rcode, 0, "{got:?}");
    for (at, record) in &records {
        let set = open.bench().set(at, record.rtype()).await;
        assert_eq!(set.expect("it stands").key, Some(name(KEY)), "{at}");
    }
    (open, records)
}

/// Once the zone keeps owners a key has no right to what it wrote before: it neither
/// refreshes nor deletes its wildcard, its NS, its locator record or its address at the apex.
/// Each stands as it was.
#[tokio::test]
async fn what_a_key_wrote_before_the_zone_kept_owners_is_its_own_no_more() {
    let (open, records) = with_what_a_key_wrote_before().await;
    let kerberos = open.kerberos(Ownership::Windows);
    open.set_kerberos(Some(kerberos)).await;
    let (bench, by) = (open.bench(), open.keyed());
    let before = bench.rows().await;
    let mut wrong = Vec::new();
    for (index, (at, record)) in records.iter().enumerate() {
        let mut all = vec![
            (
                "a deletion of the record",
                Ops::default().delete_record(at, record),
            ),
            (
                "a deletion of the RRset",
                Ops::default().delete_rrset(at, record.rtype()),
            ),
        ];
        if index < 2 {
            all.insert(0, ("the same again", Ops::default().add(at, record)));
        }
        for (what, ops) in all {
            let got = bench.send(&by, &ops).await;
            if !got.refused() || bench.rows().await != before {
                wrong.push(format!("{what} at {at}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The right of a key follows the settings of the zone. While the zone keeps owners an
/// account takes the unowned `branch` with an address beside the key's NS. With `ownership`
/// none, and without Kerberos settings, the key changes and deletes what it wrote, also at
/// `branch`, where the owner row that is left over gives the account nothing.
#[tokio::test]
async fn a_key_has_its_right_back_when_the_zone_keeps_no_owners() {
    let (open, records) = with_what_a_key_wrote_before().await;
    let kerberos = open.kerberos(Ownership::Windows);
    open.set_kerberos(Some(kerberos)).await;
    let (bench, by, account) = (open.bench(), open.keyed(), open.account());
    let ((star, _), (branch, delegation)) = (&records[0], &records[1]);
    let after = [
        (branch.as_str(), Rtype::A, vec![a(21)]),
        (branch.as_str(), Rtype::NS, vec![delegation.clone()]),
    ];
    let address = Ops::default().add(branch, &a(21));
    let step = bench.step(&account, "an address", address, &after);
    assert_eq!(step.await, None);
    let owner = bench.owner(branch).await.expect("the account owns it");
    assert_eq!(owner.sid, Some(sid(1001)));

    let kerberos = open.kerberos(Ownership::None);
    open.set_kerberos(Some(kerberos)).await;
    let change = Ops::default()
        .delete_rrset(star, Rtype::A)
        .add(star, &a(32));
    let after = [(star.as_str(), Rtype::A, vec![a(32)])];
    let step = bench.step(&by, "a change of the wildcard", change, &after);
    assert_eq!(step.await, None);

    open.set_kerberos(None).await;
    for (at, rtype) in [(star, Rtype::A), (branch, Rtype::NS)] {
        let delete = Ops::default().delete_rrset(at, rtype);
        let after = [(at.as_str(), rtype, Vec::new())];
        assert_eq!(bench.step(&by, "a deletion", delete, &after).await, None);
    }
    assert_eq!(bench.owner(branch).await, Some(owner), "a row left over");
}

/// An owner row from the time when the zone kept owners stops a key only while one is live:
/// with `ownership` none the key writes the name, but under Hardened, which keeps owners
/// whatever that says, it is refused because the name is owned.
#[tokio::test]
async fn a_left_over_owner_stops_a_key_only_where_owners_are_kept() {
    for (profile, live) in [
        (UpdateProfile::Standard, false),
        (UpdateProfile::Hardened, true),
    ] {
        let open = open(Ownership::Windows, profile).await;
        let (bench, app) = (open.bench(), format!("app.{ZONE}"));
        let address = Ops::default().add(&app, &a(21));
        let got = bench.send(&open.account(), &address).await;
        assert_eq!(got.rcode, 0, "{profile:?}: {got:?}");
        let kerberos = open.kerberos(Ownership::None);
        open.set_kerberos(Some(kerberos)).await;
        assert!(bench.owner(&app).await.is_some(), "the row is left over");
        let before = bench.rows().await;
        let address = Ops::default().add(&app, &a(30));
        let got = bench.send(&open.keyed(), &address).await;
        if live {
            assert!(got.refused(), "{got:?}");
            assert!(got.text.contains("is owned by"), "{got:?}");
            assert!(bench.rows().await == before, "a row was written");
        } else {
            assert_eq!(got.rcode, 0, "{got:?}");
            let set = bench.set(&app, Rtype::A).await.expect("it stands");
            assert_eq!(set.key, Some(name(KEY)));
        }
    }
}

/// What stays open: a controller's address that the import brought is an ordinary name until
/// the controller registers it, so a key changes it. The controller writes its own back and
/// owns the name, and the key is refused from then on. With the controller's label in the
/// zone's list the key is refused from the start, by the code of a protected name.
#[tokio::test]
async fn a_key_changes_a_controllers_address_until_the_controller_registers_it() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (bench, by, controller) = (open.bench(), open.keyed(), open.controller());
    let listed = |update: &mut UpdatePolicy| update.protected_labels.push("dc02".to_owned());
    bench.set_policy(listed).await;
    let (dc01, dc02) = (format!("dc01.{ZONE}"), format!("dc02.{ZONE}"));
    let to = |at: &str, last| Ops::default().delete_rrset(at, Rtype::A).add(at, &a(last));
    for at in [&dc01, &dc02] {
        bench.write(at, Rtype::A, &[a(2)], Origin::Ad).await;
    }

    let after = [(dc01.as_str(), Rtype::A, vec![a(66)])];
    let step = bench.step(&by, "another address", to(&dc01, 66), &after);
    assert_eq!(step.await, None);
    assert_eq!(bench.owner(&dc01).await, None);

    for (at, code, registers_first) in [
        (&dc01, "dns.update.refused", true),
        (&dc02, "dns.update.service_name", false),
    ] {
        let after = [(at.as_str(), Rtype::A, vec![a(2)])];
        if registers_first {
            let step = bench.step(&controller, "its own", to(at, 2), &after);
            assert_eq!(step.await, None);
            assert_eq!(bench.owner(at).await.expect("owned").sid, Some(sid(1000)));
        }
        open.refusals();
        let before = bench.rows().await;
        let got = bench.send(&by, &to(at, 66)).await;
        let drafts = open.refusals();
        assert!(got.refused(), "{at}: {got:?}");
        assert!(bench.rows().await == before, "{at}: a row was written");
        let reason = audited_reason(&drafts, &by, code, at).expect("one refusal by its code");
        assert_eq!(reason.contains("is owned by"), registers_first, "{reason}");
        if !registers_first {
            let step = bench.step(&controller, "its own", to(at, 2), &after);
            assert_eq!(step.await, None);
            assert_eq!(bench.owner(at).await.expect("owned").sid, Some(sid(1000)));
        }
    }
}

impl Open {
    /// A second primary zone, whose list lets the key in, with these Kerberos settings.
    async fn beside(&self, apex: &str, kerberos: Option<KerberosUpdate>) -> Zone {
        let server = name("ns1.corp.example.test");
        let new = NewZone {
            name: name(apex),
            kind: ZoneKind::Primary,
            tenant: None,
            scopes: Vec::new(),
            serial: SerialPolicy::Counter,
            soa: SoaDefaults::new(server.clone(), name("hostmaster.corp.example.test")),
            name_servers: vec![server],
            transfer: tenko_core::dns::TransferPolicy::default(),
            update: UpdatePolicy {
                kerberos,
                ..self.lab.zone.update.clone()
            },
            dnssec: tenko_core::dns::DnssecPolicy::default(),
            source: None,
            description: None,
            reverse_of: None,
            catalog: false,
        };
        let zones = &self.lab.zones;
        let zone = zones.create(&cx(), new).await.expect("zone").zone;
        self.directory
            .load(zones, &mut HashMap::new())
            .await
            .expect("directory");
        zone
    }

    /// The bench on another zone of the lab.
    fn on<'a>(&'a self, zone: &'a Zone) -> Bench<'a> {
        Bench {
            zone,
            ..self.bench()
        }
    }
}

const FOREST: &str = "_msdcs.corp.example.test";

/// Every name of a zone whose own name starts with `_msdcs` is a locator: where that zone
/// keeps owners a key writes none of them.
#[tokio::test]
async fn a_key_writes_no_name_of_a_forest_zone_with_owners() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let kerberos = open.kerberos(Ownership::Windows);
    let zone = open.beside(FOREST, Some(kerberos)).await;
    let bench = open.on(&zone);
    let before = bench.rows().await;
    let ops = Ops::default().add(&format!("pc07.{FOREST}"), &a(40));
    let got = bench.send(&open.keyed(), &ops).await;
    assert!(got.refused(), "{got:?}");
    assert!(bench.rows().await == before, "a row was written");
}

/// What stays open: each zone counts by its own settings, so a key writes the names of such a
/// zone without Kerberos settings, although the domain's zone keeps owners.
#[tokio::test]
async fn a_key_writes_the_names_of_a_forest_zone_without_settings() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let zone = open.beside(FOREST, None).await;
    let records = [(format!("pc07.{FOREST}"), a(40))];
    let wrong = open.on(&zone).registers(&open.keyed(), &records).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const APPS: &str = "apps.corp.example.test";

/// The way out for a program that writes a wildcard or a delegation: a zone of its own below
/// the domain's. The key writes there what it likes, and the domain's missing `wpad` still
/// does not exist. What the domain's zone holds at those names is not answered from the
/// moment that the new zone is served.
#[tokio::test]
async fn a_key_has_its_full_right_in_a_zone_of_its_own() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (bench, by, shop) = (open.bench(), open.keyed(), format!("shop.{APPS}"));
    let records = [(shop.clone(), a(30))];
    assert_eq!(bench.registers(&by, &records).await, Vec::<String>::new());
    assert_eq!(bench.found(&shop, Rtype::A).await, "an answer");
    let zone = open.beside(APPS, None).await;
    let own = open.on(&zone);
    assert_eq!(own.found(&shop, Rtype::A).await, "no such name");
    let records = [
        (format!("*.{APPS}"), a(31)),
        (APPS.to_owned(), a(32)),
        (format!("b.{APPS}"), ns("ns.other.test")),
    ];
    assert_eq!(own.registers(&by, &records).await, Vec::<String>::new());
    for (at, found) in [
        (format!("x.{APPS}"), "an answer"),
        (format!("x.b.{APPS}"), "a referral"),
        (format!("wpad.{ZONE}"), "no such name"),
    ] {
        assert_eq!(own.found(&at, Rtype::A).await, found, "{at}");
    }
}

/// The program's own zone gives its key nothing in the domain's: the same wildcard sent there
/// is refused.
#[tokio::test]
async fn a_zone_of_its_own_gives_a_key_no_wildcard_in_the_zone_above() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    open.beside(APPS, None).await;
    let bench = open.bench();
    let before = bench.rows().await;
    let ops = Ops::default().add(&format!("*.{APPS}"), &a(31));
    let got = bench.send(&open.keyed(), &ops).await;
    assert!(got.refused(), "{got:?}");
    assert!(bench.rows().await == before, "a row was written");
}

/// What stays open for a client that comes from above: in a zone without owners over the
/// domain's a key delegates the domain's name and redirects all below its own. This server
/// answers the locator records from the domain's zone all the same.
#[tokio::test]
async fn a_key_in_the_zone_above_does_not_change_what_the_domains_zone_answers() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let (ldap, record) = registration(ZONE).swap_remove(0);
    let bench = open.bench();
    bench
        .write(&ldap, Rtype::SRV, &[record], Origin::Manual)
        .await;
    let above = "example.test";
    let zone = open.beside(above, None).await;
    for (at, record) in [(ZONE, ns("ns.other.test")), (above, dname("other.test"))] {
        let records = [(at.to_owned(), record)];
        let wrong = open.on(&zone).registers(&open.keyed(), &records).await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(bench.found(&ldap, Rtype::SRV).await, "an answer", "{at}");
    }
}

// A DHCP client that calls itself `*`.

/// A lease at a wildcard is refused in every zone with Kerberos settings too, with owners and
/// without, and to every signer: a DHCP server on a domain controller signs as the
/// controller, which is privileged. All read the same reason.
#[tokio::test]
async fn no_lease_becomes_a_wildcard_beside_the_accounts() {
    let mut wrong = Vec::new();
    for (ownership, profile) in [
        (Ownership::Windows, UpdateProfile::Standard),
        (Ownership::None, UpdateProfile::Standard),
        (Ownership::None, UpdateProfile::Hardened),
    ] {
        let open = open(ownership, profile).await;
        let take = || open.refusals();
        for by in [
            open.keyed(),
            open.account(),
            open.proxy(),
            open.controller(),
        ] {
            let found = open.bench().refuses_leases(&by, take).await;
            wrong.extend(
                found
                    .iter()
                    .map(|row| format!("{ownership:?}, {}: {row}", profile.name())),
            );
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// A zone as an older version left it: the lease of a device called `*` stands, an address
/// and a DHCID, and answers a missing `wpad`. With owners, and by a controller; without, and
/// by a key.
async fn with_a_leased_wildcard(ownership: Ownership) -> (Open, Sender, String) {
    let open = open(ownership, UpdateProfile::Standard).await;
    let by = match ownership {
        Ownership::Windows => open.controller(),
        Ownership::None => open.keyed(),
    };
    let star = format!("*.{ZONE}");
    lease_again(&open.bench(), &star).await;
    (open, by, star)
}

/// Writes the lease of [`with_a_leased_wildcard`], also where it has changed.
async fn lease_again(bench: &Bench<'_>, star: &str) {
    bench.clear(star).await;
    for record in [a(81), dhcid()] {
        let rtype = record.rtype();
        bench.write(star, rtype, &[record], Origin::Dynamic).await;
    }
    let wpad = format!("wpad.{ZONE}");
    assert_eq!(bench.found(&wpad, Rtype::A).await, "an answer");
}

/// The server neither renews such a lease, moves it to another address nor removes it when it
/// ends, whichever of its forms it sends (RFC 4703 section 5): each names the DHCID, and an
/// update with one is refused at a wildcard. Both records stand as before and are answered.
#[tokio::test]
async fn a_dhcp_server_does_not_change_the_wildcard_of_an_older_lease() {
    let mut wrong = Vec::new();
    for ownership in [Ownership::Windows, Ownership::None] {
        let (open, by, star) = with_a_leased_wildcard(ownership).await;
        let (bench, star) = (open.bench(), star.as_str());
        let (any, address, none) = (Rtype(TYPE_ANY), Rtype::A, Ops::default);
        let by_type = || none().needs(star, DHCID, CLASS_ANY);
        let by_data = || none().needs_record(star, &dhcid());
        let moves = |ops: Ops| {
            ops.needs(star, any, CLASS_ANY)
                .delete_rrset(star, address)
                .add(star, &a(41))
        };
        for (what, ops) in [
            ("a new address, the DHCID by its type", moves(by_type())),
            ("a new address, the DHCID by its data", moves(by_data())),
            ("the address deleted", by_data().delete_record(star, &a(81))),
            (
                "the address deleted, the DHCID by its type",
                by_type().delete_rrset(star, address),
            ),
            (
                "the name deleted",
                by_data()
                    .needs(star, Rtype::AAAA, CLASS_NONE)
                    .delete_name(star),
            ),
            ("the DHCID deleted", none().delete_rrset(star, DHCID)),
            (
                "the record of the DHCID deleted",
                none().delete_record(star, &dhcid()),
            ),
        ] {
            let before = bench.rows().await;
            let got = bench.send(&by, &ops).await;
            let written = bench.rows().await != before;
            if !got.refused() || !got.text.starts_with(NO_LEASE) || written {
                wrong.push(format!("{ownership:?}, {what}: {got:?}"));
            }
            if written {
                lease_again(&bench, star).await;
            }
        }
        let wpad = format!("wpad.{ZONE}");
        assert_eq!(bench.found(&wpad, Rtype::A).await, "an answer");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The prerequisites come first: a new lease meets the wildcard that stands and is answered
/// YXDOMAIN, no refusal. And the way out: a deletion of the whole name without a mark of a
/// DHCP server, by a sender that may write a wildcard, takes it off the air.
#[tokio::test]
async fn the_wildcard_of_an_older_lease_is_in_use_and_goes_by_its_name() {
    for ownership in [Ownership::Windows, Ownership::None] {
        let (open, by, star) = with_a_leased_wildcard(ownership).await;
        let bench = open.bench();
        let before = bench.rows().await;
        open.refusals();
        let got = bench.send(&by, &lease(&star)).await;
        assert_eq!(got.rcode, rcode::YXDOMAIN, "{ownership:?}: {got:?}");
        assert!(open.refusals().is_empty(), "{ownership:?}: audited");
        assert!(bench.rows().await == before, "a row was written");
        let got = bench.send(&by, &Ops::default().delete_name(&star)).await;
        assert_eq!(got.rcode, 0, "{ownership:?}: {got:?}");
        assert!(bench.sets(&star).await.is_empty(), "{ownership:?}");
        let wpad = format!("wpad.{ZONE}");
        assert_eq!(bench.found(&wpad, Rtype::A).await, "no such name");
    }
}

/// Sends as `by` what has no mark of a DHCP server at the wildcard that it writes: a mark at
/// another name, a prerequisite at a wildcard that the update leaves alone, and at the
/// wildcard itself another prerequisite or the older TXT mark. What is not done is returned.
async fn without_a_mark(bench: &Bench<'_>, by: &Sender) -> Vec<String> {
    let at = |label: &str| format!("{label}.{ZONE}");
    let (star, apps) = (at("*"), at("*.apps"));
    let (pc07, pc08, pc09) = (at("pc07"), at("pc08"), at("pc09"));
    let (any, address, none) = (Rtype(TYPE_ANY), Rtype::A, Ops::default);
    let mark = txt("31c0ffee");
    let old = [a(81), mark.clone()];
    let mut wrong = Vec::new();
    for (what, stands, ops, name, after) in [
        (
            "a wildcard, if a device's name is free",
            &old[..0],
            none().needs(&pc07, any, CLASS_NONE).add(&star, &a(9)),
            &star,
            vec![a(9)],
        ),
        (
            "a wildcard, if another is free",
            &old[..0],
            none().needs(&apps, any, CLASS_NONE).add(&star, &a(9)),
            &star,
            vec![a(9)],
        ),
        (
            "a device's name, if a wildcard is free",
            &old[..0],
            none().needs(&apps, any, CLASS_NONE).add(&pc09, &a(9)),
            &pc09,
            vec![a(9)],
        ),
        (
            "a device's name and DHCID, if a wildcard is free",
            &old[..0],
            none()
                .needs(&apps, any, CLASS_NONE)
                .add(&pc08, &a(9))
                .add(&pc08, &dhcid()),
            &pc08,
            vec![a(9)],
        ),
        (
            "a device's name, if a wildcard has no DHCID",
            &old[..0],
            none().needs(&star, DHCID, CLASS_NONE).add(&pc09, &a(9)),
            &pc09,
            vec![a(9)],
        ),
        (
            "a second address, if the wildcard is in use",
            &old[..1],
            none().needs(&star, any, CLASS_ANY).add(&star, &a(9)),
            &star,
            vec![a(81), a(9)],
        ),
        (
            "a second address, if the wildcard has no AAAA",
            &old[..1],
            none()
                .needs(&star, Rtype::AAAA, CLASS_NONE)
                .add(&star, &a(9)),
            &star,
            vec![a(81), a(9)],
        ),
        (
            "a new address, if the TXT mark is the device's",
            &old[..],
            none()
                .needs_record(&star, &mark)
                .delete_rrset(&star, address)
                .add(&star, &a(9)),
            &star,
            vec![a(9)],
        ),
        (
            "no address, if the TXT mark is the device's",
            &old[..],
            none()
                .needs_record(&star, &mark)
                .delete_record(&star, &a(81)),
            &star,
            Vec::new(),
        ),
    ] {
        for at in [&star, &apps, &pc07, &pc08, &pc09] {
            bench.clear(at).await;
        }
        for record in stands {
            let record = std::slice::from_ref(record);
            let rtype = record[0].rtype();
            bench.write(&star, rtype, record, Origin::Dynamic).await;
        }
        bench.indexed().await;
        let after = [(name.as_str(), address, after)];
        wrong.extend(bench.step(by, what, ops, &after).await);
    }
    wrong
}

/// A mark counts at the wildcard that is written and nowhere else, and what no DHCP server
/// that marks its names sends is no lease: a sender that may write a wildcard is refused none
/// of these. So the older TXT mark keeps its wildcard, which stays open.
#[tokio::test]
async fn a_wildcard_without_the_mark_of_a_dhcp_server_is_no_lease() {
    let mut wrong = Vec::new();
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        wrong.extend(without_a_mark(&open.bench(), &open.controller()).await);
        if ownership == Ownership::None {
            wrong.extend(without_a_mark(&open.bench(), &open.keyed()).await);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A server that asks nothing and marks the name with a TXT record, or not at all.
fn unmarked(star: &str) -> Ops {
    Ops::default().add(star, &a(9)).add(star, &txt("31c0ffee"))
}

/// What stays open: Tenko cannot tell such a server from a program, so its wildcard stands
/// where its signer may write one, a key without owners and a privileged account with them.
#[tokio::test]
async fn a_server_that_marks_nothing_still_writes_a_wildcard() {
    for ownership in [Ownership::Windows, Ownership::None] {
        let open = open(ownership, UpdateProfile::Standard).await;
        let by = match ownership {
            Ownership::Windows => open.controller(),
            Ownership::None => open.keyed(),
        };
        let (bench, star) = (open.bench(), format!("*.{ZONE}"));
        let after = [(star.as_str(), Rtype::A, vec![a(9)])];
        let step = bench.step(&by, "a wildcard", unmarked(&star), &after);
        assert_eq!(step.await, None, "{ownership:?}");
    }
}

/// With owners a key writes no wildcard, whatever form its update has.
#[tokio::test]
async fn with_owners_a_server_with_a_key_that_marks_nothing_gets_no_wildcard() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let before = open.bench().rows().await;
    let ops = unmarked(&format!("*.{ZONE}"));
    let got = open.bench().send(&open.keyed(), &ops).await;
    assert!(got.refused(), "{got:?}");
    assert!(open.bench().rows().await == before, "a row was written");
}

// What a refused sender reads: the first 64 octets of the reason.

/// A refusal starts with what its sender truly lacks in that zone. Where the zone keeps
/// owners that is a privileged principal, for a key and for an account, and for a lease at a
/// wildcard it is another form of the update, for a privileged account too.
#[tokio::test]
async fn with_owners_a_refused_signer_reads_first_what_it_needs() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let wildcard = Ops::default().add(&format!("*.apps.{ZONE}"), &a(9));
    let delegation = Ops::default().add(&format!("branch.{ZONE}"), &ns("ns.other.test"));
    let apex = Ops::default().add(ZONE, &a(9));
    let leased = lease(&format!("*.{ZONE}"));
    let mut wrong = Vec::new();
    for (by, ops, read) in [
        (
            open.keyed(),
            &wildcard,
            "needs a privileged principal: wildcard *.apps.corp.example.test",
        ),
        (
            open.account(),
            &wildcard,
            "needs a privileged principal: wildcard *.apps.corp.example.test",
        ),
        (
            open.keyed(),
            &delegation,
            "needs a privileged principal: NS at branch.corp.example.test",
        ),
        (
            open.account(),
            &delegation,
            "needs a privileged principal: NS at branch.corp.example.test",
        ),
        (
            open.keyed(),
            &apex,
            "needs a privileged principal: locator name corp.example.test",
        ),
        (
            open.controller(),
            &leased,
            "needs no DHCID and no \"name not in use\" at a wildcard: *.corp.ex",
        ),
    ] {
        let got = open.bench().send(&by, ops).await;
        if !got.refused() || got.text != read {
            wrong.push(format!("{}: {got:?}, not {read:?}", by.what));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// No refusal in a zone with owners sends anybody for a TSIG key: it gives no right there.
#[tokio::test]
async fn with_owners_no_refusal_names_a_key_as_the_way_out() {
    let open = open(Ownership::Windows, UpdateProfile::Lab).await;
    open.let_addresses_in().await;
    let bench = open.bench();
    let mut all: Vec<_> = cases(ZONE)
        .into_iter()
        .filter(|case| case.what.starts_with("a new") || case.at == ZONE)
        .map(|case| (case.what, case.ops))
        .collect();
    for at in LOCATORS {
        let ops = Ops::default().add(at, &a(9));
        all.push((format!("an A at {at}"), ops));
    }
    let mut wrong = Vec::new();
    for by in [
        Sender::unsigned("192.0.2.10"),
        open.keyed(),
        open.account(),
        open.proxy(),
    ] {
        for (what, ops) in &all {
            let got = bench.send(&by, ops).await;
            // An unsigned client still writes a locator record.
            if got.text.contains("TSIG") || !got.refused() && by.key.is_some() {
                wrong.push(format!("{what} by {}: {got:?}", by.what));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Without owners a key has the right, so an account reads that it needs one, or to be
/// privileged.
#[tokio::test]
async fn without_owners_a_refused_account_reads_that_a_key_would_do() {
    let open = open(Ownership::None, UpdateProfile::Standard).await;
    for (at, record, read) in [
        (
            format!("*.apps.{ZONE}"),
            a(9),
            "needs a TSIG key or a privileged principal: wildcard *.apps.corp",
        ),
        (
            format!("branch.{ZONE}"),
            ns("ns.other.test"),
            "needs a TSIG key or a privileged principal: NS at branch.corp.ex",
        ),
    ] {
        let ops = Ops::default().add(&at, &record);
        let got = open.bench().send(&open.account(), &ops).await;
        assert!(got.refused(), "{at}: {got:?}");
        assert_eq!(got.text, read);
    }
}

// What an ordinary signer, everybody but a privileged principal, adds in a zone with Kerberos
// settings: what every copy of the zone was seen to take, however the zone is copied.

/// The code of a refusal by that rule.
const TYPE_REFUSED: &str = "dns.update.record_type";

/// A record of every kind of type that an ordinary signer does not add to such a zone.
fn unfit() -> Vec<RecordData> {
    let unknown = |rtype: u16, data: &[u8]| RecordData::Unknown {
        rtype: Rtype(rtype),
        data: tenko_core::serde_util::HexBytes(data.to_vec()),
    };
    let target = name("www.corp.example.test");
    vec![
        an_https(1),
        RecordData::Svcb {
            priority: 1,
            target: target.clone(),
            params: Vec::new(),
        },
        RecordData::Caa {
            flags: 0,
            tag: "issue".to_owned(),
            value: tenko_core::dns::TextBytes(b"ca.example.test".to_vec()),
        },
        unknown(44, &[4, 2, 7, 7]),
        unknown(65280, &[192, 0, 2, 1]),
        dname("other.test"),
    ]
}

/// A record of every type that computers, controllers and DHCP servers register, and the TLSA
/// record that a mail server renews.
fn fit() -> Vec<RecordData> {
    let target = name("pc01.corp.example.test");
    vec![
        a(21),
        aaaa(21),
        support::cname("pc01.corp.example.test"),
        dhcid(),
        support::mx(10, "pc01.corp.example.test"),
        RecordData::Ptr {
            target: target.clone(),
        },
        RecordData::Srv {
            priority: 0,
            weight: 100,
            port: 443,
            target,
        },
        txt("x"),
        RecordData::Tlsa {
            usage: 3,
            selector: 1,
            matching_type: 1,
            data: tenko_core::serde_util::HexBytes(vec![7; 32]),
        },
    ]
}

fn an_https(priority: u16) -> RecordData {
    RecordData::Https {
        priority,
        target: name("www.corp.example.test"),
        params: Vec::new(),
    }
}

/// A record of `rtype` whose data is `len` octets, whatever the type asks for.
fn raw(rtype: Rtype, len: usize) -> RecordData {
    let data = vec![1; len];
    RecordData::from_wire(rtype, &data).unwrap_or(RecordData::Unknown {
        rtype,
        data: tenko_core::serde_util::HexBytes(data),
    })
}

/// The `n`th record of `rtype`, none like another, with `len` octets of data where the type
/// leaves the length open.
fn nth(rtype: Rtype, n: u16, len: usize) -> RecordData {
    let hex = |len: usize| {
        let mut data = vec![7; len];
        data[..2].copy_from_slice(&n.to_be_bytes());
        tenko_core::serde_util::HexBytes(data)
    };
    // A label in the zone, `len` octets with its length, the zone's name and `before`.
    let target = |before: usize| {
        let width = len - before - 1 - name(ZONE).wire_len();
        name(&format!("{n:0>width$}.{ZONE}"))
    };
    match rtype {
        Rtype::A => a(u8::try_from(n).expect("an address")),
        Rtype::AAAA => aaaa(n),
        Rtype::DS => support::guarded::ds(n),
        Rtype::MX => RecordData::Mx {
            preference: 10,
            exchange: target(2),
        },
        Rtype::NS => RecordData::Ns { host: target(0) },
        Rtype::PTR => RecordData::Ptr { target: target(0) },
        Rtype::SRV => RecordData::Srv {
            priority: 0,
            weight: 100,
            port: 443,
            target: target(6),
        },
        Rtype::TLSA => RecordData::Tlsa {
            usage: 3,
            selector: 1,
            matching_type: 1,
            data: hex(len - 3),
        },
        Rtype::TXT => txt(&format!("{n:0>width$}", width = len - 1)),
        _ => RecordData::Unknown {
            rtype,
            data: hex(len),
        },
    }
}

/// A DS record with `len` octets of digest of `digest_type`.
fn a_ds(digest_type: u8, len: usize) -> RecordData {
    RecordData::Ds {
        key_tag: 7,
        algorithm: 13,
        digest_type,
        digest: tenko_core::serde_util::HexBytes(vec![7; len]),
    }
}

/// Four TXT records of 8,192 octets in all.
fn in_four() -> Vec<RecordData> {
    [2_047, 2_049, 2_046, 2_050].map(support::txt_of).to_vec()
}

/// Sets that break the rule, one or more for each part of it.
fn beyond() -> Vec<Vec<RecordData>> {
    let mut sets: Vec<_> = unfit().into_iter().map(|record| vec![record]).collect();
    sets.extend([
        (1..=102).map(|n| nth(Rtype::A, n, 4)).collect(),
        vec![support::txt_of(8_193)],
        vec![support::txt_of(5_000), support::txt_of(5_001)],
        vec![raw(DHCID, 0)],
        vec![raw(Rtype::TLSA, 3)],
        vec![a_ds(2, 1)],
    ]);
    sets
}

/// Whether the rules of what answers for other names let `by`, who is not privileged, write a
/// record of `rtype` at a free name of a zone without owners.
fn may_write(by: &Sender, rtype: Rtype) -> bool {
    !matches!(rtype, Rtype::DNAME | Rtype::DS) || by.key_name.is_some()
}

/// An update that adds `records` at `at`, in this order.
fn adds(at: &str, records: &[RecordData]) -> Ops {
    then_adds(Ops::default(), at, records)
}

fn then_adds(ops: Ops, at: &str, records: &[RecordData]) -> Ops {
    records.iter().fold(ops, |ops, record| ops.add(at, record))
}

fn prefix(text: &str) -> AclEntry {
    AclEntry::Prefix {
        prefix: text.parse().expect("prefix"),
        deny: false,
    }
}

impl Open {
    /// Every kind of signer that is not privileged, each with a name of its own.
    fn ordinary(&self) -> [(Sender, String); 4] {
        let at = |label: &str| format!("{label}.{ZONE}");
        [
            (self.account(), at("pc01")),
            (self.proxy(), at("pc02")),
            (self.keyed(), at("pc03")),
            (Sender::unsigned("192.0.2.10"), at("pc04")),
        ]
    }

    /// Sends `ops` as `by`, which the rule refuses for the set of `rtype` at `at`: REFUSED with
    /// the type in the answer, no row and no serial moves, and it is audited once, by its code
    /// and with a reason that starts with the answer. That answer and that reason, or what was
    /// not.
    async fn stops(
        &self,
        by: &Sender,
        ops: &Ops,
        rtype: Rtype,
        at: &str,
    ) -> Result<(String, String), String> {
        let bench = self.bench();
        let before = (bench.rows().await, self.serials().await);
        self.refusals();
        let got = bench.send(by, ops).await;
        let drafts = self.refusals();
        let moved = (bench.rows().await, self.serials().await) != before;
        let named = words(&got.text).any(|word| type_names(rtype).contains(&word));
        let reason = audited_reason(&drafts, by, TYPE_REFUSED, at)
            .filter(|reason| reason.starts_with(&got.text));
        match reason {
            Some(reason) if got.refused() && named && !moved => {
                Ok((got.text.clone(), reason.to_owned()))
            }
            _ => {
                let audited: Vec<_> = drafts
                    .iter()
                    .map(|draft| (context_of(draft, "code"), context_of(draft, "reason")))
                    .collect();
                Err(format!(
                    "{rtype} at {at} by {}: {got:?}, a row moved {moved}, audited {audited:?}",
                    by.what
                ))
            }
        }
    }

    /// `by` adds the records of `full` in one update, and all of them again; `more` is then one
    /// too many, alone and, at a name where nothing stands, in one update with them. What was
    /// not is returned.
    async fn ends_at(
        &self,
        by: &Sender,
        at: &str,
        full: &[RecordData],
        more: &RecordData,
    ) -> Vec<String> {
        let (bench, rtype) = (self.bench(), more.rtype());
        let after = [(at, rtype, full.to_vec())];
        let mut wrong = Vec::new();
        for what in ["a full set", "the same again"] {
            wrong.extend(bench.step(by, what, adds(at, full), &after).await);
        }
        let alone = Ops::default().add(at, more);
        wrong.extend(self.stops(by, &alone, rtype, at).await.err());
        let free = format!("x{at}");
        let all = adds(&free, full).add(&free, more);
        wrong.extend(self.stops(by, &all, rtype, &free).await.err());
        wrong
    }

    /// Makes the zone's transfer access list one of `entries`, with `require_tsig` as given.
    async fn let_copy(&self, entries: Vec<AclEntry>, require_tsig: bool) {
        let list = NewAcl {
            name: "copies".to_owned(),
            entries,
            description: None,
        };
        let (list, _) = self.lab.zones.create_acl(&cx(), list).await.expect("acl");
        let transfer = tenko_core::dns::TransferPolicy {
            allow: vec![list.id],
            require_tsig,
            ..tenko_core::dns::TransferPolicy::default()
        };
        let change = ZoneChange {
            transfer: Some(transfer),
            ..ZoneChange::default()
        };
        self.change(change).await;
    }

    async fn change(&self, change: ZoneChange) {
        let zones = &self.lab.zones;
        zones
            .update(&cx(), self.lab.zone.id, change, None)
            .await
            .expect("the zone's settings");
        self.directory
            .load(zones, &mut HashMap::new())
            .await
            .expect("directory");
    }

    /// The zone's serials, in every scope.
    async fn serials(&self) -> Vec<(ScopeName, u32)> {
        let rows = self.lab.zones.view(None).await.expect("view");
        rows.scan_typed(
            &tenko_core::dns::tables::RRSETS,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("RRsets")
        .into_iter()
        .filter_map(|(key, set, _)| match set.records().ok()?.pop()? {
            RecordData::Soa { serial, .. } => Some((key.scope, serial)),
            _ => None,
        })
        .collect()
    }
}

/// What a text may call `rtype`: a DHCID is TYPE49 in the model and DHCID in a zone file.
fn type_names(rtype: Rtype) -> [String; 2] {
    [rtype.to_string(), zonefile::type_name(rtype)]
}

/// The words and the numbers of `text`, a number with separators as one without.
fn words(text: &str) -> impl Iterator<Item = String> {
    let text = text.replace(',', "");
    let words = text.split(|c: char| !c.is_ascii_alphanumeric());
    words.map(str::to_owned).collect::<Vec<_>>().into_iter()
}

/// Who may copy the zone.
#[derive(Debug, Clone, Copy)]
enum Copied {
    ByNobody,
    WithAKey,
    /// The loopback addresses without a key, and the key too.
    WithoutAKey,
}

/// Every kind of zone with Kerberos settings: with owners and without, and who may copy it.
const EVERY_ZONE: [(Ownership, Copied); 6] = [
    (Ownership::Windows, Copied::ByNobody),
    (Ownership::Windows, Copied::WithAKey),
    (Ownership::Windows, Copied::WithoutAKey),
    (Ownership::None, Copied::ByNobody),
    (Ownership::None, Copied::WithAKey),
    (Ownership::None, Copied::WithoutAKey),
];

/// Such a zone, whose update lists let an unsigned client in beside the accounts and the key.
async fn copied(ownership: Ownership, how: Copied) -> Open {
    let open = open(ownership, UpdateProfile::Standard).await;
    open.let_addresses_in().await;
    let key = AclEntry::Key {
        name: name(KEY),
        deny: false,
    };
    match how {
        Copied::ByNobody => {}
        Copied::WithAKey => open.let_copy(vec![key], true).await,
        Copied::WithoutAKey => {
            let entries = vec![key, prefix("127.0.0.0/8")];
            open.let_copy(entries, false).await;
        }
    }
    open.lab.indexed().await;
    open
}

/// [`copied`] behind the node's own server: each update goes to it over a socket.
async fn served(ownership: Ownership, how: Copied) -> Open {
    let mut open = copied(ownership, how).await;
    open.server = Some(open.serve().await);
    open
}

/// Row S1. What computers, controllers and DHCP servers register, and a TLSA record, is taken
/// from every signer as in every other zone.
#[tokio::test]
async fn in_a_zone_with_kerberos_settings_the_listed_types_pass_as_before() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            let records: Vec<_> = fit()
                .into_iter()
                .map(|record| (format!("{}.{at}", record.rtype()), record))
                .collect();
            let found = open.bench().registers(&by, &records).await;
            wrong.extend(
                found
                    .iter()
                    .map(|row| format!("{ownership:?}, {how:?}: {row}")),
            );
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S2. Nobody but a privileged principal adds a record of another type, whoever may copy the
/// zone and under every profile. A DNAME is one of them, for a key too that may write one in a
/// zone without Kerberos settings.
#[tokio::test]
async fn in_a_zone_with_kerberos_settings_an_ordinary_signer_adds_no_other_type() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            for record in unfit() {
                let ops = Ops::default().add(&at, &record);
                let found = open.stops(&by, &ops, record.rtype(), &at).await.err();
                wrong.extend(found.map(|row| format!("{ownership:?}, {how:?}: {row}")));
            }
        }
    }
    for profile in [UpdateProfile::Hardened, UpdateProfile::Lab] {
        let open = open(Ownership::None, profile).await;
        for (by, at) in [
            (open.account(), format!("pc01.{ZONE}")),
            (open.keyed(), format!("pc03.{ZONE}")),
        ] {
            let ops = Ops::default().add(&at, &an_https(1));
            let found = open.stops(&by, &ops, Rtype::HTTPS, &at).await.err();
            wrong.extend(found.map(|row| format!("{}: {row}", profile.name())));
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S3. A set takes 100 records from an ordinary signer and no 101st: not in one update, not
/// alone after them, whatever the type.
#[tokio::test]
async fn an_ordinary_signer_fills_a_set_to_a_hundred_records_and_no_further() {
    let set = |rtype: Rtype| -> Vec<_> { (1..=100).map(|n| nth(rtype, n, 60)).collect() };
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            let more = nth(Rtype::A, 101, 4);
            let found = open.ends_at(&by, &at, &set(Rtype::A), &more).await;
            wrong.extend(
                found
                    .iter()
                    .map(|row| format!("{ownership:?}, {how:?}: {row}")),
            );
        }
    }
    // A key may write every listed type in a zone without owners. A CNAME replaces the one.
    let open = served(Ownership::None, Copied::WithAKey).await;
    for rtype in [
        Rtype::AAAA,
        DHCID,
        Rtype::DS,
        Rtype::MX,
        Rtype::NS,
        Rtype::PTR,
        Rtype::SRV,
        Rtype::TLSA,
        Rtype::TXT,
    ] {
        let (at, more) = (format!("{rtype}.{ZONE}"), nth(rtype, 101, 60));
        wrong.extend(open.ends_at(&open.keyed(), &at, &set(rtype), &more).await);
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S4. A set takes 8,192 octets of data from an ordinary signer and not one more, in one
/// record and in many, whatever the type.
#[tokio::test]
async fn an_ordinary_signer_fills_a_set_to_8192_octets_and_no_further() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            let mut found = Vec::new();
            for (label, full) in [("one", vec![support::txt_of(8_192)]), ("many", in_four())] {
                let at = format!("{label}.{at}");
                // An empty string is one octet, the length of the string.
                found.extend(open.ends_at(&by, &at, &full, &txt("")).await);
            }
            for len in [8_193, 20_000, 65_000] {
                let at = format!("of-{len}.{at}");
                let ops = Ops::default().add(&at, &support::txt_of(len));
                found.extend(open.stops(&by, &ops, Rtype::TXT, &at).await.err());
            }
            // 99 records of 82 octets are 8,118, and 100 are 8,200.
            let full: Vec<_> = (1..=99).map(|n| nth(Rtype::SRV, n, 82)).collect();
            let more = nth(Rtype::SRV, 100, 82);
            found.extend(open.ends_at(&by, &format!("srv.{at}"), &full, &more).await);
            wrong.extend(
                found
                    .iter()
                    .map(|row| format!("{ownership:?}, {how:?}: {row}")),
            );
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S5. An ordinary signer adds no DHCID of less than 3 octets and no TLSA of less than 4, and
/// the shortest whole one. A TLSA of less than 3 octets does not parse: the message is at fault,
/// as before.
#[tokio::test]
async fn an_ordinary_signer_adds_no_dhcid_or_tlsa_that_is_cut() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            let (bench, mut found) = (open.bench(), Vec::new());
            for (rtype, cut, whole) in [(DHCID, 0..3, 3), (Rtype::TLSA, 3..4, 4)] {
                let at = format!("{rtype}.{at}");
                for len in cut {
                    let ops = Ops::default().add(&at, &raw(rtype, len));
                    let row = open.stops(&by, &ops, rtype, &at).await.err();
                    found.extend(row.map(|row| format!("{len} octets: {row}")));
                }
                let record = raw(rtype, whole);
                let ops = Ops::default().delete_rrset(&at, rtype).add(&at, &record);
                let after = [(at.as_str(), rtype, vec![record])];
                found.extend(bench.step(&by, "the shortest whole one", ops, &after).await);
            }
            let before = bench.rows().await;
            for len in 0..3 {
                let ops = Ops::default().add(&at, &raw(Rtype::TLSA, len));
                let got = bench.send(&by, &ops).await;
                if got.rcode != rcode::FORMERR || bench.rows().await != before {
                    found.push(format!("a TLSA of {len} octets by {}: {got:?}", by.what));
                }
            }
            wrong.extend(
                found
                    .iter()
                    .map(|row| format!("{ownership:?}, {how:?}: {row}")),
            );
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S5, for a DS. A key, the only ordinary signer that may write one, adds none whose digest is
/// shorter or longer than its type makes it, and none without a digest where the type has no
/// known length.
#[tokio::test]
async fn a_key_adds_no_ds_whose_digest_has_another_length_than_its_type() {
    let open = served(Ownership::None, Copied::WithAKey).await;
    let (bench, by) = (open.bench(), open.keyed());
    let mut wrong = Vec::new();
    for (digest_type, whole, others) in [
        (1, 20, vec![0, 1, 19, 21]),
        (2, 32, vec![0, 1, 31, 33]),
        (4, 48, vec![0, 1, 47, 49]),
        (250, 1, vec![0]),
    ] {
        let at = format!("of-{digest_type}.{ZONE}");
        for len in others {
            let ops = Ops::default().add(&at, &a_ds(digest_type, len));
            // The data is the digest and the four octets before it.
            let numbers = [len + 4, whole + 4].map(|n| n.to_string());
            match open.stops(&by, &ops, Rtype::DS, &at).await {
                Ok((_, why)) if numbers.iter().all(|n| words(&why).any(|word| word == *n)) => {}
                other => wrong.push(format!("type {digest_type}, {len} octets: {other:?}")),
            }
        }
        let record = a_ds(digest_type, whole);
        let ops = Ops::default().add(&at, &record);
        let after = [(at.as_str(), Rtype::DS, vec![record])];
        wrong.extend(bench.step(&by, "a whole one", ops, &after).await);
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S6. A record that stands is added again, alone and with the rest of its set, also where
/// the set is one that a person made and the signer may not: nothing is added. Another record
/// beside it is refused.
#[tokio::test]
async fn a_record_that_stands_is_added_again_whatever_its_set_holds() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        // With owners a person's set belongs to a privileged principal.
        if ownership == Ownership::Windows {
            continue;
        }
        let open = served(ownership, how).await;
        let bench = open.bench();
        for (by, at) in open.ordinary() {
            for (i, set) in beyond().into_iter().enumerate() {
                let (rtype, at) = (set[0].rtype(), format!("set{i}.{at}"));
                if !may_write(&by, rtype) {
                    continue;
                }
                bench.write(&at, rtype, &set, Origin::Manual).await;
                open.lab.indexed().await;
                let after = [(at.as_str(), rtype, set.clone())];
                for (what, again) in [("one again", &set[..1]), ("all again", &set[..])] {
                    let found = bench.step(&by, what, adds(&at, again), &after).await;
                    wrong.extend(found.map(|row| format!("{how:?}: {rtype}, set {i}: {row}")));
                }
                let more = match rtype {
                    Rtype::HTTPS => an_https(2),
                    Rtype::A => nth(Rtype::A, 200, 4),
                    Rtype::TXT => txt("more"),
                    // A whole record beside one that is cut.
                    DHCID | Rtype::TLSA => raw(rtype, 35),
                    Rtype::DS => a_ds(2, 32),
                    _ => continue,
                };
                let ops = Ops::default().add(&at, &more);
                let found = open.stops(&by, &ops, rtype, &at).await.err();
                wrong.extend(found.map(|row| format!("{how:?}: another, set {i}: {row}")));
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S7. What the signer may not add it deletes as before, in every form of a deletion, with
/// Kerberos settings and without: one record of a set that stays too large, a type, a name.
#[tokio::test]
async fn a_set_that_breaks_the_rule_is_deleted_as_before() {
    let mut wrong = Vec::new();
    for (how, settings) in [
        (Copied::ByNobody, true),
        (Copied::WithAKey, true),
        (Copied::WithoutAKey, true),
        (Copied::WithoutAKey, false),
    ] {
        let open = served(Ownership::None, how).await;
        if !settings {
            open.set_kerberos(None).await;
        }
        let bench = open.bench();
        for (by, at) in open.ordinary() {
            // A zone without settings takes no update of an account.
            if !settings && by.principal.is_some() {
                continue;
            }
            for set in beyond() {
                let rtype = set[0].rtype();
                if !may_write(&by, rtype) {
                    continue;
                }
                let one = Ops::default().delete_record(&at, &set[0]);
                for (what, ops, left) in [
                    ("one record", one, set[1..].to_vec()),
                    ("the set", Ops::default().delete_rrset(&at, rtype), vec![]),
                    ("the name", Ops::default().delete_name(&at), vec![]),
                ] {
                    bench.write(&at, rtype, &set, Origin::Dynamic).await;
                    open.lab.indexed().await;
                    let after = [(at.as_str(), rtype, left)];
                    let found = bench.step(&by, what, ops, &after).await;
                    wrong.extend(found.map(|row| format!("{how:?}, {settings}, {rtype}: {row}")));
                }
                bench.clear(&at).await;
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S8. One update takes a full set away and then adds another full one, with a deletion of
/// the set or of each record. In the other order the set would hold both, and it is refused.
#[tokio::test]
async fn a_full_set_is_replaced_by_an_update_that_deletes_first() {
    let addresses = |from: u16| -> Vec<_> {
        let numbers = from..from + 100;
        numbers.map(|n| nth(Rtype::A, n, 4)).collect()
    };
    let gone = |ops: Ops, at: &str, set: &[RecordData]| {
        set.iter()
            .fold(ops, |ops, record| ops.delete_record(at, record))
    };
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        let bench = open.bench();
        for (by, at) in open.ordinary() {
            for (old, new) in [
                (addresses(1), addresses(101)),
                (vec![support::txt_of(8_192)], in_four()),
            ] {
                let rtype = old[0].rtype();
                let whole = Ops::default().delete_rrset(&at, rtype);
                let mut found = Vec::new();
                for (what, ops, set) in [
                    ("a full set", adds(&at, &old), &old),
                    ("another after the set", then_adds(whole, &at, &new), &new),
                    (
                        "another after each record",
                        then_adds(gone(Ops::default(), &at, &new), &at, &old),
                        &old,
                    ),
                ] {
                    let after = [(at.as_str(), rtype, set.clone())];
                    found.extend(bench.step(&by, what, ops, &after).await);
                }
                let other = gone(adds(&at, &new), &at, &old);
                found.extend(open.stops(&by, &other, rtype, &at).await.err());
                wrong.extend(
                    found
                        .iter()
                        .map(|row| format!("{ownership:?}, {how:?}: {row}")),
                );
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S9. One addition that the rule refuses refuses the whole update, before and after good
/// ones at the same name and at another.
#[tokio::test]
async fn one_bad_addition_refuses_the_whole_update_in_either_order() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        for (by, at) in open.ordinary() {
            for (i, bad) in beyond().iter().enumerate() {
                for order in ["first", "last"] {
                    let at = format!("{order}{i}.{at}");
                    let other = format!("other.{at}");
                    let good = |ops: Ops| ops.add(&other, &a(21)).add(&at, &aaaa(21));
                    let ops = if order == "first" {
                        good(adds(&at, bad))
                    } else {
                        then_adds(good(Ops::default()), &at, bad)
                    };
                    let found = open.stops(&by, &ops, bad[0].rtype(), &at).await.err();
                    wrong.extend(found.map(|row| format!("{ownership:?}, {how:?}: {row}")));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S10. A privileged principal adds all of it as before, and so do a key and an unsigned
/// client where the zone has no Kerberos settings, a person and an import where it has them.
#[tokio::test]
async fn a_controller_a_person_an_import_and_a_zone_without_settings_take_all_of_it() {
    let mut wrong = Vec::new();
    for (ownership, how) in EVERY_ZONE {
        let open = served(ownership, how).await;
        let (bench, by) = (open.bench(), open.controller());
        for (i, set) in beyond().into_iter().enumerate() {
            let (rtype, at) = (set[0].rtype(), format!("set{i}.{ZONE}"));
            let after = [(at.as_str(), rtype, set.clone())];
            let found = bench.step(&by, "a set", adds(&at, &set), &after).await;
            wrong.extend(found.map(|row| format!("{ownership:?}, {how:?}, {rtype}: {row}")));
        }
    }

    let open = served(Ownership::None, Copied::WithoutAKey).await;
    open.set_kerberos(None).await;
    let bench = open.bench();
    for (by, at) in &open.ordinary()[2..] {
        for (i, set) in beyond().into_iter().enumerate() {
            let (rtype, at) = (set[0].rtype(), format!("set{i}.{at}"));
            if may_write(by, rtype) {
                let after = [(at.as_str(), rtype, set.clone())];
                let found = bench.step(by, "a set", adds(&at, &set), &after).await;
                wrong.extend(found.map(|row| format!("no settings, {rtype}: {row}")));
            }
        }
    }

    let open = served(Ownership::Windows, Copied::WithoutAKey).await;
    let (bench, zones) = (open.bench(), &open.lab.zones);
    let mut text = zonefile::header(&name(ZONE), 300);
    for (i, set) in beyond().iter().enumerate() {
        let person = format!("person{i}.{ZONE}");
        bench
            .write(&person, set[0].rtype(), set, Origin::Manual)
            .await;
        let file = format!("file{i}.{ZONE}");
        let set = support::rrset(&open.lab.zone, &ScopeName::DEFAULT, &file, set);
        zonefile::write_rrset(&mut text, &name(ZONE), &set).expect("its lines");
    }
    let file = ImportRequest {
        zone: open.lab.zone.id,
        scope: ScopeName::DEFAULT,
        text,
        replace: false,
        dialect: zonefile::Dialect::default(),
        claim: ClaimRequest::default(),
    };
    let (job, _) = zones.start_import(&cx(), file).await.expect("an import");
    let job = zones.direct_jobs().expect("direct jobs").job(job);
    let report = report_of(&job.expect("the job")).expect("a report");
    assert_eq!(report.lost, 0, "{:?}", report.losses);
    for (i, set) in beyond().iter().enumerate() {
        for who in ["person", "file"] {
            let held = bench.set(&format!("{who}{i}.{ZONE}"), set[0].rtype()).await;
            let held: Option<BTreeSet<_>> = held.map(|held| held.rdata.into_iter().collect());
            let whole = held == Some(set.iter().map(tenko_core::dns::Rdata::from_data).collect());
            if !whole {
                wrong.push(format!("{} by a {who}", set[0].rtype()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Row S11. The answer starts with what the signer needs, the type and the name, all within the
/// 64 octets that it holds. The audit and the log say the whole reason, with the number that the
/// set would have and the bound. None sends anybody for a key to the zone's transfers, which
/// changes nothing here. It needs a process of its own, as nextest gives each test: under plain
/// `cargo test` another test of the file can reach the log line first, and `tracing` then
/// remembers that nobody wants it.
#[tokio::test]
async fn a_refusal_says_first_what_it_needs_and_in_the_log_and_the_audit_why() {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    let logged = || std::mem::take(&mut *lines.0.lock().expect("lines"));
    let open = served(Ownership::Windows, Copied::WithoutAKey).await;
    let addresses: Vec<_> = (1..=101).map(|n| nth(Rtype::A, n, 4)).collect();
    let mut wrong = Vec::new();
    for (by, at) in open.ordinary() {
        for (set, numbers) in [
            (vec![an_https(1)], vec![]),
            (addresses.clone(), vec!["101", "100"]),
            (vec![support::txt_of(8_193)], vec!["8193", "8192"]),
            (vec![raw(DHCID, 2)], vec!["2", "3"]),
            (vec![raw(Rtype::TLSA, 3)], vec!["3", "4"]),
        ] {
            let rtype = set[0].rtype();
            logged();
            let (text, reason) = match open.stops(&by, &adds(&at, &set), rtype, &at).await {
                Ok(said) => said,
                Err(row) => {
                    wrong.push(row);
                    continue;
                }
            };
            let rest = text.strip_prefix("needs ").unwrap_or_default();
            let first = type_names(rtype)
                .iter()
                .filter_map(|called| rest.find(&format!("{called} ")))
                .any(|place| rest.find(&at).is_some_and(|name| place < name));
            let why = reason.len() > text.len()
                && numbers
                    .iter()
                    .all(|n| words(&reason).any(|word| word == *n))
                && !reason.contains("require a TSIG key");
            let logged = logged().iter().any(|line| line.contains(&reason));
            if !first || !why || !logged {
                wrong.push(format!(
                    "{rtype} by {}: {text:?}, {reason:?}, logged {logged}",
                    by.what
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Windows takes a zone that holds NS, DS and SOA records, so those keep the rules of every
/// other zone: who may write for other names adds an NS and a DS, and an SOA is ignored.
#[tokio::test]
async fn in_a_zone_with_kerberos_settings_a_delegation_and_an_soa_keep_their_own_rules() {
    for ownership in [Ownership::None, Ownership::Windows] {
        let open = copied(ownership, Copied::WithoutAKey).await;
        let (bench, at) = (open.bench(), format!("branch.{ZONE}"));
        for (by, delegates) in [
            (open.account(), false),
            (open.proxy(), false),
            (Sender::unsigned("192.0.2.10"), false),
            (open.keyed(), ownership == Ownership::None),
            (open.controller(), true),
        ] {
            for record in [ns("ns.other.test"), support::guarded::ds(7)] {
                let what = format!("{ownership:?}, {} by {}", record.rtype(), by.what);
                open.refusals();
                let got = bench.send(&by, &Ops::default().add(&at, &record)).await;
                let drafts = open.refusals();
                let refused = audited_reason(&drafts, &by, "dns.update.refused", &at);
                assert_eq!(got.rcode == 0, delegates, "{what}: {got:?}");
                assert_eq!(refused.is_none(), delegates, "{what}: {drafts:?}");
            }
            let before = (bench.rows().await, open.serials().await);
            let soa = Ops::default().add(&format!("soa.{ZONE}"), &support::soa(ZONE, 300));
            let got = bench.send(&by, &soa).await;
            assert_eq!(got.rcode, 0, "{ownership:?}, SOA by {}: {got:?}", by.what);
            assert_eq!((bench.rows().await, open.serials().await), before);
        }
    }
}

/// One record of another type refuses the whole update, in any place of it and with a TTL of
/// zero; deletions and prerequisites that name such a type pass.
#[tokio::test]
async fn in_a_zone_with_kerberos_settings_only_an_addition_is_refused() {
    let open = copied(Ownership::None, Copied::WithoutAKey).await;
    let bench = open.bench();
    let (pc, at) = (open.account(), format!("pc01.{ZONE}"));
    let https = Rtype::HTTPS;
    for ops in [
        Ops::default().add(&at, &a(21)).add(&at, &an_https(1)),
        Ops::default().add(&at, &an_https(1)).add(&at, &a(21)),
        Ops::default()
            .delete_rrset(&at, https)
            .add(&at, &an_https(1)),
        // An addition that changes nothing, at a name that holds a CNAME.
        Ops::default()
            .add(&at, &support::cname("www.corp.example.test"))
            .add(&at, &an_https(1)),
    ] {
        let before = bench.rows().await;
        let got = bench.send(&pc, &ops).await;
        assert!(got.refused() && got.text.contains("HTTPS"), "{got:?}");
        assert_eq!(bench.rows().await, before);
    }
    let data = tenko_core::dns::Rdata::from_data(&an_https(1));
    let who = open
        .lab
        .who("pc01$@CORP.EXAMPLE.TEST", None, vec![], "192.0.2.21");
    let without_ttl = Msg::default().rr(&at, 65, CLASS_IN, 0, data.as_bytes());
    assert_eq!(open.lab.gss(&who, &without_ttl).await, REFUSED);

    // What a person wrote there; the three forms of a deletion.
    for ops in [
        Ops::default().delete_record(&at, &an_https(1)),
        Ops::default().delete_rrset(&at, https),
        Ops::default().delete_name(&at),
        Ops::default().delete_rrset(&at, https).add(&at, &a(21)),
    ] {
        bench
            .write(&at, https, &[an_https(1)], Origin::Dynamic)
            .await;
        open.lab.indexed().await;
        // Prerequisites alone: one that holds and one that does not.
        let held = Ops::default().needs(&at, https, CLASS_ANY);
        assert_eq!(bench.send(&pc, &held).await.rcode, 0);
        let free = Ops::default().needs(&at, https, CLASS_NONE);
        assert_eq!(bench.send(&pc, &free).await.rcode, 7, "YXRRSET");
        // The prerequisites are judged first, as everywhere.
        let both = free.add(&at, &an_https(2));
        assert_eq!(bench.send(&pc, &both).await.rcode, 7, "YXRRSET");
        let got = bench.send(&pc, &ops).await;
        assert_eq!(got.rcode, 0, "{got:?}");
        assert_eq!(bench.set(&at, https).await, None);
    }
    assert!(bench.set(&at, Rtype::A).await.is_some(), "the last one");
}

/// The rule is the zone's, whatever scope of it the client's view shows.
#[tokio::test]
async fn in_a_zone_with_kerberos_settings_every_scope_has_the_type_rule_and_the_bounds() {
    let open = copied(Ownership::Windows, Copied::WithoutAKey).await;
    let inside = support::internal();
    let scopes = [ScopeName::DEFAULT, inside.clone()].map(|name| tenko_core::dns::ZoneScope {
        name,
        description: None,
        publish: None,
    });
    open.change(ZoneChange {
        scopes: Some(scopes.to_vec()),
        ..ZoneChange::default()
    })
    .await;
    let account = open.account();
    let view = tenko_dns::zone::views::NewView {
        name: "inside".to_owned(),
        rules: vec![tenko_core::dns::MatchRule::ClientSubnet {
            prefixes: vec!["192.0.2.21/32".parse().expect("prefix")],
        }],
        scope_map: vec![tenko_core::dns::ScopeWeight {
            zone: open.lab.zone.id,
            scope: inside.clone(),
            weight: 1,
        }],
        order: 1,
        recursion: None,
        resolution: None,
        description: None,
    };
    let zones = &open.lab.zones;
    zones.create_view(&cx(), view).await.expect("the view");
    open.lab.indexed().await;
    let (bench, at) = (open.bench(), format!("pc01.{ZONE}"));
    assert_eq!(
        bench
            .send(&account, &Ops::default().add(&at, &a(21)))
            .await
            .rcode,
        0
    );
    let sets = bench.sets(&at).await;
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].scope, inside, "the view's scope takes the address");
    let before = open.serials().await;
    assert_eq!(before.len(), 2, "one serial per scope");
    let addresses: Vec<_> = (1..=101).map(|n| nth(Rtype::A, n, 4)).collect();
    for by in [account, Sender::unsigned("192.0.2.10")] {
        let other = format!("new.{ZONE}");
        for set in [&[an_https(1)][..], &addresses] {
            let refused = open
                .stops(&by, &adds(&other, set), set[0].rtype(), &other)
                .await;
            assert!(refused.is_ok(), "{refused:?}");
        }
    }
    assert_eq!(open.serials().await, before);
}

/// Row S4, why the bound is where it is: at the apex and at the longest name a record of the
/// largest size passes, and every message of the copy is an ordinary one with room for the longest
/// signature, also for a client that writes the zone's name in capitals. One octet more is refused.
#[tokio::test]
async fn the_largest_record_of_a_copied_zone_fits_in_an_ordinary_message() {
    let open = copied(Ownership::None, Copied::WithoutAKey).await;
    let (bench, by) = (open.bench(), open.keyed());
    let label = "l".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}.{ZONE}", "l".repeat(43));
    let ordinary = MAX_TRANSFER_MESSAGE - TSIG_ROOM;
    let most = 8_192;
    for at in [ZONE, longest.as_str()] {
        let got = bench
            .send(&by, &Ops::default().add(at, &support::txt_of(most + 1)))
            .await;
        assert!(got.refused(), "{} octets at {at}: {got:?}", most + 1);
        let got = bench
            .send(&by, &Ops::default().add(at, &support::txt_of(most)))
            .await;
        assert_eq!(got.rcode, 0, "{most} octets at {at}: {got:?}");
    }
    let transfers = open.transfers();
    for zone in [ZONE.to_owned(), ZONE.to_uppercase()] {
        let mut request = Vec::new();
        xfr::message::write_request(&mut request, 1, 0, &as_sent(&zone), 252, None);
        let mut answers = Arc::clone(&transfers).stream(request, conn("127.0.0.1"), false);
        let (mut lengths, mut records) = (Vec::new(), Vec::new());
        while let Some(message) = answers.recv().await {
            lengths.push(message.len());
            records.extend(read_answer(&message).expect("an answer").answers);
        }
        let fits = lengths.iter().all(|len| *len <= ordinary);
        assert!(fits, "{zone}: {lengths:?}");
        let sizes: Vec<_> = records
            .iter()
            .filter(|record| record.rtype == Rtype::TXT)
            .map(|record| record.rdata.as_bytes().len())
            .collect();
        assert_eq!(sizes, [most; 2], "{zone}");
        assert_eq!(records.last().map(|last| last.rtype), Some(Rtype::SOA));
    }
}

/// The largest record that a signed message of a transfer holds goes out beside the longest
/// signature, also to a client that writes the zone's name in capitals. A controller brings it,
/// and a larger one too, and so does a key to a zone without Kerberos settings.
#[tokio::test]
async fn the_largest_record_that_a_controller_brings_goes_out_beside_the_longest_signature() {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    let label = "k".repeat(63);
    let longest = name(&format!("{label}.{label}.{label}.{}", "k".repeat(61)));
    let new = NewKey {
        name: longest.clone(),
        algorithm: TsigAlgorithm::HmacSha512,
        secret: None,
        description: None,
    };
    let created = open.lab.zones.create_key(&cx(), new).await.expect("key");
    let secret = tenko_dns::zone::encoding::base64_decode(created.secret.as_str()).expect("b64");
    let key = TsigKey::new(&longest, TsigAlgorithm::HmacSha512, &secret);
    let entry = AclEntry::Key {
        name: longest,
        deny: false,
    };
    open.let_copy(vec![entry], true).await;
    open.lab.indexed().await;

    let (bench, at) = (open.bench(), format!("pc01.{ZONE}"));
    // Beside the signature: the header, the question, the owner and the fixed part of a record.
    let most = MAX_MESSAGE_LEN - TSIG_ROOM - 12 - (19 + 4) - (24 + 10);
    let (largest, larger) = (support::txt_of(most), support::txt_of(most + 1));
    let got = bench
        .send(&open.controller(), &Ops::default().add(&at, &largest))
        .await;
    assert_eq!(got.rcode, 0, "{got:?}");
    let mut request = Vec::new();
    xfr::message::write_request(
        &mut request,
        1,
        0,
        &as_sent(&ZONE.to_uppercase()),
        252,
        None,
    );
    let mut signer = Signer::request(Arc::new(key));
    assert!(signer.sign(&mut request, now(), 0, &[], MAX_MESSAGE_LEN));
    let mut answers = open.transfers().stream(request, conn("192.0.2.9"), false);
    let mut records = Vec::new();
    while let Some(message) = answers.recv().await {
        records.extend(read_answer(&message).expect("an answer").answers);
    }
    let largest = tenko_core::dns::Rdata::from_data(&largest);
    assert!(records.iter().any(|record| record.rdata == largest));
    assert_eq!(records.last().map(|last| last.rtype), Some(Rtype::SOA));

    let ops = Ops::default().add(&format!("dc01.{ZONE}"), &larger);
    assert_eq!(bench.send(&open.controller(), &ops).await.rcode, 0);
    open.set_kerberos(None).await;
    let ops = Ops::default().add(&format!("new.{ZONE}"), &larger);
    assert_eq!(bench.send(&open.keyed(), &ops).await.rcode, 0);
}

/// The records of the zone in the store, each with its name and type.
async fn stored(open: &Open) -> Vec<(String, Rtype, Vec<u8>)> {
    let rows = open.lab.zones.view(None).await.expect("view");
    let sets = rows
        .scan_typed(
            &tenko_core::dns::tables::RRSETS,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("RRsets");
    let mut out: Vec<_> = sets
        .into_iter()
        .flat_map(|(_, set, _)| {
            let (at, rtype) = (set.name.to_string(), set.rtype);
            set.rdata
                .into_iter()
                .map(move |data| (at.clone(), rtype, data.as_bytes().to_vec()))
        })
        .collect();
    out.sort();
    out
}

/// A record that a transfer brought, as [`stored`] has it.
fn row(record: &Record) -> (String, Rtype, Vec<u8>) {
    let data = record.rdata.as_bytes().to_vec();
    (record.name.to_string(), record.rtype, data)
}

/// What a secondary on `server` copies with `key`: the whole zone, and the steps from `held`.
async fn copies(
    server: &Server,
    key: Option<&Arc<TsigKey>>,
    held: &Held,
) -> (Vec<(String, Rtype, Vec<u8>)>, Vec<Step>) {
    let primary = Primary {
        address: server.tcp_addresses()[0],
        key: key.cloned(),
        tls: None,
    };
    let limits = inbound::Limits::default();
    let whole = inbound::fetch(&primary, &name(ZONE), None, limits).await;
    let Ok(Fetched::Full { records, .. }) = whole else {
        panic!("not the whole zone: {whole:?}");
    };
    let mut zone: Vec<_> = records.iter().map(row).collect();
    zone.sort();
    let step = inbound::fetch(&primary, &name(ZONE), Some(held), limits).await;
    let Ok(Fetched::Delta { steps, .. }) = step else {
        panic!("not the steps alone: {step:?}");
    };
    (zone, steps)
}

/// The SOA that a secondary holds now.
async fn held(open: &Open) -> Held {
    let set = open.lab.rrset(ZONE, Rtype::SOA).await.expect("the SOA");
    let rdata = set.rdata[0].as_bytes().to_vec();
    Held {
        serial: xfr::message::soa_serial(&rdata).expect("a serial"),
        ttl: set.ttl,
        rdata,
    }
}

/// A TXT record of 20,000 octets that a controller's update brings reaches a secondary of the
/// node's own server whole, with the records beside it, in AXFR and in IXFR, where the copy needs
/// a key and where it needs none.
#[tokio::test]
async fn a_large_record_that_an_update_brings_reaches_every_secondary() {
    let key = AclEntry::Key {
        name: name(KEY),
        deny: false,
    };
    for signed in [true, false] {
        let open = open(Ownership::Windows, UpdateProfile::Standard).await;
        let list = if signed {
            key.clone()
        } else {
            prefix("127.0.0.0/8")
        };
        open.let_copy(vec![list], signed).await;
        let server = open.serve().await;
        let (before, at) = (held(&open).await, format!("pc01.{ZONE}"));
        let large = support::txt_of(20_000);
        let ops = Ops::default().add(&at, &a(21)).add(&at, &large);
        let got = open.bench().send(&open.controller(), &ops).await;
        assert_eq!(got.rcode, 0, "{got:?}");
        let (zone, steps) = copies(&server, signed.then_some(&open.lab.hmac), &before).await;
        assert!(zone == stored(&open).await, "signed: {signed}");
        let [step] = steps.as_slice() else {
            panic!("one step: {steps:?}");
        };
        let added: Vec<_> = step.added.iter().map(|record| record.rtype).collect();
        assert_eq!(added, [Rtype::SOA, Rtype::A, Rtype::TXT], "{signed}");
        server.stop().await;
    }
}

/// Row S12. Six full sets at one name, each near the bound of its size where the type allows it,
/// and one record of the largest size at another reach a secondary whole by AXFR and IXFR, with a
/// key and without: what it holds after either is what the store holds.
#[tokio::test]
async fn the_largest_sets_reach_a_secondary_whole_with_a_key_and_without() {
    let open = served(Ownership::Windows, Copied::WithoutAKey).await;
    let (bench, by) = (open.bench(), open.account());
    let (before, old) = (held(&open).await, stored(&open).await);
    let at = format!("pc01.{ZONE}");
    for rtype in [
        Rtype::A,
        Rtype::AAAA,
        Rtype::MX,
        Rtype::PTR,
        Rtype::SRV,
        Rtype::TXT,
    ] {
        let set: Vec<_> = (1..=100).map(|n| nth(rtype, n, 81)).collect();
        let after = [(at.as_str(), rtype, set.clone())];
        let step = bench.step(&by, "a full set", adds(&at, &set), &after);
        assert_eq!(step.await, None, "{rtype}");
    }
    let (at, largest) = (format!("large.{ZONE}"), support::txt_of(8_192));
    let after = [(at.as_str(), Rtype::TXT, vec![largest.clone()])];
    let add = Ops::default().add(&at, &largest);
    assert_eq!(bench.step(&by, "the largest", add, &after).await, None);

    let now = stored(&open).await;
    assert_eq!(now.len(), old.len() + 601);
    let server = open.server.as_ref().expect("the server");
    for key in [None, Some(&open.lab.hmac)] {
        let signed = key.is_some();
        let (whole, steps) = copies(server, key, &before).await;
        assert!(whole == now, "AXFR, signed: {signed}");
        let mut stepped = old.clone();
        for step in &steps {
            for gone in step.removed.iter().map(row) {
                let place = stepped.iter().position(|held| *held == gone);
                stepped.remove(place.expect("a record that it holds"));
            }
            stepped.extend(step.added.iter().map(row));
        }
        stepped.sort();
        assert!(stepped == now, "IXFR, signed: {signed}");
    }
}

// The answer to an update signed on a context that the node does not hold.

/// The context that the node has lost, one that it holds, and [`KEY`], in wire form.
const LOST: &[u8] = b"\x04lost\x04corp\x07example\x04test\x00";
const HELD: &[u8] = b"\x04held\x04corp\x07example\x04test\x00";
const HMAC: &[u8] = b"\x06update\x04corp\x07example\x04test\x00";
/// Where the zone section of an update of [`ZONE`] ends.
const ZONE_END: usize = 12 + 19 + 4;

/// Installs the account's keys.
fn install(tkey: &Arc<Tkey>) {
    let keys = key_set(&key(Aes256CtsHmacSha1, 0x77), 5);
    let installed = tkey.handle().install(realm(), &[SPN.to_owned()], keys);
    installed.expect("install");
}

/// The TKEY handler of a new process that has the account's keys.
fn restarted() -> Arc<Tkey> {
    let tkey = Tkey::new(GssSettings::default());
    install(&tkey);
    tkey
}

/// The node's and the client's side of a context named `key_name`, made at `at`.
fn context(key_name: &[u8], at: u64) -> (Arc<GssContext>, Arc<GssContext>) {
    let from = "192.0.2.50".parse().expect("address");
    pair(key_name, "pc05$@CORP.EXAMPLE.TEST", None, vec![], from, at)
}

/// [`open`] on a node that holds the account's keys.
async fn node() -> Open {
    let open = open(Ownership::Windows, UpdateProfile::Standard).await;
    install(&open.lab.tkey);
    open
}

impl Open {
    /// Another process on the same zone, directory and audit sink, without GSS.
    fn process(&self) -> UpdatePath {
        UpdatePath::new(
            self.lab.catalog.clone(),
            Arc::clone(&self.directory),
            Arc::clone(&self.lab.zones),
            Arc::new(ProfileCell::new(UpdateProfile::Standard)),
            Arc::clone(&self.audit) as Arc<dyn TransferAudit>,
            self.lab.stop.child_token(),
        )
    }
}

async fn ask(path: &UpdatePath, request: &[u8], transport: QueryTransport) -> Vec<u8> {
    let mut client = conn("192.0.2.50");
    client.transport = transport;
    path.answer(request, &client).await.expect("an answer")
}

fn an_update() -> Vec<u8> {
    Msg::default().add_a("lost.corp.example.test", 50).bytes()
}

/// `message` with the TSIG record of a client of [`LOST`], as `change` leaves it.
fn signed<'a>(message: &[u8], change: impl FnOnce(&mut TsigRecord<'a>)) -> Vec<u8> {
    let mut record = TsigRecord {
        key: LOST,
        algorithm: GSS_TSIG,
        time_signed: now(),
        fudge: 300,
        mac: &[0x5A; 28],
        original_id: 0x2136,
        error: 0,
        other: &[],
    };
    change(&mut record);
    let mut out = message.to_vec();
    assert!(wire::append_tsig(&mut out, &record, MAX_MESSAGE_LEN));
    out
}

/// The same with a MAC that makes it `len` octets long.
fn of_length(len: usize) -> Vec<u8> {
    let rest = signed(&an_update(), |r| r.mac = &[]).len();
    signed(&an_update(), |r| r.mac = &[7; 2_000][..len - rest])
}

/// An update that `client` signed, and its MAC.
fn signed_by(client: &Arc<GssContext>) -> (Vec<u8>, Mac) {
    let mut request = an_update();
    let mut signer = Signer::request(MacKey::Gss(Arc::clone(client)));
    assert!(signer.sign(&mut request, now(), 0, &[], MAX_MESSAGE_LEN));
    (request, signer.last_mac().expect("mac"))
}

/// The new answer: `request`, which ends with its TSIG record, with the flags word `A8 05`
/// and the TSIG error 17, which stands before the length and the octets of the other data.
fn refused(request: &[u8]) -> Vec<u8> {
    let view = tsig::find(request).expect("parses").expect("signed");
    let error = request.len() - view.other.len() - 4;
    let mut answer = request.to_vec();
    answer[2..4].copy_from_slice(&[0xA8, 0x05]);
    answer[error..error + 2].copy_from_slice(&[0, 17]);
    answer
}

/// The answer of RFC 8945: the header and the zone of `request`, and its TSIG record with
/// `error`, the id of the header, no MAC and no other data.
fn plain_refusal(request: &[u8], rcode: u8, error: u16) -> Vec<u8> {
    let view = tsig::find(request).expect("parses").expect("signed");
    let mut answer = request[..ZONE_END].to_vec();
    answer[2..12].copy_from_slice(&[0xA8, rcode, 0, 1, 0, 0, 0, 0, 0, 0]);
    signed(&answer, |r| {
        (r.key, r.algorithm, r.mac) = (view.key, view.algorithm, &[]);
        (r.time_signed, r.fudge, r.error) = (view.time_signed, view.fudge, error);
        r.original_id = u16::from_be_bytes([request[0], request[1]]);
    })
}

/// T1 (C1, C2, C3): whatever the update looks like and however the context went missing, the
/// answer is the request to the end of its TSIG record with four octets changed.
#[tokio::test]
async fn an_update_on_a_lost_context_comes_back_refused_octet_for_octet() {
    let open = node().await;
    let small = Tkey::new(GssSettings {
        contexts_max: 1,
        ..GssSettings::default()
    });
    install(&small);
    let full = open.process().with_gss(Arc::clone(&small));
    let new = open.process().with_gss(restarted());
    let expired = || open.lab.tkey.adopt(context(LOST, now() - 7_200).0);
    let evicted = || {
        small.adopt(context(LOST, now()).0);
        small.adopt(context(HELD, now()).0);
    };
    let elsewhere = || open.lab.tkey.adopt(context(LOST, now()).0);
    let ways: [(&str, &UpdatePath, &dyn Fn()); 4] = [
        ("never made", &open.path, &|| {}),
        ("expired", &open.path, &expired),
        ("evicted", &full, &evicted),
        ("held by the process before", &new, &elsewhere),
    ];

    let update = an_update();
    let mut flags = update.clone();
    flags[2..4].copy_from_slice(&[0x2F, 0xFF]);
    // The owner's name ends in a pointer to the zone's.
    let mut pointer = update.clone();
    pointer.splice(ZONE_END + 5..ZONE_END + 24, [0xC0, 12]);
    let mut no_zone = update.clone();
    no_zone[5] = 0;
    no_zone.drain(12..ZONE_END);
    let mut two_zones = update.clone();
    two_zones[5] = 2;
    two_zones.splice(12..12, update[12..ZONE_END].to_vec());
    let shapes = [
        ("plain", signed(&update, |_| {})),
        ("odd flags", signed(&flags, |_| {})),
        ("another id", signed(&update, |r| r.original_id = 0x0BAD)),
        ("an error", signed(&update, |r| r.error = 0x1234)),
        ("other data", signed(&update, |r| r.other = b"other")),
        ("a compressed name", signed(&pointer, |_| {})),
        ("no MAC", signed(&update, |r| r.mac = &[])),
        ("a long MAC", signed(&update, |r| r.mac = &[7; 200])),
        ("an HMAC key", signed(&update, |r| r.key = HMAC)),
        ("case", signed(&update, |r| r.algorithm = b"\x08GSS-Tsig\0")),
        ("no zone", signed(&no_zone, |_| {})),
        ("two zones", signed(&two_zones, |_| {})),
    ];
    for (way, path, lose) in ways {
        for (shape, request) in &shapes {
            let longer = [request, &b"after the record"[..]].concat();
            for transport in [Udp, Tcp] {
                for sent in [request, &longer] {
                    lose();
                    let got = ask(path, sent, transport).await;
                    assert_eq!(got, refused(request), "{way}, {shape}, {transport:?}");
                }
            }
        }
    }
}

/// T2 (C4): the new answer goes out up to 512 octets over UDP and 1,232 on a stream; what
/// stands after the TSIG record does not count.
#[tokio::test]
async fn a_refusal_on_a_lost_context_reaches_the_limit_of_its_transport() {
    let open = node().await;
    for (transport, limit) in [(Udp, 512), (Tcp, 1_232), (Dot, 1_232), (Doh, 1_232)] {
        for (len, after) in [(limit - 1, 0), (limit, 0), (limit, 9)] {
            let request = of_length(len);
            let sent = [&request[..], &vec![1; after]].concat();
            let got = ask(&open.path, &sent, transport).await;
            assert_eq!(got, refused(&request), "{transport:?}, {len} and {after}");
        }
    }
}

/// T2 (C4, C2b): an answer over the limit, a request with an OPT record and a node without
/// the account's keys keep the answer of RFC 8945.
#[tokio::test]
async fn a_long_update_an_opt_record_and_a_node_without_keys_keep_the_plain_refusal() {
    let open = node().await;
    let tkey = restarted();
    tkey.adopt(context(LOST, now()).0);
    tkey.handle().clear();
    let cleared = open.process().with_gss(tkey);
    let not_installed = open.process().with_gss(Tkey::new(GssSettings::default()));
    let update = signed(&an_update(), |_| {});
    let mut opt = an_update();
    opt.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    opt[11] = 1;
    let opt = signed(&opt, |_| {});
    for (transport, limit) in [(Udp, 512), (Tcp, 1_232), (Dot, 1_232), (Doh, 1_232)] {
        for (what, path, request) in [
            ("over the limit", &*open.path, &of_length(limit + 1)),
            ("an OPT record", &open.path, &opt),
            ("without GSS", &open.process(), &update),
            ("before its keys", &not_installed, &update),
            ("after clear", &cleared, &update),
        ] {
            let got = ask(path, request, transport).await;
            assert_eq!(got, plain_refusal(request, 9, 17), "{what}, {transport:?}");
        }
    }
}

/// T3 (C5): an update on a lost context leaves no audit record and writes nothing, now or
/// before the zone's next update. What it counts and logs is in `gss_lost_context.rs`.
#[tokio::test]
async fn an_update_on_a_lost_context_writes_nothing() {
    let open = node().await;
    let revision = async || open.lab.zones.view(None).await.expect("view").revision();
    let before = revision().await;
    let request = signed(&an_update(), |_| {});
    for transport in [Udp, Tcp] {
        ask(&open.path, &request, transport).await;
    }
    assert_eq!(revision().await, before);
    let next = Ops::default().add("next.corp.example.test", &a(51));
    assert_eq!(open.bench().send(&open.account(), &next).await.rcode, 0);
    let written = open.lab.rrset("lost.corp.example.test", Rtype::A).await;
    assert_eq!(written, None);
    assert!(open.audit.0.lock().expect("audit").is_empty());
}

/// T5 (C8): the refusals beside a lost context stay as they are, octet for octet. The time
/// outside the window is a row of `dns_28_e43_unknown_expired_skewed_and_replayed`.
#[tokio::test]
async fn every_other_refusal_of_a_signature_stays_as_it_is() {
    let open = node().await;
    let (held, client) = context(HELD, now());
    open.lab.tkey.adopt(held);
    let (replay, _) = signed_by(&client);
    assert_eq!(read(&ask(&open.path, &replay, Tcp).await), NOERROR);
    let sent = |key: &'static [u8], algorithm: &'static [u8], mac: &'static [u8]| {
        signed(&an_update(), |r| {
            (r.key, r.algorithm, r.mac) = (key, algorithm, mac);
        })
    };
    let (sha256, sha512) = (b"\x0bhmac-sha256\0", b"\x0bhmac-sha512\0");
    let microsoft = b"\x03gss\x09microsoft\x03com\0";
    for (what, request, rcode, error) in [
        ("no such key", sent(LOST, sha256, &[1; 32]), 9, 17),
        ("another algorithm", sent(HMAC, sha512, &[1; 64]), 9, 17),
        ("the old GSS name", sent(LOST, microsoft, &[1; 28]), 9, 17),
        ("a wrong HMAC", sent(HMAC, sha256, &[1; 32]), 9, 16),
        ("a short HMAC", sent(HMAC, sha256, &[1; 8]), 1, 0),
        ("held, a wrong MAC", sent(HELD, GSS_TSIG, &[1; 28]), 9, 16),
        ("held, no MAC", sent(HELD, GSS_TSIG, &[]), 9, 16),
        ("held, a long MAC", sent(HELD, GSS_TSIG, &[1; 200]), 9, 16),
        ("held, a replay", replay, 9, 16),
    ] {
        for transport in [Udp, Tcp] {
            let got = ask(&open.path, &request, transport).await;
            let expected = plain_refusal(&request, rcode, error);
            assert_eq!(got, expected, "{what}, {transport:?}");
        }
    }
}

/// T5 (C8): TKEY, transfers, NOTIFY and an update over the admission bounds, each signed on a
/// lost context, are answered as before.
#[tokio::test]
async fn a_lost_context_changes_the_answer_to_an_update_alone() {
    let open = node().await;
    let mut delete = Vec::new();
    tkey_wire::write_query(&mut delete, 1, LOST, GSS_TSIG, mode::DELETE, &[], 0);
    let got = ask(&open.path, &signed(&delete, |_| {}), Tcp).await;
    assert_eq!((read(&got).rcode, read(&got).tsig_error), (9, None));

    let transfers = open.transfers();
    // A query for AXFR, and a NOTIFY.
    for (opcode, rtype) in [(0, 252), (4, 6)] {
        let (mut request, zone) = (Vec::new(), name(ZONE).to_wire());
        xfr::message::write_request(&mut request, 1, opcode, &zone, rtype, None);
        let request = signed(&request, |_| {});
        let mut answers = Arc::clone(&transfers).stream(request, conn("192.0.2.50"), false);
        let answer = answers.recv().await.expect("an answer");
        let view = tsig::find(&answer).expect("parses").expect("signed");
        let got = (read(&answer).rcode, view.error, view.mac.len());
        assert_eq!(got, (9, 17, 0), "opcode {opcode}");
    }

    // One client has 16 places, and the runtime of this test answers none of them before the
    // first wait.
    let (sender, mut answers) = tokio::sync::mpsc::channel(17);
    let request = signed(&an_update(), |_| {});
    for _ in 0..17 {
        let reply = ReplyPath::Tcp(sender.clone());
        open.path.submit(&request, &conn("192.0.2.50"), reply);
    }
    drop(sender);
    assert_eq!(open.path.refused(), 1);
    for place in 0..17 {
        assert_eq!(answers.recv().await.is_some(), place < 16);
    }
}

/// What `client` says of `answer` to the request that it signed with `mac`. The TSIG error is
/// set to 0 first: a verifier stops at an error and never reads the MAC.
fn judged(client: &Arc<GssContext>, mac: Mac, mut answer: Vec<u8>) -> Result<(), TsigError> {
    let error = answer.len() - 4;
    answer[error..error + 2].fill(0);
    Verifier::new(MacKey::Gss(Arc::clone(client)), mac).verify(&answer, now())
}

/// A client's TKEY negotiation with `path`; its clock is in the second after the keys came.
async fn negotiate(path: &UpdatePath, key_name: &[u8]) -> Arc<GssContext> {
    let at = i64::try_from(now() + 1).expect("now");
    let init = Initiator::new(key(Aes256CtsHmacSha1, 0x77), 5, "pc05$", at);
    let (mut query, token) = (Vec::new(), init.spnego_token());
    tkey_wire::write_query(&mut query, 1, key_name, GSS_TSIG, mode::GSSAPI, &token, 0);
    let answer = ask(path, &query, Tcp).await;
    let (_, error, token) = answer_record(&answer).expect("parses").expect("record");
    assert_eq!(error, 0);
    init.finish(key_name, token, "192.0.2.53".parse().expect("server"))
}

/// T6, T7 (C9, C10): the node starts again between two updates of a client. The second is
/// refused in the new way, and the copied MAC does not verify at the client, which still
/// holds the context; its next negotiation and update succeed.
#[tokio::test]
async fn a_client_does_not_take_the_copied_mac_and_registers_on_a_new_context() {
    let open = node().await;
    let client = negotiate(&open.path, LOST).await;
    let by = Sender::signed("the client", Arc::clone(&client), "192.0.2.50");
    let first = Ops::default().add("first.corp.example.test", &a(50));
    assert_eq!(open.bench().send(&by, &first).await.rcode, 0);

    let new = open.process().with_gss(restarted());
    let (request, mac) = signed_by(&client);
    let answer = ask(&new, &request, Udp).await;
    assert_eq!(answer, refused(&request));
    assert_eq!(judged(&client, mac, answer), Err(TsigError::BadSig));

    let client = negotiate(&new, HELD).await;
    let (request, mac) = signed_by(&client);
    let answer = ask(&new, &request, Udp).await;
    assert_eq!(read(&answer), NOERROR);
    assert_eq!(judged(&client, mac, answer), Ok(()));
    let written = open.lab.rrset("lost.corp.example.test", Rtype::A).await;
    assert!(written.is_some());
}
