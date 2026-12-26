//! Who may take an administrator's static name once its zone lives in Tenko (DNS-28,
//! MIG-04). A zone that took secure updates only is copied by transfer from a primary on
//! loopback, flipped to primary and given its secure-only policy, and then takes signed
//! updates; the same records brought in by the zone file import stand beside it.
//!
//! The way for a zone flipped by hand follows: the zone's own export from Windows, imported
//! over the flipped zone with the approval of its list, and the policy last. A zone that
//! 0.0.12 or 0.0.13 flipped is [`Ground::left_open`].
//!
//! On Windows a static name belongs to the administrator who made it, and in a zone that
//! takes secure updates only another account's update of it is refused, whatever the
//! account is called. Each name here stands for one kind of record: an address, an alias, an
//! MX name, the address behind an MX record, a delegation and a PTR record.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use tenko_core::{
    RequestCtx, Revision, SystemComponent,
    audit::AuditDraft,
    cluster::LeaderService,
    dns::{
        Acl, AclEntry, AclId, DnsName, DnssecPolicy, KerberosUpdate, NameOwner, NameOwnerKey,
        Origin, Ownership, PrimaryServer, PrincipalName, QueryTransport, Rdata, RecordData, RrSet,
        Rtype, ScopeName, SecondarySource, SerialPolicy, Sid, SoaDefaults, TransferPolicy,
        UpdatePolicy, Zone, ZoneFlip, ZoneFlipReport, ZoneId, ZoneKind, ZoneMakeStatic,
        ZoneMakeStaticReport, ZoneScope, codes,
        tables::{NAME_OWNERS, RRSETS},
    },
    testing::wait_until_async,
};
use tenko_dns::{
    catalog,
    respond::Conn,
    store_feed,
    tkey::{
        GssContext, GssSettings, Tkey,
        testing::{pair, realm},
    },
    tsig::{self, MacKey, Signer},
    update::{
        UpdatePath, UpdateSettings,
        message::{CLASS_ANY, CLASS_IN, CLASS_NONE, TYPE_ANY, push_record, write_request},
        policy::{ProfileCell, UpdateProfile},
    },
    wire::{self, MAX_MESSAGE_LEN},
    xfr::{
        Directory, TransferAudit,
        access::Site,
        health,
        message::{MessageWriter, read_request},
    },
    zone::{
        NewZone, ZoneChange, ZoneConfig, ZoneResult, ZoneService,
        acl::NewAcl,
        import::{ClaimRequest, HeldReason, ImportReport, ImportRequest, report_of},
        ownership::OwnerAssignment,
        records::{Change, Op},
        secondary::{KeyLoader, SecondaryService, SecondarySettings},
        zonefile::{Dialect, Item, Reader},
    },
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
    ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

const CORP: &str = "corp.example.test";
const REVERSE: &str = "2.0.192.in-addr.arpa";
const DOMAIN: &str = "S-1-5-21-1000-2000-3000";

/// The records an administrator made; Windows gives none of them an aging mark. `files` has
/// the time to live of a client's registration, so that it tells nobody who made a record.
const CORP_STATIC: &str = "\
files 1200 IN A 192.0.2.80
intranet 3600 IN CNAME files.corp.example.test.
lists 3600 IN MX 10 mail.corp.example.test.
branch 3600 IN NS ns.branch.example.net.
";
const REVERSE_STATIC: &str = "80 3600 IN PTR files.corp.example.test.\n";

/// A static name: its zone, its owner name, the type it holds, the computer account whose
/// name it carries, and the record that account's holder would put there.
struct Static {
    zone: &'static str,
    owner: &'static str,
    rtype: Rtype,
    account: &'static str,
    wants: Wants,
}

enum Wants {
    Address([u8; 4]),
    Name(Rtype, &'static str),
}

impl Static {
    /// The update records that empty the name and put the account's own record there.
    fn taken(&self) -> (u16, Vec<u8>) {
        let owner = name(self.owner).to_wire();
        let mut records = Vec::new();
        push_record(&mut records, &owner, TYPE_ANY, CLASS_ANY, 0, &[]);
        match &self.wants {
            Wants::Address(address) => push_record(&mut records, &owner, 1, CLASS_IN, 60, address),
            Wants::Name(rtype, to) => {
                let to = name(to).to_wire();
                push_record(&mut records, &owner, rtype.0, CLASS_IN, 60, &to);
            }
        }
        (2, records)
    }
}

const ADDRESS: Static = Static {
    zone: CORP,
    owner: "files.corp.example.test",
    rtype: Rtype::A,
    account: "FILES$",
    wants: Wants::Address([192, 0, 2, 66]),
};
const ALIAS: Static = Static {
    zone: CORP,
    owner: "intranet.corp.example.test",
    rtype: Rtype::CNAME,
    account: "INTRANET$",
    wants: Wants::Address([192, 0, 2, 66]),
};
const MX_NAME: Static = Static {
    zone: CORP,
    owner: "lists.corp.example.test",
    rtype: Rtype::MX,
    account: "LISTS$",
    wants: Wants::Address([192, 0, 2, 66]),
};
const MX_TARGET: Static = Static {
    zone: CORP,
    owner: "mail.corp.example.test",
    rtype: Rtype::A,
    account: "MAIL$",
    wants: Wants::Address([192, 0, 2, 66]),
};
const DELEGATION: Static = Static {
    zone: CORP,
    owner: "branch.corp.example.test",
    rtype: Rtype::NS,
    account: "BRANCH$",
    wants: Wants::Name(Rtype::NS, "ns.other.example.net"),
};
const POINTER: Static = Static {
    zone: REVERSE,
    owner: "80.2.0.192.in-addr.arpa",
    rtype: Rtype::PTR,
    account: "FILES$",
    wants: Wants::Name(Rtype::PTR, "other.corp.example.test"),
};
const ALL: [&Static; 6] = [
    &ADDRESS,
    &ALIAS,
    &MX_NAME,
    &MX_TARGET,
    &DELEGATION,
    &POINTER,
];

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

/// A zone as a transfer brings it: no aging mark and no owner, so that nothing tells the
/// administrator's `files` from `pc01`, which registered itself.
fn transferred(apex: &str) -> String {
    let head = format!(
        "$ORIGIN {apex}.\n\
         @ 3600 IN SOA dc1.{CORP}. hostmaster.{CORP}. 2026110105 900 600 86400 3600\n\
         @ 3600 IN NS dc1.{CORP}.\n"
    );
    if apex == CORP {
        format!(
            "{head}{CORP_STATIC}\
             _ldap._tcp 600 IN SRV 0 100 389 dc1.{CORP}.\n\
             mail 3600 IN A 192.0.2.25\n\
             dc1 3600 IN A 192.0.2.5\n\
             pc01 3600 IN A 192.0.2.21\n\
             phone-01 1200 IN A 192.0.2.110\n\
             phone-01 1200 IN DHCID \\# 35 0001013fba8f7cb92d5f3d7c4b02a0c126f292aeec15638f06225dd4957696c588e141\n"
        )
    } else {
        format!(
            "{head}{REVERSE_STATIC}\
             5 3600 IN PTR dc1.{CORP}.\n\
             21 1200 IN PTR pc01.{CORP}.\n\
             110 1200 IN PTR phone-01.{CORP}.\n"
        )
    }
}

/// The same zone as the Windows DNS Server exports it: what a computer registered carries
/// an aging mark, and so does `mail` here, which an MX record names.
fn exported(apex: &str) -> String {
    if apex == CORP {
        format!(
            "$ORIGIN {apex}.\n{CORP_STATIC}\
             mail [AGE:3660412] 1200 A 192.0.2.25\n\
             pc01 [AGE:3660412] 1200 A 192.0.2.21\n"
        )
    } else {
        format!("$ORIGIN {apex}.\n{REVERSE_STATIC}21 [AGE:3660412] 1200 PTR pc01.{CORP}.\n")
    }
}

/// The copy of a domain without DHCP names.
fn transferred_without_dhcp(apex: &str) -> String {
    let lines = transferred(apex);
    let kept = lines.lines().filter(|line| !line.contains("phone-01"));
    kept.fold(String::new(), |text, line| text + line + "\n")
}

/// The records of [`transferred`] as the Windows DNS Server exports them: the mark on what a
/// dynamic update wrote (a member, a controller, a DHCP server), none on a static record.
fn windows_records(apex: &str) -> String {
    if apex == CORP {
        format!(
            "{CORP_STATIC}\
             _ldap._tcp [AGE:3660412] 600 SRV 0 100 389 dc1.{CORP}.\n\
             mail 3600 A 192.0.2.25\n\
             dc1 [AGE:3660412] 3600 A 192.0.2.5\n\
             pc01 [AGE:3660412] 3600 A 192.0.2.21\n\
             phone-01 [AGE:3660412] 1200 A 192.0.2.110\n\
             phone-01 [AGE:3660412] 1200 DHCID \\# 35 0001013fba8f7cb92d5f3d7c4b02a0c126f292aeec15638f06225dd4957696c588e141\n"
        )
    } else {
        format!(
            "{REVERSE_STATIC}\
             5 [AGE:3660412] 3600 PTR dc1.{CORP}.\n\
             21 [AGE:3660412] 1200 PTR pc01.{CORP}.\n\
             110 [AGE:3660412] 1200 PTR phone-01.{CORP}.\n"
        )
    }
}

/// The start of an export: the SOA and the name servers Windows has at the apex.
fn windows_apex() -> String {
    format!(
        "@ IN SOA dc1.{CORP}. hostmaster.{CORP}. (\n\
         \t2026110105 ; serial number\n\t900 ; refresh\n\t600 ; retry\n\
         \t86400 ; expire\n\t3600 ) ; default TTL\n\
         ;\n;  Zone NS records\n;\n\n@ NS dc1.{CORP}.\n"
    )
}

/// The records of the copy `text` of a zone, the SOA first.
fn records(apex: &str, text: &str) -> Vec<(DnsName, Rtype, u32, Vec<u8>)> {
    let mut reader = Reader::new(text, &name(apex), 65_536).expect("reader");
    let mut out = Vec::new();
    while let Some(item) = reader.next_item().expect("the zone parses") {
        if let Item::Record(record) = item {
            out.push((
                record.name,
                record.rtype,
                record.ttl,
                record.rdata.as_bytes().to_vec(),
            ));
        }
    }
    out
}

/// A primary on loopback that answers every transfer with the whole zone asked for, as
/// `copy` gives it.
async fn primary(copy: fn(&str) -> String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Ok(len) = stream.read_u16().await else {
                continue;
            };
            let mut message = vec![0u8; usize::from(len)];
            if stream.read_exact(&mut message).await.is_err() {
                continue;
            }
            let request = read_request(&message).expect("a request");
            let asked = request.question.name.to_string();
            let apex = asked.trim_end_matches('.');
            let records = records(apex, &copy(apex));
            let mut writer = MessageWriter::new(&message, &request, 65_000);
            for (owner, rtype, ttl, rdata) in records.iter().chain(records.first()) {
                assert!(writer.push(&owner.to_wire(), rtype.0, *ttl, rdata));
            }
            let out = writer.take();
            let mut framed = u16::try_from(out.len())
                .expect("size")
                .to_be_bytes()
                .to_vec();
            framed.extend_from_slice(&out);
            let _ = stream.write_all(&framed).await;
        }
    });
    address
}

struct Silent;

impl TransferAudit for Silent {
    fn record(&self, _: AuditDraft) {}
}

/// Both zones as primary zones of Tenko.
#[derive(Clone)]
struct Ground {
    store: Arc<MemStore>,
    zones: Arc<ZoneService>,
    ids: HashMap<&'static str, ZoneId>,
    stop: CancellationToken,
}

/// The update path over the zones.
struct Lab {
    zones: Arc<ZoneService>,
    ids: HashMap<&'static str, ZoneId>,
    path: UpdatePath,
    tkey: Arc<Tkey>,
    contexts: AtomicU32,
    stop: CancellationToken,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// An account with its context, and the address it speaks from.
struct Who {
    client: Arc<GssContext>,
    from: IpAddr,
}

async fn create(zones: &ZoneService, apex: &str, source: Option<SecondarySource>) -> Zone {
    let (kind, name_servers) = match source {
        Some(_) => (ZoneKind::Secondary, Vec::new()),
        None => (ZoneKind::Primary, vec![name("tenko1.corp.example.test")]),
    };
    zones
        .create(
            &cx(),
            NewZone {
                name: name(apex),
                kind,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::default(),
                soa: soa(),
                name_servers,
                transfer: TransferPolicy::default(),
                update: UpdatePolicy::default(),
                dnssec: DnssecPolicy::default(),
                source,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("zone")
        .zone
}

fn soa() -> SoaDefaults {
    SoaDefaults::new(
        name("tenko1.corp.example.test"),
        name("hostmaster.corp.example.test"),
    )
}

async fn rrsets(zones: &ZoneService, zone: ZoneId) -> Vec<RrSet> {
    let view = zones.view(None).await.expect("view");
    view.scan_typed(
        &RRSETS,
        KeyRange::prefix(tenko_core::codec::key::encode_key(&zone)),
        usize::MAX,
        false,
    )
    .expect("scan")
    .into_iter()
    .map(|(_, rrset, _)| rrset)
    .collect()
}

fn service(store: &Arc<MemStore>) -> Arc<ZoneService> {
    ZoneService::with_direct_jobs(
        Arc::clone(store) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    )
}

impl Ground {
    /// The zones as secondary zones that the transfer service copied.
    async fn copied(copy: fn(&str) -> String) -> Self {
        let store = Arc::new(MemStore::default());
        let zones = service(&store);
        let address = primary(copy).await;
        let source = SecondarySource {
            primaries: vec![PrimaryServer {
                address: address.ip(),
                port: address.port(),
                key: None,
                xot: false,
                tls_name: None,
            }],
        };
        let mut ids = HashMap::new();
        for apex in [CORP, REVERSE] {
            ids.insert(apex, create(&zones, apex, Some(source.clone())).await.id);
        }
        let stop = CancellationToken::new();
        let transfers = SecondaryService::new(
            Arc::clone(&zones),
            Arc::new(KeyLoader::new(Arc::clone(&zones))),
            SecondarySettings::default(),
        );
        let token = stop.child_token();
        tokio::spawn(async move { transfers.run(0, token).await });
        let ground = Self {
            store,
            zones,
            ids,
            stop,
        };
        for apex in [CORP, REVERSE] {
            let copy = records(apex, &copy(apex)).len();
            wait_until_async(&format!("the copy of {apex}"), || async {
                let held = rrsets(&ground.zones, ground.ids[apex]).await;
                held.iter().map(|rrset| rrset.rdata.len()).sum::<usize>() == copy
            })
            .await;
        }
        ground
    }

    /// The zones copied, then flipped to primary, the forward zone first, as a person does it
    /// by hand.
    async fn flipped(copy: fn(&str) -> String) -> Self {
        let ground = Self::copied(copy).await;
        for apex in [CORP, REVERSE] {
            ground.flip(apex).await;
        }
        ground
    }

    /// The zones as a flip of 0.0.12 or 0.0.13 left them: what it brought and did not freeze
    /// has the origin `ad`, but for the apex.
    async fn left_open(copy: fn(&str) -> String) -> Self {
        let ground = Self::flipped(copy).await;
        for apex in [CORP, REVERSE] {
            let held = rrsets(&ground.zones, ground.ids[apex]).await;
            let open: Vec<Change> = held
                .iter()
                .filter(|rrset| rrset.origin == Origin::Manual && rrset.name != name(apex))
                .map(|rrset| Change {
                    op: Op::Set,
                    scope: rrset.scope.clone(),
                    name: rrset.name.clone(),
                    rtype: rrset.rtype,
                    ttl: Some(rrset.ttl),
                    records: rrset.records().expect("records"),
                    take_over: true,
                    origin: Origin::Ad,
                })
                .collect();
            if !open.is_empty() {
                ground.write(apex, &open).await;
            }
        }
        ground
    }

    /// Record changes, each with the origin that it names.
    async fn write(&self, apex: &str, changes: &[Change]) {
        self.zones
            .change_records(&cx(), self.ids[apex], changes, false)
            .await
            .expect("the records");
    }

    /// Primary zones made in Tenko that take the Windows files by the zone file import,
    /// with the approval of the preview's list. The reports come back with the zones.
    async fn imported() -> (Self, Vec<ImportReport>) {
        let store = Arc::new(MemStore::default());
        let zones = service(&store);
        let mut ids = HashMap::new();
        for apex in [CORP, REVERSE] {
            ids.insert(apex, create(&zones, apex, None).await.id);
        }
        let ground = Ground {
            store,
            zones,
            ids,
            stop: CancellationToken::new(),
        };
        let mut reports = Vec::new();
        for apex in [CORP, REVERSE] {
            reports.push(ground.import(apex, &exported(apex), true).await);
        }
        (ground, reports)
    }

    /// The flip of one zone to primary.
    async fn flip(&self, apex: &str) -> ZoneFlipReport {
        self.zones
            .flip(&cx(), self.ids[apex], &to_primary(), None)
            .await
            .expect("the flip to primary")
    }

    /// Both zones flipped back to secondary, of a primary that nobody answers at.
    async fn flip_back(&self) {
        self.stop.cancel();
        let back = ZoneFlip::Secondary {
            primaries: vec![PrimaryServer {
                address: "192.0.2.5".parse().expect("address"),
                port: 53,
                key: None,
                xot: false,
                tls_name: None,
            }],
        };
        for apex in [CORP, REVERSE] {
            self.zones
                .flip(&cx(), self.ids[apex], &back, None)
                .await
                .expect("the flip back");
        }
    }

    /// Both zones flipped back and forward again before a transfer.
    async fn back_and_forward(self) -> Self {
        self.flip_back().await;
        for apex in [CORP, REVERSE] {
            self.flip(apex).await;
        }
        Self {
            stop: CancellationToken::new(),
            ..self
        }
    }

    /// Imports a file in the Windows dialect: with the approval of the preview's list, or
    /// without one.
    async fn import(&self, apex: &str, text: &str, approve: bool) -> ImportReport {
        self.import_with(apex, text, approve, false).await
    }

    async fn import_with(
        &self,
        apex: &str,
        text: &str,
        approve: bool,
        replace: bool,
    ) -> ImportReport {
        let request = |approval| ImportRequest {
            zone: self.ids[apex],
            scope: ScopeName::DEFAULT,
            text: text.to_owned(),
            replace,
            dialect: Dialect::Windows,
            claim: ClaimRequest {
                approval,
                ..ClaimRequest::default()
            },
        };
        let approval = if approve {
            let preview = self
                .zones
                .preview_import(&cx(), &request(None))
                .await
                .expect("preview");
            let digest = preview.claimable_digest.expect("a digest");
            Some(digest.parse().expect("the digest reads"))
        } else {
            None
        };
        let (job, _) = self
            .zones
            .start_import(&cx(), request(approval))
            .await
            .expect("import");
        let direct = self.zones.direct_jobs().expect("direct jobs");
        report_of(&direct.job(job).expect("job")).expect("report")
    }

    /// Both zones' exports from Windows, without the SOA and the name servers of the apex,
    /// imported with the approval of their lists.
    async fn import_both(&self) -> [ImportReport; 2] {
        [
            self.import(CORP, &windows_records(CORP), true).await,
            self.import(REVERSE, &windows_records(REVERSE), true).await,
        ]
    }

    /// Gives both zones the update policy `update`.
    async fn policy(&self, update: &UpdatePolicy) {
        for id in self.ids.values() {
            let change = ZoneChange {
                update: Some(update.clone()),
                ..ZoneChange::default()
            };
            self.zones
                .update(&cx(), *id, change, None)
                .await
                .expect("the update policy");
        }
    }

    async fn list(&self, title: &str, entry: AclEntry) -> AclId {
        let list = NewAcl {
            name: title.to_owned(),
            entries: vec![entry],
            description: None,
        };
        self.zones.create_acl(&cx(), list).await.expect("acl").0.id
    }

    /// The policy that takes signed updates of the domain's accounts only.
    async fn secure_policy(&self) -> UpdatePolicy {
        let entry = AclEntry::Kerberos {
            realm: realm(),
            principal: None,
            from: None,
            deny: false,
        };
        UpdatePolicy {
            allowed: vec![self.list("ad-corp", entry).await],
            ..closed_policy()
        }
    }

    /// The policy that takes updates without a signature from the first controller's address,
    /// and from no other one; it has no Kerberos settings.
    async fn listed_policy(&self) -> UpdatePolicy {
        let entry = AclEntry::Prefix {
            prefix: "192.0.2.5/32".parse().expect("prefix"),
            deny: false,
        };
        UpdatePolicy {
            allowed: vec![self.list("controllers", entry).await],
            require_tsig: false,
            ..UpdatePolicy::default()
        }
    }

    /// The secure-only policy on both zones, and the update path over them.
    async fn secure(&self) -> Lab {
        self.policy(&self.secure_policy().await).await;
        self.serve().await
    }

    /// The act that makes open names static, as the request `cx` asks for it.
    async fn act(
        &self,
        cx: &RequestCtx,
        apex: &str,
        make: &ZoneMakeStatic,
    ) -> ZoneResult<ZoneMakeStaticReport> {
        self.zones.make_static(cx, self.ids[apex], make).await
    }

    /// What the act would change, from its dry run.
    async fn open_names(&self, apex: &str, dynamic: bool) -> ZoneMakeStaticReport {
        let list = ZoneMakeStatic {
            dry_run: true,
            dynamic,
            approve: None,
        };
        self.act(&cx(), apex, &list).await.expect("the list")
    }

    /// The act, with the approval of a list read just before.
    async fn make_static(&self, apex: &str, dynamic: bool) -> ZoneMakeStaticReport {
        let digest = self.open_names(apex, dynamic).await.digest;
        let write = approved(dynamic, &digest);
        self.act(&cx(), apex, &write).await.expect("the write")
    }

    /// The RRsets that the finding about names without an owner counts in a zone; none
    /// without the finding.
    async fn found(&self, apex: &str) -> usize {
        let view = self.zones.view(None).await.expect("view");
        let found = health::all(view.as_ref(), UpdateProfile::Standard, &Site::default());
        let zone = self.ids[apex].to_string();
        let found = found.expect("the findings");
        let mut found = found.iter().filter(|finding| {
            finding.code == "dns.zone.unclaimed" && finding.params["zone_id"] == zone
        });
        let count = found.next().map(|finding| finding.params["count"].clone());
        assert!(found.next().is_none(), "one finding for one zone");
        count.map_or(0, |count| count.parse().expect("a count"))
    }

    /// The store's revision: it stands while nothing is written.
    fn revision(&self) -> Revision {
        self.store.status().revision
    }

    /// The context of each audit record of the act.
    async fn audited(&self) -> Vec<BTreeMap<String, String>> {
        let view = self.zones.view(None).await.expect("view");
        view.scan_typed(
            &tenko_store::tables::AUDIT,
            KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record.draft)
        .filter(|draft| draft.action.as_str() == "dns.zone.make_static")
        .map(|draft| draft.details.context)
        .collect()
    }

    /// The update path over the zones with the policy they have.
    async fn serve(&self) -> Lab {
        let stop = self.stop.child_token();
        let store = Arc::clone(&self.store) as Arc<dyn Store>;
        let mut feed = store_feed::register(store).expect("feed");
        let catalog = catalog::initial(&mut feed).await.expect("catalog");
        tokio::spawn(catalog::follow(feed, catalog.clone(), stop.child_token()));
        let directory = Arc::new(Directory::default());
        directory
            .load(&self.zones, &mut HashMap::new())
            .await
            .expect("directory");
        let tkey = Tkey::new(GssSettings::default());
        let path = UpdatePath::with_settings(
            catalog,
            directory,
            Arc::clone(&self.zones),
            Arc::new(ProfileCell::new(UpdateProfile::Standard)),
            Arc::new(Silent) as Arc<dyn TransferAudit>,
            stop.child_token(),
            UpdateSettings::default(),
        )
        .with_gss(Arc::clone(&tkey));
        Lab {
            zones: Arc::clone(&self.zones),
            ids: self.ids.clone(),
            path,
            tkey,
            contexts: AtomicU32::new(0),
            stop,
        }
    }
}

fn to_primary() -> ZoneFlip {
    ZoneFlip::Primary {
        soa: soa(),
        ns: vec![name("tenko1.corp.example.test")],
    }
}

/// The group `DnsUpdateProxy` of the domain.
const DNS_UPDATE_PROXY: u32 = 1_102;

/// The Kerberos settings of docs/active-directory.md step 4 (Domain Admins and Domain
/// Controllers are privileged, `DnsUpdateProxy` is named), with no access list yet: nobody may update.
fn closed_policy() -> UpdatePolicy {
    let mut kerberos = KerberosUpdate::for_realm(realm());
    kerberos.privileged = vec![sid(512), sid(516)];
    kerberos.update_proxy = Some(sid(DNS_UPDATE_PROXY));
    UpdatePolicy {
        kerberos: Some(kerberos),
        ..UpdatePolicy::default()
    }
}

impl Lab {
    /// Both zones flipped by hand, then given the secure-only policy.
    async fn flipped() -> Self {
        Ground::flipped(transferred).await.secure().await
    }

    /// Both zones as 0.0.13 left them, then given the secure-only policy.
    async fn left_open() -> Self {
        Ground::left_open(transferred).await.secure().await
    }

    /// The zones of [`Ground::imported`], then given the secure-only policy.
    async fn imported() -> (Self, Vec<ImportReport>) {
        let (ground, reports) = Ground::imported().await;
        (ground.secure().await, reports)
    }

    /// An account of the domain with a context, from `from`; `group` is its primary group.
    fn who(&self, account: &str, rid: u32, group: u32, from: &str) -> Who {
        let label = format!("ctx-{}", self.contexts.fetch_add(1, Ordering::Relaxed));
        let from = from.parse().expect("address");
        let (acceptor, client) = pair(
            &name(&format!("{label}.{CORP}")).to_wire(),
            &format!("{account}@CORP.EXAMPLE.TEST"),
            Some(sid(rid)),
            vec![sid(group)],
            from,
            now(),
        );
        self.tkey.adopt(acceptor);
        Who { client, from }
    }

    /// An ordinary computer account (Domain Computers) with a SID of its own, from an
    /// address that no name of the zones holds.
    fn computer(&self, account: &str) -> Who {
        let rid = 1_601 + self.contexts.load(Ordering::Relaxed);
        self.who(account, rid, 515, "192.0.2.66")
    }

    /// Sends the update records signed by `who`; the response code.
    async fn send(&self, who: &Who, zone: &str, count: u16, records: &[u8]) -> u8 {
        let mut message = Vec::new();
        write_request(
            &mut message,
            0x2136,
            &name(zone).to_wire(),
            (0, &[]),
            (count, records),
        );
        self.signed(who, message).await
    }

    /// Signs `message` as `who` and sends it; the response code.
    async fn signed(&self, who: &Who, mut message: Vec<u8>) -> u8 {
        let mut signer = Signer::request(MacKey::Gss(Arc::clone(&who.client)));
        assert!(signer.sign(&mut message, now(), 0, &[], MAX_MESSAGE_LEN));
        let conn = Conn {
            client: SocketAddr::new(who.from, 40_000),
            local: "192.0.2.53:53".parse().expect("local"),
            transport: QueryTransport::Tcp,
        };
        let answer = self.path.answer(&message, &conn).await.expect("an answer");
        let tsig = tsig::find(&answer).expect("tsig").expect("a signed answer");
        assert_eq!(tsig.error, 0, "the signature is good");
        wire::parse_header(&answer).expect("header").rcode
    }

    /// Sends the update records without a signature from `from`; the response code.
    async fn unsigned(&self, from: &str, zone: &str, count: u16, records: &[u8]) -> u8 {
        let mut message = Vec::new();
        let zone = name(zone).to_wire();
        write_request(&mut message, 0x2136, &zone, (0, &[]), (count, records));
        let conn = Conn {
            client: SocketAddr::new(from.parse().expect("address"), 40_000),
            local: "192.0.2.53:53".parse().expect("local"),
            transport: QueryTransport::Udp,
        };
        let answer = self.path.answer(&message, &conn).await.expect("an answer");
        wire::parse_header(&answer).expect("header").rcode
    }

    /// `who` empties the static name and puts its own record there.
    async fn take(&self, who: &Who, target: &Static) -> u8 {
        let (count, records) = target.taken();
        self.send(who, target.zone, count, &records).await
    }

    /// `who` registers `address` at `owner` as the Windows DNS client does: its address
    /// records there replaced by the one it has.
    async fn register(&self, who: &Who, owner: &str, address: [u8; 4]) -> u8 {
        let owner = name(owner).to_wire();
        let mut records = Vec::new();
        push_record(&mut records, &owner, 1, CLASS_ANY, 0, &[]);
        push_record(&mut records, &owner, 1, CLASS_IN, 1_200, &address);
        self.send(who, CORP, 2, &records).await
    }

    /// `who` puts a PTR record to `target` at the reverse name `owner`, in place of the one
    /// there.
    async fn point(&self, who: &Who, owner: &str, target: &str) -> u8 {
        let owner = name(owner).to_wire();
        let mut records = Vec::new();
        push_record(&mut records, &owner, Rtype::PTR.0, CLASS_ANY, 0, &[]);
        let target = name(target).to_wire();
        push_record(&mut records, &owner, Rtype::PTR.0, CLASS_IN, 1_200, &target);
        self.send(who, REVERSE, 2, &records).await
    }

    /// `who` adds an IPv6 address at `owner` beside what stands there.
    async fn add_ipv6(&self, who: &Who, owner: &str) -> u8 {
        let address: std::net::Ipv6Addr = "2001:db8::66".parse().expect("address");
        let mut records = Vec::new();
        let owner = name(owner).to_wire();
        push_record(
            &mut records,
            &owner,
            Rtype::AAAA.0,
            CLASS_IN,
            60,
            &address.octets(),
        );
        self.send(who, CORP, 1, &records).await
    }

    /// The types, origins and data at a name.
    async fn held(&self, zone: &str, owner: &str) -> Vec<(Rtype, Origin, Vec<Vec<u8>>)> {
        rrsets(&self.zones, self.ids[zone])
            .await
            .into_iter()
            .filter(|rrset| rrset.name == name(owner))
            .map(|rrset| {
                let data = rrset.rdata.iter().map(|data| data.as_bytes().to_vec());
                (rrset.rtype, rrset.origin, data.collect())
            })
            .collect()
    }

    async fn owner(&self, zone: &str, owner: &str) -> Option<NameOwner> {
        let view = self.zones.view(None).await.expect("view");
        view.get_typed(
            &NAME_OWNERS,
            &NameOwnerKey {
                zone: self.ids[zone],
                scope: ScopeName::DEFAULT,
                name: name(owner),
            },
        )
        .expect("read")
        .map(|(owner, _)| owner)
    }

    /// `who` tries to take `target`: refused, the records as they were, no owner.
    async fn refuses(&self, who: &Who, target: &Static) {
        let before = self.held(target.zone, target.owner).await;
        assert_eq!(
            before.iter().map(|(rtype, ..)| *rtype).collect::<Vec<_>>(),
            [target.rtype],
            "{} holds the administrator's record",
            target.owner
        );
        let rcode = self.take(who, target).await;
        let after = self.held(target.zone, target.owner).await;
        let owner = self.owner(target.zone, target.owner).await;
        assert_eq!(
            (rcode, &after, &owner),
            (5, &before, &None),
            "{}: (rcode, records, owner) after the update, against REFUSED and nothing changed",
            target.owner
        );
    }
}

/// The holder of a computer account named like the static name asks for it after a flip.
async fn the_namesake_is_refused_after_a_flip(target: &Static) {
    let lab = Lab::flipped().await;
    let namesake = lab.computer(target.account);
    lab.refuses(&namesake, target).await;
}

#[tokio::test]
async fn a_static_address_is_not_its_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&ADDRESS).await;
}

#[tokio::test]
async fn a_static_alias_is_not_its_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&ALIAS).await;
}

#[tokio::test]
async fn an_mx_name_is_not_its_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&MX_NAME).await;
}

#[tokio::test]
async fn the_address_behind_an_mx_record_is_not_its_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&MX_TARGET).await;
}

#[tokio::test]
async fn a_delegation_is_not_its_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&DELEGATION).await;
}

#[tokio::test]
async fn a_static_ptr_is_not_its_targets_namesakes_after_a_flip() {
    the_namesake_is_refused_after_a_flip(&POINTER).await;
}

/// A computer account of another name takes none of the static names; it registers its own.
#[tokio::test]
async fn another_computer_takes_no_static_name_after_a_flip() {
    let lab = Lab::flipped().await;
    let other = lab.computer("PC02$");
    for target in ALL {
        lab.refuses(&other, target).await;
    }
    let own = "pc02.corp.example.test";
    assert_eq!(lab.register(&other, own, [192, 0, 2, 66]).await, 0);
}

/// The user account that DHCP servers sign with (their DNS credential) takes no static name
/// and no frozen DHCP name; it writes a new one.
#[tokio::test]
async fn the_dhcp_credential_takes_no_static_name_after_a_flip() {
    let lab = Lab::flipped().await;
    let dhcp = lab.who("dhcp-dns", 1_301, 513, "192.0.2.5");
    for target in ALL {
        lab.refuses(&dhcp, target).await;
    }
    let frozen = "phone-01.corp.example.test";
    assert_eq!(lab.register(&dhcp, frozen, [192, 0, 2, 111]).await, 5);
    let new = "phone-02.corp.example.test";
    assert_eq!(lab.register(&dhcp, new, [192, 0, 2, 111]).await, 0);
}

/// A domain controller changes a static name, as on Windows, and then owns it.
#[tokio::test]
async fn a_controller_changes_a_static_name_after_a_flip() {
    let lab = Lab::flipped().await;
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    for target in ALL {
        assert_eq!(lab.take(&controller, target).await, 0, "{}", target.owner);
        let owner = lab.owner(target.zone, target.owner).await;
        assert_eq!(
            owner.and_then(|owner| owner.sid),
            Some(sid(1_000)),
            "{}",
            target.owner
        );
    }
}

/// In a zone that an old flip left open, a member goes on registering its own name without an
/// act of a person, at the address in the copy, at a new one, and also when its address
/// changed before its first registration in Tenko.
#[tokio::test]
async fn a_member_goes_on_registering_its_own_name_after_an_old_flip() {
    let own = "pc01.corp.example.test";
    let lab = Lab::left_open().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, own, [192, 0, 2, 21]).await, 0);
    assert_eq!(lab.register(&member, own, [192, 0, 2, 22]).await, 0);
    let lab = Lab::left_open().await;
    let moved = lab.who("PC01$", 1_101, 515, "192.0.2.33");
    assert_eq!(lab.register(&moved, own, [192, 0, 2, 33]).await, 0);
    let held = lab.held(CORP, own).await;
    assert_eq!(
        held,
        [(Rtype::A, Origin::Dynamic, vec![vec![192, 0, 2, 33]])]
    );
}

/// The zone file import, for comparison: it reads the aging marks, holds back what no
/// computer registers for itself, and nobody but a controller takes a static name, its
/// namesake included; the member the list approved claims its own.
#[tokio::test]
async fn the_import_gives_a_static_name_to_nobody() {
    let (lab, reports) = Lab::imported().await;
    let claimable: Vec<&str> = reports
        .iter()
        .flat_map(|report| &report.claimable_names)
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(
        claimable,
        ["pc01.corp.example.test", "21.2.0.192.in-addr.arpa"]
    );
    let held: Vec<(&str, HeldReason)> = reports
        .iter()
        .flat_map(|report| &report.held_back_names)
        .map(|entry| (entry.name.as_str(), entry.reason))
        .collect();
    assert_eq!(
        held,
        [("mail.corp.example.test", HeldReason::ServiceTarget)]
    );
    let other = lab.computer("PC02$");
    let dhcp = lab.who("dhcp-dns", 1_301, 513, "192.0.2.5");
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
        lab.refuses(&other, target).await;
        lab.refuses(&dhcp, target).await;
    }
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    let own = "pc01.corp.example.test";
    assert_eq!(lab.register(&member, own, [192, 0, 2, 21]).await, 0);
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    for target in ALL {
        assert_eq!(lab.take(&controller, target).await, 0, "{}", target.owner);
    }
}

/// The names a report lists as claimable.
fn claimable(report: &ImportReport) -> Vec<&str> {
    let names = report.claimable_names.iter();
    names.map(|entry| entry.name.as_str()).collect()
}

const FILES: &str = "files.corp.example.test";
const PC01: &str = "pc01.corp.example.test";
const PC01_PTR: &str = "21.2.0.192.in-addr.arpa";

/// The way for a zone an old flip left open: Windows' own export, imported over that zone
/// with the approval of its list, and the policy last. No static name is then its
/// namesake's, in either zone; a controller still writes each.
#[tokio::test]
async fn the_export_closes_every_static_name_after_a_flip() {
    let ground = Ground::left_open(transferred).await;
    let [forward, reverse] = ground.import_both().await;
    assert_eq!(claimable(&forward), [PC01]);
    assert_eq!(claimable(&reverse), [PC01_PTR, "5.2.0.192.in-addr.arpa"]);
    let lab = ground.secure().await;
    let other = lab.computer("PC02$");
    let dhcp = lab.who("dhcp-dns", 1_301, 513, "192.0.2.5");
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
        lab.refuses(&other, target).await;
        lab.refuses(&dhcp, target).await;
    }
    let namesake = lab.computer(ADDRESS.account);
    assert_eq!(lab.add_ipv6(&namesake, FILES).await, 5, "beside the record");
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    for target in ALL {
        assert_eq!(lab.take(&controller, target).await, 0, "{}", target.owner);
    }
}

/// A member goes on registering itself after that import, its address and its reverse name,
/// where the copy has it and after a move, also a move before its first registration.
#[tokio::test]
async fn a_member_goes_on_registering_forward_and_reverse_after_the_import() {
    for before_its_first in [false, true] {
        let ground = Ground::left_open(transferred).await;
        ground.import_both().await;
        let lab = ground.secure().await;
        let member = lab.who("PC01$", 1_101, 515, "192.0.2.33");
        if !before_its_first {
            assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
            assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 0);
        }
        assert_eq!(lab.register(&member, PC01, [192, 0, 2, 33]).await, 0);
        let new = "33.2.0.192.in-addr.arpa";
        assert_eq!(lab.point(&member, new, PC01).await, 0);
        assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 0);
        for (zone, owner) in [(CORP, PC01), (REVERSE, PC01_PTR), (REVERSE, new)] {
            let held = lab.owner(zone, owner).await.and_then(|owner| owner.sid);
            assert_eq!(held, Some(sid(1_101)), "{owner}");
        }
    }
}

/// The names a DHCP server wrote stay frozen under the import, which reports each as a loss.
#[tokio::test]
async fn the_import_leaves_the_frozen_names() {
    let phone = "phone-01.corp.example.test";
    let ground = Ground::flipped(transferred).await;
    let reports = ground.import_both().await;
    let lost: Vec<&str> = reports
        .iter()
        .flat_map(|report| report.losses.iter().map(|loss| loss.code.as_str()))
        .collect();
    assert_eq!(lost, ["dns.zonefile.origin"; 3], "A, DHCID and PTR");
    let lab = ground.secure().await;
    let before = lab.held(CORP, phone).await;
    assert!(
        before
            .iter()
            .all(|(_, origin, _)| *origin == Origin::Transfer)
    );
    let namesake = lab.computer("PHONE-01$");
    assert_eq!(lab.register(&namesake, phone, [192, 0, 2, 66]).await, 5);
    assert_eq!(lab.held(CORP, phone).await, before);
}

/// An export whole, as Windows writes it, puts Windows' own servers back into the SOA and
/// the name servers that the flip set; without those records the flip's stay.
#[tokio::test]
async fn the_apex_of_the_export_replaces_the_flips() {
    async fn servers(ground: &Ground) -> (DnsName, Vec<RecordData>) {
        let view = ground.zones.view(None).await.expect("view");
        let zone = ZoneService::zone(view.as_ref(), ground.ids[CORP]).expect("zone");
        let held = rrsets(&ground.zones, ground.ids[CORP]).await;
        let ns = held
            .iter()
            .find(|rrset| rrset.name == name(CORP) && rrset.rtype == Rtype::NS);
        let ns = ns.expect("the name servers").records().expect("records");
        (zone.zone.soa.mname, ns)
    }
    let named = |host: &str| (name(host), vec![RecordData::Ns { host: name(host) }]);
    let ground = Ground::flipped(transferred).await;
    let tenko = named("tenko1.corp.example.test");
    assert_eq!(servers(&ground).await, tenko);
    ground.import(CORP, &windows_records(CORP), true).await;
    assert_eq!(servers(&ground).await, tenko);
    let whole = windows_apex() + &windows_records(CORP);
    ground.import(CORP, &whole, true).await;
    assert_eq!(servers(&ground).await, named("dc1.corp.example.test"));
}

/// The way for a zone that an old flip left open: a copy of the export as Windows writes it,
/// its comments and both controllers' name servers with it, without the SOA record and without
/// the NS records of the zone's own name. Tenko stays the zone's primary and name server, the
/// approved computers take their own names and nobody else does.
#[tokio::test]
async fn the_export_without_its_apex_servers_keeps_the_zone_with_tenko() {
    let whole = |apex: &str| {
        let apex_servers = windows_apex() + &format!("@ NS dc2.{CORP}.\n");
        let header = format!(";\n;  Database file {apex}.dns for {apex} zone.\n;\n\n");
        let addresses = if apex == CORP {
            "@ [AGE:3660412] 600 A 192.0.2.5\n"
        } else {
            ""
        };
        let records = windows_records(apex);
        format!("{header}{apex_servers}\n;\n;  Zone records\n;\n\n{addresses}{records}")
    };
    // What a person deletes in an editor: from the SOA to its closing parenthesis, and each NS
    // record of `@`.
    let copy = |apex: &str| {
        let whole = whole(apex);
        let (before, soa) = whole.split_once("@ IN SOA").expect("the SOA");
        let (_, rest) = soa.split_once(") ; default TTL\n").expect("the SOA's end");
        let rest = rest.lines().filter(|line| !line.starts_with("@ NS "));
        rest.fold(before.to_owned(), |file, line| file + line + "\n")
    };
    let ground = Ground::left_open(transferred).await;
    ground.policy(&closed_policy()).await;
    let apex_of = |rows: Vec<RrSet>, apex: &str| -> Vec<(Rtype, Vec<RecordData>)> {
        let at_top = rows.into_iter().filter(|rrset| rrset.name == name(apex));
        at_top
            .filter(|rrset| rrset.rtype == Rtype::NS || rrset.rtype == Rtype::SOA)
            .map(|rrset| (rrset.rtype, rrset.records().expect("records")))
            .collect()
    };
    for apex in [CORP, REVERSE] {
        let file = copy(apex);
        assert!(!file.contains("SOA") && !file.contains("@ NS"), "{file}");
        let report = ground.import(apex, &file, true).await;
        assert!(report.claimable > 0, "{apex}: a list to approve");
        let held = apex_of(rrsets(&ground.zones, ground.ids[apex]).await, apex);
        for (rtype, records) in &held {
            let to_tenko = records.iter().all(|record| match record {
                RecordData::Ns { host } => *host == name("tenko1.corp.example.test"),
                RecordData::Soa { mname, .. } => *mname == name("tenko1.corp.example.test"),
                _ => false,
            });
            assert!(to_tenko, "{apex} {rtype}: {records:?}");
        }
        assert_eq!(held.len(), 2, "{apex}: a SOA and an NS set");
    }
    let lab = ground.secure().await;
    for target in [&ADDRESS, &ALIAS, &MX_NAME, &DELEGATION, &POINTER] {
        lab.refuses(&lab.computer(target.account), target).await;
    }
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    let other = lab.computer("PC02$");
    assert_eq!(lab.register(&other, PC01, [192, 0, 2, 66]).await, 5);
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 0);
}

/// Nobody updates a flipped zone before its policy is set, so nothing is open while a person
/// reads and imports the export; the policy comes last.
#[tokio::test]
async fn nothing_is_open_between_the_flip_and_the_policy() {
    let ground = Ground::flipped(transferred).await;
    let lab = ground.serve().await;
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    assert_eq!(lab.register(&controller, PC01, [192, 0, 2, 66]).await, 5);
    ground.import_both().await;
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
}

/// With the policy set before the import, a name is taken meanwhile, and the import leaves it
/// with its taker.
#[tokio::test]
async fn an_import_after_the_policy_gives_no_taken_name_back() {
    let ground = Ground::left_open(transferred).await;
    let lab = ground.secure().await;
    let taker = lab.computer("FILES$");
    assert_eq!(lab.take(&taker, &ADDRESS).await, 0);
    let [forward, _] = ground.import_both().await;
    assert!(
        forward
            .losses
            .iter()
            .any(|loss| loss.detail.contains(FILES))
    );
    assert_eq!(
        lab.held(CORP, FILES).await,
        [(Rtype::A, Origin::Dynamic, vec![vec![192, 0, 2, 66]])]
    );
    assert_eq!(lab.register(&taker, FILES, [192, 0, 2, 67]).await, 0);
}

/// A name the copy holds and the export does not (it is older, or a person made the name
/// after it) is closed too.
#[tokio::test]
async fn a_name_the_export_lacks_is_not_its_namesakes() {
    let ground = Ground::flipped(transferred).await;
    let older = windows_records(CORP).replace("files 1200 IN A 192.0.2.80\n", "");
    ground.import(CORP, &older, true).await;
    let lab = ground.secure().await;
    lab.refuses(&lab.computer("FILES$"), &ADDRESS).await;
}

/// The import brings the export's data with its marks: an export older than the copy puts old
/// addresses and deleted names back, and with `replace` removes what was made since.
#[tokio::test]
async fn an_export_older_than_the_copy_brings_its_data_back() {
    let older =
        windows_records(CORP).replace("192.0.2.80", "192.0.2.79") + "gone 3600 A 192.0.2.90\n";
    let older = older.replace("mail 3600 A 192.0.2.25\n", "");
    let a = |last: u8| vec![(Rtype::A, Origin::Manual, vec![vec![192, 0, 2, last]])];
    let ground = Ground::flipped(transferred).await;
    ground.import(CORP, &older, true).await;
    let lab = ground.serve().await;
    assert_eq!(lab.held(CORP, FILES).await, a(79));
    assert_eq!(lab.held(CORP, "gone.corp.example.test").await, a(90));
    assert_ne!(lab.held(CORP, MX_TARGET.owner).await, []);
    ground.import_with(CORP, &older, true, true).await;
    assert_eq!(lab.held(CORP, MX_TARGET.owner).await, []);
}

/// A zone whose records are all static takes no list from the export as the import stands: it
/// holds back each name that has a static record, the same one too.
#[tokio::test]
async fn a_zone_made_static_takes_no_list_from_the_export() {
    let ground = Ground::flipped(transferred).await;
    for apex in [CORP, REVERSE] {
        let closed = ground.import(apex, &windows_records(apex), false).await;
        assert_eq!(closed.claimable, 0);
    }
    for (apex, own) in [(CORP, PC01), (REVERSE, PC01_PTR)] {
        let report = ground.import(apex, &windows_records(apex), true).await;
        assert_eq!(report.claimable, 0);
        let held = report.held_back_names.iter();
        let own = held.filter(|entry| entry.name == name(own));
        assert_eq!(
            own.map(|entry| entry.reason).collect::<Vec<_>>(),
            [HeldReason::OtherData]
        );
    }
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 5);
}

/// The way back where a flip or the act made the records static: with the access lists out a
/// person deletes the records of a computer and imports, with the approval, its lines of the
/// export alone. The computer then registers both names, no other account takes either, and
/// every other record is as it was.
#[tokio::test]
async fn a_computer_whose_records_were_deleted_is_opened_again_by_its_lines_of_the_export() {
    let lines = |apex: &str| {
        let records = windows_records(apex);
        let own = records.lines().filter(|line| line.contains("pc01"));
        own.fold(format!("$ORIGIN {apex}.\n"), |file, line| {
            file + line + "\n"
        })
    };
    for by_the_act in [false, true] {
        let ground = if by_the_act {
            let ground = Ground::left_open(transferred).await;
            for apex in [CORP, REVERSE] {
                ground.make_static(apex, false).await;
            }
            ground
        } else {
            Ground::flipped(transferred).await
        };
        ground.policy(&closed_policy()).await;
        for (apex, owner, rtype) in [(CORP, PC01, Rtype::A), (REVERSE, PC01_PTR, Rtype::PTR)] {
            let static_still = ground.import(apex, &lines(apex), true).await;
            assert_eq!(static_still.claimable, 0, "by the act: {by_the_act}");
            ground.write(apex, &[delete(owner, rtype)]).await;
            let others = rows(&ground, apex).await;
            let opened = ground.import(apex, &lines(apex), true).await;
            assert_eq!(claimable(&opened), [owner], "by the act: {by_the_act}");
            let mut after = rows(&ground, apex).await;
            after.retain(|(rrset, _)| rrset.name != name(owner));
            let data = |rows: Vec<(RrSet, Revision)>| -> Vec<_> {
                let rows = rows.into_iter().map(|(rrset, _)| rrset);
                rows.filter(|rrset| rrset.rtype != Rtype::SOA).collect()
            };
            assert_eq!(data(after), data(others));
        }
        let lab = ground.secure().await;
        for target in ALL {
            lab.refuses(&lab.computer(target.account), target).await;
        }
        let other = lab.computer("PC02$");
        assert_eq!(lab.register(&other, PC01, [192, 0, 2, 66]).await, 5);
        assert_eq!(lab.point(&other, PC01_PTR, PC01).await, 5);
        let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
        assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
        assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 0);
    }
}

/// A zone an old flip left open, its policy on, closed without Windows: its own export from Tenko,
/// imported in the Windows dialect without an approval, makes every name nobody claimed
/// static. A computer that claimed its name goes on; one that did not is refused.
#[tokio::test]
async fn a_zones_own_export_closes_the_names_nobody_claimed() {
    let ground = Ground::left_open(transferred).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    let apex = lab.held(CORP, CORP).await;
    for zone in [CORP, REVERSE] {
        let own = ground
            .zones
            .export(&cx(), ground.ids[zone], &ScopeName::DEFAULT)
            .await
            .expect("export");
        ground.import(zone, &own.text, false).await;
        let left = rrsets(&ground.zones, ground.ids[zone]).await;
        assert!(left.iter().all(|rrset| rrset.origin != Origin::Ad));
    }
    let after = lab.held(CORP, CORP).await;
    assert_eq!(
        after.iter().find(|(rtype, ..)| *rtype == Rtype::NS),
        apex.iter().find(|(rtype, ..)| *rtype == Rtype::NS)
    );
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 22]).await, 0);
    assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 5);
}

/// The right record of a taken name, written by a person over what stands there.
async fn write_back(lab: &Lab) {
    let change = Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(FILES),
        rtype: Rtype::A,
        ttl: Some(1_200),
        records: vec![RecordData::A {
            address: "192.0.2.80".parse().expect("address"),
        }],
        take_over: true,
        origin: Origin::Manual,
    };
    lab.zones
        .change_records(&cx(), lab.ids[CORP], &[change], false)
        .await
        .expect("the record");
}

async fn release(lab: &Lab) {
    release_name(lab, FILES).await;
}

async fn release_name(lab: &Lab, owner: &str) {
    let scope = ScopeName::DEFAULT;
    lab.zones
        .release_owner(&cx(), lab.ids[CORP], &scope, &name(owner), None)
        .await
        .expect("release");
}

/// A taken name goes back in this order: the right record written over the taker's, then the
/// owner released. The taker then changes nothing there and adds nothing.
#[tokio::test]
async fn a_taken_name_is_written_back_and_then_released() {
    let lab = Lab::left_open().await;
    let taker = lab.computer("FILES$");
    assert_eq!(lab.take(&taker, &ADDRESS).await, 0);
    write_back(&lab).await;
    // While the taker is the owner it still adds a record of another type.
    assert_eq!(lab.add_ipv6(&taker, FILES).await, 0);
    release(&lab).await;
    let served = lab.held(CORP, FILES).await;
    assert_eq!(lab.take(&taker, &ADDRESS).await, 5);
    assert_eq!(lab.add_ipv6(&taker, FILES).await, 5);
    assert_eq!(lab.held(CORP, FILES).await, served);
    assert_eq!(
        served.len(),
        2,
        "what the taker added is a person's to delete"
    );
}

/// The other order gives the name back to its taker.
#[tokio::test]
async fn a_taken_name_released_first_is_taken_again() {
    let lab = Lab::left_open().await;
    let taker = lab.computer("FILES$");
    assert_eq!(lab.take(&taker, &ADDRESS).await, 0);
    release(&lab).await;
    assert_eq!(lab.take(&taker, &ADDRESS).await, 0);
}

/// A name that an account of another name keeps (a cluster, a server's second name) is static
/// after the import. A person gives it to its account: today the record must go first, and
/// only a zone that lets nobody update yet leaves no gap for others meanwhile.
#[tokio::test]
async fn a_static_name_goes_to_the_account_a_person_names() {
    let ground = Ground::flipped(transferred).await;
    ground.import_both().await;
    ground.policy(&closed_policy()).await;
    let assignment = OwnerAssignment {
        scope: ScopeName::DEFAULT,
        name: name(FILES),
        principal: PrincipalName::parse("CLUSTER1$@CORP.EXAMPLE.TEST").expect("principal"),
        sid: Some(sid(1_201)),
        expect: None,
    };
    let system = cx();
    let corp = ground.ids[CORP];
    let assign = || ground.zones.assign_owner(&system, corp, &assignment);
    let refused = assign().await.expect_err("a static name");
    assert!(refused.is(codes::OWNER_PROTECTED), "{refused:?}");
    let delete = Change {
        op: Op::Delete,
        scope: ScopeName::DEFAULT,
        name: name(FILES),
        rtype: Rtype::A,
        ttl: None,
        records: Vec::new(),
        take_over: true,
        origin: Origin::Manual,
    };
    ground
        .zones
        .change_records(&cx(), ground.ids[CORP], &[delete], false)
        .await
        .expect("delete");
    let closed = ground.serve().await;
    let namesake = closed.computer("FILES$");
    assert_eq!(closed.register(&namesake, FILES, [192, 0, 2, 66]).await, 5);
    assign().await.expect("the owner");
    let lab = ground.secure().await;
    let namesake = lab.computer("FILES$");
    assert_eq!(lab.register(&namesake, FILES, [192, 0, 2, 66]).await, 5);
    let cluster = lab.who("CLUSTER1$", 1_201, 515, "192.0.2.81");
    assert_eq!(lab.register(&cluster, FILES, [192, 0, 2, 81]).await, 0);
}

/// A zone flipped back and forward again before its next transfer keeps the records of its
/// first flip; no static name among them is its namesake's.
#[tokio::test]
async fn a_zone_flipped_back_and_forward_leaves_no_name_open() {
    let ground = Ground::flipped(transferred_without_dhcp).await;
    let lab = ground.back_and_forward().await.secure().await;
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
}

/// How many RRsets of each origin the report of a flip counts.
fn counted(report: &ZoneFlipReport) -> Vec<(Origin, u32)> {
    let origins = report.origins.iter();
    origins.map(|item| (item.origin, item.rrsets)).collect()
}

/// The change that sets the records of one type at a name, over what stands there.
fn set(owner: &str, records: Vec<RecordData>, origin: Origin) -> Change {
    Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: records[0].rtype(),
        ttl: Some(1_200),
        records,
        take_over: true,
        origin,
    }
}

fn a(last: u8) -> Vec<RecordData> {
    vec![RecordData::A {
        address: [192, 0, 2, last].into(),
    }]
}

fn aaaa(last: u16) -> Vec<RecordData> {
    vec![RecordData::Aaaa {
        address: [0x2001, 0xdb8, 0, 0, 0, 0, 0, last].into(),
    }]
}

const PHONE_02: &str = "phone-02.corp.example.test";
const PHONE_02_PTR: &str = "112.2.0.192.in-addr.arpa";

/// The address of `phone-02` and its DHCID, as a DHCP server outside Tenko writes them.
fn phone_02(origin: Origin) -> [Change; 2] {
    let data = records(
        CORP,
        "$ORIGIN corp.example.test.\n\
         phone-02 1200 IN DHCID \\# 35 0001013fba8f7cb92d5f3d7c4b02a0c126f292aeec15638f06225dd4957696c588e142\n",
    );
    let (_, rtype, _, rdata) = &data[0];
    let dhcid = RecordData::from_wire(*rtype, rdata).expect("a DHCID");
    [
        set(PHONE_02, a(112), origin),
        set(PHONE_02, vec![dhcid], origin),
    ]
}

/// Row F1, a record of another type: the namesake adds an IPv6 address beside the address
/// that a person made.
#[tokio::test]
async fn a_static_name_gets_no_ipv6_address_from_its_namesake_after_a_flip() {
    let lab = Lab::flipped().await;
    let before = lab.held(CORP, FILES).await;
    let rcode = lab.add_ipv6(&lab.computer("FILES$"), FILES).await;
    let after = lab.held(CORP, FILES).await;
    let owner = lab.owner(CORP, FILES).await;
    assert_eq!((rcode, after, owner), (5, before, None));
}

/// Row F1, the report: what a flip does not freeze it counts as `manual`, nothing as `ad`.
#[tokio::test]
async fn the_report_of_a_flip_counts_no_record_as_ad() {
    let ground = Ground::copied(transferred).await;
    let forward = counted(&ground.flip(CORP).await);
    let reverse = counted(&ground.flip(REVERSE).await);
    assert_eq!(forward, [(Origin::Manual, 10), (Origin::Transfer, 2)]);
    assert_eq!(reverse, [(Origin::Manual, 5), (Origin::Transfer, 1)]);
}

/// Row F2, the unsigned half: where a zone asks for no signature, a listed address changes a
/// name that a flip brought, and no other address does.
#[tokio::test]
async fn a_listed_address_changes_a_static_name_after_a_flip() {
    let ground = Ground::flipped(transferred).await;
    ground.policy(&ground.listed_policy().await).await;
    let lab = ground.serve().await;
    let (count, records) = ADDRESS.taken();
    let before = lab.held(CORP, FILES).await;
    assert_eq!(lab.unsigned("192.0.2.66", CORP, count, &records).await, 5);
    assert_eq!(lab.held(CORP, FILES).await, before);
    assert_eq!(lab.unsigned("192.0.2.5", CORP, count, &records).await, 0);
    assert_eq!(
        lab.held(CORP, FILES).await,
        [(Rtype::A, Origin::Dynamic, vec![vec![192, 0, 2, 66]])]
    );
}

/// Row F4. A zone that an old flip left open took secure updates since, and is flipped back
/// and forward before a transfer. What the old flip and the updates left is judged as the
/// records of a transfer are: frozen at a DHCP name, else static, and nothing of its writer
/// is left. What a person, IPAM or Tenko's DHCP wrote stays.
#[tokio::test]
async fn a_second_flip_judges_what_the_first_one_left() {
    let ground = Ground::left_open(transferred_without_dhcp).await;
    let kept = [
        set("byhand.corp.example.test", a(41), Origin::Manual),
        set("host.corp.example.test", a(42), Origin::Ipam),
        set("lease.corp.example.test", a(43), Origin::Dhcp),
    ];
    ground.write(CORP, &kept).await;
    ground.write(CORP, &phone_02(Origin::Dynamic)).await;
    let points = |to: &str| vec![RecordData::Ptr { target: name(to) }];
    let other = "77.2.0.192.in-addr.arpa";
    let left = [
        set(PHONE_02_PTR, points(PHONE_02), Origin::Dynamic),
        set(other, points("pc07.corp.example.test"), Origin::Dynamic),
    ];
    ground.write(REVERSE, &left).await;
    signed_with_a_key(&ground, REVERSE, other).await;
    let secure = ground.secure_policy().await;
    ground.policy(&secure).await;
    let lab = ground.serve().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 33]).await, 0);
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    assert_eq!(lab.take(&controller, &ADDRESS).await, 0);
    let mut before = rows(&ground, CORP).await;
    before.extend(rows(&ground, REVERSE).await);
    ground.policy(&UpdatePolicy::default()).await;
    let ground = ground.back_and_forward().await;
    let mut after = rows(&ground, CORP).await;
    after.extend(rows(&ground, REVERSE).await);
    assert_eq!(after.len(), before.len());
    let phone = [name(PHONE_02), name(PHONE_02_PTR)];
    for ((old, _), (new, _)) in before.iter().zip(&after) {
        let label = format!("{} {}", old.name, old.rtype);
        if [name(CORP), name(REVERSE)].contains(&old.name) {
            continue;
        }
        let origin = match old.origin {
            Origin::Ad | Origin::Dynamic if phone.contains(&old.name) => Origin::Transfer,
            Origin::Ad | Origin::Dynamic => Origin::Manual,
            origin => origin,
        };
        assert_eq!(new.origin, origin, "{label}, before {:?}", old.origin);
        assert_eq!((&new.key, &new.principal), (&None, &None), "{label}");
        assert_eq!(
            (&new.name, new.rtype, new.ttl, &new.rdata),
            (&old.name, old.rtype, old.ttl, &old.rdata),
            "{label}"
        );
    }
    ground.policy(&secure).await;
    let lab = ground.serve().await;
    let (other, namesake) = (lab.computer("PC02$"), lab.computer("FILES$"));
    for who in [&other, &namesake] {
        lab.refuses(who, &ADDRESS).await;
    }
    for who in [&other, &lab.who("PC01$", 1_101, 515, "192.0.2.21")] {
        assert_eq!(lab.register(who, PC01, [192, 0, 2, 66]).await, 5);
    }
    assert_eq!(lab.owner(CORP, PC01).await, None);
}

/// Row F4, its last sentence: a name that the first flip froze still refuses the second one,
/// and nothing is written.
#[tokio::test]
async fn a_frozen_name_refuses_the_second_flip() {
    let ground = Ground::left_open(transferred).await;
    ground.flip_back().await;
    let before = rows(&ground, CORP).await;
    let refused = ground
        .zones
        .flip(&cx(), ground.ids[CORP], &to_primary(), None)
        .await
        .expect_err("frozen names stand in the zone");
    assert!(refused.is(codes::ZONE_INVALID), "{refused:?}");
    assert_eq!(refused.coded().params["field"], "kind", "{refused:?}");
    assert_eq!(rows(&ground, CORP).await, before);
}

/// Row F5. The flip of a takeover run, which also writes the run's access list, opens no name
/// either.
#[tokio::test]
async fn a_takeover_runs_flip_opens_no_name() {
    let ground = Ground::copied(transferred).await;
    let run = tenko_core::DelegationId::generate();
    let controllers = Acl {
        id: AclId::from_uuid(run.uuid()),
        name: format!("takeover-{run}"),
        entries: vec![AclEntry::Prefix {
            prefix: "192.0.2.5/32".parse().expect("prefix"),
            deny: false,
        }],
        description: None,
    };
    let transfer = TransferPolicy {
        allow: vec![controllers.id],
        require_tsig: false,
        ..TransferPolicy::default()
    };
    let run = (controllers, transfer);
    let mut origins = Vec::new();
    for apex in [CORP, REVERSE] {
        let flipped = ground
            .zones
            .flip(&cx(), ground.ids[apex], &to_primary(), Some(&run))
            .await
            .expect("the run's flip");
        origins.push(counted(&flipped));
    }
    let lab = ground.secure().await;
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
    assert_eq!(
        origins,
        [
            [(Origin::Manual, 10), (Origin::Transfer, 2)],
            [(Origin::Manual, 5), (Origin::Transfer, 1)]
        ]
    );
}

/// Row F6, the price: a computer that registers itself is refused at its own name and reverse
/// name that a flip brought, also where nothing changes. A new name it registers and owns.
#[tokio::test]
async fn a_member_is_refused_at_its_own_name_after_a_flip() {
    let lab = Lab::flipped().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    let forward = lab.held(CORP, PC01).await;
    let reverse = lab.held(REVERSE, PC01_PTR).await;
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 5);
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 33]).await, 5);
    assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 5);
    assert_eq!(lab.held(CORP, PC01).await, forward);
    assert_eq!(lab.held(REVERSE, PC01_PTR).await, reverse);
    assert_eq!(lab.owner(CORP, PC01).await, None);
    assert_eq!(lab.owner(REVERSE, PC01_PTR).await, None);
    let new = "pc01-wifi.corp.example.test";
    assert_eq!(lab.register(&member, new, [192, 0, 2, 33]).await, 0);
    let new_ptr = "33.2.0.192.in-addr.arpa";
    assert_eq!(lab.point(&member, new_ptr, new).await, 0);
    for (zone, owner) in [(CORP, new), (REVERSE, new_ptr)] {
        let held = lab.owner(zone, owner).await.and_then(|owner| owner.sid);
        assert_eq!(held, Some(sid(1_101)), "{owner}");
    }
}

/// Row C1, the way out, forward and reverse: with the access lists out, a person deletes the
/// records of the computer and assigns both names to its account. With the lists back the
/// computer registers both, and no other one takes either.
#[tokio::test]
async fn a_computer_gets_its_name_and_its_reverse_name_back() {
    let ground = Ground::flipped(transferred).await;
    ground.policy(&closed_policy()).await;
    for (apex, owner, rtype) in [(CORP, PC01, Rtype::A), (REVERSE, PC01_PTR, Rtype::PTR)] {
        ground.write(apex, &[delete(owner, rtype)]).await;
        assign(&ground, apex, owner, "PC01$", 1_101).await;
    }
    let lab = ground.secure().await;
    let other = lab.computer("PC02$");
    assert_eq!(lab.register(&other, PC01, [192, 0, 2, 66]).await, 5);
    assert_eq!(lab.point(&other, PC01_PTR, PC01).await, 5);
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 0);
    assert_eq!(lab.register(&other, PC01, [192, 0, 2, 66]).await, 5);
    assert_eq!(lab.point(&other, PC01_PTR, PC01).await, 5);
    for (zone, owner) in [(CORP, PC01), (REVERSE, PC01_PTR)] {
        let held = lab.owner(zone, owner).await.and_then(|owner| owner.sid);
        assert_eq!(held, Some(sid(1_101)), "{owner}");
    }
}

/// Every RRset of a zone with its revision, in name order.
async fn rows(ground: &Ground, apex: &str) -> Vec<(RrSet, Revision)> {
    let view = ground.zones.view(None).await.expect("view");
    let range = KeyRange::prefix(tenko_core::codec::key::encode_key(&ground.ids[apex]));
    let rows = view.scan_typed(&RRSETS, range, usize::MAX, false);
    let rows = rows.expect("scan").into_iter();
    rows.map(|(_, rrset, revision)| (rrset, revision)).collect()
}

/// The records at a name as an update signed with a TSIG key left them.
async fn signed_with_a_key(ground: &Ground, apex: &str, owner: &str) {
    let mut batch = WriteBatch::for_request(&cx());
    let held = rrsets(&ground.zones, ground.ids[apex]).await;
    for mut rrset in held.into_iter().filter(|rrset| rrset.name == name(owner)) {
        rrset.key = Some(name("dhcp-key.example.test"));
        batch
            .put_typed(&RRSETS, &rrset.key(), &rrset)
            .expect("encode");
    }
    ground.store.propose(batch).await.expect("the key");
}

/// A person assigns the name to an account of the domain.
async fn assign(ground: &Ground, apex: &str, owner: &str, account: &str, rid: u32) {
    let assignment = OwnerAssignment {
        scope: ScopeName::DEFAULT,
        name: name(owner),
        principal: PrincipalName::parse(&format!("{account}@CORP.EXAMPLE.TEST"))
            .expect("principal"),
        sid: Some(sid(rid)),
        expect: None,
    };
    ground
        .zones
        .assign_owner(&cx(), ground.ids[apex], &assignment)
        .await
        .expect("the owner");
}

// ----- the act that makes open names static ------------------------------------------------

/// The write that approves the list `digest`.
fn approved(dynamic: bool, digest: &str) -> ZoneMakeStatic {
    ZoneMakeStatic {
        dry_run: false,
        dynamic,
        approve: Some(digest.to_owned()),
    }
}

/// The counts that say how a zone stands: what becomes static, what an owner gets, what stays
/// open, and what is left for the next write.
fn numbers(report: &ZoneMakeStaticReport) -> [u32; 4] {
    [report.rrsets, report.to_owner, report.left, report.more]
}

/// The names and types that a list holds.
fn listed(report: &ZoneMakeStaticReport) -> Vec<(DnsName, Rtype)> {
    let sets = report.sets.iter();
    sets.map(|set| (set.rrset.name.clone(), set.rrset.rtype))
        .collect()
}

/// A row as the act leaves it: static, and no word of who wrote it before.
fn as_static(old: &RrSet, new: &RrSet) -> RrSet {
    RrSet {
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: new.updated.clone(),
        ..old.clone()
    }
}

/// A test takes the owner's row of a name away and leaves its records, as a flip back in
/// 0.0.13 did.
async fn forget_owner(ground: &Ground, owner: &str) {
    let key = NameOwnerKey {
        zone: ground.ids[CORP],
        scope: ScopeName::DEFAULT,
        name: name(owner),
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch.delete_typed(&NAME_OWNERS, &key);
    ground.store.propose(batch).await.expect("the owner's row");
}

const PC07: &str = "pc07.corp.example.test";
const KERBEROS: &str = "_kerberos._tcp.corp.example.test";

/// The locator record that a controller wrote.
fn locator() -> Change {
    let record = RecordData::Srv {
        priority: 0,
        weight: 100,
        port: 88,
        target: name("dc1.corp.example.test"),
    };
    set(KERBEROS, vec![record], Origin::Dynamic)
}

/// Row S1. The dry run lists every `ad` record set of a zone that an old flip left open, with
/// its data as the store has it, and writes nothing.
#[tokio::test]
async fn the_list_holds_every_open_record_and_writes_nothing() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    for (apex, open) in [(CORP, 8), (REVERSE, 3)] {
        let before = rows(&ground, apex).await;
        let at = ground.revision();
        let list = ground.open_names(apex, false).await;
        let mut expected = before.clone();
        expected.retain(|(rrset, _)| rrset.origin == Origin::Ad);
        let sets: Vec<(RrSet, Revision)> = list
            .sets
            .iter()
            .map(|set| (set.rrset.clone(), set.revision))
            .collect();
        assert_eq!(sets, expected, "{apex}");
        assert_eq!(numbers(&list), [open, 0, 0, 0], "{apex}");
        assert!(list.sets.iter().all(|set| set.owner.is_none()), "{apex}");
        assert_eq!(
            (list.zone, list.dry_run, list.revision),
            (ground.ids[apex], true, None)
        );
        assert!(!list.digest.is_empty(), "{apex}");
        assert_eq!(ground.revision(), at, "{apex}: nothing written");
        assert_eq!(rows(&ground, apex).await, before, "{apex}");
    }
}

/// Row S2. The write makes each listed set `manual` in one revision, its TTL and data kept,
/// its key and principal gone, and leaves every other row, the SOA too. Then no static name is
/// its namesake's, another computer's or a DHCP server's in `DnsUpdateProxy`, with another type
/// neither. A controller changes each, and a computer that claimed its name goes on.
#[tokio::test]
async fn the_write_makes_every_open_name_static() {
    let ground = Ground::left_open(transferred).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    // A released name keeps the one who wrote it last.
    let former = lab.computer("PC07$");
    assert_eq!(lab.register(&former, PC07, [192, 0, 2, 77]).await, 0);
    release_name(&lab, PC07).await;
    signed_with_a_key(&ground, CORP, PC07).await;
    for (apex, open) in [(CORP, 8), (REVERSE, 3)] {
        let before = rows(&ground, apex).await;
        let list = ground.open_names(apex, false).await;
        assert_eq!(numbers(&list), [open, 0, 0, 0], "{apex}");
        let write = approved(false, &list.digest);
        let written = ground.act(&cx(), apex, &write).await.expect("the write");
        assert_eq!(written.revision, Some(ground.revision()), "{apex}");
        let expected = ZoneMakeStaticReport {
            dry_run: false,
            revision: written.revision,
            ..list
        };
        assert_eq!(
            written, expected,
            "{apex}: what was listed is what is written"
        );
        let after = rows(&ground, apex).await;
        assert_eq!(after.len(), before.len(), "{apex}");
        for (old, new) in before.iter().zip(&after) {
            if old.0.origin == Origin::Ad {
                assert_eq!(new.0, as_static(&old.0, &new.0));
                assert_eq!(Some(new.1), written.revision, "{}: one write", old.0.name);
            } else {
                assert_eq!(new, old);
            }
        }
    }
    let other = lab.computer("PC02$");
    let proxy = lab.who("DHCP1$", 1_401, DNS_UPDATE_PROXY, "192.0.2.6");
    for target in ALL {
        let namesake = lab.computer(target.account);
        for who in [&namesake, &other, &proxy] {
            lab.refuses(who, target).await;
            if target.zone == CORP {
                let before = lab.held(CORP, target.owner).await;
                assert_eq!(lab.add_ipv6(who, target.owner).await, 5, "{}", target.owner);
                assert_eq!(lab.held(CORP, target.owner).await, before);
            }
        }
    }
    assert_eq!(lab.register(&former, PC07, [192, 0, 2, 77]).await, 5);
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 22]).await, 0);
    let controller = lab.who("DC1$", 1_000, 516, "192.0.2.5");
    for target in ALL {
        assert_eq!(lab.take(&controller, target).await, 0, "{}", target.owner);
    }
}

/// Row S3, a name with an owner: the open record beside the owner's becomes the owner's, who
/// then replaces its address and deletes the other in one update.
#[tokio::test]
async fn an_open_record_beside_an_owners_goes_to_the_owner() {
    let ground = Ground::left_open(transferred).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    ground
        .write(CORP, &[set(PC01, aaaa(0x21), Origin::Ad)])
        .await;
    let owner = lab.owner(CORP, PC01).await;
    let list = ground.open_names(CORP, false).await;
    assert_eq!(numbers(&list), [7, 1, 0, 0]);
    let given: Vec<_> = list
        .sets
        .iter()
        .filter_map(|set| Some((&set.rrset.name, set.rrset.rtype, set.owner.as_ref()?)))
        .collect();
    let principal = PrincipalName::parse("PC01$@CORP.EXAMPLE.TEST").expect("principal");
    assert_eq!(given, [(&name(PC01), Rtype::AAAA, &principal)]);
    ground.make_static(CORP, false).await;
    let held = lab.held(CORP, PC01).await;
    let origins: Vec<_> = held
        .iter()
        .map(|(rtype, origin, _)| (*rtype, *origin))
        .collect();
    assert_eq!(
        origins,
        [(Rtype::A, Origin::Dynamic), (Rtype::AAAA, Origin::Dynamic)]
    );
    assert_eq!(lab.owner(CORP, PC01).await, owner);
    let wire = name(PC01).to_wire();
    let mut records = Vec::new();
    push_record(&mut records, &wire, Rtype::A.0, CLASS_ANY, 0, &[]);
    push_record(&mut records, &wire, Rtype::AAAA.0, CLASS_ANY, 0, &[]);
    push_record(&mut records, &wire, 1, CLASS_IN, 1_200, &[192, 0, 2, 33]);
    assert_eq!(lab.send(&member, CORP, 3, &records).await, 0);
    assert_eq!(
        lab.held(CORP, PC01).await,
        [(Rtype::A, Origin::Dynamic, vec![vec![192, 0, 2, 33]])]
    );
}

/// Row S3, a name that is only held for its owner: an open record there becomes static, while
/// the hold runs and after its end, and no other computer takes it. The clock is the
/// request's.
#[tokio::test]
async fn an_open_record_at_a_held_name_becomes_static() {
    for ended in [false, true] {
        let ground = Ground::left_open(transferred).await;
        ground.policy(&closed_policy()).await;
        let held = "pc09.corp.example.test";
        assign(&ground, CORP, held, "PC09$", 1_109).await;
        let file = "$ORIGIN corp.example.test.\npc09 [AGE:3660412] 1200 A 192.0.2.29\n".to_owned();
        let report = ground.import(CORP, &file, true).await;
        assert_eq!(claimable(&report), [held], "ended: {ended}");
        let lab = ground.secure().await;
        let until = lab.owner(CORP, held).await.and_then(|row| row.hold_until);
        let mut cx = cx();
        assert!(until.is_some_and(|until| until > cx.now), "the hold runs");
        if ended {
            cx.now = until.expect("a hold");
        }
        let list = ZoneMakeStatic {
            dry_run: true,
            ..ZoneMakeStatic::default()
        };
        let list = ground.act(&cx, CORP, &list).await.expect("the list");
        assert_eq!(numbers(&list), [9, 0, 0, 0], "ended: {ended}");
        assert!(listed(&list).contains(&(name(held), Rtype::A)));
        let write = approved(false, &list.digest);
        ground.act(&cx, CORP, &write).await.expect("the write");
        let address = vec![vec![192, 0, 2, 29]];
        let kept = [(Rtype::A, Origin::Manual, address)];
        assert_eq!(lab.held(CORP, held).await, kept, "ended: {ended}");
        let other = lab.computer("PC02$");
        assert_eq!(lab.register(&other, held, [192, 0, 2, 66]).await, 5);
        assert_eq!(lab.held(CORP, held).await, kept, "ended: {ended}");
        // An update reads the real clock, so the hold runs for PC09$ in both rounds: it adds
        // another type and owns the name again, until a person releases it.
        let former = lab.who("PC09$", 1_109, 515, "192.0.2.29");
        assert_eq!(lab.register(&former, held, [192, 0, 2, 66]).await, 5);
        assert_eq!(lab.add_ipv6(&former, held).await, 0);
        let row = lab.owner(CORP, held).await.expect("the owner");
        assert_eq!((row.sid, row.hold_until), (Some(sid(1_109)), None));
        release_name(&lab, held).await;
        assert_eq!(lab.add_ipv6(&former, held).await, 5);
    }
}

/// Row S4. `dynamic` records at names without an owner: what a second flip in 0.0.13 left of a
/// claim, what an update without a signature wrote, a DHCP server's name, a locator name. The
/// act counts them and leaves them, and the finding is gone. With `dynamic` it closes the first
/// two; the name with a DHCID stays its DHCP server's, and a locator name is not counted.
#[tokio::test]
async fn dynamic_records_without_an_owner_are_closed_only_when_asked() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.listed_policy().await).await;
    let mut records = Vec::new();
    let wire = name(PC07).to_wire();
    push_record(&mut records, &wire, 1, CLASS_IN, 1_200, &[192, 0, 2, 77]);
    let lab = ground.serve().await;
    assert_eq!(lab.unsigned("192.0.2.5", CORP, 1, &records).await, 0);
    ground.write(CORP, &phone_02(Origin::Dynamic)).await;
    ground.write(CORP, &[locator()]).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    forget_owner(&ground, PC01).await;
    let dynamic = |rows: Vec<(RrSet, Revision)>| -> Vec<(RrSet, Revision)> {
        let rows = rows.into_iter();
        rows.filter(|(rrset, _)| rrset.origin == Origin::Dynamic)
            .collect()
    };
    let before = dynamic(rows(&ground, CORP).await);
    assert_eq!(before.len(), 5);

    let list = ground.open_names(CORP, false).await;
    assert_eq!(numbers(&list), [7, 0, 4, 0]);
    assert_eq!(ground.found(CORP).await, 7);
    let written = ground.make_static(CORP, false).await;
    assert_eq!(numbers(&written), [7, 0, 4, 0]);
    assert_eq!(dynamic(rows(&ground, CORP).await), before);
    assert_eq!(ground.found(CORP).await, 0);

    let list = ground.open_names(CORP, true).await;
    assert_eq!(numbers(&list), [2, 0, 2, 0]);
    let two = [(name(PC01), Rtype::A), (name(PC07), Rtype::A)];
    assert_eq!(listed(&list), two);
    let written = ground.make_static(CORP, true).await;
    assert_eq!(numbers(&written), [2, 0, 2, 0]);
    let (closed, stayed): (Vec<_>, Vec<_>) = before
        .into_iter()
        .partition(|(rrset, _)| two.contains(&(rrset.name.clone(), rrset.rtype)));
    let after = rows(&ground, CORP).await;
    for (old, _) in &closed {
        let new = after.iter().find(|(new, _)| new.key() == old.key());
        let (new, _) = new.expect("the row");
        assert_eq!(*new, as_static(old, new));
    }
    assert_eq!(dynamic(after), stayed);
    let other = lab.computer("PC02$");
    for owner in [PC01, PC07] {
        assert_eq!(lab.register(&other, owner, [192, 0, 2, 66]).await, 5);
    }
}

/// Row S5. The records that a person, IPAM, Tenko's DHCP or a transfer wrote, also beside an
/// open one, and the owners of names with and without records, are after both forms of the act
/// the rows they were.
#[tokio::test]
async fn the_act_changes_no_record_of_another_writer_and_no_owner() {
    let ground = Ground::left_open(transferred).await;
    for (owner, last, origin) in [
        ("byhand.corp.example.test", 41, Origin::Manual),
        ("host.corp.example.test", 42, Origin::Ipam),
        ("lease.corp.example.test", 43, Origin::Dhcp),
    ] {
        let both = [
            set(owner, a(last), origin),
            set(owner, aaaa(u16::from(last)), Origin::Ad),
        ];
        ground.write(CORP, &both).await;
    }
    beside_a_frozen_name(&ground).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    assign(&ground, CORP, "pc09.corp.example.test", "PC09$", 1_109).await;
    let mut before = rows(&ground, CORP).await;
    before.retain(|(rrset, _)| rrset.origin != Origin::Ad);
    let owned = owners(&ground).await;
    assert_eq!(owned.len(), 2);
    let written = ground.make_static(CORP, false).await;
    assert_eq!(numbers(&written), [11, 0, 0, 0]);
    let written = ground.make_static(CORP, true).await;
    assert_eq!(numbers(&written), [0; 4]);
    let mut after = rows(&ground, CORP).await;
    after.retain(|(new, _)| before.iter().any(|(old, _)| old.key() == new.key()));
    assert_eq!(after, before);
    assert_eq!(owners(&ground).await, owned);
}

/// An open AAAA beside the frozen address of `phone-01`. No writer but a transfer changes a
/// frozen name, so the row goes straight into the store.
async fn beside_a_frozen_name(ground: &Ground) {
    let frozen = name("phone-01.corp.example.test");
    let held = rows(ground, CORP).await;
    let phone = held
        .into_iter()
        .map(|(rrset, _)| rrset)
        .find(|rrset| rrset.name == frozen && rrset.rtype == Rtype::A)
        .expect("the frozen address");
    assert_eq!(phone.origin, Origin::Transfer);
    let open = RrSet {
        rtype: Rtype::AAAA,
        rdata: vec![Rdata::from_data(&aaaa(0x110)[0])],
        origin: Origin::Ad,
        ..phone
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch
        .put_typed(&RRSETS, &open.key(), &open)
        .expect("encode");
    ground.store.propose(batch).await.expect("the open record");
}

/// Every owner row of the forward zone with its revision.
async fn owners(ground: &Ground) -> Vec<(NameOwnerKey, NameOwner, Revision)> {
    let view = ground.zones.view(None).await.expect("view");
    let range = KeyRange::prefix(tenko_core::codec::key::encode_key(&ground.ids[CORP]));
    view.scan_typed(&NAME_OWNERS, range, usize::MAX, false)
        .expect("scan")
}

/// Row S6. A zone without Kerberos settings: its open names become static too, and a listed
/// address still changes them. Such a zone keeps no owners, so `dynamic` is refused, for the
/// list and for the write. When it takes secure updates later, no static name is its
/// namesake's.
#[tokio::test]
async fn a_zone_without_kerberos_settings_is_closed_before_it_has_them() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.listed_policy().await).await;
    ground.write(CORP, &phone_02(Origin::Dynamic)).await;
    let others = [
        locator(),
        set(PC07, a(77), Origin::Dynamic),
        set("pc08.corp.example.test", a(78), Origin::Dynamic),
    ];
    ground.write(CORP, &others).await;
    let list = ground.open_names(CORP, false).await;
    assert_eq!(numbers(&list), [8, 0, 4, 0]);
    let at = ground.revision();
    for make in [
        ZoneMakeStatic {
            dry_run: true,
            dynamic: true,
            approve: None,
        },
        approved(true, &list.digest),
    ] {
        let refused = ground.act(&cx(), CORP, &make).await;
        let refused = refused.expect_err("a zone that keeps no owners");
        assert!(refused.is(codes::OWNER_OFF), "{refused:?}");
        assert_eq!(refused.coded().status, 409);
    }
    assert_eq!(ground.revision(), at, "nothing written");
    for (apex, counts) in [(CORP, [8, 0, 4, 0]), (REVERSE, [3, 0, 0, 0])] {
        assert_eq!(numbers(&ground.make_static(apex, false).await), counts);
        let left = rows(&ground, apex).await;
        assert!(left.iter().all(|(rrset, _)| rrset.origin != Origin::Ad));
    }
    let lab = ground.serve().await;
    let wire = name(PC01).to_wire();
    let mut records = Vec::new();
    push_record(&mut records, &wire, 1, CLASS_ANY, 0, &[]);
    push_record(&mut records, &wire, 1, CLASS_IN, 1_200, &[192, 0, 2, 33]);
    assert_eq!(lab.unsigned("192.0.2.66", CORP, 2, &records).await, 5);
    assert_eq!(lab.unsigned("192.0.2.5", CORP, 2, &records).await, 0);
    let lab = ground.secure().await;
    for target in ALL {
        lab.refuses(&lab.computer(target.account), target).await;
    }
}

/// Row S7, its last sentence: a computer that the list of a Windows import approved, and that
/// has not registered yet, is refused after the act.
#[tokio::test]
async fn the_act_refuses_the_computers_that_an_import_approved() {
    let (ground, _) = Ground::imported().await;
    let lab = ground.secure().await;
    for apex in [CORP, REVERSE] {
        assert_eq!(
            numbers(&ground.make_static(apex, false).await),
            [1, 0, 0, 0],
            "{apex}"
        );
    }
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 5);
    assert_eq!(lab.point(&member, PC01_PTR, PC01).await, 5);
}

/// The act covers every scope of the zone in its one write.
#[tokio::test]
async fn the_act_covers_every_scope_of_the_zone() {
    let ground = Ground::left_open(transferred).await;
    let inside = scope_inside(&ground).await;
    let open = Change {
        scope: inside.clone(),
        ..set(FILES, a(81), Origin::Ad)
    };
    ground.write(CORP, &[open]).await;
    let written = ground.make_static(CORP, false).await;
    assert_eq!(numbers(&written), [9, 0, 0, 0]);
    let sets = written.sets.iter();
    let files: Vec<&ScopeName> = sets
        .filter(|set| set.rrset.name == name(FILES))
        .map(|set| &set.rrset.scope)
        .collect();
    assert_eq!(files, [&ScopeName::DEFAULT, &inside]);
    for (rrset, revision) in rows(&ground, CORP).await {
        assert_ne!(rrset.origin, Origin::Ad, "{} {:?}", rrset.name, rrset.scope);
        if rrset.name == name(FILES) {
            assert_eq!(Some(revision), written.revision, "{:?}", rrset.scope);
        }
    }
}

/// `write` is refused because the list is another one now: the refusal carries the digest of
/// the list as it is, and nothing is written.
async fn refused_as_changed(ground: &Ground, apex: &str, write: &ZoneMakeStatic, why: &str) {
    let now = ground.open_names(apex, write.dynamic).await.digest;
    assert_ne!(write.approve.as_ref(), Some(&now), "{why}: another digest");
    let at = ground.revision();
    let refused = ground.act(&cx(), apex, write).await.expect_err(why);
    assert!(
        refused.is("dns.zone.make_static.changed"),
        "{why}: {refused:?}"
    );
    let coded = refused.coded();
    assert_eq!(coded.status, 409, "{why}");
    assert_eq!(coded.params.get("digest"), Some(&now), "{why}");
    assert_eq!(ground.revision(), at, "{why}: nothing written");
}

/// The change that deletes the records of one type at a name.
fn delete(owner: &str, rtype: Rtype) -> Change {
    Change {
        op: Op::Delete,
        rtype,
        ttl: None,
        records: Vec::new(),
        ..set(owner, a(80), Origin::Manual)
    }
}

/// A scope of the forward zone besides `default`.
async fn scope_inside(ground: &Ground) -> ScopeName {
    let inside = ScopeName::new("inside").expect("scope");
    let scopes = ZoneChange {
        scopes: Some(vec![
            ZoneScope::default_scope(),
            ZoneScope {
                name: inside.clone(),
                ..ZoneScope::default_scope()
            },
        ]),
        ..ZoneChange::default()
    };
    ground
        .zones
        .update(&cx(), ground.ids[CORP], scopes, None)
        .await
        .expect("the scope");
    inside
}

/// Row S8. Without the digest of a list the write is refused, and nothing is written.
#[tokio::test]
async fn the_write_needs_an_approval() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    let at = ground.revision();
    let refused = ground
        .act(&cx(), CORP, &ZoneMakeStatic::default())
        .await
        .expect_err("no approval");
    assert!(refused.is(codes::ZONE_INVALID), "{refused:?}");
    assert_eq!(refused.coded().status, 400);
    assert_eq!(refused.coded().params["field"], "approve", "{refused:?}");
    assert_eq!(ground.revision(), at, "nothing written");
}

/// Row S8. The write closes the approved list and no other one. Another TTL, other data,
/// another type at a listed name, a set that is gone, the same data at another name, of another
/// type or in another scope, another outcome, the other form, another zone, a list that is
/// empty by now: each is another list, and the write is refused.
#[tokio::test]
async fn the_write_closes_only_the_list_that_was_approved() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    let inside = scope_inside(&ground).await;
    let other = "intranet2.corp.example.test";
    let alias = || RecordData::Cname {
        target: name(FILES),
    };
    let points = || RecordData::Ptr {
        target: name(FILES),
    };
    // Every set below has the same TTL but for the one whose TTL changes.
    let same_ttl = [
        set(FILES, a(80), Origin::Ad),
        set(ALIAS.owner, vec![alias()], Origin::Ad),
        set(PC01, a(21), Origin::Ad),
    ];
    ground.write(CORP, &same_ttl).await;
    let mut digest = ground.open_names(CORP, false).await.digest;
    assert_eq!(
        ground.open_names(CORP, false).await.digest,
        digest,
        "the same list has the same digest"
    );
    let ttl = Some(1_300);
    let cases = [
        (
            "another TTL",
            vec![Change {
                ttl,
                ..set(FILES, a(80), Origin::Ad)
            }],
        ),
        (
            "other data",
            vec![Change {
                ttl,
                ..set(FILES, a(81), Origin::Ad)
            }],
        ),
        (
            "another type at a listed name",
            vec![set(FILES, aaaa(0x80), Origin::Ad)],
        ),
        ("a set that is gone", vec![delete(FILES, Rtype::AAAA)]),
        (
            "the same data at another name",
            vec![
                delete(ALIAS.owner, Rtype::CNAME),
                set(other, vec![alias()], Origin::Ad),
            ],
        ),
        (
            "the same data of another type",
            vec![
                delete(other, Rtype::CNAME),
                set(other, vec![points()], Origin::Ad),
            ],
        ),
        (
            "the same data in another scope",
            vec![
                delete(PC01, Rtype::A),
                Change {
                    scope: inside,
                    ..set(PC01, a(21), Origin::Ad)
                },
            ],
        ),
    ];
    for (why, changes) in cases {
        ground.write(CORP, &changes).await;
        refused_as_changed(&ground, CORP, &approved(false, &digest), why).await;
        digest = ground.open_names(CORP, false).await.digest;
    }
    assign(&ground, CORP, MX_TARGET.owner, "MAIL$", 1_125).await;
    let why = "a name that has an owner now";
    refused_as_changed(&ground, CORP, &approved(false, &digest), why).await;
    let digest = ground.open_names(CORP, false).await.digest;
    refused_as_changed(&ground, CORP, &approved(true, &digest), "the other form").await;
    refused_as_changed(&ground, REVERSE, &approved(false, &digest), "another zone").await;

    for apex in [CORP, REVERSE] {
        ground.make_static(apex, false).await;
    }
    let why = "nothing is left to close";
    refused_as_changed(&ground, CORP, &approved(false, &digest), why).await;
    assert_ne!(
        ground.open_names(CORP, false).await.digest,
        ground.open_names(REVERSE, false).await.digest,
        "two empty lists of two zones"
    );
}

/// Opens `sets` beside the eight names of the fixture and closes the zone, one write after the
/// other: each takes the first sets in name order, within the bounds of one write, says how
/// many more there are, and the finding counts those until none is left.
async fn closes_in_rounds(sets: &[Change]) -> usize {
    const SETS: usize = 20_000;
    const RECORDS: usize = 50_000;
    const BYTES: usize = 8 << 20;
    let ground = Ground::left_open(transferred).await;
    for chunk in sets.chunks(100) {
        ground.write(CORP, chunk).await;
    }
    let all: Vec<RrSet> = rrsets(&ground.zones, ground.ids[CORP])
        .await
        .into_iter()
        .filter(|rrset| rrset.origin == Origin::Ad)
        .collect();
    assert_eq!(all.len(), sets.len() + 8);
    let mut open = &all[..];
    let mut rounds = 0;
    while !open.is_empty() {
        let list = ground.open_names(CORP, false).await;
        let (now, later) = open.split_at(list.sets.len());
        assert!(!now.is_empty(), "a write closes something");
        assert!(
            list.sets.iter().map(|set| &set.rrset).eq(now),
            "the first in name order"
        );
        let count = |sets: usize| u32::try_from(sets).expect("a count");
        assert_eq!(numbers(&list), [count(now.len()), 0, 0, count(later.len())]);
        let data = || now.iter().flat_map(|rrset| &rrset.rdata);
        let bytes: usize = data().map(|data| data.as_bytes().len()).sum();
        assert!(now.len() <= SETS, "{} sets", now.len());
        assert!(data().count() <= RECORDS, "{} records", data().count());
        assert!(bytes <= BYTES, "{bytes} octets");
        assert_eq!(ground.found(CORP).await, open.len());
        let write = approved(false, &list.digest);
        let written = ground.act(&cx(), CORP, &write).await.expect("the write");
        assert_eq!(numbers(&written), numbers(&list));
        open = later;
        assert_eq!(ground.found(CORP).await, open.len());
        rounds += 1;
        assert!(rounds < 20, "a write closes much");
    }
    rounds
}

/// Row S9, the bound of the sets.
#[tokio::test]
async fn more_open_sets_than_one_write_takes_are_closed_in_rounds() {
    let sets: Vec<Change> = (0..20_010)
        .map(|host| set(&format!("h{host:05}.{CORP}"), a(1), Origin::Ad))
        .collect();
    assert!(closes_in_rounds(&sets).await >= 2);
}

/// Row S9, the bound of the records: 600 names with 100 addresses each.
#[tokio::test]
async fn more_open_records_than_one_write_takes_are_closed_in_rounds() {
    let sets: Vec<Change> = (0..600)
        .map(|host| {
            let addresses = (1..=100).flat_map(a).collect();
            set(&format!("h{host:05}.{CORP}"), addresses, Origin::Ad)
        })
        .collect();
    assert!(closes_in_rounds(&sets).await >= 2);
}

/// Row S9, the bound of the bytes: 300 names with 32,000 octets of text each.
#[tokio::test]
async fn more_open_data_than_one_write_takes_is_closed_in_rounds() {
    let sets: Vec<Change> = (0..300)
        .map(|host| {
            let texts = (0..16).map(|text| {
                let wire: Vec<u8> = std::iter::repeat_n(250, 8)
                    .flat_map(|len: u8| [vec![len], vec![b'a' + text; 250]].concat())
                    .collect();
                RecordData::from_wire(Rtype::TXT, &wire).expect("text")
            });
            set(&format!("h{host:05}.{CORP}"), texts.collect(), Origin::Ad)
        })
        .collect();
    assert!(closes_in_rounds(&sets).await >= 2);
}

/// Row S12. The write is audited once, with the zone, the form, the digest, its five counts
/// and the first hundred names with their types; the dry run is not.
#[tokio::test]
async fn the_act_is_audited_with_its_counts_and_its_first_hundred_names() {
    let ground = Ground::left_open(transferred).await;
    let mut sets: Vec<Change> = (0..110)
        .map(|host| set(&format!("h{host:05}.{CORP}"), a(1), Origin::Ad))
        .collect();
    sets.push(set(PC07, a(77), Origin::Dynamic));
    ground.write(CORP, &sets).await;
    let lab = ground.secure().await;
    let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
    ground
        .write(CORP, &[set(PC01, aaaa(0x21), Origin::Ad)])
        .await;
    ground.open_names(CORP, false).await;
    assert_eq!(ground.audited().await, [], "a dry run");
    let written = ground.make_static(CORP, false).await;
    assert_eq!(numbers(&written), [117, 1, 1, 0]);
    let audited = ground.audited().await;
    assert_eq!(audited.len(), 1);
    let context = &audited[0];
    for (key, value) in [
        ("name", CORP.to_owned()),
        ("dynamic", "false".to_owned()),
        ("digest", written.digest.clone()),
        ("rrsets", "117".to_owned()),
        ("to_owner", "1".to_owned()),
        ("imported", written.imported.to_string()),
        ("left", "1".to_owned()),
        ("more", "0".to_owned()),
        ("unlisted", "18".to_owned()),
    ] {
        assert_eq!(context.get(key), Some(&value), "{key}");
    }
    let names: Vec<&str> = context["names"].split(',').map(str::trim).collect();
    let expected: Vec<String> = listed(&written)
        .iter()
        .take(100)
        .map(|(name, rtype)| format!("{name}/{rtype}"))
        .collect();
    assert_eq!(names, expected);
}

/// What a person does about a taken name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repair {
    /// Writes the right record over what stands there.
    Write,
    /// Releases the name from its owner.
    Release,
    /// Makes the zone's open names static, from a fresh list.
    Close,
}

/// Every set at `files` but the right record was in a list that a person approved, or the name
/// has an owner, or the finding counts the set: nothing stands there that nobody can see.
async fn accounted_for(lab: &Lab, ground: &Ground, seen: &[(Rtype, Vec<Vec<u8>>)], when: &str) {
    let open = rrsets(&ground.zones, ground.ids[CORP]).await;
    let open = open.iter().filter(|rrset| rrset.origin == Origin::Ad);
    let counted = ground.found(CORP).await == open.count();
    let owned = lab.owner(CORP, FILES).await.is_some();
    for (rtype, origin, data) in lab.held(CORP, FILES).await {
        let right = rtype == Rtype::A && data == [[192, 0, 2, 80]];
        let shown = origin == Origin::Ad && counted;
        let approved = seen.contains(&(rtype, data.clone()));
        assert!(
            right || approved || owned || shown,
            "{when}: {rtype} {origin:?} {data:?} stands unseen"
        );
    }
}

/// Row T1. `FILES$` took `files` before the upgrade. A person writes the right record, releases
/// the name and closes the zone, in each of the six orders, while `FILES$` tries again after
/// every step. After each step what stands there can be seen. Once the right record is written,
/// the owner released and the rest deleted, the name holds the right data only.
#[tokio::test]
async fn a_taken_name_comes_back_in_every_order_of_the_acts() {
    use Repair::{Close, Release, Write};
    for order in [
        [Write, Release, Close],
        [Write, Close, Release],
        [Release, Write, Close],
        [Release, Close, Write],
        [Close, Write, Release],
        [Close, Release, Write],
    ] {
        let ground = Ground::left_open(transferred).await;
        let lab = ground.secure().await;
        let taker = lab.computer("FILES$");
        assert_eq!(lab.take(&taker, &ADDRESS).await, 0);
        let mut seen = Vec::new();
        for step in order {
            match step {
                Write => write_back(&lab).await,
                Release => release(&lab).await,
                Close => {
                    let written = ground.make_static(CORP, false).await;
                    assert_ne!(numbers(&written), [0; 4], "{order:?}: something was open");
                    for set in written.sets {
                        if set.rrset.name == name(FILES) {
                            let data = set.rrset.rdata.iter();
                            let data = data.map(|data| data.as_bytes().to_vec()).collect();
                            seen.push((set.rrset.rtype, data));
                        }
                    }
                }
            }
            let when = format!("{order:?} after {step:?}");
            accounted_for(&lab, &ground, &seen, &when).await;
            lab.take(&taker, &ADDRESS).await;
            accounted_for(&lab, &ground, &seen, &format!("{when}, taken")).await;
            lab.add_ipv6(&taker, FILES).await;
            accounted_for(&lab, &ground, &seen, &format!("{when}, added to")).await;
        }
        write_back(&lab).await;
        if lab.owner(CORP, FILES).await.is_some() {
            release(&lab).await;
        }
        for (rtype, ..) in lab.held(CORP, FILES).await {
            if rtype != Rtype::A {
                ground.write(CORP, &[delete(FILES, rtype)]).await;
            }
        }
        let right = [(Rtype::A, Origin::Manual, vec![vec![192, 0, 2, 80]])];
        assert_eq!(lab.held(CORP, FILES).await, right, "{order:?}");
        assert_eq!(lab.owner(CORP, FILES).await, None, "{order:?}");
        assert_eq!(ground.found(CORP).await, 0, "{order:?}");
        assert_eq!(lab.take(&taker, &ADDRESS).await, 5, "{order:?}");
        assert_eq!(lab.add_ipv6(&taker, FILES).await, 5, "{order:?}");
        assert_eq!(lab.held(CORP, FILES).await, right, "{order:?}");
    }
}

// ----- a write that lands between an update's decision and its batch ------------------------

/// A store that lets another write in just before the first batch it is handed: what the
/// batch was planned on is old by then.
struct Between {
    inner: Arc<MemStore>,
    first: Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
}

#[async_trait::async_trait]
impl Store for Between {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let first = self.first.lock().expect("the other write").take();
        if let Some(first) = first {
            first.await;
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

impl Ground {
    /// The update path, with `other` written after the first update was decided and before
    /// its batch reaches the store.
    async fn overtaken_by(&self, other: impl Future<Output = ()> + Send + 'static) -> Lab {
        let store = Between {
            inner: Arc::clone(&self.store),
            first: Mutex::new(Some(Box::pin(other))),
        };
        let zones = ZoneService::with_direct_jobs(Arc::new(store), None, ZoneConfig::default());
        let behind = Self {
            zones,
            ..self.clone()
        };
        behind.serve().await
    }

    /// The act on the forward zone with the list that stands now, to be written later.
    async fn act_later(
        &self,
        dynamic: bool,
        closes: [u32; 4],
    ) -> impl Future<Output = ()> + Send + 'static {
        let list = self.open_names(CORP, dynamic).await;
        assert_eq!(numbers(&list), closes);
        let ground = self.clone();
        async move {
            let write = approved(dynamic, &list.digest);
            let written = ground.act(&cx(), CORP, &write).await.expect("the write");
            assert_eq!(
                numbers(&written),
                closes,
                "the act answers as without an update"
            );
        }
    }
}

/// `FILES$` adds an address to `files`, which stands open, and the act closes the zone
/// between the decision and the batch. The act moves no serial, so nothing but the record set
/// that the decision read tells the update that it is old. It is decided again and refused.
#[tokio::test]
async fn an_update_that_the_act_overtakes_is_decided_again() {
    let ground = Ground::left_open(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    let act = ground.act_later(false, [8, 0, 0, 0]).await;
    let lab = ground.overtaken_by(act).await;
    let answer = lab.add_ipv6(&lab.computer("FILES$"), FILES).await;
    let right = [(Rtype::A, Origin::Manual, vec![vec![192, 0, 2, 80]])];
    assert_eq!(
        (
            answer,
            lab.held(CORP, FILES).await,
            lab.owner(CORP, FILES).await
        ),
        (5, right.to_vec(), None)
    );
    assert_eq!(ground.found(CORP).await, 0);
}

/// The same at a `dynamic` record without an owner, which the act closes when it is asked to:
/// any computer account may add to that name until then.
#[tokio::test]
async fn an_update_at_an_unowned_name_that_the_act_overtakes_is_decided_again() {
    let ground = Ground::flipped(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    ground
        .write(CORP, &[set(PC07, a(77), Origin::Dynamic)])
        .await;
    let act = ground.act_later(true, [1, 0, 0, 0]).await;
    let lab = ground.overtaken_by(act).await;
    let answer = lab.add_ipv6(&lab.computer("PC02$"), PC07).await;
    let right = [(Rtype::A, Origin::Manual, vec![vec![192, 0, 2, 77]])];
    assert_eq!(
        (
            answer,
            lab.held(CORP, PC07).await,
            lab.owner(CORP, PC07).await
        ),
        (5, right.to_vec(), None)
    );
}

/// An owner's update that the act overtakes is decided again to the same answer: the open
/// record beside his is his by then.
#[tokio::test]
async fn an_owners_update_that_the_act_overtakes_is_written() {
    let ground = Ground::left_open(transferred).await;
    let member = {
        let lab = ground.secure().await;
        let member = lab.who("PC01$", 1_101, 515, "192.0.2.21");
        assert_eq!(lab.register(&member, PC01, [192, 0, 2, 21]).await, 0);
        lab.owner(CORP, PC01).await
    };
    let text = vec![RecordData::from_wire(Rtype::TXT, b"\x04desk").expect("text")];
    ground.write(CORP, &[set(PC01, text, Origin::Ad)]).await;
    let act = ground.act_later(false, [7, 1, 0, 0]).await;
    let lab = ground.overtaken_by(act).await;
    let again = lab.who("PC01$", 1_101, 515, "192.0.2.21");
    assert_eq!(lab.add_ipv6(&again, PC01).await, 0);
    let held = lab.held(CORP, PC01).await;
    let held: Vec<_> = held
        .iter()
        .map(|(rtype, origin, _)| (*rtype, *origin))
        .collect();
    assert_eq!(
        held,
        [Rtype::A, Rtype::TXT, Rtype::AAAA].map(|rtype| (rtype, Origin::Dynamic))
    );
    assert_eq!(lab.owner(CORP, PC01).await, member);
}

/// A person changes the zone's update settings between the decision and the batch: the
/// update is decided again by the settings that stand when it is written.
#[tokio::test]
async fn an_update_that_the_zones_settings_overtake_is_decided_again() {
    type Turn = fn(&mut UpdatePolicy);
    let open: Turn = |_| {};
    let without_owners: Turn = |update| {
        update.kerberos.as_mut().expect("settings").ownership = Ownership::None;
    };
    let cases: [(&str, Turn, Turn, &str); 3] = [
        (
            "no access list",
            open,
            |update| update.allowed.clear(),
            PC07,
        ),
        (
            "a protected label",
            open,
            |update| update.protected_labels = vec!["pc07".to_owned()],
            PC07,
        ),
        ("the ownership rules", without_owners, open, FILES),
    ];
    for (what, before, after, owner) in cases {
        let ground = Ground::flipped(transferred).await;
        let policy = ground.secure_policy().await;
        let [first, then] = [before, after].map(|turn| {
            let mut update = policy.clone();
            turn(&mut update);
            update
        });
        ground.policy(&first).await;
        let rows_before = rows(&ground, CORP).await;
        let person = ground.clone();
        let lab = ground
            .overtaken_by(async move { person.policy(&then).await })
            .await;
        assert_eq!(
            lab.add_ipv6(&lab.computer("PC02$"), owner).await,
            5,
            "{what}"
        );
        assert_eq!(rows(&ground, CORP).await, rows_before, "{what}");
        assert_eq!(lab.owner(CORP, owner).await, None, "{what}");
    }
}

/// A person writes a record at the name between the decision and the batch. That write moves
/// the serial, so the condition that nothing stands there is tested again.
#[tokio::test]
async fn an_update_that_a_persons_record_overtakes_tests_its_condition_again() {
    let ground = Ground::flipped(transferred).await;
    ground.policy(&ground.secure_policy().await).await;
    let person = ground.clone();
    let lab = ground
        .overtaken_by(async move {
            person
                .write(CORP, &[set(PC07, a(77), Origin::Manual)])
                .await;
        })
        .await;
    let owner = name(PC07).to_wire();
    let (mut free, mut update, mut message) = (Vec::new(), Vec::new(), Vec::new());
    push_record(&mut free, &owner, TYPE_ANY, CLASS_NONE, 0, &[]);
    push_record(&mut update, &owner, 16, CLASS_IN, 60, b"\x04desk");
    let zone = name(CORP).to_wire();
    write_request(&mut message, 0x2136, &zone, (1, &free), (1, &update));
    let answer = lab.signed(&lab.computer("PC07$"), message).await;
    let right = [(Rtype::A, Origin::Manual, vec![vec![192, 0, 2, 77]])];
    assert_eq!(
        (answer, lab.held(CORP, PC07).await),
        (6, right.to_vec()),
        "YXDOMAIN, and the person's record alone"
    );
}
