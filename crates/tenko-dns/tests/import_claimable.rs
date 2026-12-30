//! DNS-28, MIG-07: what an operator approves of a Windows zone file is what becomes
//! claimable. Each property with a test that fails without it: an import without an
//! approval makes nothing claimable; an approval of another file, or of a store that changed
//! since the preview, is refused; a name on the never-claimable list stays static whatever
//! the file says; the operator's rule narrows the set; the audit record names what was made
//! claimable; and a file of 100,000 aged records stays within the bounds (time and the peak
//! of the bytes held are printed with `--nocapture`).

use std::{
    alloc::System,
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use tenko_core::{
    RequestCtx, SystemComponent,
    audit::AuditRecord,
    dns::{
        DnsName, Origin, PrimaryServer, RecordData, RrSet, RrSetKey, Rtype, ScopeName,
        SecondarySource, SerialPolicy, SoaDefaults, TextBytes, UpdatePolicy, Zone, ZoneFlip,
        ZoneKind, ZoneScope, tables::RRSETS,
    },
};
use tenko_dns::zone::{
    NewZone, ZoneChange, ZoneConfig, ZoneError, ZoneService,
    import::{ClaimRequest, ClaimRule, HeldReason, ImportReport, ImportRequest, claim, report_of},
    records::{Change, Op},
    zonefile::Dialect,
};
use tenko_store::{KeyRange, MemStore, ReadViewExt as _, Store, WriteBatch};
use tenko_vault::MemVault;

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const APEX: &str = "corp.example.test";
const REVERSE: &str = "2.0.192.in-addr.arpa";
/// The DHCID record type (RFC 4701), by which a DHCP server holds a name.
const DHCID: Rtype = Rtype(49);

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn new_zone(apex: &str, update: UpdatePolicy) -> NewZone {
    NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(
            name(&format!("ns1.{APEX}")),
            name(&format!("hostmaster.{APEX}")),
        ),
        name_servers: vec![name(&format!("ns1.{APEX}"))],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update,
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    }
}

struct Lab {
    store: Arc<MemStore>,
    zones: Arc<ZoneService>,
}

fn lab() -> Lab {
    let store = Arc::new(MemStore::default());
    let vault = Arc::new(MemVault::with_store(Arc::clone(&store)));
    let zones = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        Some(vault as Arc<dyn tenko_vault::Vault>),
        ZoneConfig::default(),
    );
    Lab { store, zones }
}

impl Lab {
    async fn zone(&self, apex: &str) -> Zone {
        self.zone_with(apex, UpdatePolicy::default()).await
    }

    async fn zone_with(&self, apex: &str, update: UpdatePolicy) -> Zone {
        let created = self.zones.create(&cx(), new_zone(apex, update)).await;
        created.expect("create").zone
    }

    async fn preview(&self, zone: &Zone, text: &str, claim: ClaimRequest) -> ImportReport {
        self.zones
            .preview_import(&cx(), &request(zone, text, claim))
            .await
            .expect("preview")
    }

    async fn import(
        &self,
        zone: &Zone,
        text: &str,
        claim: ClaimRequest,
    ) -> Result<ImportReport, ZoneError> {
        let (job, _) = self
            .zones
            .start_import(&cx(), request(zone, text, claim))
            .await?;
        let direct = self.zones.direct_jobs().expect("direct jobs");
        Ok(report_of(&direct.job(job).expect("job")).expect("report"))
    }

    async fn stored(&self, zone: &Zone, owner: &str, rtype: Rtype) -> Option<RrSet> {
        let view = self.zones.view(None).await.expect("view");
        view.get_typed(
            &RRSETS,
            &RrSetKey {
                zone: zone.id,
                scope: ScopeName::DEFAULT,
                name: name(owner),
                rtype,
            },
        )
        .expect("read")
        .map(|(rrset, _)| rrset)
    }

    async fn origin(&self, zone: &Zone, owner: &str, rtype: Rtype) -> Option<Origin> {
        let rrset = self.stored(zone, owner, rtype).await;
        rrset.map(|rrset| rrset.origin)
    }

    async fn write(&self, zone: &Zone, owner: &str, data: RecordData, origin: Origin) {
        let rtype = match &data {
            RecordData::A { .. } => Rtype::A,
            RecordData::Aaaa { .. } => Rtype::AAAA,
            _ => Rtype::TXT,
        };
        self.zones
            .change_records(
                &cx(),
                zone.id,
                &[Change {
                    op: Op::Set,
                    scope: ScopeName::DEFAULT,
                    name: name(owner),
                    rtype,
                    ttl: Some(600),
                    records: vec![data],
                    take_over: false,
                    origin,
                }],
                false,
            )
            .await
            .expect("write");
    }

    /// The export of the default scope without its SOA line, whose serial moves.
    async fn export(&self, zone: &Zone) -> String {
        let cx = cx();
        let file = self.zones.export(&cx, zone.id, &ScopeName::DEFAULT);
        let text = file.await.expect("export").text;
        let lines = text.lines().filter(|line| !line.contains(" IN SOA "));
        lines.flat_map(|line| [line, "\n"]).collect()
    }

    async fn audit(&self) -> Vec<AuditRecord> {
        let view = self.zones.view(None).await.expect("view");
        view.scan_typed(
            &tenko_store::tables::AUDIT,
            KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .map(|(_, record, _)| record)
        .collect()
    }
}

fn request(zone: &Zone, text: &str, claim: ClaimRequest) -> ImportRequest {
    ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text: text.to_owned(),
        replace: false,
        dialect: Dialect::Windows,
        claim,
    }
}

/// The approval of a preview, with the rule it was made with.
fn approve(preview: &ImportReport, rule: ClaimRule) -> ClaimRequest {
    ClaimRequest {
        rule,
        approval: Some(
            preview
                .claimable_digest
                .as_deref()
                .expect("a digest")
                .parse()
                .expect("the digest reads"),
        ),
        ..ClaimRequest::default()
    }
}

fn listed(report: &ImportReport) -> Vec<String> {
    report
        .claimable_names
        .iter()
        .map(|entry| format!("{}/{}", entry.name, entry.rtype))
        .collect()
}

fn held(report: &ImportReport) -> BTreeMap<String, HeldReason> {
    report
        .held_back_names
        .iter()
        .map(|entry| (format!("{}/{}", entry.name, entry.rtype), entry.reason))
        .collect()
}

const TWO_HOSTS: &str = "\
$ORIGIN corp.example.test.
ws01    [AGE:3660412]   1200    A       192.0.2.21
ws02    [AGE:3660412]   1200    AAAA    2001:db8::22
srv01                   1200    A       192.0.2.30
";

/// An import that carries no approval makes nothing claimable: every candidate comes in
/// static and is reported as not approved, though the preview listed it.
#[tokio::test]
async fn an_import_without_an_approval_makes_nothing_claimable() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let preview = lab.preview(&zone, TWO_HOSTS, ClaimRequest::default()).await;
    assert_eq!(preview.claimable, 2);
    assert_eq!(
        listed(&preview),
        ["ws01.corp.example.test/A", "ws02.corp.example.test/AAAA"]
    );
    let report = lab
        .import(&zone, TWO_HOSTS, ClaimRequest::default())
        .await
        .expect("import");
    assert_eq!(report.claimable, 0);
    assert_eq!(report.claimable_digest, None);
    assert_eq!(report.held_back, 2);
    assert!(
        held(&report)
            .values()
            .all(|reason| *reason == HeldReason::NotApproved)
    );
    for (owner, rtype) in [
        ("ws01.corp.example.test", Rtype::A),
        ("ws02.corp.example.test", Rtype::AAAA),
        ("srv01.corp.example.test", Rtype::A),
    ] {
        assert_eq!(
            lab.origin(&zone, owner, rtype).await,
            Some(Origin::Manual),
            "{owner}"
        );
    }
}

/// The approval of a preview makes exactly the RRsets it listed claimable.
#[tokio::test]
async fn an_approval_makes_exactly_the_listed_names_claimable() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let preview = lab.preview(&zone, TWO_HOSTS, ClaimRequest::default()).await;
    let report = lab
        .import(&zone, TWO_HOSTS, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    assert_eq!(report.claimable, 2);
    assert_eq!(listed(&report), listed(&preview));
    assert_eq!(report.claimable_digest, preview.claimable_digest);
    assert_eq!(
        lab.origin(&zone, "ws01.corp.example.test", Rtype::A).await,
        Some(Origin::Ad)
    );
    assert_eq!(
        lab.origin(&zone, "ws02.corp.example.test", Rtype::AAAA)
            .await,
        Some(Origin::Ad)
    );
    assert_eq!(
        lab.origin(&zone, "srv01.corp.example.test", Rtype::A).await,
        Some(Origin::Manual)
    );
}

/// An approval binds the file, the zone and the store: a file that differs from the one
/// previewed (a name more, or only an address changed), the same file in another zone, or a
/// store that gave a listed name another record since, is refused, and nothing is written.
#[tokio::test]
async fn an_approval_of_another_file_or_another_store_is_refused() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let preview = lab.preview(&zone, TWO_HOSTS, ClaimRequest::default()).await;
    let approval = approve(&preview, ClaimRule::default());
    let refused = |result: Result<ImportReport, ZoneError>| {
        let error = result.expect_err("refused");
        assert_eq!(error.coded().code, claim::CLAIMABLE_CHANGED, "{error}");
        assert_eq!(error.coded().status, 409);
    };
    let one_more = format!("{TWO_HOSTS}www [AGE:3660412] 1200 A 192.0.2.80\n");
    refused(lab.import(&zone, &one_more, approval.clone()).await);
    assert_eq!(
        lab.origin(&zone, "www.corp.example.test", Rtype::A).await,
        None
    );
    let other_address = TWO_HOSTS.replace("192.0.2.21", "192.0.2.99");
    refused(lab.import(&zone, &other_address, approval.clone()).await);
    assert_eq!(
        lab.origin(&zone, "ws01.corp.example.test", Rtype::A).await,
        None
    );
    let other_zone = lab.zone("other.example.test").await;
    let moved = TWO_HOSTS.replace(APEX, "other.example.test");
    let moved_preview = lab
        .preview(&other_zone, &moved, ClaimRequest::default())
        .await;
    assert_ne!(moved_preview.claimable_digest, preview.claimable_digest);
    refused(lab.import(&other_zone, &moved, approval.clone()).await);
    // The store changes: an administrator gives ws01 a static TXT record.
    lab.write(
        &zone,
        "ws01.corp.example.test",
        RecordData::Txt {
            strings: vec![TextBytes::from_text("asset 4711")],
        },
        Origin::Manual,
    )
    .await;
    refused(lab.import(&zone, TWO_HOSTS, approval).await);
    assert_eq!(
        lab.origin(&zone, "ws01.corp.example.test", Rtype::A).await,
        None
    );
    // A malformed digest is a bad request, not a refusal of the set.
    let error = "not hex"
        .parse::<tenko_dns::zone::import::ClaimDigest>()
        .expect_err("malformed");
    assert_eq!(error.coded().code, claim::CLAIMABLE_INVALID);
}

/// The never-claimable list: whatever the file says, these names stay static, each with its
/// reason, also after an import that approved the preview.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the table is the test")]
async fn a_name_on_the_never_claimable_list_stays_static() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    // Records in the store before the import: static, IPAM and DHCP data at three names.
    lab.write(
        &zone,
        "static1.corp.example.test",
        RecordData::Aaaa {
            address: "2001:db8::17".parse().expect("address"),
        },
        Origin::Manual,
    )
    .await;
    lab.write(
        &zone,
        "ipam1.corp.example.test",
        RecordData::Txt {
            strings: vec![TextBytes::from_text("ipam")],
        },
        Origin::Ipam,
    )
    .await;
    lab.write(
        &zone,
        "dhcp1.corp.example.test",
        RecordData::Aaaa {
            address: "2001:db8::19".parse().expect("address"),
        },
        Origin::Dhcp,
    )
    .await;
    let file = "\
$ORIGIN corp.example.test.
@          [AGE:1] 600 A     192.0.2.1
@                  600 MX    10 mail.corp.example.test.
ns1        [AGE:1] 600 A     192.0.2.2
ns2        [AGE:1] 600 A     192.0.2.3
sub                600 NS    ns2.corp.example.test.
mail       [AGE:1] 600 A     192.0.2.4
sip        [AGE:1] 600 A     192.0.2.5
_sip._udp          600 SRV   0 0 5060 sip.corp.example.test.
web        [AGE:1] 600 A     192.0.2.6
www                600 CNAME web.corp.example.test.
wpad       [AGE:1] 600 A     192.0.2.7
isatap     [AGE:1] 600 A     192.0.2.8
_ldap._tcp [AGE:1] 600 A     192.0.2.9
_x         [AGE:1] 600 A     192.0.2.10
*          [AGE:1] 600 A     192.0.2.11
pc.branch  [AGE:1] 600 A     192.0.2.12
tenko1     [AGE:1] 600 A     192.0.2.13
txthost    [AGE:1] 600 A     192.0.2.14
txthost            600 TXT   \"asset\"
mixed      [AGE:1] 600 A     192.0.2.15
                   600 A     192.0.2.16
static1    [AGE:1] 600 A     192.0.2.17
ipam1      [AGE:1] 600 A     192.0.2.18
dhcp1      [AGE:1] 600 A     192.0.2.19
gc._msdcs  [AGE:1] 600 A     192.0.2.20
ws01       [AGE:1] 600 A     192.0.2.21
";
    let claim = ClaimRequest {
        reserved_hosts: vec!["tenko1".to_owned()],
        ..ClaimRequest::default()
    };
    let preview = lab.preview(&zone, file, claim.clone()).await;
    let expect = [
        ("corp.example.test/A", HeldReason::Reserved),
        ("ns1.corp.example.test/A", HeldReason::NameServer),
        ("ns2.corp.example.test/A", HeldReason::NameServer),
        ("mail.corp.example.test/A", HeldReason::ServiceTarget),
        ("sip.corp.example.test/A", HeldReason::ServiceTarget),
        ("web.corp.example.test/A", HeldReason::ServiceTarget),
        ("wpad.corp.example.test/A", HeldReason::ServiceName),
        ("isatap.corp.example.test/A", HeldReason::ServiceName),
        ("_ldap._tcp.corp.example.test/A", HeldReason::Reserved),
        ("_x.corp.example.test/A", HeldReason::Reserved),
        ("*.corp.example.test/A", HeldReason::Reserved),
        ("gc._msdcs.corp.example.test/A", HeldReason::Reserved),
        ("pc.branch.corp.example.test/A", HeldReason::NotAHost),
        ("tenko1.corp.example.test/A", HeldReason::TenkoNode),
        ("txthost.corp.example.test/A", HeldReason::OtherData),
        ("mixed.corp.example.test/A", HeldReason::OtherData),
        ("static1.corp.example.test/A", HeldReason::OtherData),
        ("ipam1.corp.example.test/A", HeldReason::OtherData),
        ("dhcp1.corp.example.test/A", HeldReason::OtherData),
    ];
    let got = held(&preview);
    for (key, reason) in expect {
        assert_eq!(got.get(key), Some(&reason), "{key}: {got:?}");
    }
    assert_eq!(preview.held_back, expect.len() as u64, "{got:?}");
    assert_eq!(listed(&preview), ["ws01.corp.example.test/A"]);
    let report = lab
        .import(
            &zone,
            file,
            ClaimRequest {
                reserved_hosts: claim.reserved_hosts.clone(),
                ..approve(&preview, ClaimRule::default())
            },
        )
        .await
        .expect("import");
    assert_eq!(report.claimable, 1);
    for (key, _) in expect {
        let (owner, _) = key.split_once('/').expect("key");
        let origin = lab.origin(&zone, owner, Rtype::A).await;
        assert_ne!(origin, Some(Origin::Ad), "{owner}");
    }
    assert_eq!(
        lab.origin(&zone, "ws01.corp.example.test", Rtype::A).await,
        Some(Origin::Ad)
    );
}

/// The never-claimable list of a reverse zone: a PTR record is held back by what it points
/// at, and one whose targets name two hosts names none.
#[tokio::test]
async fn a_pointer_to_a_name_on_the_list_stays_static() {
    let lab = lab();
    let zone = lab.zone(REVERSE).await;
    let file = "\
$ORIGIN 2.0.192.in-addr.arpa.
20 [AGE:1] 600 PTR ws01.corp.example.test.
21 [AGE:1] 600 PTR wpad.corp.example.test.
22 [AGE:1] 600 PTR ns1.corp.example.test.
23 [AGE:1] 600 PTR tenko1.corp.example.test.
24 [AGE:1] 600 PTR a.corp.example.test.
24 [AGE:1] 600 PTR b.corp.example.test.
25 [AGE:1] 600 PTR _ldap._tcp.corp.example.test.
26 [AGE:1] 600 PTR single.
";
    let claim = ClaimRequest {
        reserved_hosts: vec!["tenko1.corp.example.test".to_owned()],
        ..ClaimRequest::default()
    };
    let preview = lab.preview(&zone, file, claim).await;
    let got = held(&preview);
    let expect = [
        ("21.2.0.192.in-addr.arpa/PTR", HeldReason::ServiceName),
        ("22.2.0.192.in-addr.arpa/PTR", HeldReason::NameServer),
        ("23.2.0.192.in-addr.arpa/PTR", HeldReason::TenkoNode),
        ("24.2.0.192.in-addr.arpa/PTR", HeldReason::NotAHost),
        ("25.2.0.192.in-addr.arpa/PTR", HeldReason::Reserved),
        ("26.2.0.192.in-addr.arpa/PTR", HeldReason::NotAHost),
    ];
    for (key, reason) in expect {
        assert_eq!(got.get(key), Some(&reason), "{key}: {got:?}");
    }
    assert_eq!(listed(&preview), ["20.2.0.192.in-addr.arpa/PTR"]);
    assert_eq!(preview.claimable_names[0].claimant, "WS01$");
}

/// A file as Windows writes it, with DHCID records in base64 (RFC 4701, section 3.2) in one
/// token and split in parentheses: every record comes in, a name with a DHCID is held back
/// like any name with another record, and the export of it imports and exports the same.
#[tokio::test]
async fn a_windows_file_with_dhcid_records_comes_in_whole_and_goes_out_the_same() {
    let forward = "\
;
;  Database file corp.example.test.dns for corp.example.test zone.
;      Zone version:  42
;

@                       IN  SOA ns1.corp.example.test. hostmaster.corp.example.test. (
                        \t\t42           ; serial number
                        \t\t900          ; refresh
                        \t\t600          ; retry
                        \t\t86400        ; expire
                        \t\t3600       ) ; default TTL

@                       NS\tns1.corp.example.test.
pc01                    [AGE:3660412]\t1200\tA\t192.0.2.21
                        [AGE:3660412]\t1200\tDHCID\tAAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=
pc02                    [AGE:3660412]\t1200\tA\t192.0.2.22
                        [AGE:3660412]\t1200\tDHCID\t( AAEBOSD+XR3Os/0LozeXVqcNc7FwCfQdW
                        \t\tL3b/NaiUDlW2No= )
ws01                    [AGE:3660412]\t1200\tA\t192.0.2.23
";
    let reverse = "\
@                       NS\tns1.corp.example.test.
21                      [AGE:3660412]\t1200\tPTR\tpc01.corp.example.test.
                        [AGE:3660412]\t1200\tDHCID\tAAABxLmlskllE0MVjd57zHcWmEH3pCQ6VytcKD//7es/deY=
23                      [AGE:3660412]\t1200\tPTR\tws01.corp.example.test.
";
    for (apex, file, dhcids, offered, kept) in [
        (
            APEX,
            forward,
            &[
                "pc01 1200 IN DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=\n",
                "pc02 1200 IN DHCID AAEBOSD+XR3Os/0LozeXVqcNc7FwCfQdWL3b/NaiUDlW2No=\n",
            ][..],
            "ws01.corp.example.test/A",
            &["pc01.corp.example.test/A", "pc02.corp.example.test/A"][..],
        ),
        (
            REVERSE,
            reverse,
            &["21 1200 IN DHCID AAABxLmlskllE0MVjd57zHcWmEH3pCQ6VytcKD//7es/deY=\n"][..],
            "23.2.0.192.in-addr.arpa/PTR",
            &["21.2.0.192.in-addr.arpa/PTR"][..],
        ),
    ] {
        let first = lab();
        let zone = first.zone(apex).await;
        let preview = first.preview(&zone, file, ClaimRequest::default()).await;
        assert_eq!(preview.losses, []);
        assert_eq!(listed(&preview), [offered]);
        let expect = kept
            .iter()
            .map(|key| ((*key).to_owned(), HeldReason::OtherData));
        assert_eq!(held(&preview), expect.collect());
        let approval = approve(&preview, ClaimRule::default());
        first.import(&zone, file, approval).await.expect("import");
        let exported = first.export(&zone).await;
        for line in dhcids {
            assert!(exported.contains(line), "{line}: {exported}");
        }

        let second = lab();
        let zone = second.zone(apex).await;
        let report = second
            .import(&zone, &exported, ClaimRequest::default())
            .await
            .expect("import of the export");
        assert_eq!(report.losses, []);
        assert_eq!(second.export(&zone).await, exported);
    }
}

/// The lines of a measured Windows export: the name in a column of 24 characters, or 24 spaces
/// for one more record of the same name, then tabs, CR LF at the end, and a record without a
/// TTL. Every record comes in with the TTL of its line, a DHCID with the octets of its base64,
/// and neither a name that a DHCP server wrote nor a pointer to it is offered.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the two files of one export")]
async fn the_lines_of_a_measured_windows_export_come_in_whole() {
    let forward = "\
@                       IN  SOA ns1.corp.example.test. hostmaster.corp.example.test. (
                        \t\t42 900 600 86400 3600 ) ; default TTL
@                       NS\tns1.corp.example.test.
_kpasswd._udp           [AGE:3734150]\t600\tSRV\t0 100 464\tdc1.corp.example.test.
                        [AGE:3734150]\t600\tSRV\t0 100 464\tdc2.corp.example.test.
d1                      [AGE:3734150]\t900\tA\t192.0.2.178
                        [AGE:3734150]\t900\tDHCID\tAAAB+03X+2Y7qeagOFnj8sPQMGm93fZjKcNqyL42BfqGH+8=
d2                      [AGE:3734150]\t900\tA\t192.0.2.179
                        [AGE:3734150]\t900\tDHCID\tAAABpuKPJQqElYsVTbsVPzUBVyMoHmGd29z2t54aFflzwH0=
dc1                     1200\tA\t192.0.2.5
"
    .replace('\n', "\r\n");
    let reverse = "\
@                       IN  SOA ns1.corp.example.test. hostmaster.corp.example.test. (
                        \t\t42 900 600 86400 3600 ) ; default TTL
@                       NS\tns1.corp.example.test.
175                     [AGE:3734150]\t1200\tPTR\tpc1.corp.example.test.
178                     [AGE:3734150]\t900\tPTR\td1.corp.example.test.
179                     [AGE:3734150]\t900\tPTR\td2.corp.example.test.
20                      [AGE:3734150]\t1200\tPTR\tsrv1.corp.example.test.
203                     PTR\tfiles.corp.example.test.
"
    .replace('\n', "\r\n");
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let preview = lab.preview(&zone, &forward, ClaimRequest::default()).await;
    assert_eq!(preview.losses, []);
    let types = [
        (Rtype::A, 3),
        (Rtype::NS, 1),
        (Rtype::SOA, 1),
        (Rtype::SRV, 2),
        (DHCID, 2),
    ];
    assert_eq!(preview.types, BTreeMap::from(types));
    assert_eq!(listed(&preview), [""; 0]);
    let other = |key: &str| (key.to_owned(), HeldReason::OtherData);
    assert_eq!(
        held(&preview),
        BTreeMap::from([
            other("d1.corp.example.test/A"),
            other("d2.corp.example.test/A")
        ])
    );
    let approval = approve(&preview, ClaimRule::default());
    let report = lab.import(&zone, &forward, approval).await.expect("import");
    assert_eq!(report.losses, []);
    for (owner, octets) in [
        (
            "d1.corp.example.test",
            [
                0x00, 0x00, 0x01, 0xfb, 0x4d, 0xd7, 0xfb, 0x66, 0x3b, 0xa9, 0xe6, 0xa0, 0x38, 0x59,
                0xe3, 0xf2, 0xc3, 0xd0, 0x30, 0x69, 0xbd, 0xdd, 0xf6, 0x63, 0x29, 0xc3, 0x6a, 0xc8,
                0xbe, 0x36, 0x05, 0xfa, 0x86, 0x1f, 0xef,
            ],
        ),
        (
            "d2.corp.example.test",
            [
                0x00, 0x00, 0x01, 0xa6, 0xe2, 0x8f, 0x25, 0x0a, 0x84, 0x95, 0x8b, 0x15, 0x4d, 0xbb,
                0x15, 0x3f, 0x35, 0x01, 0x57, 0x23, 0x28, 0x1e, 0x61, 0x9d, 0xdb, 0xdc, 0xf6, 0xb7,
                0x9e, 0x1a, 0x15, 0xf9, 0x73, 0xc0, 0x7d,
            ],
        ),
    ] {
        let rrset = lab.stored(&zone, owner, DHCID).await.expect("a DHCID");
        assert_eq!(rrset.rdata.len(), 1, "{owner}");
        assert_eq!(rrset.rdata[0].as_bytes(), octets, "{owner}");
    }
    for (owner, rtype, ttl) in [
        ("_kpasswd._udp.corp.example.test", Rtype::SRV, 600),
        ("d1.corp.example.test", Rtype::A, 900),
        ("d1.corp.example.test", DHCID, 900),
        ("d2.corp.example.test", Rtype::A, 900),
        ("d2.corp.example.test", DHCID, 900),
        ("dc1.corp.example.test", Rtype::A, 1200),
    ] {
        let rrset = lab.stored(&zone, owner, rtype).await.expect(owner);
        assert_eq!((rrset.ttl, rrset.origin), (ttl, Origin::Manual), "{owner}");
    }

    let zone = lab.zone(REVERSE).await;
    let preview = lab.preview(&zone, &reverse, ClaimRequest::default()).await;
    assert_eq!(preview.losses, []);
    let types = [(Rtype::NS, 1), (Rtype::SOA, 1), (Rtype::PTR, 5)];
    assert_eq!(preview.types, BTreeMap::from(types));
    assert_eq!(
        listed(&preview),
        [
            "175.2.0.192.in-addr.arpa/PTR",
            "20.2.0.192.in-addr.arpa/PTR"
        ]
    );
    assert_eq!(
        held(&preview),
        BTreeMap::from([
            other("178.2.0.192.in-addr.arpa/PTR"),
            other("179.2.0.192.in-addr.arpa/PTR")
        ])
    );
    let approval = approve(&preview, ClaimRule::default());
    let report = lab.import(&zone, &reverse, approval).await.expect("import");
    assert_eq!(report.losses, []);
    for (owner, ttl, origin) in [
        ("175.2.0.192.in-addr.arpa", 1200, Origin::Ad),
        ("178.2.0.192.in-addr.arpa", 900, Origin::Manual),
        ("179.2.0.192.in-addr.arpa", 900, Origin::Manual),
        ("20.2.0.192.in-addr.arpa", 1200, Origin::Ad),
    ] {
        let rrset = lab.stored(&zone, owner, Rtype::PTR).await.expect(owner);
        assert_eq!((rrset.ttl, rrset.origin), (ttl, origin), "{owner}");
    }
    let files = lab.origin(&zone, "203.2.0.192.in-addr.arpa", Rtype::PTR);
    assert_eq!(files.await, Some(Origin::Manual));
}

/// A PTR record is held back when a name it points at holds a DHCID, by which a DHCP server
/// holds the name: in a primary zone, in any scope of it, in a secondary's copy, served or
/// not, or in a zone above the nearest one, whatever kind the nearest is. A target without
/// one leaves the record as it was: a name with an address alone, a name its zone does not
/// hold, a name in a zone that Tenko does not hold.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one table: the zones, then the pointers"
)]
async fn a_pointer_to_a_name_with_a_dhcid_stays_static() {
    let lab = lab();
    let dhcp_name = "\
d1   [AGE:1] 900 A     192.0.2.41
d1   [AGE:1] 900 DHCID AAAB+03X+2Y7qeagOFnj8sPQMGm93fZjKcNqyL42BfqGH+8=
ws01 [AGE:1] 900 A     192.0.2.42
";
    let forward = lab.zone(APEX).await;
    let inner = ["primary", "forward", "stub", "secondary", "unserved"];
    let dhcid = "900 DHCID AAAB+03X+2Y7qeagOFnj8sPQMGm93fZjKcNqyL42BfqGH+8=";
    let below = inner.map(|zone| format!("d1.{zone} {dhcid}\n")).concat();
    let above = format!("{dhcp_name}{below}");
    lab.import(&forward, &above, ClaimRequest::default())
        .await
        .expect("import");
    let primaries = vec![PrimaryServer {
        address: "192.0.2.5".parse().expect("address"),
        port: 53,
        key: None,
        xot: false,
        tls_name: None,
    }];
    lab.zone(&format!("primary.{APEX}")).await;
    for (label, kind) in [
        ("forward", ZoneKind::Forward),
        ("stub", ZoneKind::Stub),
        ("secondary", ZoneKind::Secondary),
        ("unserved", ZoneKind::Secondary),
    ] {
        let new = NewZone {
            kind,
            name_servers: Vec::new(),
            source: Some(SecondarySource {
                primaries: primaries.clone(),
            }),
            ..new_zone(&format!("{label}.{APEX}"), UpdatePolicy::default())
        };
        let created = if label == "unserved" {
            lab.zones.create_unserved(&cx(), new).await
        } else {
            lab.zones.create(&cx(), new).await
        };
        let zone = created.expect(label).zone;
        if !zone.served {
            // As a transfer writes it: a DHCID that no zone above holds.
            let mark = lab.stored(&forward, "d1.corp.example.test", DHCID).await;
            let own = RrSet {
                zone: zone.id,
                name: name("d2.unserved.corp.example.test"),
                ..mark.expect("a DHCID")
            };
            let mut batch = WriteBatch::new(cx().principal, cx().now);
            batch.put_typed(&RRSETS, &own.key(), &own).expect("encode");
            lab.store.propose(batch).await.expect("commit");
        }
    }
    let split = lab.zone("split.example.test").await;
    let (middle, last) = ("branch", "guest");
    let mut scopes = split.scopes.clone();
    scopes.extend([middle, last].map(|scope| ZoneScope {
        name: ScopeName::new(scope).expect("scope"),
        ..ZoneScope::default_scope()
    }));
    let change = ZoneChange {
        scopes: Some(scopes),
        ..ZoneChange::default()
    };
    let changed = lab.zones.update(&cx(), split.id, change, None).await;
    changed.expect("the scopes");
    let in_last = format!("d2 {dhcid}\n");
    for (scope, text) in [(middle, dhcp_name), (last, &in_last)] {
        let into_scope = ImportRequest {
            scope: ScopeName::new(scope).expect("scope"),
            ..request(&split, text, ClaimRequest::default())
        };
        let started = lab.zones.start_import(&cx(), into_scope).await;
        started.expect("import");
    }
    let copy = lab.zone("copy.corp.example.test").await;
    lab.import(&copy, dhcp_name, ClaimRequest::default())
        .await
        .expect("import");
    let to_secondary = ZoneFlip::Secondary { primaries };
    let flipped = lab.zones.flip(&cx(), copy.id, &to_secondary, None).await;
    flipped.expect("flip");

    let reverse = lab.zone(REVERSE).await;
    let file = "\
41 [AGE:1] 900 PTR d1.corp.example.test.
42 [AGE:1] 900 PTR ws01.corp.example.test.
43 [AGE:1] 900 PTR ws02.corp.example.test.
44 [AGE:1] 900 PTR d1.other.example.test.
45 [AGE:1] 900 PTR d1.other.example.test.
45 [AGE:1] 900 PTR d1.corp.example.test.
46 [AGE:1] 900 PTR d1.split.example.test.
47 [AGE:1] 900 PTR d1.copy.corp.example.test.
48 [AGE:1] 900 PTR ws01.primary.corp.example.test.
51 [AGE:1] 900 PTR d1.primary.corp.example.test.
52 [AGE:1] 900 PTR d1.forward.corp.example.test.
53 [AGE:1] 900 PTR d1.stub.corp.example.test.
54 [AGE:1] 900 PTR d1.secondary.corp.example.test.
55 [AGE:1] 900 PTR d1.unserved.corp.example.test.
56 [AGE:1] 900 PTR d2.unserved.corp.example.test.
57 [AGE:1] 900 PTR d2.split.example.test.
";
    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    let keys = |hosts: &[u8]| -> Vec<String> {
        let key = |host| format!("{host}.{REVERSE}/PTR");
        hosts.iter().map(key).collect()
    };
    assert_eq!(listed(&preview), keys(&[42, 43, 44, 48]));
    let expect = keys(&[41, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57]).into_iter();
    assert_eq!(
        held(&preview),
        expect.map(|key| (key, HeldReason::OtherData)).collect()
    );
    lab.import(&reverse, file, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    for (host, origin) in [(41, Origin::Manual), (42, Origin::Ad), (55, Origin::Manual)] {
        let owner = format!("{host}.{REVERSE}");
        assert_eq!(
            lab.origin(&reverse, &owner, Rtype::PTR).await,
            Some(origin),
            "{owner}"
        );
    }
}

/// An approval binds what the forward zone holds too: a DHCID that came to a target after the
/// preview gives another set, and the import is refused and writes nothing.
#[tokio::test]
async fn an_approval_is_refused_when_a_target_got_a_dhcid_since() {
    let lab = lab();
    let forward = lab.zone(APEX).await;
    let reverse = lab.zone(REVERSE).await;
    let file = "\
21 [AGE:1] 900 PTR ws01.corp.example.test.
22 [AGE:1] 900 PTR ws02.corp.example.test.
";
    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    assert_eq!(
        listed(&preview),
        ["21.2.0.192.in-addr.arpa/PTR", "22.2.0.192.in-addr.arpa/PTR"]
    );
    let dhcid = "ws01 900 DHCID AAAB+03X+2Y7qeagOFnj8sPQMGm93fZjKcNqyL42BfqGH+8=\n";
    lab.import(&forward, dhcid, ClaimRequest::default())
        .await
        .expect("import");
    let error = lab
        .import(&reverse, file, approve(&preview, ClaimRule::default()))
        .await
        .expect_err("refused");
    assert_eq!(error.coded().code, claim::CLAIMABLE_CHANGED, "{error}");
    assert_eq!(error.coded().status, 409);
    assert!(error.to_string().contains("DHCID"), "{error}");
    for owner in ["21.2.0.192.in-addr.arpa", "22.2.0.192.in-addr.arpa"] {
        assert_eq!(lab.origin(&reverse, owner, Rtype::PTR).await, None);
    }
    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    assert_eq!(listed(&preview), ["22.2.0.192.in-addr.arpa/PTR"]);
}

/// A reverse file imported again closes a PTR record that the first import left open, when its
/// target got a DHCID since: the preview names it with the reason, and the record becomes static
/// with the data it had. One whose target has none stays open.
#[tokio::test]
async fn a_second_import_closes_an_open_pointer_to_a_name_that_got_a_dhcid() {
    let lab = lab();
    let forward = lab.zone(APEX).await;
    let reverse = lab.zone(REVERSE).await;
    let addresses = "\
d1   [AGE:1] 900 A 192.0.2.21
ws01 [AGE:1] 900 A 192.0.2.22
";
    lab.import(&forward, addresses, ClaimRequest::default())
        .await
        .expect("import");
    let file = "\
21 [AGE:1] 900 PTR d1.corp.example.test.
22 [AGE:1] 900 PTR ws01.corp.example.test.
";
    let (to_d1, to_ws01) = ("21.2.0.192.in-addr.arpa", "22.2.0.192.in-addr.arpa");
    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    lab.import(&reverse, file, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    let open = lab.stored(&reverse, to_d1, Rtype::PTR).await.expect("PTR");
    assert_eq!(open.origin, Origin::Ad);
    let other = lab.stored(&reverse, to_ws01, Rtype::PTR).await;
    assert_eq!(other.as_ref().expect("PTR").origin, Origin::Ad);

    let dhcid = "d1 [AGE:1] 900 DHCID AAAB+03X+2Y7qeagOFnj8sPQMGm93fZjKcNqyL42BfqGH+8=\n";
    let with_dhcid = format!("{addresses}{dhcid}");
    lab.import(&forward, &with_dhcid, ClaimRequest::default())
        .await
        .expect("import");

    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    assert_eq!(listed(&preview), [format!("{to_ws01}/PTR")]);
    let kept = (format!("{to_d1}/PTR"), HeldReason::OtherData);
    assert_eq!(held(&preview), BTreeMap::from([kept]));
    lab.import(&reverse, file, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    let closed = lab.stored(&reverse, to_d1, Rtype::PTR).await.expect("PTR");
    assert_eq!(closed.origin, Origin::Manual);
    assert_eq!((closed.ttl, closed.rdata), (open.ttl, open.rdata));
    assert_eq!(lab.stored(&reverse, to_ws01, Rtype::PTR).await, other);
}

/// A name with a line that could not be read is not offered, whatever the line was and
/// wherever it stands: the name holds more in the file than the import brings.
#[tokio::test]
async fn a_name_with_a_line_that_could_not_be_read_is_not_offered() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let file = "\
$ORIGIN corp.example.test.
before             600 LOC   52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m
before     [AGE:1] 600 A     192.0.2.1
after      [AGE:1] 600 A     192.0.2.2
           [AGE:1] 600 TYPE65280 opaque
apart      [AGE:1] 600 A     192.0.2.3
class      [AGE:1] 600 A     192.0.2.4
class              600 CH    TXT \"chaos\"
data       [AGE:1] 600 A     192.0.2.5
data       [AGE:1] 600 AAAA  \\# 3 200100
wins       [AGE:1] 600 A     192.0.2.6
wins               WINS      L1 C900 ( 192.0.2.9 )
long       [AGE:1] 600 A     192.0.2.7
long       [AGE:1] 2147483648 AAAA 2001:db8::7
twice      [AGE:1] 600 AAAA  2001:db8::8
ws01       [AGE:1] 600 A     192.0.2.21
twice      [AGE:1] 2147483648 A 192.0.2.8
APART              600 LOC   52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m
other.example.test. 600 A    192.0.2.9
";
    let preview = lab.preview(&zone, file, ClaimRequest::default()).await;
    let lost: Vec<u32> = preview.losses.iter().map(|loss| loss.line).collect();
    assert_eq!(preview.lost, 9, "{lost:?}");
    let expect = [
        ("after", "A", 4),
        ("apart", "A", 6),
        ("before", "A", 3),
        ("class", "A", 7),
        ("data", "A", 9),
        ("long", "A", 13),
        ("twice", "AAAA", 15),
        ("wins", "A", 11),
    ];
    let got: Vec<(String, u32, HeldReason)> = preview
        .held_back_names
        .iter()
        .map(|entry| {
            (
                format!("{}/{}", entry.name, entry.rtype),
                entry.line,
                entry.reason,
            )
        })
        .collect();
    let expect: Vec<(String, u32, HeldReason)> = expect
        .iter()
        .map(|(owner, rtype, line)| {
            let key = format!("{owner}.{APEX}/{rtype}");
            (key, *line, HeldReason::OtherData)
        })
        .collect();
    assert_eq!(got, expect);
    assert_eq!(preview.held_back, 8);
    assert_eq!(listed(&preview), ["ws01.corp.example.test/A"]);
    let report = lab
        .import(&zone, file, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    assert_eq!(listed(&report), ["ws01.corp.example.test/A"]);
    assert_eq!(report.held_back_names, preview.held_back_names);
    assert_eq!(
        lab.origin(&zone, "after.corp.example.test", Rtype::A).await,
        Some(Origin::Manual)
    );
}

/// A protected name stays static: a built-in service name, a first label of the zone's own
/// list, and a PTR record that points at either (by the list of the zone that holds the
/// target, not of a zone above it). A zone without the label offers it as any other.
#[tokio::test]
async fn a_protected_name_stays_static() {
    let lab = lab();
    let protecting = |label: &str| UpdatePolicy {
        protected_labels: vec![label.to_owned()],
        ..UpdatePolicy::default()
    };
    let zone = lab.zone_with(APEX, protecting("proxy")).await;
    let file = "$ORIGIN corp.example.test.
proxy        [AGE:1] 600 A 192.0.2.30
autodiscover [AGE:1] 600 A 192.0.2.31
ws01         [AGE:1] 600 A 192.0.2.32
";
    let preview = lab.preview(&zone, file, ClaimRequest::default()).await;
    let got = held(&preview);
    for key in [
        "proxy.corp.example.test/A",
        "autodiscover.corp.example.test/A",
    ] {
        assert_eq!(
            got.get(key),
            Some(&HeldReason::ServiceName),
            "{key}: {got:?}"
        );
    }
    assert_eq!(listed(&preview), ["ws01.corp.example.test/A"]);

    let inner = "lab.corp.example.test";
    let other = lab.zone_with(inner, protecting("printer")).await;
    let file = "$ORIGIN lab.corp.example.test.
proxy [AGE:1] 600 A 192.0.2.40
";
    let preview = lab.preview(&other, file, ClaimRequest::default()).await;
    assert_eq!(listed(&preview), ["proxy.lab.corp.example.test/A"]);

    let reverse = lab.zone(REVERSE).await;
    let file = "$ORIGIN 2.0.192.in-addr.arpa.
30 [AGE:1] 600 PTR proxy.corp.example.test.
31 [AGE:1] 600 PTR autodiscover.corp.example.test.
32 [AGE:1] 600 PTR ws01.corp.example.test.
40 [AGE:1] 600 PTR proxy.lab.corp.example.test.
41 [AGE:1] 600 PTR printer.lab.corp.example.test.
";
    let preview = lab.preview(&reverse, file, ClaimRequest::default()).await;
    let got = held(&preview);
    for key in [
        "30.2.0.192.in-addr.arpa/PTR",
        "31.2.0.192.in-addr.arpa/PTR",
        "41.2.0.192.in-addr.arpa/PTR",
    ] {
        assert_eq!(
            got.get(key),
            Some(&HeldReason::ServiceName),
            "{key}: {got:?}"
        );
    }
    assert_eq!(
        listed(&preview),
        ["32.2.0.192.in-addr.arpa/PTR", "40.2.0.192.in-addr.arpa/PTR"]
    );
}

/// The operator's rule: only names under a suffix, only addresses in a prefix (for a PTR
/// record, the address its name stands for), never the names excepted.
#[tokio::test]
async fn the_rule_narrows_the_claimable_set() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let file = "\
$ORIGIN corp.example.test.
ws01 [AGE:1] 600 A 192.0.2.21
ws02 [AGE:1] 600 A 198.51.100.22
ws03 [AGE:1] 600 A 192.0.2.23
";
    let rule = ClaimRule {
        within: vec!["192.0.2.0/24".parse().expect("prefix")],
        except: vec![name("ws03.corp.example.test")],
        ..ClaimRule::default()
    };
    let claim = ClaimRequest {
        rule: rule.clone(),
        ..ClaimRequest::default()
    };
    let preview = lab.preview(&zone, file, claim).await;
    assert_eq!(listed(&preview), ["ws01.corp.example.test/A"]);
    let got = held(&preview);
    assert_eq!(got.get("ws02.corp.example.test/A"), Some(&HeldReason::Rule));
    assert_eq!(got.get("ws03.corp.example.test/A"), Some(&HeldReason::Rule));
    // An approval of the narrowed set needs the same rule: without it the set is larger
    // and the digest is not the one approved.
    let mut approval = approve(&preview, rule.clone());
    approval.rule = ClaimRule::default();
    let error = lab
        .import(&zone, file, approval)
        .await
        .expect_err("refused");
    assert_eq!(error.coded().code, claim::CLAIMABLE_CHANGED);
    let report = lab
        .import(&zone, file, approve(&preview, rule))
        .await
        .expect("import");
    assert_eq!(listed(&report), ["ws01.corp.example.test/A"]);
    assert_eq!(
        lab.origin(&zone, "ws02.corp.example.test", Rtype::A).await,
        Some(Origin::Manual)
    );
    // Under a suffix, and the address of a PTR record's name.
    let reverse = lab.zone(REVERSE).await;
    let file = "\
$ORIGIN 2.0.192.in-addr.arpa.
21 [AGE:1] 600 PTR ws01.corp.example.test.
22 [AGE:1] 600 PTR ws02.lab.example.test.
";
    let preview = lab
        .preview(
            &reverse,
            file,
            ClaimRequest {
                rule: ClaimRule {
                    under: vec![name(APEX)],
                    within: vec!["192.0.2.16/28".parse().expect("prefix")],
                    except: Vec::new(),
                },
                ..ClaimRequest::default()
            },
        )
        .await;
    assert_eq!(listed(&preview), ["21.2.0.192.in-addr.arpa/PTR"]);
}

/// The audit record of an import names what it made claimable: the count, the digest, the
/// rule and the names with their types; who imported is the record's principal.
#[tokio::test]
async fn the_audit_record_names_what_was_made_claimable() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let preview = lab.preview(&zone, TWO_HOSTS, ClaimRequest::default()).await;
    lab.import(&zone, TWO_HOSTS, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    let audit = lab.audit().await;
    let record = audit
        .iter()
        .rev()
        .find(|record| record.draft.action == tenko_core::dns::audit::RECORD_IMPORT)
        .expect("the import's audit record");
    let context = &record.draft.details.context;
    assert_eq!(context.get("claimable").map(String::as_str), Some("2"));
    assert_eq!(
        context.get("claimable_digest"),
        preview.claimable_digest.as_ref()
    );
    assert_eq!(
        context.get("claimable_names").map(String::as_str),
        Some("ws01.corp.example.test/A ws02.corp.example.test/AAAA")
    );
    assert_eq!(
        context.get("claimable_rule").map(String::as_str),
        Some("every candidate")
    );
    assert_eq!(
        context.get("file_sha256"),
        Some(&claim::file_digest(TWO_HOSTS)),
        "an archived file can be checked against the import"
    );
    assert_eq!(record.principal, cx().principal);
}

/// A PTR record at a name outside the address tree would hand that name to the host it
/// points at: in a forward zone it is never claimable, and the owner name of a PTR RRset is
/// checked against the list like any other.
#[tokio::test]
async fn a_pointer_outside_the_address_tree_stays_static() {
    let lab = lab();
    let zone = lab.zone(APEX).await;
    let file = "$ORIGIN corp.example.test.
wpad    [AGE:1] 600 PTR attacker.corp.example.test.
portal  [AGE:1] 600 PTR attacker.corp.example.test.
ns1     [AGE:1] 600 PTR attacker.corp.example.test.
ws01    [AGE:1] 600 A   192.0.2.21
";
    let preview = lab.preview(&zone, file, ClaimRequest::default()).await;
    let got = held(&preview);
    for (key, reason) in [
        ("wpad.corp.example.test/PTR", HeldReason::ServiceName),
        ("portal.corp.example.test/PTR", HeldReason::NotAHost),
        ("ns1.corp.example.test/PTR", HeldReason::NameServer),
    ] {
        assert_eq!(got.get(key), Some(&reason), "{key}: {got:?}");
    }
    assert_eq!(listed(&preview), ["ws01.corp.example.test/A"]);
    lab.import(&zone, file, approve(&preview, ClaimRule::default()))
        .await
        .expect("import");
    for owner in ["wpad", "portal", "ns1"] {
        assert_eq!(
            lab.origin(&zone, &format!("{owner}.{APEX}"), Rtype::PTR)
                .await,
            Some(Origin::Manual),
            "{owner}"
        );
    }
}

/// The peak of the bytes held while `f` runs, sampled every millisecond, and its time.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, Duration) {
    let held = || {
        let stats = GLOBAL.stats();
        stats
            .bytes_allocated
            .saturating_sub(stats.bytes_deallocated)
    };
    let base = held();
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut peak = 0usize;
            while !stop.load(Ordering::Relaxed) {
                peak = peak.max(held().saturating_sub(base));
                // test-lint: allow sleep the sampling interval of a measurement; no condition waits
                std::thread::sleep(Duration::from_millis(1));
            }
            peak
        })
    };
    let started = Instant::now();
    let out = f();
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let peak = sampler.join().expect("sampler");
    (out, peak, elapsed)
}

/// A file of 100,000 aged A records, the size of a large Windows domain: the preview lists
/// a page of 1,000 with a cursor, a page holds at most 5,000, the import makes all of them
/// claimable with one approval, its report lists the first 1,000 and its audit record the
/// first 100. The time and the peak of the bytes held are printed; the bounds asserted are
/// generous, for a debug build on a loaded machine.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the bounds of one large file, preview to audit"
)]
fn a_file_of_100000_aged_records_stays_within_the_bounds() {
    const COUNT: usize = 100_000;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut text = String::with_capacity(COUNT * 48);
    text.push_str("$ORIGIN corp.example.test.\n");
    for n in 0..COUNT {
        let _ = writeln!(
            text,
            "ws{n:06} [AGE:3660412] 1200 A 192.0.2.{}",
            n % 250 + 1
        );
    }
    let lab = lab();
    let zone = runtime.block_on(lab.zone(APEX));
    let (preview, peak, elapsed) =
        measure(|| runtime.block_on(lab.preview(&zone, &text, ClaimRequest::default())));
    println!(
        "preview of {COUNT} aged records: {elapsed:?}, peak {} KiB held, file {} KiB",
        peak / 1024,
        text.len() / 1024
    );
    assert_eq!(preview.claimable, COUNT as u64);
    assert_eq!(preview.claimable_names.len(), claim::DEFAULT_PAGE);
    assert_eq!(
        preview.claimable_names[0].name,
        name("ws000000.corp.example.test")
    );
    let next = preview.claimable_next.clone().expect("a next page");
    let page = runtime.block_on(lab.preview(
        &zone,
        &text,
        ClaimRequest {
            after: Some(claim::parse_cursor(&next).expect("cursor")),
            limit: Some(claim::MAX_PAGE),
            ..ClaimRequest::default()
        },
    ));
    assert_eq!(page.claimable_names.len(), claim::MAX_PAGE);
    assert_eq!(
        page.claimable_names[0].name,
        name("ws001000.corp.example.test")
    );
    assert_eq!(
        page.claimable_digest, preview.claimable_digest,
        "the page does not move the digest"
    );
    let error = runtime
        .block_on(lab.zones.preview_import(
            &cx(),
            &request(
                &zone,
                &text,
                ClaimRequest {
                    limit: Some(claim::MAX_PAGE + 1),
                    ..ClaimRequest::default()
                },
            ),
        ))
        .expect_err("a page past the bound");
    assert_eq!(error.coded().code, claim::CLAIMABLE_INVALID);
    let json = serde_json::to_vec(&page).expect("json");
    println!(
        "a page of {} entries is {} KiB of JSON",
        claim::MAX_PAGE,
        json.len() / 1024
    );
    assert!(
        json.len() < 2 << 20,
        "a page of short names stays under 2 MiB"
    );
    assert!(peak < 512 << 20, "the preview held {} MiB", peak >> 20);
    let (report, peak, elapsed) = measure(|| {
        runtime
            .block_on(lab.import(&zone, &text, approve(&preview, ClaimRule::default())))
            .expect("import")
    });
    println!(
        "import of {COUNT} claimable records: {elapsed:?}, peak {} KiB held",
        peak / 1024
    );
    assert_eq!(report.claimable, COUNT as u64);
    assert_eq!(report.claimable_names.len(), claim::DEFAULT_PAGE);
    let audit = runtime.block_on(lab.audit());
    let record = audit
        .iter()
        .rev()
        .find(|record| record.draft.action == tenko_core::dns::audit::RECORD_IMPORT)
        .expect("the import's audit record");
    let names = &record.draft.details.context["claimable_names"];
    assert_eq!(names.split(' ').count(), claim::MAX_AUDITED_NAMES);
    assert_eq!(
        record
            .draft
            .details
            .context
            .get("claimable_unlisted")
            .map(String::as_str),
        Some("99900")
    );
}

/// Past `MAX_CANDIDATES` aged records nothing of the file is followed: the preview gives no
/// digest and holds every candidate back, and an approval is refused.
#[test]
fn a_file_past_the_candidate_bound_makes_nothing_claimable() {
    let count = claim::MAX_CANDIDATES + 1;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut text = String::with_capacity(count * 48);
    text.push_str("$ORIGIN corp.example.test.\n");
    for n in 0..count {
        let _ = writeln!(text, "ws{n:06} [AGE:1] 1200 A 192.0.2.{}", n % 250 + 1);
    }
    let lab = lab();
    let zone = runtime.block_on(lab.zone(APEX));
    let preview = runtime.block_on(lab.preview(&zone, &text, ClaimRequest::default()));
    assert!(preview.claimable_overflow);
    assert_eq!(preview.claimable, 0);
    assert_eq!(preview.claimable_digest, None);
    assert_eq!(
        preview.claimable_names,
        Vec::<tenko_dns::zone::import::ClaimableEntry>::new()
    );
    assert_eq!(preview.held_back, count as u64);
    assert_eq!(preview.held_back_names.len(), claim::MAX_LISTED_HELD);
    assert!(
        preview
            .held_back_names
            .iter()
            .all(|entry| entry.reason == HeldReason::TooMany)
    );
    let error = runtime
        .block_on(lab.import(
            &zone,
            &text,
            ClaimRequest {
                approval: Some(tenko_dns::zone::import::ClaimDigest([0; 32])),
                ..ClaimRequest::default()
            },
        ))
        .expect_err("refused");
    assert_eq!(error.coded().code, claim::CLAIMABLE_TOO_MANY);
    assert_eq!(error.coded().status, 422);
}
