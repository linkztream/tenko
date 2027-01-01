//! The names and the records that answer for names other than their own: the protected names,
//! which clients look up without being told, a wildcard, NS, DNAME and DS. One table of the
//! updates that write them, and one judge of what the node did with each, for the tests of
//! who may (`update.rs` in a zone without Kerberos settings, `gss_update.rs` in one with).

use std::{collections::HashMap, net::SocketAddr};

use tenko_core::{
    RequestCtx, Revision, SystemComponent,
    audit::AuditDraft,
    dns::{
        DnsName, NameOwner, NameOwnerKey, Origin, PrincipalName, QueryTransport, Rdata, RecordData,
        RrSet, RrSetKey, Rtype, ScopeName, Sid, UpdatePolicy, Zone,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    serde_util::HexBytes,
    testing::wait_until_async,
};
use tenko_dns::{
    catalog::CatalogHandle,
    index::{DefaultScopes, Index as _, Lookup},
    respond::Conn,
    tsig::{MacKey, Signer},
    update::{
        UpdatePath,
        message::{
            CLASS_ANY, CLASS_IN, CLASS_NONE, TYPE_ANY, ede, push_record, rcode, write_request,
        },
    },
    wire::{self, MAX_MESSAGE_LEN},
    xfr::Directory,
    zone::{
        ZoneChange, ZoneService,
        records::{Change, Op},
    },
};
use tenko_store::{KeyRange, ReadViewExt as _};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};

use super::{a, aaaa, cname, dname, name, ns, txt};

/// The TTL of every record an update of these tests adds.
pub const TTL: u32 = 60;

/// `owner` in wire form in the case it is written in; the other helpers lowercase it.
pub fn as_sent(owner: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in owner.split('.') {
        out.push(u8::try_from(label.len()).expect("a label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// A delegation signer of a key with this tag: a SHA-256 digest of 32 octets.
pub fn ds(key_tag: u16) -> RecordData {
    RecordData::Ds {
        key_tag,
        algorithm: 13,
        digest_type: 2,
        digest: HexBytes(vec![7; 32]),
    }
}

/// The prerequisites and the operations of one update message.
#[derive(Debug, Clone, Default)]
pub struct Ops {
    needs: (u16, Vec<u8>),
    updates: (u16, Vec<u8>),
}

impl Ops {
    /// A prerequisite without data: of class ANY it exists, of class NONE it does not.
    pub fn needs(mut self, owner: &str, rtype: Rtype, class: u16) -> Self {
        push_record(&mut self.needs.1, &as_sent(owner), rtype.0, class, 0, &[]);
        self.needs.0 += 1;
        self
    }

    /// A prerequisite with its data: exactly this record is the RRset.
    pub fn needs_record(mut self, owner: &str, record: &RecordData) -> Self {
        let (rtype, data) = (record.rtype().0, Rdata::from_data(record));
        let owner = as_sent(owner);
        push_record(
            &mut self.needs.1,
            &owner,
            rtype,
            CLASS_IN,
            0,
            data.as_bytes(),
        );
        self.needs.0 += 1;
        self
    }

    fn update(mut self, owner: &str, rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Self {
        push_record(
            &mut self.updates.1,
            &as_sent(owner),
            rtype,
            class,
            ttl,
            data,
        );
        self.updates.0 += 1;
        self
    }

    pub fn add(self, owner: &str, record: &RecordData) -> Self {
        let data = Rdata::from_data(record);
        self.update(owner, record.rtype().0, CLASS_IN, TTL, data.as_bytes())
    }

    pub fn delete_record(self, owner: &str, record: &RecordData) -> Self {
        let data = Rdata::from_data(record);
        self.update(owner, record.rtype().0, CLASS_NONE, 0, data.as_bytes())
    }

    pub fn delete_rrset(self, owner: &str, rtype: Rtype) -> Self {
        self.update(owner, rtype.0, CLASS_ANY, 0, &[])
    }

    pub fn delete_name(self, owner: &str) -> Self {
        self.update(owner, TYPE_ANY, CLASS_ANY, 0, &[])
    }
}

/// Who sends an update: the key it is signed with, none for an unsigned one, and the name
/// that the records and the audit give it.
#[derive(Clone)]
pub struct Sender {
    pub what: &'static str,
    pub key: Option<MacKey>,
    pub key_name: Option<DnsName>,
    pub principal: Option<PrincipalName>,
    pub from: &'static str,
}

impl Sender {
    pub fn unsigned(from: &'static str) -> Self {
        Self {
            what: "an unsigned client",
            key: None,
            key_name: None,
            principal: None,
            from,
        }
    }

    pub fn signed(what: &'static str, key: impl Into<MacKey>, from: &'static str) -> Self {
        let key = key.into();
        let (key_name, principal) = match &key {
            MacKey::Hmac(key) => (Some(key.name().expect("a model name")), None),
            MacKey::Gss(context) => (None, Some(context.identity().principal.clone())),
        };
        Self {
            what,
            key: Some(key),
            key_name,
            principal,
            from,
        }
    }
}

/// What came back: the RCODE and the extended error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub rcode: u16,
    pub error: Option<u16>,
    pub text: String,
}

impl Reply {
    /// REFUSED with the extended error "prohibited".
    pub fn refused(&self) -> bool {
        (self.rcode, self.error) == (rcode::REFUSED, Some(ede::PROHIBITED))
    }
}

/// Every RRset and every owner row of the store, with the revision that wrote each.
#[derive(Debug, PartialEq)]
pub struct Rows(
    Vec<(RrSetKey, RrSet, Revision)>,
    Vec<(NameOwnerKey, NameOwner, Revision)>,
);

/// One update of the table: what a person has at the name before it, and what the type holds
/// once it is done.
#[derive(Debug, Clone)]
pub struct Case {
    pub what: String,
    /// The name, in lowercase.
    pub at: String,
    pub rtype: Rtype,
    /// The first label is a protected one.
    pub protected: bool,
    pub stands: Vec<Vec<RecordData>>,
    pub ops: Ops,
    pub after: Vec<RecordData>,
    /// The whole name goes, not the type alone.
    pub name_goes: bool,
    /// The name alone is refused, before anybody looks at the type.
    pub by_name: bool,
}

/// The five updates of one kind: a new record where none is, and the change and the three
/// deletions of a person's record `old`, beside `beside`. A DS is new beside `beside` too: it
/// is the second half of a delegation.
fn kind(
    at: &str,
    protected: bool,
    beside: Option<&RecordData>,
    old: &RecordData,
    new: &RecordData,
) -> Vec<Case> {
    let rtype = new.rtype();
    let beside: Vec<_> = beside
        .map(|record| vec![record.clone()])
        .into_iter()
        .collect();
    let made = [beside.clone(), vec![vec![old.clone()]]].concat();
    let free = if rtype == Rtype::DS {
        beside
    } else {
        Vec::new()
    };
    let new_only = vec![new.clone()];
    [
        ("a new", free, Ops::default().add(at, new), new_only.clone()),
        (
            "a change of the",
            made.clone(),
            Ops::default().delete_rrset(at, rtype).add(at, new),
            new_only,
        ),
        (
            "a deletion of the record",
            made.clone(),
            Ops::default().delete_record(at, old),
            Vec::new(),
        ),
        (
            "a deletion of the RRset",
            made.clone(),
            Ops::default().delete_rrset(at, rtype),
            Vec::new(),
        ),
        (
            "a deletion of the name with the",
            made,
            Ops::default().delete_name(at),
            Vec::new(),
        ),
    ]
    .into_iter()
    .map(|(what, stands, ops, after)| Case {
        what: format!("{what} {rtype} at {at}"),
        at: at.to_ascii_lowercase(),
        rtype,
        protected,
        stands,
        ops,
        after,
        name_goes: what.contains("name"),
        by_name: false,
    })
    .collect()
}

/// Every kind, each at a name of its own, in a zone whose own list protects `proxy`: the six
/// built-in names, that label in capitals, a wildcard at the apex and below it, a DNAME below
/// the apex and at it, an NS below the apex beside an address, a DS beside a person's NS, and
/// the NS set of the apex, where only an update that leaves a record is not ignored.
pub fn cases(zone: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    for label in [
        "wpad",
        "isatap",
        "autodiscover",
        "lyncdiscover",
        "enterpriseregistration",
        "enterpriseenrollment",
        "PROXY",
        "*",
        "*.apps",
    ] {
        let protected = !label.starts_with('*');
        let at = format!("{label}.{zone}");
        cases.extend(kind(&at, protected, None, &a(81), &a(9)));
    }
    let (old, new) = (dname("old.test"), dname("other.test"));
    cases.extend(kind(&format!("alias.{zone}"), false, None, &old, &new));
    cases.extend(kind(zone, false, None, &old, &new));
    let (old, new) = (ns("ns.old.test"), ns("ns.other.test"));
    let at = format!("branch.{zone}");
    cases.extend(kind(&at, false, Some(&a(82)), &old, &new));
    let at = format!("signed.{zone}");
    cases.extend(kind(&at, false, Some(&old), &ds(1), &ds(2)));

    let (one, two) = (ns(&format!("ns1.{zone}")), ns(&format!("ns2.{zone}")));
    for (what, ops, after) in [
        (
            "an addition to the",
            Ops::default().add(zone, &new),
            vec![one.clone(), two.clone(), new.clone()],
        ),
        (
            "a swap of the",
            Ops::default()
                .add(zone, &new)
                .delete_record(zone, &one)
                .delete_record(zone, &two),
            vec![new.clone()],
        ),
        (
            "a deletion of one record of the",
            Ops::default().delete_record(zone, &two),
            vec![one.clone()],
        ),
    ] {
        cases.push(Case {
            what: format!("{what} NS set of {zone}"),
            at: zone.to_owned(),
            rtype: Rtype::NS,
            protected: false,
            stands: vec![vec![one.clone(), two.clone()]],
            ops,
            after,
            name_goes: false,
            by_name: false,
        });
    }
    cases
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn sorted(records: &[RecordData]) -> Vec<Vec<u8>> {
    let mut out: Vec<_> = records
        .iter()
        .map(|record| Rdata::from_data(record).as_bytes().to_vec())
        .collect();
    out.sort();
    out
}

/// The reason of the one refusal in `drafts`, if it is one of `by` with `code` and names `at`.
pub fn audited_reason<'a>(
    drafts: &'a [AuditDraft],
    by: &Sender,
    code: &str,
    at: &str,
) -> Option<&'a str> {
    let [draft] = drafts else { return None };
    let signer = match &by.principal {
        Some(principal) => ("principal", principal.to_string()),
        None => (
            "key",
            by.key_name
                .as_ref()
                .map_or_else(|| "none".to_owned(), ToString::to_string),
        ),
    };
    let context = |key: &str| draft.details.context.get(key).map(String::as_str);
    let right = draft.action.as_str() == "dns.update.refuse"
        && context("code") == Some(code)
        && context(signer.0) == Some(&signer.1);
    let reason = context("reason").filter(|reason| reason.contains(&at.to_ascii_lowercase()));
    reason.filter(|_| right)
}

/// A zone behind an update path.
pub struct Bench<'a> {
    pub zones: &'a ZoneService,
    pub zone: &'a Zone,
    pub path: &'a UpdatePath,
    pub directory: &'a Directory,
    pub catalog: &'a CatalogHandle,
    /// The TCP address of a server over `path`, which an update is then sent to.
    pub server: Option<SocketAddr>,
}

/// What the server at `to` answers `request` over a TCP connection of its own.
async fn over_tcp(to: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(to).await.expect("a connection");
    let length = u16::try_from(request.len()).expect("a message");
    stream.write_u16(length).await.expect("the length");
    stream.write_all(request).await.expect("the update");
    let length = stream.read_u16().await.expect("an answer");
    let mut answer = vec![0; usize::from(length)];
    stream.read_exact(&mut answer).await.expect("the answer");
    answer
}

impl Bench<'_> {
    /// Changes the update policy of the zone, which the node follows at once.
    pub async fn set_policy(&self, change: impl FnOnce(&mut UpdatePolicy)) {
        let view = self.zones.view(None).await.expect("view");
        let row = view.get_typed(&ZONES, &self.zone.id).expect("read");
        let mut update = row.expect("the zone").0.update;
        change(&mut update);
        let change = ZoneChange {
            update: Some(update),
            ..ZoneChange::default()
        };
        self.zones
            .update(&cx(), self.zone.id, change, None)
            .await
            .expect("policy");
        self.directory
            .load(self.zones, &mut HashMap::new())
            .await
            .expect("directory");
    }

    /// Sends the update over TCP, where an unsigned refusal keeps its extended error.
    pub async fn send(&self, by: &Sender, ops: &Ops) -> Reply {
        let mut message = Vec::new();
        write_request(
            &mut message,
            0x2136,
            &self.zone.name.to_wire(),
            (ops.needs.0, &ops.needs.1),
            (ops.updates.0, &ops.updates.1),
        );
        // EDNS, so that the answer carries the extended error.
        message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        message[11] = 1;
        if let Some(key) = &by.key {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs();
            assert!(Signer::request(key.clone()).sign(&mut message, now, 0, &[], MAX_MESSAGE_LEN));
        }
        let conn = Conn {
            client: SocketAddr::new(by.from.parse().expect("address"), 40_000),
            local: "192.0.2.53:53".parse().expect("local"),
            transport: QueryTransport::Tcp,
        };
        let answer = match self.server {
            Some(server) => over_tcp(server, &message).await,
            None => self.path.answer(&message, &conn).await.expect("an answer"),
        };
        let header = wire::parse_header(&answer).expect("header");
        let mut reply = Reply {
            rcode: u16::from(header.rcode),
            error: None,
            text: String::new(),
        };
        let mut pos = wire::questions_end(&answer, header.qdcount).expect("zone");
        for _ in 0..header.arcount {
            let record = wire::read_record(&answer, pos).expect("record");
            if record.rtype == wire::TYPE_OPT {
                for (code, value) in wire::options(record.data(&answer)) {
                    if code == wire::OPTION_EXTENDED_ERROR && value.len() >= 2 {
                        reply.error = Some(u16::from_be_bytes([value[0], value[1]]));
                        reply.text = String::from_utf8_lossy(&value[2..]).into_owned();
                    }
                }
            }
            pos = record.end();
        }
        reply
    }

    /// Waits until the index holds all that was written.
    pub async fn indexed(&self) {
        let revision = self.zones.view(None).await.expect("view").revision();
        wait_until_async("the index holds what was written", || async {
            self.catalog.revision() >= revision
        })
        .await;
    }

    /// What the node answers for `rtype` at `at`, once the index holds all that was written.
    pub async fn found(&self, at: &str, rtype: Rtype) -> &'static str {
        self.indexed().await;
        let catalog = self.catalog.load();
        let wire = name(at).to_wire();
        match catalog.index().lookup(&DefaultScopes, &wire, rtype) {
            Lookup::Answer { .. } => "an answer",
            Lookup::Delegation { .. } => "a referral",
            Lookup::Dname { .. } => "a redirection",
            Lookup::NxDomain { .. } => "no such name",
            _ => "something else",
        }
    }

    pub async fn rows(&self) -> Rows {
        let view = self.zones.view(None).await.expect("view");
        let all = KeyRange::all;
        Rows(
            view.scan_typed(&RRSETS, all(), usize::MAX, false)
                .expect("RRsets"),
            view.scan_typed(&NAME_OWNERS, all(), usize::MAX, false)
                .expect("owners"),
        )
    }

    /// The RRsets at `at` but the SOA, whose serial steps with every write.
    pub async fn sets(&self, at: &str) -> Vec<RrSet> {
        let (at, rows) = (name(at), self.rows().await);
        rows.0
            .into_iter()
            .map(|(_, set, _)| set)
            .filter(|set| set.zone == self.zone.id && set.name == at && set.rtype != Rtype::SOA)
            .collect()
    }

    pub async fn set(&self, at: &str, rtype: Rtype) -> Option<RrSet> {
        let sets = self.sets(at).await;
        sets.into_iter().find(|set| set.rtype == rtype)
    }

    pub async fn owner(&self, at: &str) -> Option<NameOwner> {
        let (at, rows) = (name(at), self.rows().await);
        let mut owners = rows.1.into_iter();
        let found = owners.find(|(key, ..)| key.zone == self.zone.id && key.name == at);
        found.map(|(_, owner, _)| owner)
    }

    /// Writes `records` at `at` as `origin`, or deletes the RRset without any.
    pub async fn write(&self, at: &str, rtype: Rtype, records: &[RecordData], origin: Origin) {
        let change = Change {
            op: if records.is_empty() {
                Op::Delete
            } else {
                Op::Set
            },
            scope: ScopeName::DEFAULT,
            name: name(at),
            rtype,
            ttl: (!records.is_empty()).then_some(300),
            records: records.to_vec(),
            take_over: true,
            origin,
        };
        self.zones
            .change_records(&cx(), self.zone.id, &[change], false)
            .await
            .expect("a person's change");
    }

    /// A person removes what stands at `at`, but for the NS set of the apex.
    pub async fn clear(&self, at: &str) {
        for set in self.sets(at).await {
            if set.name != self.zone.name || set.rtype != Rtype::NS {
                self.write(at, set.rtype, &[], Origin::Manual).await;
            }
        }
    }

    /// A person leaves exactly the RRsets of the case at its name (the apex keeps an NS set),
    /// and the name without an owner.
    async fn prepare(&self, case: &Case) {
        if self.owner(&case.at).await.is_some() {
            let at = name(&case.at);
            self.zones
                .release_owner(&cx(), self.zone.id, &ScopeName::DEFAULT, &at, None)
                .await
                .expect("released");
        }
        let wanted = |rtype: Rtype| case.stands.iter().any(|set| set[0].rtype() == rtype);
        for set in self.sets(&case.at).await {
            let apex = set.name == self.zone.name && set.rtype == Rtype::NS;
            if !apex && !wanted(set.rtype) {
                self.write(&case.at, set.rtype, &[], Origin::Manual).await;
            }
        }
        for set in &case.stands {
            self.write(&case.at, set[0].rtype(), set, Origin::Manual)
                .await;
        }
    }

    /// Sends each case as `by`: every one is REFUSED and leaves every row as it was. What
    /// was not is returned.
    pub async fn refuses(&self, by: &Sender, cases: &[Case]) -> Vec<String> {
        let mut wrong = Vec::new();
        for case in cases {
            self.prepare(case).await;
            let before = self.rows().await;
            let got = self.send(by, &case.ops).await;
            let written = self.rows().await != before;
            if !got.refused() || written {
                wrong.push(format!(
                    "{} by {}: rcode {}, extended error {:?}, written {written}",
                    case.what, by.what, got.rcode, got.error
                ));
            }
        }
        wrong
    }

    /// Sends each case as `by`: every one is done, with the sender's name on what it wrote
    /// and `owner` on each name that keeps one. What was not is returned.
    pub async fn does(&self, by: &Sender, cases: &[Case], owner: Option<&Sid>) -> Vec<String> {
        let mut wrong = Vec::new();
        for case in cases {
            self.prepare(case).await;
            let before = self.sets(&case.at).await;
            let got = self.send(by, &case.ops).await;
            let after = self.sets(&case.at).await;
            let (of_type, beside): (Vec<_>, Vec<_>) =
                after.into_iter().partition(|set| set.rtype == case.rtype);
            let written = match of_type.as_slice() {
                [] => case.after.is_empty(),
                [set] => {
                    let mut data: Vec<_> = set.rdata.iter().map(Rdata::as_bytes).collect();
                    data.sort_unstable();
                    data == sorted(&case.after)
                        && (set.origin, &set.key, &set.principal)
                            == (Origin::Dynamic, &by.key_name, &by.principal)
                }
                _ => false,
            };
            let apex = case.at == self.zone.name.as_str();
            let kept = before
                .into_iter()
                .filter(|set| set.rtype != case.rtype)
                .filter(|set| !case.name_goes || apex && set.rtype == Rtype::NS);
            let kept = beside == kept.collect::<Vec<_>>();
            let keeps = owner.filter(|_| !apex && !case.at.starts_with('*'));
            let named = case.after.is_empty()
                || self.owner(&case.at).await.and_then(|row| row.sid).as_ref() == keeps;
            if got.rcode != rcode::NOERROR || !written || !kept || !named {
                wrong.push(format!(
                    "{} by {}: rcode {} {:?}, written {written}, the rest kept {kept}, \
                     owner right {named}",
                    case.what, by.what, got.rcode, got.text
                ));
            }
        }
        wrong
    }

    /// Sends each case as `by`: every refusal is audited once, by its code, with its signer
    /// and the name, and with the type where the type is what is refused. `take` empties the
    /// audit sink. What was not is returned.
    pub async fn audits(
        &self,
        by: &Sender,
        cases: &[Case],
        take: impl Fn() -> Vec<AuditDraft>,
    ) -> Vec<String> {
        let mut wrong = Vec::new();
        for case in cases {
            self.prepare(case).await;
            take();
            self.send(by, &case.ops).await;
            let drafts = take();
            let code = if case.protected {
                "dns.update.service_name"
            } else {
                "dns.update.refused"
            };
            // A deletion of a name may name any of the types that stand there.
            let mut types: Vec<_> = case.stands.iter().map(|set| set[0].rtype()).collect();
            if !case.name_goes {
                types = vec![case.rtype];
            }
            types.retain(|rtype| *rtype != Rtype::A && !case.by_name);
            let right = audited_reason(&drafts, by, code, &case.at).is_some_and(|reason| {
                let mut words = reason.split(|c: char| !c.is_ascii_alphanumeric());
                types.is_empty()
                    || words.any(|word| types.iter().any(|rtype| word == rtype.to_string()))
            });
            if !right {
                let contexts: Vec<_> = drafts.iter().map(|draft| &draft.details.context).collect();
                wrong.push(format!("{} by {}: {contexts:?}", case.what, by.what));
            }
        }
        wrong
    }
}

fn srv(port: u16, target: &str) -> RecordData {
    RecordData::Srv {
        priority: 0,
        weight: 100,
        port,
        target: name(target),
    }
}

/// What a domain controller registers in its domain's zone but its NS at the apex.
pub fn registration(zone: &str) -> Vec<(String, RecordData)> {
    let host = format!("dc01.{zone}");
    vec![
        (format!("_ldap._tcp.{zone}"), srv(389, &host)),
        (format!("_ldap._tcp.site._sites.{zone}"), srv(389, &host)),
        (zone.to_owned(), a(2)),
        (zone.to_owned(), aaaa(2)),
        (format!("guid._msdcs.{zone}"), cname(&host)),
    ]
}

/// The NS that a controller which serves DNS itself registers at the apex.
pub fn registered_ns(zone: &str) -> (String, RecordData) {
    (zone.to_owned(), ns(&format!("dc01.{zone}")))
}

impl Bench<'_> {
    /// Adds each record as `by` in a message of its own: every one is done and stands with
    /// the sender's name. What was not is returned.
    pub async fn registers(&self, by: &Sender, records: &[(String, RecordData)]) -> Vec<String> {
        let mut wrong = Vec::new();
        for (at, record) in records {
            let got = self.send(by, &Ops::default().add(at, record)).await;
            let stands = self.set(at, record.rtype()).await.is_some_and(|set| {
                set.rdata.contains(&Rdata::from_data(record))
                    && (&set.key, &set.principal) == (&by.key_name, &by.principal)
            });
            if got.rcode != rcode::NOERROR || !stands {
                wrong.push(format!(
                    "{} at {at} by {}: {got:?}",
                    record.rtype(),
                    by.what
                ));
            }
        }
        wrong
    }
}

impl Bench<'_> {
    /// Sends `ops` as `by`: done, and at each name the type holds exactly these records, or
    /// nothing without any. What was not is returned.
    pub async fn step(
        &self,
        by: &Sender,
        what: &str,
        ops: Ops,
        after: &[(&str, Rtype, Vec<RecordData>)],
    ) -> Option<String> {
        let got = self.send(by, &ops).await;
        let mut right = got.rcode == rcode::NOERROR;
        for (at, rtype, records) in after {
            let set = self.set(at, *rtype).await;
            let mut held: Vec<_> = set
                .iter()
                .flat_map(|set| &set.rdata)
                .map(|data| data.as_bytes().to_vec())
                .collect();
            held.sort();
            right &= held == sorted(records);
        }
        (!right).then(|| format!("{what} by {}: {got:?}", by.what))
    }
}

/// The type of the record that marks a name with the client a DHCP server wrote it for.
pub const DHCID: Rtype = Rtype(49);

pub fn dhcid() -> RecordData {
    RecordData::Unknown {
        rtype: DHCID,
        data: HexBytes(vec![0, 1, 1, 7, 7, 7, 7]),
    }
}

/// What a DHCP server sends for a new lease: the address and the DHCID of the device, if
/// nobody has the name.
pub fn lease(at: &str) -> Ops {
    Ops::default()
        .needs(at, Rtype(TYPE_ANY), CLASS_NONE)
        .add(at, &a(40))
        .add(at, &dhcid())
}

/// What a refused lease at a wildcard reads first, whoever sends it and in every zone.
pub const NO_LEASE: &str = "needs no DHCID and no \"name not in use\" at a wildcard: ";

/// Every form of a DHCP server's update for a device that calls itself `*`: `at` is the
/// wildcard, where nothing stands, and `device` and `wpad` are names that stand before it in
/// the message.
fn leases(at: &str, device: &str, wpad: &str) -> Vec<(&'static str, Ops)> {
    let any = Rtype(TYPE_ANY);
    let (address, capitals) = (a(40), at.to_ascii_uppercase());
    let marked = |ops: Ops| ops.add(at, &a(40)).add(at, &dhcid());
    let free = |ops: Ops| ops.needs(at, any, CLASS_NONE).add(at, &a(40));
    let ops = Ops::default;
    vec![
        ("a new lease", lease(at)),
        ("one without its DHCID", free(ops())),
        ("one without a prerequisite", marked(ops())),
        (
            "one that replaces both RRsets",
            marked(ops().delete_rrset(at, Rtype::A).delete_rrset(at, DHCID)),
        ),
        (
            "an address where no DHCID is",
            ops().needs(at, DHCID, CLASS_NONE).add(at, &address),
        ),
        (
            "one with the older TXT mark",
            free(ops()).add(at, &txt("31c0ffee")),
        ),
        (
            "one behind the lease of another device",
            free(ops().add(device, &address)),
        ),
        (
            "one behind a protected name",
            free(ops().add(wpad, &address)),
        ),
        (
            "one whose prerequisite has the name in capitals",
            ops().needs(&capitals, any, CLASS_NONE).add(at, &address),
        ),
    ]
}

/// One message of a program: what it is, its operations, and what two names hold after it.
type Message<'a> = (&'static str, Ops, [(&'a str, Rtype, Vec<RecordData>); 2]);

/// What a cluster's ingress controller sends: a wildcard with its mark at `beside`, both
/// replaced, both deleted.
fn ingress<'a>(star: &'a str, beside: &'a str) -> [Message<'a>; 3] {
    let (address, text) = (Rtype::A, Rtype::TXT);
    let mark = txt("heritage=ingress");
    let holds = |last| {
        let marks = (beside, text, vec![mark.clone()]);
        [(star, address, vec![a(last)]), marks]
    };
    let delete = || {
        Ops::default()
            .delete_rrset(star, address)
            .delete_rrset(beside, text)
    };
    [
        (
            "a new wildcard",
            Ops::default().add(star, &a(30)).add(beside, &mark),
            holds(30),
        ),
        (
            "its change",
            delete().add(star, &a(31)).add(beside, &mark),
            holds(31),
        ),
        (
            "its deletion",
            delete(),
            [(star, address, Vec::new()), (beside, text, Vec::new())],
        ),
    ]
}

impl Bench<'_> {
    fn at(&self, label: &str) -> String {
        format!("{label}.{}", self.zone.name)
    }

    /// The programs that hold a key: a cluster's ingress controller with a wildcard and its
    /// mark beside it or at a name of its own, and [`Self::tools`]. Every update is done and
    /// no name gets an owner. What was not is returned.
    pub async fn programs(&self, key: &Sender) -> Vec<String> {
        let (star, aside) = (self.at("*.apps"), self.at("a-any.apps"));
        let mut wrong = Vec::new();
        for beside in [&star, &aside] {
            for (what, ops, after) in ingress(&star, beside) {
                wrong.extend(self.step(key, what, ops, &after).await);
            }
        }
        wrong.extend(self.tools(key).await);
        wrong
    }

    /// Every message of the ingress controller is REFUSED and writes nothing, whether its
    /// wildcard stands from before or not. What was not is returned.
    pub async fn refuses_ingress(&self, key: &Sender) -> Vec<String> {
        let (star, aside) = (self.at("*.apps"), self.at("a-any.apps"));
        let mut wrong = Vec::new();
        for beside in [&star, &aside] {
            for (what, ops, _) in ingress(&star, beside) {
                let before = self.rows().await;
                let got = self.send(key, &ops).await;
                if !got.refused() || self.rows().await != before {
                    wrong.push(format!("{what}, marked at {beside}: {got:?}"));
                }
                self.write(&star, Rtype::A, &[a(30)], Origin::Dynamic).await;
            }
            self.write(&star, Rtype::A, &[], Origin::Manual).await;
        }
        wrong
    }

    /// The programs that write ordinary names with a key: a certificate tool and a DHCP
    /// server. Every update is done and no name gets an owner. What was not is returned.
    pub async fn tools(&self, key: &Sender) -> Vec<String> {
        let mut wrong = Vec::new();
        for challenge in [self.at("_acme-challenge"), self.at("_acme-challenge.www")] {
            let (challenge, token) = (challenge.as_str(), txt("token"));
            let add = Ops::default().add(challenge, &token);
            let after = [(challenge, Rtype::TXT, vec![token.clone()])];
            wrong.extend(self.step(key, "a challenge", add, &after).await);
            let delete = Ops::default().delete_record(challenge, &token);
            let gone = [(challenge, Rtype::TXT, Vec::new())];
            wrong.extend(self.step(key, "its deletion", delete, &gone).await);
        }
        let device = self.at("pc07");
        let leased = [(device.as_str(), Rtype::A, vec![a(40)])];
        wrong.extend(self.step(key, "a lease", lease(&device), &leased).await);
        if !self.rows().await.1.is_empty() {
            wrong.push("a name got an owner".to_owned());
        }
        wrong
    }
}

/// Every update that the writer of an address at `at` has left once the name is guarded: the
/// same record again, a change and the three deletions.
pub fn again(at: &str, held: &RecordData) -> [(&'static str, Ops); 5] {
    let ops = Ops::default;
    [
        ("the same again", ops().add(at, held)),
        ("a change", ops().delete_rrset(at, Rtype::A).add(at, &a(99))),
        ("a deletion of the record", ops().delete_record(at, held)),
        ("a deletion of the RRset", ops().delete_rrset(at, Rtype::A)),
        ("a deletion of the name", ops().delete_name(at)),
    ]
}

impl Bench<'_> {
    /// Sends every form of a lease as `by`, at a wildcard at the apex and at one below it:
    /// each is REFUSED for being one, writes nothing, not even the ordinary name before it,
    /// and is audited once by the general code. `take` empties the audit sink. What was not
    /// is returned.
    pub async fn refuses_leases(
        &self,
        by: &Sender,
        take: impl Fn() -> Vec<AuditDraft>,
    ) -> Vec<String> {
        let (device, wpad) = (self.at("pc07"), self.at("wpad"));
        let mut wrong = Vec::new();
        for star in [self.at("*"), self.at("*.apps")] {
            for (what, ops) in leases(&star, &device, &wpad) {
                self.indexed().await;
                let before = self.rows().await;
                take();
                let got = self.send(by, &ops).await;
                let drafts = take();
                let audited = audited_reason(&drafts, by, "dns.update.refused", &star).is_some();
                let written = self.rows().await != before;
                let right = got.refused() && got.text.starts_with(NO_LEASE);
                if !right || written || !audited {
                    wrong.push(format!(
                        "{what} at {star} by {}: {got:?}, written {written}, audited {audited}",
                        by.what
                    ));
                }
                if written {
                    for at in [&star, &device, &wpad] {
                        self.clear(at).await;
                    }
                }
            }
        }
        wrong
    }
}
