//! The reservation cells of a mirrored scope, each against the real prepare, the real DHCP
//! image and the real check of step 1. A cell is the reservation's address R, the interface
//! K that holds Windows' key S, who made them, and K's form. The tests hold four promises:
//!
//! - every silent cell serves R to every form Windows served S in, the accepted limits
//!   written out as misses;
//! - every other cell blocks step 1 and the prepare;
//! - a row that says to delete address R, followed as written, destroys exactly that address,
//!   and the next diff is a create or a conversion that the prepare writes;
//! - a conflict row, followed by the one ordinary edit it names, ends with an empty diff and
//!   step 1 passing, without a prefix or scope of the person's.
//!
//! Where an expectation rests on a decision that could go another way, the test says so in a
//! "depends on" line.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;
use tenko_core::{
    NodeId,
    ipam::Meta,
    migrate::{codes, plan::TakeoverPlan, tables::RUNS},
    serde_util::to_hex,
};
use tenko_migrate::{
    mirror::MirrorService,
    takeover::check::{CheckInput, check},
};
use tenko_store::Store;

use super::*;

/// The reservation's address R, and two other addresses of the scope.
const R: &str = "192.0.2.10";
const ELSEWHERE: &str = "192.0.2.20";
const SECOND_ADDRESS: &str = "192.0.2.21";

/// The scope as the check of step 1 names it.
const SCOPE: &str = "192.0.2.0/24";

/// Another client's hardware address X, also the key of another reservation.
const X: [u8; 6] = [0, 0, 0x5e, 0, 0x53, 0x77];

/// A hardware type other than Ethernet (IEEE 802).
const OTHER_HTYPE: u8 = 6;

/// Windows' key S of `len` (at least six) octets.
fn s(len: usize) -> Vec<u8> {
    let mut key = vec![0, 0, 0x5e, 0, 0x53, 1];
    key.extend((2u8..).take(len - 6));
    key
}

fn mac(bytes: &[u8]) -> String {
    let octets: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    octets.join(":")
}

/// Windows' reservation of S at `ip` as the exporter writes it: `mac` for six octets.
fn windows(ip: &str, s: &[u8]) -> Value {
    let client = if s.len() == 6 {
        json!({ "mac": mac(s) })
    } else {
        json!({ "client_id": to_hex(s) })
    };
    json!({ "ip": ip, "client": client, "name": "srv" })
}

/// The form of an interface's identity.
#[derive(Clone, Copy, Debug)]
enum Form {
    /// Marked: Windows' key S alone.
    M,
    /// `mac` S (six octets only).
    H,
    /// `client_id` of the type octet and S.
    C(u8),
    /// `client_id` S itself, the raw shape an earlier build of the run wrote.
    W,
    /// The MAC address X, another client's.
    X,
}

/// `eth0` of `form` for the key `s`.
fn eth0(form: Form, s: &[u8]) -> Value {
    match form {
        Form::M => json!({ "windows_key": to_hex(s) }),
        Form::H => json!({ "mac": mac(s) }),
        Form::C(t) => json!({ "client_id": to_hex(&[&[t][..], s].concat()) }),
        Form::W => json!({ "client_id": to_hex(s) }),
        Form::X => json!({ "mac": mac(&X) }),
    }
}

/// The text of the one action: delete address R. Only a `bound` address has a host and an
/// interface that stay.
fn delete_r(bound: bool) -> String {
    let stay = if bound {
        " the host and interface stay;"
    } else {
        ""
    };
    format!(
        "delete address {R}: its DNS name (and the records IPAM made from it), description, tags and custom fields go;{stay} the prepare then writes the reservation"
    )
}

/// A principal of another, closed run.
fn closed_run() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: tenko_core::UserId::generate(),
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: Some(DelegationId::generate()),
    })
}

/// A request of a form Windows served S in, named for a failure message.
type Served = (String, Vec<u8>, Vec<u8>);

/// Every form of W(S): option 61 of the type octets 00, 01, 7f and ff and S, from another
/// `chaddr` and from `chaddr` S; no option 61 with `chaddr` S, Ethernet or another hardware
/// type.
fn every_form(s: &[u8]) -> Vec<Served> {
    let mut forms = Vec::new();
    for t in [0x00, 0x01, 0x7f, 0xff] {
        let option = [&[t][..], s].concat();
        let (identity, hardware) = request(Some(&option), &X);
        forms.push((format!("61 {t:02x}+S from X"), identity, hardware));
        let (identity, hardware) = request(Some(&option), s);
        forms.push((format!("61 {t:02x}+S from S"), identity, hardware));
    }
    let (identity, hardware) = request(None, s);
    forms.push(("no 61, chaddr S".to_owned(), identity, hardware));
    let other = [&[0, OTHER_HTYPE][..], s].concat();
    forms.push(("no 61, chaddr S, htype 6".to_owned(), other.clone(), other));
    forms
}

/// The forms a person's `mac` S row misses: option 61 from another `chaddr`, and no option 61
/// with a hardware type other than Ethernet.
const MAC_ROW_MISSES: [&str; 5] = [
    "61 00+S from X",
    "61 01+S from X",
    "61 7f+S from X",
    "61 ff+S from X",
    "no 61, chaddr S, htype 6",
];

impl Run {
    /// `commands`, in their JSON form, through IPAM as `cx`.
    async fn ipam_as(&self, cx: &RequestCtx, commands: Value) {
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        self.ipam(cx, &commands).await;
    }

    /// A host `name` of `mode` written as `cx`, with `eth0` and the addresses `ips` on it,
    /// each (address, status); the host's and the interface's ids.
    async fn holder(
        &self,
        cx: &RequestCtx,
        name: &str,
        mode: &str,
        mut eth0: Value,
        ips: &[(&str, &str)],
    ) -> (HostId, InterfaceId) {
        let (host, interface) = (HostId::generate(), InterfaceId::generate());
        (eth0["id"], eth0["name"]) = (json!(interface), json!("eth0"));
        let args = json!({ "id": host, "name": name, "mode": mode, "interfaces": [eth0] });
        let mut commands = vec![json!({ "op": "create_host", "args": args })];
        for (ip, status) in ips {
            let args = json!({ "ip": ip, "interface": interface, "status": status });
            commands.push(json!({ "op": "create_address", "args": args }));
        }
        self.ipam_as(cx, Value::Array(commands)).await;
        (host, interface)
    }

    /// A person's address R with a DNS name, a description, a tag and a custom field, on
    /// `interface` when given.
    async fn persons_address(&self, interface: Option<InterfaceId>) {
        let field =
            json!({ "key": "owner", "kind": { "type": "text" }, "applies_to": ["address"] });
        let address = json!({
            "ip": R, "interface": interface, "dns_name": "nas01.corp.example.test",
            "description": "rack 4", "tags": ["lab"],
            "custom": { "owner": { "type": "text", "value": "ops" } }
        });
        self.person_ipam(json!([
            { "op": "create_custom_field", "args": field },
            { "op": "create_address", "args": address }
        ]))
        .await;
    }

    /// The live address at `ip`.
    async fn address_at(&self, ip: &str) -> Option<Address> {
        let view = self.view().await;
        let rows = view.scan_typed(&ADDRESSES, KeyRange::all(), usize::MAX, false);
        (rows.expect("read").into_iter())
            .map(|(_, address, _)| address)
            .find(|address| address.ip == super::ip(ip) && !address.meta.is_deleted())
    }

    /// The reservation rows of the diff at R, as (item, action, reason).
    async fn at_r(&self) -> Vec<(String, String, String)> {
        let rows = self.rows_at(CIDR).await.into_iter();
        rows.filter(|(item, _, _)| item == R).collect()
    }

    /// `cx` changes only the description of `id`, a host, interface or address (`op`).
    async fn describe(&self, cx: &RequestCtx, op: &str, id: Value) {
        let args = json!({ "id": id, "patch": { "description": "checked" } });
        self.ipam_as(cx, json!([{ "op": op, "args": args }])).await;
    }
}

/// Every IPAM object with its revision, by table and id, and whether a person made it.
async fn objects(run: &Run) -> BTreeMap<String, (bool, String)> {
    fn add<K: KeyCodec + Debug, V: Serialize + DeserializeOwned + Debug>(
        view: &dyn ReadView,
        table: &TableDef<K, V>,
        meta: fn(&V) -> &Meta,
        run: DelegationId,
        into: &mut BTreeMap<String, (bool, String)>,
    ) {
        let rows = view.scan_typed(table, KeyRange::all(), usize::MAX, false);
        for (key, row, at) in rows.expect("read") {
            let persons = meta(&row).created.by.delegation() != Some(run);
            let name = format!("{:?} {key:?}", table.name());
            into.insert(name, (persons, format!("{row:?}@{at:?}")));
        }
    }
    let view = run.view().await;
    let (view, id, mut all) = (view.as_ref(), run.id, BTreeMap::new());
    add(view, &PREFIXES, |row| &row.meta, id, &mut all);
    add(view, &RANGES, |row| &row.meta, id, &mut all);
    add(view, &HOSTS, |row| &row.meta, id, &mut all);
    add(view, &INTERFACES, |row| &row.meta, id, &mut all);
    add(view, &ADDRESSES, |row| &row.meta, id, &mut all);
    all
}

/// The objects of `all` a person made.
fn persons(all: &BTreeMap<String, (bool, String)>) -> BTreeMap<String, String> {
    (all.iter())
        .filter(|(_, (persons, _))| *persons)
        .map(|(key, (_, row))| (key.clone(), row.clone()))
        .collect()
}

/// The objects that differ between `before` and `after`, by table and id.
fn changed(
    before: &BTreeMap<String, (bool, String)>,
    after: &BTreeMap<String, (bool, String)>,
) -> BTreeSet<String> {
    let keys = before.keys().chain(after.keys());
    keys.filter(|key| before.get(*key) != after.get(*key))
        .cloned()
        .collect()
}

/// The real check of step 1 on the scope, with no window bound: its code and item. A scope
/// that passes every check of the diff reaches the window's binding,
/// `migrate.run.binding`.
async fn step_1(run: &Run) -> (String, String) {
    let store: Arc<dyn Store> = run.env.store.clone();
    let service = MirrorService::new(store, Arc::clone(&run.env.service));
    let view = run.view().await;
    let (record, _) = (view.get_typed(&RUNS, &run.id).expect("read")).expect("the run");
    let plan: TakeoverPlan =
        serde_json::from_value(tenko_auth::testing::approval::plan()).expect("the plan");
    let relay_seen = |_: IpNet, _: IpNet| None;
    let input = CheckInput {
        service: &service,
        run: &record,
        plan: &plan,
        mirror: run.mirror.parse().expect("an id"),
        scope: SCOPE.parse().expect("a network"),
        relay_seen: &relay_seen,
        decline_hold_secs: 3_600,
        node: NodeId(1),
    };
    let refused = check(view.as_ref(), &input).expect_err("no window is bound");
    let item = refused.params.get("item").cloned().unwrap_or_default();
    (refused.code.into_owned(), item)
}

/// Step 1 refuses the scope for R.
async fn step_1_blocks(run: &Run, label: &str) {
    let expected = (codes::TAKEOVER_DIFF.to_owned(), R.to_owned());
    assert_eq!(step_1(run).await, expected, "{label}: step 1");
}

/// Step 1 refuses the scope for the one option nobody has set and the zone nobody has chosen,
/// and passes every check of the diff once a person sets them.
async fn step_1_passes(run: &Run, label: &str) {
    let left = (codes::TAKEOVER_DIFF.to_owned(), "scope:3,ddns".to_owned());
    assert_eq!(step_1(run).await, left, "{label}: step 1");
    run.person_completes_the_scope().await;
    let (code, item) = step_1(run).await;
    assert_eq!(code, codes::RUN_BINDING, "{label}: step 1 ({item})");
}

/// A blocked cell: its one row at R is a decision, which step 1 and the prepare refuse, and the
/// prepare writes nothing; the row's reason.
async fn blocks(run: &Run, label: &str) -> String {
    let rows = run.at_r().await;
    assert_eq!(rows.len(), 1, "{label}: {rows:?}");
    assert_eq!(rows[0].1, "decide", "{label}: {rows:?}");
    step_1_blocks(run, label).await;
    let revision = run.revision();
    run.prepare()
        .await
        .assert_problem(409, "migrate.takeover.diff");
    assert_eq!(run.revision(), revision, "{label}: nothing is written");
    rows[0].2.clone()
}

/// A conflict row: it names the person's interface `eth0` of `host`, and ends by saying not to
/// create a prefix or scope.
async fn conflict(run: &Run, host: &str, label: &str) {
    let reason = blocks(run, label).await;
    let named = format!("interface \"eth0\" of host \"{host}\" holds ");
    let ending = "; do not create a prefix or scope for this network";
    assert!(
        reason.starts_with(&named) && reason.ends_with(ending),
        "{label}: {reason}"
    );
}

/// After a person's edit: the row at R is one of `next` (none: no row), the prepare writes it,
/// the diff at R is then empty, step 1 passes, the prepare changed nothing of the person's,
/// and no prefix or scope is a person's.
async fn settles(run: &Run, next: &[&str], label: &str) {
    let actions: Vec<String> = (run.at_r().await.into_iter())
        .map(|(_, action, _)| action)
        .collect();
    let expected = usize::from(!next.is_empty());
    assert!(
        actions.len() == expected && actions.iter().all(|a| next.contains(&a.as_str())),
        "{label}: {actions:?}, expected one of {next:?}"
    );
    let before = persons(&objects(run).await);
    prefix_of(&run.prepare().await);
    assert_eq!(run.at_r().await, Vec::new(), "{label}: after the prepare");
    assert_eq!(
        persons(&objects(run).await),
        before,
        "{label}: the person's"
    );
    step_1_passes(run, label).await;
    let view = run.view().await;
    let prefixes = not_ours(view.as_ref(), &PREFIXES, |row| &row.meta.created.by, run.id);
    let scopes = not_ours(view.as_ref(), &SCOPES, |row| &row.created.by, run.id);
    assert_eq!((prefixes, scopes), (vec![], vec![]), "{label}: a person's");
}

/// The interface that holds R is the run's, marked with `s` alone.
async fn marked_at_r(run: &Run, s: &[u8], label: &str) {
    let address = run.address_at(R).await.expect("an address at R");
    let interface = address.interface.expect("bound");
    let view = run.view().await;
    let (eth0, _) = (view.get_typed(&INTERFACES, &interface).expect("read")).expect("eth0");
    let key = eth0.windows_key.map(|key| key.0);
    assert_eq!(
        (eth0.mac, eth0.client_id, key),
        (None, None, Some(s.to_vec())),
        "{label}"
    );
    assert_eq!(eth0.meta.created.by.delegation(), Some(run.id), "{label}");
}

/// The one action followed as written (R `bound` to an interface or not): the person deletes
/// address R through IPAM, which changes that address and nothing else; the next row at R is
/// one of `next`, the prepare writes a marked row, and step 1 passes.
async fn follow_delete_r(run: &Run, s: &[u8], bound: bool, next: &[&str], label: &str) {
    assert_eq!(
        blocks(run, label).await,
        delete_r(bound),
        "{label}: the text"
    );
    let address = run.address_at(R).await.expect("an address at R");
    let before = objects(run).await;
    let object = json!({ "kind": "address", "id": address.id });
    run.person_ipam(json!([{ "op": "delete", "args": { "object": object } }]))
        .await;
    let destroyed = changed(&before, &objects(run).await);
    let expected = BTreeSet::from([format!("{:?} {:?}", ADDRESSES.name(), address.id)]);
    assert_eq!(destroyed, expected, "{label}: what the deletion changed");
    assert!(run.address_at(R).await.is_none(), "{label}");
    assert!(!next.is_empty(), "{label}: a row follows");
    settles(run, next, label).await;
    marked_at_r(run, s, label).await;
}

/// A silent cell: before the prepare the row at R is `row` (none: kept), and a row blocks
/// step 1; after it no row is left and step 1 passes; switched on, the real image gives R's
/// host (`holder`, else the run's marked row) to every form of W(S) but `misses`.
async fn silent(
    run: &Run,
    prefix: PrefixId,
    s: &[u8],
    row: Option<&str>,
    holder: Option<HostId>,
    misses: &[&str],
    label: &str,
) {
    let actions: Vec<String> = (run.at_r().await.into_iter())
        .map(|(_, action, _)| action)
        .collect();
    assert_eq!(actions, Vec::from_iter(row.map(str::to_owned)), "{label}");
    if row.is_some() {
        step_1_blocks(run, label).await;
    }
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    if row.is_none() {
        assert_eq!(
            run.revision(),
            revision,
            "{label}: a kept row writes nothing"
        );
    }
    assert_eq!(run.at_r().await, Vec::new(), "{label}: after the prepare");
    step_1_passes(run, label).await;
    let host = if let Some(host) = holder {
        host
    } else {
        marked_at_r(run, s, label).await;
        let interface = run.address_at(R).await.and_then(|a| a.interface);
        let view = run.view().await;
        let held = view.get_typed(&INTERFACES, &interface.expect("bound"));
        held.expect("read").expect("eth0").0.host
    };
    run.person_changes(prefix, switched(true)).await;
    let mut served = Vec::new();
    let mut expected = Vec::new();
    for (form, identity, hardware) in every_form(s) {
        let found = served_to(run, prefix, &identity, &hardware).await;
        expected.push((
            form.clone(),
            (!misses.contains(&form.as_str())).then_some(host),
        ));
        served.push((form, found));
    }
    assert_eq!(served, expected, "{label}: |S| = {}", s.len());
}

/// A run whose prefix and scope exist, with no reservation yet; the scope's prefix.
async fn prepared() -> (Run, PrefixId) {
    let run = run().await;
    let prefix = prefix_of(&run.prepare().await);
    (run, prefix)
}

// (a) and (c): the silent cells, for every length of S.

/// Cell 1: no address and no holder: a create, which blocks step 1 until the prepare writes
/// the marked row.
#[tokio::test]
async fn cell_1_a_new_reservation_is_served_in_every_form() {
    for len in [6, 9, 16] {
        let (run, prefix) = prepared().await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        silent(&run, prefix, &s(len), Some("create"), None, &[], "1").await;
    }
}

/// Cell 2: the run's row of S elsewhere, Windows moved it to R: converted in place.
#[tokio::test]
async fn cell_2_the_runs_holder_elsewhere_is_converted_and_served() {
    for len in [6, 9, 16] {
        let (run, prefix) = prepared().await;
        run.reserve(2, json!([windows(ELSEWHERE, &s(len))])).await;
        prefix_of(&run.prepare().await);
        run.reserve(3, json!([windows(R, &s(len))])).await;
        run.sit_again().await;
        silent(&run, prefix, &s(len), Some("update"), None, &[], "2").await;
    }
}

/// Cell 7: the run's own row at R, all its own, in an earlier build's shape (raw
/// `client_id` S, and `mac` S for six octets): converted to the marked row.
#[tokio::test]
async fn cell_7_the_runs_own_earlier_row_is_converted_and_served() {
    for (len, form) in [(6, Form::W), (6, Form::H), (9, Form::W), (16, Form::W)] {
        let (run, prefix) = prepared().await;
        let own = run.own().await;
        let row = eth0(form, &s(len));
        run.holder(&own, "srv", "reserved", row, &[(R, "active")])
            .await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        run.sit_again().await;
        let label = format!("7 {form:?}");
        silent(&run, prefix, &s(len), Some("update"), None, &[], &label).await;
    }
}

/// Cell 8: the run's marked row at R whose address a person changed is kept as cell 9 keeps
/// it; the run's `mac` S row with such an address is kept as cell 10 keeps it.
#[tokio::test]
async fn cell_8_the_runs_holder_of_a_persons_address_is_kept_and_served() {
    for len in [6, 9, 16] {
        let (run, prefix) = prepared().await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        prefix_of(&run.prepare().await);
        let address = run.address_at(R).await.expect("the marked row");
        run.describe(&run.person().await, "update_address", json!(address.id))
            .await;
        run.sit_again().await;
        let holder = Some(run.eth0("srv").await.host);
        silent(&run, prefix, &s(len), None, holder, &[], "8 M").await;
    }
    // depends on: a person's MAC row is kept with its limit.
    let (run, prefix) = prepared().await;
    let own = run.own().await;
    let row = eth0(Form::H, &s(6));
    let (host, _) = run
        .holder(&own, "srv", "reserved", row, &[(R, "active")])
        .await;
    let address = run.address_at(R).await.expect("the run's address");
    run.describe(&run.person().await, "update_address", json!(address.id))
        .await;
    run.reserve(2, json!([windows(R, &s(6))])).await;
    run.sit_again().await;
    let misses = MAC_ROW_MISSES;
    silent(&run, prefix, &s(6), None, Some(host), &misses, "8 H").await;
}

/// Cell 9: another's marked row of S at R, reserved, active or planned: kept.
#[tokio::test]
async fn cell_9_anothers_marked_row_is_kept_and_served() {
    for len in [6, 9, 16] {
        for (who, status) in [
            ("person", "active"),
            ("person", "planned"),
            ("closed run", "active"),
        ] {
            let (run, prefix) = prepared().await;
            let cx = if who == "person" {
                run.person().await
            } else {
                closed_run()
            };
            let row = eth0(Form::M, &s(len));
            let (host, _) = run
                .holder(&cx, "nas01", "reserved", row, &[(R, status)])
                .await;
            run.reserve(2, json!([windows(R, &s(len))])).await;
            let label = format!("9 {who} {status}");
            silent(&run, prefix, &s(len), None, Some(host), &[], &label).await;
        }
    }
}

/// Cell 10: a person's reserved `mac` S row at R is kept; it misses the forms of L1.
#[tokio::test]
async fn cell_10_a_persons_mac_row_is_kept_with_its_misses() {
    // depends on: a person's MAC row is kept with its limit.
    let (run, prefix) = prepared().await;
    let row = eth0(Form::H, &s(6));
    let (host, _) = run
        .holder(
            &run.person().await,
            "nas01",
            "reserved",
            row,
            &[(R, "active")],
        )
        .await;
    run.reserve(2, json!([windows(R, &s(6))])).await;
    let misses = MAC_ROW_MISSES;
    silent(&run, prefix, &s(6), None, Some(host), &misses, "10").await;
}

/// Cell 13: the run's row at R alone on its interface, Windows changed the key to S: the
/// interface follows.
#[tokio::test]
async fn cell_13_the_runs_row_of_another_key_follows_and_is_served() {
    for len in [6, 9, 16] {
        let (run, prefix) = prepared().await;
        run.reserve(2, json!([windows(R, &X)])).await;
        prefix_of(&run.prepare().await);
        run.reserve(3, json!([windows(R, &s(len))])).await;
        run.sit_again().await;
        silent(&run, prefix, &s(len), Some("update"), None, &[], "13").await;
    }
}

// (b) and (c): the cells whose row says to delete address R, followed as written.
// depends on (all of them): one action only, and person rows are decide rows.

/// Cell 4: a person's unbound address at R, no holder of S.
#[tokio::test]
async fn cell_4_deleting_a_persons_unbound_address_lets_the_prepare_write() {
    // depends on: a person's unbound address at R gets the one action.
    for len in [6, 9] {
        let (run, _) = prepared().await;
        run.persons_address(None).await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        follow_delete_r(&run, &s(len), false, &["create"], "4").await;
    }
}

/// Cell 5: a person's unbound address at R, the run's holder of S elsewhere.
#[tokio::test]
async fn cell_5_deleting_a_persons_unbound_address_lets_the_runs_row_follow() {
    for len in [6, 9] {
        let (run, _) = prepared().await;
        run.reserve(2, json!([windows(ELSEWHERE, &s(len))])).await;
        prefix_of(&run.prepare().await);
        run.persons_address(None).await;
        run.reserve(3, json!([windows(R, &s(len))])).await;
        run.sit_again().await;
        follow_delete_r(&run, &s(len), false, &["update", "create"], "5").await;
    }
}

/// Cell 8 of an earlier build's raw row: the run's raw `client_id` S row at R whose address a
/// person changed.
#[tokio::test]
async fn cell_8_deleting_a_persons_address_on_the_runs_raw_row_lets_it_convert() {
    for len in [6, 9] {
        let (run, _) = prepared().await;
        let own = run.own().await;
        let row = eth0(Form::W, &s(len));
        run.holder(&own, "srv", "reserved", row, &[(R, "active")])
            .await;
        let address = run.address_at(R).await.expect("the run's address");
        run.describe(&run.person().await, "update_address", json!(address.id))
            .await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        run.sit_again().await;
        follow_delete_r(&run, &s(len), true, &["update"], "8 W").await;
    }
}

/// Cell 14: R on an interface of another key, the run's beside another address or a
/// person's of either mode, and no holder of S.
#[tokio::test]
async fn cell_14_deleting_r_on_an_interface_of_another_key_lets_the_prepare_write() {
    for len in [6, 9] {
        for variant in [
            "run, not alone",
            "person static",
            "person reserved, two addresses",
        ] {
            let (run, _) = prepared().await;
            let person = run.person().await;
            let row = eth0(Form::X, &X);
            match variant {
                "run, not alone" => {
                    let own = run.own().await;
                    let marked = eth0(Form::M, &X);
                    let both = [(R, "active"), (SECOND_ADDRESS, "active")];
                    // Not Windows' name, so the new row takes it at once.
                    run.holder(&own, "old", "reserved", marked, &both).await;
                }
                "person static" => {
                    run.holder(&person, "pc01", "static", row, &[(R, "active")])
                        .await;
                }
                _ => {
                    let both = [(R, "active"), (SECOND_ADDRESS, "active")];
                    run.holder(&person, "pc01", "reserved", row, &both).await;
                }
            }
            run.reserve(2, json!([windows(R, &s(len))])).await;
            run.sit_again().await;
            let label = format!("14 {variant}");
            follow_delete_r(&run, &s(len), true, &["create"], &label).await;
        }
    }
}

/// Cell 15: R on a person's interface of another key, the run's holder of S elsewhere.
#[tokio::test]
async fn cell_15_deleting_r_on_anothers_interface_lets_the_runs_row_follow() {
    for len in [6, 9] {
        for mode in ["static", "reserved"] {
            let (run, _) = prepared().await;
            run.reserve(2, json!([windows(ELSEWHERE, &s(len))])).await;
            prefix_of(&run.prepare().await);
            let row = eth0(Form::X, &X);
            run.holder(&run.person().await, "pc01", mode, row, &[(R, "active")])
                .await;
            run.reserve(3, json!([windows(R, &s(len))])).await;
            run.sit_again().await;
            let label = format!("15 {mode}");
            follow_delete_r(&run, &s(len), true, &["update", "create"], &label).await;
        }
    }
}

// (e): ownership comes from stamps, never from shape.

/// An interface in exactly the shape of an earlier build's raw row (`client_id` S, no MAC
/// address, no key) that is not wholly this run's is a person's row: the one action, never a
/// conversion, and the prepare leaves it as it was.
#[tokio::test]
async fn a_raw_shaped_row_not_wholly_the_runs_is_a_persons_row() {
    for len in [6, 9] {
        for who in [
            "person",
            "closed run",
            "run, host changed",
            "run, interface changed",
        ] {
            let (run, _) = prepared().await;
            let cx = match who {
                "person" => run.person().await,
                "closed run" => closed_run(),
                _ => run.own().await,
            };
            let row = eth0(Form::W, &s(len));
            let (host, interface) = run
                .holder(&cx, "srv", "reserved", row, &[(R, "active")])
                .await;
            let person = run.person().await;
            match who {
                "run, host changed" => run.describe(&person, "update_host", json!(host)).await,
                "run, interface changed" => {
                    run.describe(&person, "update_interface", json!(interface))
                        .await;
                }
                _ => {}
            }
            run.reserve(2, json!([windows(R, &s(len))])).await;
            run.sit_again().await;
            let before = objects(&run).await;
            let label = format!("{who}, |S| = {len}");
            assert_eq!(blocks(&run, &label).await, delete_r(true), "{label}");
            assert_eq!(objects(&run).await, before, "{label}: as it was");
        }
    }
}

// (f) and (c): each conflict cell, followed by the one edit its text names.
// depends on (all of them): person rows are decide rows.

/// Cell 3: no address at R, a person's reserved holder of S: once the person creates address
/// R on it, the row is kept. A `client_id` holder stays a conflict.
#[tokio::test]
async fn cell_3_creating_r_on_the_persons_holder_keeps_the_row() {
    for (len, form) in [(6, Form::M), (6, Form::H), (9, Form::M), (16, Form::M)] {
        let (run, _) = prepared().await;
        let row = eth0(form, &s(len));
        let (_, k) = run
            .holder(&run.person().await, "nas01", "reserved", row, &[])
            .await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        let label = format!("3 {form:?} |S| = {len}");
        conflict(&run, "nas01", &label).await;
        let args = json!({ "ip": R, "interface": k });
        run.person_ipam(json!([{ "op": "create_address", "args": args }]))
            .await;
        // depends on (H): a person's MAC row is kept with its limit.
        settles(&run, &[], &label).await;
    }
    // depends on: a person's client-identifier row is blocked.
    let (run, _) = prepared().await;
    let row = eth0(Form::C(0xff), &s(9));
    run.holder(&run.person().await, "nas01", "reserved", row, &[])
        .await;
    run.reserve(2, json!([windows(R, &s(9))])).await;
    conflict(&run, "nas01", "3 C").await;
}

/// Cell 6: a person's unbound address at R, a person's reserved holder of S without it: once
/// the person binds the address to the holder, the row is kept.
#[tokio::test]
async fn cell_6_binding_the_address_to_the_holder_keeps_the_row() {
    for (len, form) in [(6, Form::M), (6, Form::H), (9, Form::M), (16, Form::M)] {
        let (run, _) = prepared().await;
        let row = eth0(form, &s(len));
        let (_, k) = run
            .holder(&run.person().await, "nas01", "reserved", row, &[])
            .await;
        run.persons_address(None).await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        let label = format!("6 {form:?} |S| = {len}");
        conflict(&run, "nas01", &label).await;
        let address = run.address_at(R).await.expect("the person's address");
        let args = json!({ "id": address.id, "patch": { "interface": k } });
        run.person_ipam(json!([{ "op": "update_address", "args": args }]))
            .await;
        // depends on (H): a person's MAC row is kept with its limit.
        settles(&run, &[], &label).await;
    }
}

/// Cell 11: a person's holder of S at R that does not reserve it (a static host, or an
/// address of status `reserved`): once the person sets the host to reserved or the address
/// active, the row is kept.
#[tokio::test]
async fn cell_11_reserving_the_persons_holder_keeps_the_row() {
    for (len, form) in [(6, Form::M), (6, Form::H), (9, Form::M)] {
        for fix in ["host mode", "address status"] {
            let (run, _) = prepared().await;
            let person = run.person().await;
            let row = eth0(form, &s(len));
            let (mode, status) = if fix == "host mode" {
                ("static", "active")
            } else {
                ("reserved", "reserved")
            };
            let (host, _) = run
                .holder(&person, "nas01", mode, row, &[(R, status)])
                .await;
            run.reserve(2, json!([windows(R, &s(len))])).await;
            let label = format!("11 {form:?} {fix} |S| = {len}");
            conflict(&run, "nas01", &label).await;
            let edit = if fix == "host mode" {
                let args = json!({ "id": host, "patch": { "mode": "reserved" } });
                json!([{ "op": "update_host", "args": args }])
            } else {
                let address = run.address_at(R).await.expect("the person's address");
                let args = json!({ "id": address.id, "patch": { "status": "active" } });
                json!([{ "op": "update_address", "args": args }])
            };
            run.person_ipam(edit).await;
            // depends on (H): a person's MAC row is kept with its limit.
            settles(&run, &[], &label).await;
        }
    }
}

/// Cell 12: a person's reserved `client_id` t+S row at R. Six octets: once keyed by MAC
/// address S alone, the row is kept. Longer: once the client identifier is cleared and
/// address R deleted, the prepare writes the marked row.
#[tokio::test]
async fn cell_12_the_named_edit_of_a_persons_client_id_row_settles_it() {
    // depends on: a person's client-identifier row is blocked.
    for (len, t) in [(6, 0x00), (6, 0x01), (6, 0xff), (9, 0xff), (16, 0x01)] {
        let (run, _) = prepared().await;
        let row = eth0(Form::C(t), &s(len));
        let (_, k) = run
            .holder(
                &run.person().await,
                "nas01",
                "reserved",
                row,
                &[(R, "active")],
            )
            .await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        let label = format!("12 {t:02x} |S| = {len}");
        conflict(&run, "nas01", &label).await;
        if len == 6 {
            let patch = json!({ "client_id": null, "mac": mac(&s(6)) });
            let edit = json!({ "op": "update_interface", "args": { "id": k, "patch": patch } });
            run.person_ipam(json!([edit])).await;
            // depends on: a person's MAC row is kept with its limit.
            settles(&run, &[], &label).await;
        } else {
            let patch = json!({ "client_id": null });
            let edit = json!({ "op": "update_interface", "args": { "id": k, "patch": patch } });
            run.person_ipam(json!([edit])).await;
            let address = run.address_at(R).await.expect("the person's address");
            let object = json!({ "kind": "address", "id": address.id });
            run.person_ipam(json!([{ "op": "delete", "args": { "object": object } }]))
                .await;
            settles(&run, &["create"], &label).await;
            marked_at_r(&run, &s(len), &label).await;
        }
    }
}

/// Cell 16: R on a person's interface of another key, a person's reserved holder of S without
/// an address: once the person moves the address to the holder, the row is kept.
#[tokio::test]
async fn cell_16_moving_r_to_the_persons_holder_keeps_the_row() {
    for (len, form) in [(6, Form::M), (6, Form::H), (9, Form::M)] {
        let (run, _) = prepared().await;
        let person = run.person().await;
        let row = eth0(form, &s(len));
        let (_, k) = run.holder(&person, "nas01", "reserved", row, &[]).await;
        let other = eth0(Form::X, &X);
        run.holder(&person, "pc01", "static", other, &[(R, "active")])
            .await;
        run.reserve(2, json!([windows(R, &s(len))])).await;
        let label = format!("16 {form:?} |S| = {len}");
        conflict(&run, "nas01", &label).await;
        let address = run.address_at(R).await.expect("the person's address");
        let args = json!({ "id": address.id, "patch": { "interface": k } });
        run.person_ipam(json!([{ "op": "update_address", "args": args }]))
            .await;
        // depends on (H): a person's MAC row is kept with its limit.
        settles(&run, &[], &label).await;
    }
}
